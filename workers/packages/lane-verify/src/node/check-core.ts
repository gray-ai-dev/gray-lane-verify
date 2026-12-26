/**
 * Shared Node verification core used by both the `gray-lane-verify` CLI (`cli.ts`) and the
 * long-lived programmatic verifier (`verifier.ts`).
 *
 * Holds zero module-global mutable state: every network call takes an explicit `CliNet` transport
 * and optional `AbortSignal`, keeping CLI behavior byte-for-byte identical while allowing safe
 * concurrent verification inside daemon clients like Gray Client.
 */
import { randomBytes } from "node:crypto";
import {
  adoptKeyset,
  parseAttestationReportText,
  reportKeysetValue,
  type SealedKeyset,
} from "@gray/attest";
import { get, isObject, parseSerde, parseStrict, type Json, type JsonObject } from "@gray/json";
import {
  readUnverifiedBootClaims,
  verifyAttestation,
  type AttestationVerification,
  type QuoteAppraisal,
  type QuoteVerifier,
  type VerifyCheck,
} from "../attestation.ts";
import { SESSION_ID_PATTERN, SESSION_OBJECT_MAX_BYTES } from "../c8s/session.ts";
import { FIDES_EVIDENCE_LIMITS, FIDES_EVIDENCE_NOT_KEPT, FIDES_EVIDENCE_NOT_SERVED, fidesEvidencePath } from "../fides/evidence-record.ts";
import { LANE_ORIGIN_HEADER, readLaneOrigin } from "../lane-origin.ts";
import type { PeerReleaseList } from "../peer.ts";
import {
  ENTRY_RECEIPT_RETENTION_SECONDS,
  PEER_RECORD_RETENTION_MARGIN_SECONDS,
  RECEIPT_CLOCK_MARGIN_SECONDS,
  peerNumbersToFetch,
  peerRecordRetentionBound,
  readPeerAnswerText,
  verifyPeerReceipts,
  withPeerTie,
  type PeerAnswer,
  type PeerAnswerError,
  type PeerReceiptsVerification,
} from "../peer-receipt.ts";
import {
  isPriceGuardOnlyUnsupported,
  mergePartialReason,
  parseReceiptTextForPeers,
  receiptVerdictOf,
  verifyResponseReceiptText,
  type FetchAttestedSessionResult,
  type PartialReason,
  type ReceiptCheck,
  type ReceiptProtocol,
  type ResponseReceiptVerification,
  type TemplateText,
} from "../receipt.ts";
import {
  RELEASE_LIST_DEFAULT_MAX_FUTURE_SECONDS,
  osImageProvenance,
  releaseEntryForCompose,
  releaseListAt,
  releaseRequiresStackTransparency,
  type ReleaseList,
} from "../release-list.ts";
import type { StackBootResult } from "../stack-boot.ts";
import {
  bootReportNonce,
  collateralIssueDate,
  readStoredAttestationText,
  type StoredAttestation,
  type StoredCollateral,
} from "../stored-attestation.ts";
import {
  MAX_REPORT_BYTES,
  NODE_NET,
  isTlsSpkiMismatchError,
  type CliNet,
  type FetchedReport,
  type FetchedText,
} from "./http.ts";

/** The largest receipt `check` reads: an outer receipt with its attempts, with room. */
export const MAX_RECEIPT_BYTES = 1024 * 1024;
/** The largest `/peers/{n}` answer read: a report (`MAX_REPORT_BYTES`) and an inner receipt with room. */
export const MAX_PEER_ANSWER_BYTES = MAX_REPORT_BYTES + 256 * 1024;
/** The largest `/attestation` answer read: a report and its collateral, with room. */
export const MAX_STORED_ANSWER_BYTES = MAX_REPORT_BYTES + 256 * 1024;

/** A receipt id as the entry names it in `x-receipt-id` (`rcpt_` and 32 lower-case hex digits). */
export const RECEIPT_ID_FORM = /^rcpt_[0-9a-f]{32}$/;
export const DEFAULT_WAIT_S = 30;
export const MAX_WAIT_S = 600;
/** The longest single wait a `Retry-After` may ask for; the entry asks 1 s. */
export const MAX_RETRY_AFTER_S = 10;

/** The entry's 502 for a record of a stack VM it could not get yet, an answer asked again. */
export const PEER_RECEIPT_UNAVAILABLE = "peer_receipt_unavailable";
/** The entry's 503 when its receipt store did not answer. */
export const RECEIPT_LOOKUP_UNAVAILABLE = "receipt_lookup_unavailable";

/** The longest a boot's stored collateral may have been checked before the receipt was served: a missed daily refresh. */
export const STORED_COLLATERAL_MAX_AGE_SECONDS = 2n * 86_400n;
/**
 * The most of a receipt's signed `retention_seconds` the online stored-boot window counts: the entry's own 30 days
 * (docs/design/persisted-receipts.md section 3).
 */
export const MAX_STORED_RETENTION_SECONDS = 2_592_000n;

/** 1.8.0: what the `keyset_attestation` line adds for a keyset an earlier boot's stored report shows. */
export const STORED_NOTE = "; attested at boot, stored report";

/** `receipt` and `check`'s verdict for a receipt that verified, read with the other checks (`others`). */
export const NOT_END_TO_END_VERDICT = "VALID, NOT END TO END: arrived through Gray's API";
/** The exit code of `NOT_END_TO_END_VERDICT`. */
export const EXIT_NOT_END_TO_END = 3;
/** `receipt --peers` and `check`'s verdict when no check failed and a peer record had expired (1.7.1). */
export const EXPIRED_VERDICT = "EXPIRED";
/** The exit code of `EXPIRED_VERDICT`. */
export const EXIT_EXPIRED = 4;
/** `receipt` and `check`'s verdict when no check failed and the response bytes are a part of what a client that left was queued (1.7.1). */
export const PARTIAL_VERDICT = "PARTIAL";
/** The exit code of `PARTIAL_VERDICT`. */
export const EXIT_PARTIAL = 5;
/** `attest`, `receipt`, and `check`'s verdict when Intel PCS/PCCS collateral was unreachable and no non-collateral check failed. */
export const UNVERIFIED_VERDICT = "UNVERIFIED";
/** The exit code of `UNVERIFIED_VERDICT`. */
export const EXIT_UNVERIFIED = 6;
/** `receipt` and `check`'s verdict when a genuinely signed receipt uses a version, policy, refusal code, price_guard reason, or event kind this verifier does not know. */
export const UNSUPPORTED_VERDICT = "UNSUPPORTED";
/** The exit code of `UNSUPPORTED_VERDICT`. */
export const EXIT_UNSUPPORTED = 7;

/** A check line of any of the verifiers: attestation (`VerifyCheck`) or receipt (`ReceiptCheck`, which can be `expired`). */
export type CheckLine = VerifyCheck | ReceiptCheck;

/** The keyset a verified report binds, and the transcript of the verification that established it. */
export interface AttestedKeyset {
  readonly verification: AttestationVerification;
  /** The keyset adopted from the report, or null when the report carries no valid ACI keyset. */
  readonly sealed: SealedKeyset | null;
  readonly nonce: string;
  /** The parsed attestation report; used only to fail closed on local relay-image mismatches when collateral is unreachable. */
  readonly report: Json;
  /** The attestation answer's `x-gray-lane-origin` as sent (unread): the replica that answered, when it named one. */
  readonly laneOriginHeader?: string;
}

export interface VerifyReportOptions {
  readonly nonce: string;
  readonly release: ReleaseList | null;
  readonly tlsSpkiSha256?: string;
  readonly host?: string;
  readonly nowSecs: bigint;
  readonly quoteVerifier: QuoteVerifier;
  readonly expectedRelayId?: string;
  readonly expectedRelayImage?: string;
}

export interface PinPolicy {
  readonly acceptOsUnpinned: boolean;
}

/**
 * Make one line of untrusted text safe to print: every C0/C1 control, DEL, and the Unicode line
 * separators become a literal `\uXXXX`. A signed receipt's template id, key id or body hash can
 * otherwise inject transcript lines and terminal escapes (F-12).
 */
export function transcriptText(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, (character) => {
    const code = character.codePointAt(0) ?? 0;
    return `\\u${code.toString(16).padStart(4, "0")}`;
  });
}

/** A printable token: anything outside `[A-Za-z0-9_.:-]` becomes `_`. */
export function safeToken(text: string): string {
  return text.replace(/[^A-Za-z0-9_.:-]/g, "_");
}

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** The `error.code` string of an ACI error body (`{error: {code}}`) exactly as sent, or null. */
export function exactErrorCode(text: string): string | null {
  try {
    const code = get(get(parseStrict(text), "error"), "code");
    return typeof code === "string" ? code : null;
  } catch {
    return null;
  }
}

/** ` (<code>)` of an ACI error body (`{error: {code}}`), or nothing. */
export function errorCodeOf(text: string): string {
  try {
    const code = get(get(parseStrict(text), "error"), "code");
    return typeof code === "string" ? ` (${safeToken(code)})` : "";
  } catch {
    return "";
  }
}

/** The `{error: {code}}` of an ACI error body as a printable token, or null. */
export function errorCodeText(text: string): string | null {
  try {
    const code = get(get(parseStrict(text), "error"), "code");
    return typeof code === "string" ? safeToken(code) : null;
  } catch {
    return null;
  }
}

/** A `Retry-After` in whole seconds, 1 to MAX_RETRY_AFTER_S; anything else (absent, a date) is 1. */
export function retryAfterSeconds(value: string | undefined): number {
  if (value === undefined || !/^[0-9]{1,6}$/.test(value.trim())) return 1;
  return Math.min(Math.max(Number(value.trim()), 1), MAX_RETRY_AFTER_S);
}

/** A `Retry-After` for public session fetches: delta seconds or RFC 9110 HTTP-date, clamped to `[1, MAX_RETRY_AFTER_S]`. */
function sessionRetryAfterSeconds(value: string | undefined, nowMs: number): number {
  if (value === undefined) return 1;
  const trimmed = value.trim();
  if (trimmed === "") return 1;
  if (/^[0-9]+$/.test(trimmed)) {
    const parsed = Number(trimmed);
    if (!Number.isFinite(parsed)) return MAX_RETRY_AFTER_S;
    return Math.min(Math.max(Math.trunc(parsed), 1), MAX_RETRY_AFTER_S);
  }
  if (!/[A-Za-z]/.test(trimmed)) return 1;
  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs)) return 1;
  const deltaS = Math.ceil((dateMs - nowMs) / 1000);
  return Math.min(Math.max(deltaS, 1), MAX_RETRY_AFTER_S);
}

function abortedError(): Error {
  const err = new Error("the verification request was aborted");
  err.name = "AbortError";
  return err;
}

/** A `/peers/<n>` answer asked again within --wait: 502 peer_receipt_unavailable, or 503 receipt_lookup_unavailable. */
export function askAgain(fetched: FetchedText): boolean {
  const code = exactErrorCode(fetched.text);
  return (fetched.status === 502 && code === PEER_RECEIPT_UNAVAILABLE) || (fetched.status === 503 && code === RECEIPT_LOOKUP_UNAVAILABLE);
}

/**
 * S52/S55: the relay image an attested lane's receipts must name: the sealed boot's image, or null for a
 * default-layout lane. Undefined only when the events did not verify, which already failed the attestation.
 */
export function attestedRelayImage(stackBoot: StackBootResult | null): string | null | undefined {
  if (stackBoot === null || !stackBoot.ok) return undefined;
  if (stackBoot.facts === null) return null;
  return stackBoot.facts.phase === "sealed" ? stackBoot.facts.image.image : undefined;
}

export async function expectedRelayImageFor(used: AttestedKeyset): Promise<string | null | undefined> {
  if (used.verification.ok) return attestedRelayImage(used.verification.stackBoot);
  const unverified = await readUnverifiedBootClaims(used.report);
  return attestedRelayImage(unverified?.stackBoot ?? null);
}

export function sealedFromReport(report: Json): SealedKeyset | null {
  const value = reportKeysetValue(report);
  if (value === undefined) return null;
  return adoptKeyset(value);
}

export function verifyReport(report: Json, options: VerifyReportOptions): Promise<AttestationVerification> {
  return verifyAttestation(report, {
    nonce: options.nonce,
    expectedComposeHashes: options.release?.composeHashes ?? [],
    expectedOsImageHashes: options.release?.osImageHashes ?? [],
    osImageMeasurements: options.release?.osImageMeasurements ?? {},
    // S11b: whether each listed image is a dstack dev image, from the list's own texts.
    ...(options.release === null
      ? {}
      : { osImageProvenance: Object.fromEntries(options.release.osImages.map((entry) => [entry.os_image_hash, osImageProvenance(entry)])) }),
    ...(options.tlsSpkiSha256 === undefined ? {} : { tlsSpkiSha256: options.tlsSpkiSha256 }),
    ...(options.host === undefined ? {} : { host: options.host }),
    ...(options.expectedRelayId === undefined ? {} : { expectedRelayId: options.expectedRelayId }),
    ...(options.expectedRelayImage === undefined ? {} : { expectedRelayImage: options.expectedRelayImage }),
    nowSecs: options.nowSecs,
    quoteVerifier: options.quoteVerifier,
  });
}

/** Whether the attested keyset came from a fully verified report under the requested pinning. */
export function attestedOkFrom(attested: AttestedKeyset, pins: PinPolicy): boolean {
  const verification = attested.verification;
  return (
    verification.ok &&
    verification.composePinned &&
    (verification.osPinned || pins.acceptOsUnpinned) &&
    attested.sealed !== null &&
    verification.keysetDigest !== null &&
    verification.keysetDigest === attested.sealed.digest
  );
}

/**
 * Whether an attestation failed ONLY because Intel PCS/PCCS collateral was unreachable, with every
 * non-collateral check (including pinning policy and keyset consistency) satisfied.
 */
export function attestedCollateralUnreachable(attested: AttestedKeyset, pins: PinPolicy): boolean {
  const verification = attested.verification;
  return (
    !verification.ok &&
    verification.collateralUnreachable &&
    verification.composePinned &&
    (verification.osPinned || pins.acceptOsUnpinned) &&
    attested.sealed !== null &&
    verification.keysetDigest !== null &&
    verification.keysetDigest === attested.sealed.digest
  );
}

export function attestationFailure(verification: AttestationVerification, pins: PinPolicy, sealedDigest: string | null): string {
  if (!verification.ok) {
    const failed = verification.checks.filter((check) => check.status === "fail").map((check) => check.id);
    return `the report did not verify (${failed.length === 0 ? "no failing check reported" : failed.join(", ")})`;
  }
  if (!verification.composePinned) return "the report's compose hash is not pinned by a release list";
  if (!verification.osPinned && !pins.acceptOsUnpinned) return "the release list pins no OS image; pass --accept-os-unpinned to accept";
  if (sealedDigest === null) return "the report carries no valid ACI workload keyset";
  return `the verified keyset digest ${String(verification.keysetDigest)} does not match the report keyset ${sealedDigest}`;
}

export function fetchAttestationFromOrigin(
  transport: CliNet,
  origin: URL,
  nonce: string,
  ca: string | undefined,
  signal?: AbortSignal,
): Promise<FetchedReport> {
  const url = new URL("/v1/aci/attestation", origin);
  url.searchParams.set("nonce", nonce);
  return transport.attestation(url, ca, signal);
}

export async function attestOriginLive(
  transport: CliNet,
  origin: URL,
  release: ReleaseList,
  ca: string | undefined,
  nowSecs: bigint,
  quoteVerifier: QuoteVerifier,
  signal?: AbortSignal,
): Promise<AttestedKeyset> {
  const nonce = randomBytes(32).toString("hex");
  const fetched = await fetchAttestationFromOrigin(transport, origin, nonce, ca, signal);
  const parsed = parseAttestationReportText(fetched.text);
  if (!parsed.ok) throw new Error(`the attestation report is not an ACI attestation report: ${parsed.message}`);
  const report = parsed.value;
  const sealed = sealedFromReport(report);
  const verification = await verifyReport(report, {
    nonce,
    release,
    tlsSpkiSha256: fetched.spkiSha256,
    host: origin.hostname,
    nowSecs,
    quoteVerifier,
  });
  return { verification, sealed, nonce, report, ...(fetched.laneOrigin === undefined ? {} : { laneOriginHeader: fetched.laneOrigin }) };
}

/** The receipt as printed: with the peer checks, its `served_attempt` passes on the attempt they tie (`withPeerTie`). */
export function joinedReceipt<T extends { readonly checks: readonly ReceiptCheck[] }>(receipt: T, peers: PeerReceiptsVerification | null): T {
  return peers === null ? receipt : ({ ...receipt, checks: withPeerTie(receipt.checks, peers) } as T);
}

/** Every peer check that did not pass was skipped or an expired record, and there was one. */
export function peersExpired(peers: PeerReceiptsVerification | null): boolean {
  return peers !== null && peers.expired.length > 0 && peers.checks.every((check) => check.status !== "fail");
}

/** The peer checks failed: a non-collateral check failed, or they did not pass for any reason but an expired record, unsupported feature, partial transparency check, or unreachable collateral (fail-closed). */
export function peersFailed(peers: PeerReceiptsVerification | null): boolean {
  const partialOnly =
    peers !== null &&
    peers.partialReason !== null &&
    peers.partialReason !== undefined &&
    peers.checks.every((check) => check.status !== "fail");
  const unsupportedOnly =
    peers !== null &&
    peers.unsupported === true &&
    peers.checks.every((check) => check.status !== "fail");
  return peers !== null && !peers.ok && !peersExpired(peers) && !peers.collateralUnreachable && !unsupportedOnly && !partialOnly;
}

/**
 * The verdict line and exit code of a receipt's checks, with whether every check but the arrival passed (`valid`).
 * Precedence: FAIL (1) > UNVERIFIED (6) > UNSUPPORTED (7) > PARTIAL (5) > EXPIRED (4) >
 * VALID, NOT END TO END (3) > PASS (0).
 */
export function receiptOutcome(
  receipt: Awaited<ReturnType<typeof verifyResponseReceiptText>>,
  others: boolean,
  expired: boolean,
  osPinned: boolean,
  collateralUnreachable = false,
  partialReason: PartialReason | null = receipt.partialReason,
  unsupported = receipt.verdict === "unsupported",
): { readonly verdict: string; readonly code: number; readonly valid: boolean; readonly collateralUnreachable: boolean } {
  if (!others || receipt.verdict === "fail") return { verdict: "FAIL", code: 1, valid: false, collateralUnreachable: false };
  if (collateralUnreachable) return { verdict: UNVERIFIED_VERDICT, code: EXIT_UNVERIFIED, valid: false, collateralUnreachable: true };
  if (receipt.verdict === "unsupported" || unsupported) return { verdict: UNSUPPORTED_VERDICT, code: EXIT_UNSUPPORTED, valid: false, collateralUnreachable: false };
  if (receipt.verdict === "partial" || partialReason !== null) return { verdict: `${PARTIAL_VERDICT}${osPinned ? "" : " (OS UNPINNED)"}`, code: EXIT_PARTIAL, valid: false, collateralUnreachable: false };
  if (expired) return { verdict: `${EXPIRED_VERDICT}${osPinned ? "" : " (OS UNPINNED)"}`, code: EXIT_EXPIRED, valid: false, collateralUnreachable: false };
  if (receipt.verdict === "not_end_to_end") return { verdict: `${NOT_END_TO_END_VERDICT}${osPinned ? "" : " (OS UNPINNED)"}`, code: EXIT_NOT_END_TO_END, valid: true, collateralUnreachable: false };
  return { verdict: osPinned ? "PASS" : "PASS (OS UNPINNED)", code: 0, valid: true, collateralUnreachable: false };
}

/** The boot a receipt names: its id, keyset, signed time and signed retention. */
export interface OlderBoot {
  readonly receiptId: string;
  readonly keysetDigest: string;
  readonly servedAt: bigint;
  /** The receipt's signed `retention_seconds`, null when it carries none (an hour in the entry's memory). */
  readonly retentionSeconds: bigint | null;
}

/** The receipt's id, keyset, `served_at` and `retention_seconds`; null when it does not read as a receipt with them. */
export function receiptBootOf(receiptText: string): OlderBoot | null {
  let value: Json;
  try {
    value = parseSerde(receiptText);
  } catch {
    return null;
  }
  if (!isObject(value)) return null;
  const digest = get(value, "workload_keyset_digest");
  const receiptId = get(value, "receipt_id");
  const servedAt = get(value, "served_at");
  const retention = get(value, "retention_seconds");
  if (typeof digest !== "string" || typeof receiptId !== "string" || !RECEIPT_ID_FORM.test(receiptId) || typeof servedAt !== "bigint" || servedAt < 0n) return null;
  return { receiptId, keysetDigest: digest, servedAt, retentionSeconds: typeof retention === "bigint" ? retention : null };
}

/** The receipt's boot when it names a keyset other than `liveDigest`; null otherwise. */
export function olderBootOf(receiptText: string, liveDigest: string): OlderBoot | null {
  const boot = receiptBootOf(receiptText);
  return boot === null || boot.keysetDigest === liveDigest ? null : boot;
}

/** Where an earlier boot's report comes from: the entry's `/attestation` (online) or a saved answer (`--boot-report`). */
export type StoredSource =
  | {
    readonly kind: "fetch";
    readonly origin: URL;
    readonly liveDigest: string;
    readonly apiKey: string | null;
    readonly ca: string | undefined;
    readonly waitS: number;
    readonly expectedSpkiSha256?: string;
  }
  | { readonly kind: "file"; readonly path: string; readonly text: string };

export type StoredBoot =
  | {
    readonly ok: true;
    /** The stored report's verification and the keyset it binds: what the receipt is verified under. */
    readonly attested: AttestedKeyset;
    readonly checks: readonly CheckLine[];
    readonly lines: readonly string[];
    readonly machine: JsonObject;
    readonly attestedAt: bigint;
    readonly waitedS: number;
  }
  | {
    readonly ok: false;
    readonly checks: readonly CheckLine[];
    readonly lines: readonly string[];
    readonly machine: JsonObject | null;
    readonly waitedS: number;
    /** True ONLY when the stored boot report used live collateral, PCS/PCCS was unreachable, and zero non-collateral checks failed. */
    readonly collateralUnreachable: boolean;
    /** Present when `collateralUnreachable` is true so callers still verify the receipt to keep FAIL > UNVERIFIED. */
    readonly unverifiedAttested?: AttestedKeyset;
  };

export function collateralWindowCheck(attestedAt: bigint, checkedAt: bigint, servedAt: bigint, nowSecs: bigint): CheckLine {
  const margin = RECEIPT_CLOCK_MARGIN_SECONDS;
  const earliest = servedAt - STORED_COLLATERAL_MAX_AGE_SECONDS - margin;
  const at = `collateral checked at ${String(checkedAt)}`;
  if (checkedAt < attestedAt - margin) return { id: "collateral_window", status: "fail", detail: `${at}, before the boot was attested at ${String(attestedAt)} (with ${String(margin)} s for clocks)` };
  if (checkedAt > nowSecs + margin) return { id: "collateral_window", status: "fail", detail: `${at}, after now ${String(nowSecs)} (with ${String(margin)} s for clocks)` };
  if (checkedAt < earliest) {
    return {
      id: "collateral_window",
      status: "fail",
      detail: `${at}, more than two days before the receipt was served at ${String(servedAt)} (the earliest taken is ${String(earliest)}; the entry refreshes the collateral daily): an older collateral may hide a later revocation`,
    };
  }
  return { id: "collateral_window", status: "pass", detail: `${at}: after the boot was attested at ${String(attestedAt)}, not after now, and at most two days before the receipt was served at ${String(servedAt)}` };
}

export function retentionWindowCheck(older: OlderBoot, source: StoredSource, nowSecs: bigint): CheckLine {
  if (source.kind === "file") {
    return { id: "retention_window", status: "skip", detail: `not checked: the boot report is a saved file (--boot-report ${transcriptText(source.path)}), checked after the entry's retention by design` };
  }
  const signed = older.retentionSeconds;
  const capped = signed !== null && signed > MAX_STORED_RETENTION_SECONDS;
  const retention = signed === null ? ENTRY_RECEIPT_RETENTION_SECONDS : capped ? MAX_STORED_RETENTION_SECONDS : signed;
  const bound = peerRecordRetentionBound(retention);
  const earliest = nowSecs - bound;
  const said = signed === null
    ? `${String(retention)} s (no retention_seconds signed: an hour)`
    : capped
      ? `${String(retention)} s (its signed retention_seconds ${String(signed)}, counted at most ${String(MAX_STORED_RETENTION_SECONDS)} s)`
      : `${String(retention)} s (its signed retention_seconds)`;
  return older.servedAt >= earliest
    ? { id: "retention_window", status: "pass", detail: `served at ${String(older.servedAt)}, within ${said} + ${String(PEER_RECORD_RETENTION_MARGIN_SECONDS)} s of now ${String(nowSecs)}` }
    : { id: "retention_window", status: "fail", detail: `served at ${String(older.servedAt)}, before ${String(earliest)}: more than ${said} + ${String(PEER_RECORD_RETENTION_MARGIN_SECONDS)} s before now ${String(nowSecs)}; check it with its saved /attestation answer (--boot-report)` };
}

export function releaseAtCheck(list: ReleaseList, composeHash: string | null, servedAt: bigint): { readonly check: CheckLine; readonly supersededAt: bigint | null } | null {
  if (composeHash === null) return null;
  const hash = safeToken(composeHash);
  if (list.composeHashes.includes(composeHash)) {
    return { check: { id: "release_at", status: "pass", detail: `compose ${hash} is a current release of the list` }, supersededAt: null };
  }
  const superseded = (list.superseded ?? []).find((entry) => entry.compose_hash === composeHash);
  if (superseded === undefined) {
    return { check: { id: "release_at", status: "fail", detail: `compose ${hash} is not in the release list, current or superseded` }, supersededAt: null };
  }
  const until = superseded.superseded_at + RELEASE_LIST_DEFAULT_MAX_FUTURE_SECONDS;
  const window = `superseded at ${String(superseded.superseded_at)}, accepted until ${String(until)}`;
  return servedAt <= until
    ? { check: { id: "release_at", status: "pass", detail: `compose ${hash} accepted at the receipt's served_at ${String(servedAt)}: ${window}` }, supersededAt: superseded.superseded_at }
    : { check: { id: "release_at", status: "fail", detail: `compose ${hash} not accepted at the receipt's served_at ${String(servedAt)}: ${window}` }, supersededAt: superseded.superseded_at };
}

/** Thrown before transmitting Authorization when the attested keyset or signed release list has expired. */
export class KeyedDispatchExpiredError extends Error {
  readonly code = "KEYED_DISPATCH_EXPIRED";
  /** True if an earlier keyed request in this run was already sent before expiry blocked a follow-up. */
  readonly apiKeySent: boolean;

  constructor(message: string, apiKeySent = false) {
    super(message);
    this.name = "KeyedDispatchExpiredError";
    this.apiKeySent = apiKeySent;
  }
}

export interface GuardedKeyedTransport {
  readonly transport: CliNet;
  readonly getApiKeySent: () => boolean;
  readonly setKeyedNotAfter: (notAfter: bigint | null) => void;
}

/**
 * Wrap a `CliNet` transport so every keyed GET enforces BOTH the active attested keyset's
 * `not_after` and the signed release list's `currentUntil` immediately before starting HTTPS AND
 * inside the TLS identity callback (before `Authorization` headers are written), while tracking
 * whether any keyed request passed those pre-auth gates (`apiKeySent`).
 */
export function createGuardedKeyedTransport(
  transport: CliNet,
  options: {
    readonly nowSecs: () => bigint;
    readonly releaseCurrentUntil?: bigint | null;
    readonly initialKeyedNotAfter?: bigint | null;
  },
): GuardedKeyedTransport {
  let apiKeySent = false;
  let activeKeyedNotAfter: bigint | null = options.initialKeyedNotAfter ?? null;
  const releaseDeadline = options.releaseCurrentUntil ?? null;

  const checkDeadline = (): KeyedDispatchExpiredError | undefined => {
    const now = options.nowSecs();
    if (activeKeyedNotAfter !== null && now >= activeKeyedNotAfter) {
      return new KeyedDispatchExpiredError(
        `attested keyset expired at ${String(activeKeyedNotAfter)} before keyed GET`,
        apiKeySent,
      );
    }
    if (releaseDeadline !== null && now >= releaseDeadline) {
      return new KeyedDispatchExpiredError(
        `signed release list expired at ${String(releaseDeadline)} before keyed GET`,
        apiKeySent,
      );
    }
    return undefined;
  };

  const guarded: CliNet = {
    attestation: (url, ca, sig) => transport.attestation(url, ca, sig),
    getWithKey: (url, apiKey, ca, maxBytes, sig, expectedSpki, extraBeforeAuthorize) => {
      const preError = checkDeadline() ?? extraBeforeAuthorize?.();
      if (preError !== undefined) return Promise.reject(preError);
      const beforeAuthorize = (): Error | undefined => checkDeadline() ?? extraBeforeAuthorize?.();
      return transport.getWithKey(url, apiKey, ca, maxBytes, sig, expectedSpki, beforeAuthorize).then(
        (response) => {
          apiKeySent = true;
          return response;
        },
        (error: unknown) => {
          if (isKeyedDispatchExpiredError(error)) {
            throw new KeyedDispatchExpiredError(error.message, apiKeySent);
          }
          if (!isTlsSpkiMismatchError(error) && !sig?.aborted) {
            apiKeySent = true;
          }
          throw error;
        },
      );
    },
    ...(transport.getPublic === undefined ? {} : { getPublic: (url, maxBytes, sig) => transport.getPublic!(url, maxBytes, sig) }),
    ...(transport.getOriginPublic === undefined
      ? {}
      : {
          getOriginPublic: (url, ca, maxBytes, sig, expectedSpki) =>
            transport.getOriginPublic!(url, ca, maxBytes, sig, expectedSpki),
        }),
    ...(transport.sleep === undefined ? {} : { sleep: (ms, sig) => transport.sleep!(ms, sig) }),
  };

  return {
    transport: guarded,
    getApiKeySent: () => apiKeySent,
    setKeyedNotAfter: (notAfter) => {
      activeKeyedNotAfter = notAfter;
    },
  };
}

export function isKeyedDispatchExpiredError(error: unknown): error is KeyedDispatchExpiredError {
  return error instanceof KeyedDispatchExpiredError || (error instanceof Error && error.name === "KeyedDispatchExpiredError");
}

export interface FetchAttestedSessionInput {
  readonly origin: URL;
  readonly sessionId: string;
  readonly ca: string | undefined;
  readonly waitS: number;
  readonly signal?: AbortSignal;
  readonly expectedSpkiSha256?: string;
  readonly nowMs?: () => number;
  readonly onWait?: (seconds: number) => void;
}

/**
 * `GET <origin>/v1/aci/sessions/<sessionId>` without any `Authorization` header (via
 * `transport.getOriginPublic ?? NODE_NET.getOriginPublic`, never `getWithKey`), enforcing the
 * 16 KiB session byte cap, optional TLS SPKI pinning, and `429`/`503` `Retry-After` retries
 * strictly bounded by `waitS`.
 */
export async function fetchAttestedSessionWithWait(
  transport: CliNet,
  input: FetchAttestedSessionInput,
): Promise<FetchAttestedSessionResult> {
  if (!SESSION_ID_PATTERN.test(input.sessionId)) {
    return { ok: false, reason: "invalid_session_id", retryable: false };
  }
  if (input.origin.protocol !== "https:") {
    return { ok: false, reason: "invalid_origin", retryable: false };
  }
  const url = new URL(`/v1/aci/sessions/${input.sessionId}`, input.origin.origin);
  const getOriginPublic = transport.getOriginPublic ?? (NODE_NET.getOriginPublic as NonNullable<CliNet["getOriginPublic"]>);
  const sleep = transport.sleep ?? (NODE_NET.sleep as NonNullable<CliNet["sleep"]>);
  const nowMs = input.nowMs ?? Date.now;
  const budgetS = Number.isFinite(input.waitS) ? Math.max(0, input.waitS) : 0;
  let waitedS = 0;

  for (;;) {
    if (input.signal?.aborted) throw abortedError();
    let fetched: FetchedText;
    try {
      fetched = await getOriginPublic(url, input.ca, SESSION_OBJECT_MAX_BYTES, input.signal, input.expectedSpkiSha256);
    } catch (error) {
      if (input.signal?.aborted) throw error;
      if (isTlsSpkiMismatchError(error)) {
        return { ok: false, reason: "tls_spki_mismatch", retryable: false };
      }
      if (error instanceof Error && error.message.includes("larger than")) {
        return { ok: false, reason: "document_too_large", retryable: false };
      }
      return { ok: false, reason: `network_error: ${messageOf(error)}`, retryable: true };
    }

    if (fetched.status === 200) {
      return { ok: true, text: fetched.text };
    }
    if (fetched.status === 404) {
      return { ok: false, reason: "http_404", retryable: false };
    }
    if (fetched.status === 429 || fetched.status === 503) {
      const leftS = budgetS - waitedS;
      if (leftS > 0) {
        const retryS = Math.min(sessionRetryAfterSeconds(fetched.headers?.["retry-after"], nowMs()), leftS);
        await sleep(retryS * 1000, input.signal);
        waitedS += retryS;
        input.onWait?.(retryS);
        continue;
      }
      return { ok: false, reason: `http_${String(fetched.status)}`, retryable: true };
    }
    const retryable = fetched.status >= 500 || fetched.status === 408;
    return { ok: false, reason: `http_${String(fetched.status)}`, retryable };
  }
}

/**
 * `GET <origin>/v1/aci/receipts/<id>/attestation` with the key that made the request, asked again after a
 * `503 receipt_lookup_unavailable`'s `Retry-After` while `waitS` lasts.
 */
export async function fetchStoredAttestationWithWait(
  transport: CliNet,
  url: URL,
  apiKey: string,
  ca: string | undefined,
  waitS: number,
  signal?: AbortSignal,
  expectedSpkiSha256?: string,
): Promise<{ readonly ok: true; readonly text: string; readonly waitedS: number } | { readonly ok: false; readonly detail: string; readonly waitedS: number }> {
  const sleep = transport.sleep ?? (NODE_NET.sleep as NonNullable<CliNet["sleep"]>);
  let waitedS = 0;
  for (;;) {
    let fetched: FetchedText;
    try {
      fetched = await transport.getWithKey(url, apiKey, ca, MAX_STORED_ANSWER_BYTES, signal, expectedSpkiSha256);
    } catch (error) {
      if (signal?.aborted || isKeyedDispatchExpiredError(error)) throw error;
      return { ok: false, detail: `cannot fetch ${url.pathname}: ${messageOf(error)}`, waitedS };
    }
    if (fetched.status === 200) return { ok: true, text: fetched.text, waitedS };
    if (fetched.status === 503 && exactErrorCode(fetched.text) === RECEIPT_LOOKUP_UNAVAILABLE) {
      const leftS = waitS - waitedS;
      if (leftS > 0) {
        const retryS = Math.min(retryAfterSeconds(fetched.headers?.["retry-after"]), leftS);
        await sleep(retryS * 1000, signal);
        waitedS += retryS;
        continue;
      }
      return { ok: false, detail: `${url.pathname} still answers 503 ${RECEIPT_LOOKUP_UNAVAILABLE} after ${String(waitedS)} s: the entry's receipt store did not answer; ask again later, or give --wait more seconds`, waitedS };
    }
    return { ok: false, detail: `${url.pathname} answered ${String(fetched.status)}${errorCodeOf(fetched.text)}`, waitedS };
  }
}

/**
 * The receipt's keyset from the boot report the entry stored for the earlier boot that signed it:
 * fetched (or read from `--boot-report`), its receipt id, keyset digest and derived nonce checked,
 * then verified with the stored collateral at its `checked_at` (or live collateral), the keyset's
 * `not_after` at `served_at`, and the compose taken from the release list at `served_at`.
 */
export async function verifyStoredBoot(
  transport: CliNet,
  input: {
    readonly source: StoredSource;
    readonly older: OlderBoot;
    readonly list: ReleaseList;
    readonly pins: PinPolicy;
    readonly nowSecs: bigint;
    readonly quoteVerifierFor: (collateral: StoredCollateral | null, checkedAt: bigint | null) => Promise<QuoteVerifier>;
    readonly signal?: AbortSignal;
  },
): Promise<StoredBoot> {
  const { older, source } = input;
  const why = source.kind === "fetch"
    ? `the receipt names keyset ${safeToken(older.keysetDigest)}, not the one ${source.origin.origin} attests now (${source.liveDigest}): an earlier boot signed it`
    : `the receipt names keyset ${safeToken(older.keysetDigest)}, checked against the boot report saved in ${transcriptText(source.path)} (--boot-report)`;
  const failed = (
    detail: string,
    waitedS: number,
    checks: readonly CheckLine[] = [],
    machine: JsonObject | null = null,
    collateralUnreachable = false,
    unverifiedAttested?: AttestedKeyset,
  ): StoredBoot => ({
    ok: false,
    checks: [...checks, { id: "stored_attestation", status: "fail", detail }],
    lines: [],
    machine,
    waitedS,
    collateralUnreachable,
    ...(unverifiedAttested === undefined ? {} : { unverifiedAttested }),
  });
  let text: string;
  let where: string;
  let waitedS = 0;
  if (source.kind === "fetch") {
    if (source.apiKey === null) return failed(`${why}, and that boot's stored report is read with the key that made the request: set GRAY_API_KEY`, 0);
    const url = new URL(`/v1/aci/receipts/${encodeURIComponent(older.receiptId)}/attestation`, source.origin);
    const fetched = await fetchStoredAttestationWithWait(
      transport,
      url,
      source.apiKey,
      source.ca,
      source.waitS,
      input.signal,
      source.expectedSpkiSha256,
    );
    waitedS = fetched.waitedS;
    if (!fetched.ok) return failed(`${why}; its stored report: ${fetched.detail}`, waitedS);
    text = fetched.text;
    where = url.pathname;
  } else {
    text = source.text;
    where = transcriptText(source.path);
  }
  const read = readStoredAttestationText(text);
  if (!read.ok) return failed(`${why}; ${where} is not a stored boot report: ${read.message}`, waitedS);
  const answer: StoredAttestation = read.answer;
  if (answer.receipt_id !== older.receiptId) return failed(`${why}; the stored report answered is for receipt ${answer.receipt_id}`, waitedS);
  if (answer.keyset_digest !== older.keysetDigest) return failed(`${why}; the stored report is for keyset ${answer.keyset_digest}, not the receipt's`, waitedS);
  const derived = bootReportNonce(answer.keyset_digest);
  if (answer.nonce !== derived) return failed(`${why}; the stored report's nonce ${answer.nonce} is not ${derived}, the one derived from its keyset digest`, waitedS);

  const checkedAt = answer.collateral_check?.checked_at ?? null;
  const timeChecks: CheckLine[] = [
    answer.collateral === null || checkedAt === null
      ? { id: "collateral_window", status: "skip", detail: "no collateral stored with the report: the quote is verified with live collateral now, so no stored time is bound" }
      : collateralWindowCheck(answer.attested_at, checkedAt, older.servedAt, input.nowSecs),
    retentionWindowCheck(older, source, input.nowSecs),
  ];
  const timeFailure = timeChecks.find((check) => check.status === "fail");
  if (timeFailure !== undefined) return failed(`${why}; the stored report's times are not accepted (${timeFailure.id})`, waitedS, timeChecks);
  const verifier = await input.quoteVerifierFor(answer.collateral, checkedAt);
  let appraisal: QuoteAppraisal | null = null;
  const quoteVerifier: QuoteVerifier = async (quote) => {
    appraisal = await verifier(quote);
    return appraisal;
  };
  const release = releaseListAt(input.list, older.servedAt);
  const sealed = sealedFromReport(answer.report);
  const verification = await verifyReport(answer.report, { nonce: answer.nonce, release, nowSecs: older.servedAt, quoteVerifier });
  const attested: AttestedKeyset = { verification, sealed, nonce: answer.nonce, report: answer.report };
  const window = releaseAtCheck(input.list, verification.composeHash, older.servedAt);
  const tcbStatus = (appraisal as QuoteAppraisal | null)?.tcbStatus ?? null;
  const collateral = answer.collateral === null ? "live" : "stored";
  const issueDate = answer.collateral === null ? null : collateralIssueDate(answer.collateral);
  const machine: JsonObject = {
    source: source.kind === "fetch" ? "fetched" : "file",
    keyset_digest: answer.keyset_digest,
    nonce: answer.nonce,
    attested_at: answer.attested_at,
    served_at: older.servedAt,
    collateral,
    collateral_issue_date: issueDate === null ? null : transcriptText(issueDate),
    checked_at: checkedAt,
    tcb_status: tcbStatus === null ? null : safeToken(tcbStatus),
    compose_hash: verification.composeHash,
    superseded_at: window?.supersededAt ?? null,
  };
  const windowChecks = [...timeChecks, ...(window === null ? [] : [window.check])];
  if (!attestedOkFrom(attested, input.pins) || sealed === null || sealed.digest !== older.keysetDigest || window?.check.status === "fail") {
    const stored = verification.checks.filter((check) => check.status !== "pass").map((check) => ({ ...check, id: `stored:${check.id}` }));
    const storedOnlyCollateral =
      answer.collateral === null &&
      attestedCollateralUnreachable(attested, input.pins) &&
      sealed !== null &&
      sealed.digest === older.keysetDigest &&
      window?.check.status !== "fail";
    const detail = sealed !== null && sealed.digest !== older.keysetDigest && verification.ok
      ? `the stored report binds keyset ${sealed.digest}, not the receipt's`
      : `the stored boot report did not verify: ${attestationFailure(verification, input.pins, sealed?.digest ?? null)}`;
    return failed(
      `${why}; ${detail}`,
      waitedS,
      [...stored, ...windowChecks],
      machine,
      storedOnlyCollateral,
      storedOnlyCollateral ? attested : undefined,
    );
  }
  const status = tcbStatus === null ? "(none reported)" : safeToken(tcbStatus);
  const lines = [
    `stored_report: attested at boot, stored report: ${why}. ${source.kind === "fetch" ? "The entry stored" : "The file holds"} that boot's report, attested at ${String(answer.attested_at)} with nonce ${answer.nonce}, `
      + "derived from the keyset digest: no verifier chose it, so it shows the keyset came from the measured VM, not that the VM runs now\n",
    answer.collateral === null
      ? `collateral: none stored with the report: the quote was verified with live collateral now: TCB ${status}\n`
      : `collateral: stored with the report, issued ${issueDate === null ? "(no issueDate)" : transcriptText(issueDate)}, the quote verified with it at ${String(checkedAt)}: TCB ${status}\n`,
  ];
  return { ok: true, attested, checks: windowChecks, lines, machine, attestedAt: answer.attested_at, waitedS };
}

export type ReceiptFetch =
  | {
    readonly ok: true;
    readonly text: string;
    /** The origin asked. */
    readonly asked: URL;
    /** The replica the receipt is held by: `--lane-origin`, or the one the answer's `x-gray-lane-origin` named; else null. */
    readonly laneOrigin: URL | null;
    /** Whether `laneOrigin` came from the answer's header rather than the flag. */
    readonly named: boolean;
    readonly pending: number;
    /** 1.8.0: the `503 receipt_lookup_unavailable` answers retried. */
    readonly unavailable: number;
    readonly waitedS: number;
  }
  | {
    readonly ok: false;
    readonly asked: URL;
    readonly status: number;
    readonly pending: number;
    readonly unavailable: number;
    readonly waitedS: number;
    readonly detail: string;
  };

/** Why the entry gave no receipt, with what to do about it; the key is never named. */
export function receiptRefusal(answer: FetchedText, code: string | null, asked: URL, laneGiven: boolean): string {
  const said = `${asked.origin} answered ${String(answer.status)}${code === null ? "" : ` ${code}`}`;
  if (answer.status === 401) return `${said}: present the key that made the request as GRAY_API_KEY`;
  if (answer.status === 404 && code === "receipt_not_found") {
    const there = answer.headers?.[LANE_ORIGIN_HEADER];
    const where = laneGiven
      ? ""
      : ` Only the copy of the entry that answered holds a receipt: pass the answer's ${LANE_ORIGIN_HEADER} header as --lane-origin${there === undefined ? "" : ` (this answer came from ${transcriptText(there)})`}.`;
    return `${said}: no receipt with this id for this key. The entry keeps a receipt for the time its signed retention_seconds says after the answer ends `
      + `(30 days on an entry that stores its receipts; an hour on a receipt without retention_seconds), and only for the key that made the request.${where}`
      + " A receipt id carries no signed time, so a receipt the entry no longer gives is a failure here; to check one after that time, check a saved receipt with --receipt.";
  }
  return said;
}

/**
 * `GET <origin>/v1/aci/receipts/<id>` with the customer's key, honoring `503 receipt_pending` /
 * `503 receipt_lookup_unavailable` + `Retry-After` up to `waitS`, and validating any returned
 * `x-gray-lane-origin` replica header against `origin`.
 */
export async function fetchReceiptWithWait(
  transport: CliNet,
  input: {
    readonly origin: URL;
    readonly laneOrigin: URL | null;
    readonly receiptId: string;
    readonly apiKey: string;
    readonly ca: string | undefined;
    readonly waitS: number;
    readonly signal?: AbortSignal;
    readonly expectedSpkiSha256?: string;
    /** Optional factory to wrap transport errors (e.g. CLI `UsageError`). */
    readonly onTransportError?: (asked: URL, pathname: string, error: unknown) => Error;
  },
): Promise<ReceiptFetch> {
  const asked = input.laneOrigin ?? input.origin;
  const url = new URL(`/v1/aci/receipts/${encodeURIComponent(input.receiptId)}`, asked);
  const sleep = transport.sleep ?? (NODE_NET.sleep as NonNullable<CliNet["sleep"]>);
  let pending = 0;
  let unavailable = 0;
  let waitedS = 0;
  for (;;) {
    let answer: FetchedText;
    try {
      answer = await transport.getWithKey(url, input.apiKey, input.ca, MAX_RECEIPT_BYTES, input.signal, input.expectedSpkiSha256);
    } catch (error) {
      if (input.signal?.aborted || isKeyedDispatchExpiredError(error)) throw error;
      if (isTlsSpkiMismatchError(error) && !input.onTransportError) throw error;
      throw input.onTransportError
        ? input.onTransportError(asked, url.pathname, error)
        : new Error(`cannot fetch ${asked.origin}${url.pathname}: ${messageOf(error)}`);
    }
    const code = answer.status === 200 ? null : errorCodeText(answer.text);
    if (answer.status === 503 && (code === "receipt_pending" || code === RECEIPT_LOOKUP_UNAVAILABLE)) {
      const retryS = retryAfterSeconds(answer.headers?.["retry-after"]);
      if (waitedS + retryS > input.waitS) {
        const detail = code === "receipt_pending"
          ? `the entry still answers 503 receipt_pending after ${String(waitedS)} s: the answer may still be streaming; ask again, or give --wait more seconds`
          : `the entry still answers 503 ${RECEIPT_LOOKUP_UNAVAILABLE} after ${String(waitedS)} s: its receipt store did not answer; ask again later, or give --wait more seconds`;
        return { ok: false, asked, status: 503, pending, unavailable, waitedS, detail };
      }
      if (code === "receipt_pending") pending += 1;
      else unavailable += 1;
      await sleep(retryS * 1000, input.signal);
      waitedS += retryS;
      continue;
    }
    if (answer.status !== 200) return { ok: false, asked, status: answer.status, pending, unavailable, waitedS, detail: receiptRefusal(answer, code, asked, input.laneOrigin !== null) };
    const named = answer.headers?.[LANE_ORIGIN_HEADER];
    if (named === undefined) return { ok: true, text: answer.text, asked, laneOrigin: input.laneOrigin, named: false, pending, unavailable, waitedS };
    const read = readLaneOrigin(named, input.origin);
    if (!read.ok) {
      return { ok: false, asked, status: 200, pending, unavailable, waitedS, detail: `the answer names ${transcriptText(named)} in ${LANE_ORIGIN_HEADER}, which is refused: ${read.reason}` };
    }
    if (input.laneOrigin !== null && read.origin.origin !== input.laneOrigin.origin) {
      return { ok: false, asked, status: 200, pending, unavailable, waitedS, detail: `asked ${input.laneOrigin.origin}, but the answer names ${read.origin.origin} in ${LANE_ORIGIN_HEADER} as the origin that answered` };
    }
    return { ok: true, text: answer.text, asked, laneOrigin: read.origin, named: input.laneOrigin === null, pending, unavailable, waitedS };
  }
}

/**
 * Fetch each peer attempt's `/peers/<n>` record from the attested origin and verify it against the
 * signed stack release list (`verifyPeerReceipts`). A fetch that fails becomes a FAIL line.
 */
export async function fetchAndVerifyPeers(
  transport: CliNet,
  input: {
    readonly apiKey: string;
    readonly list: PeerReleaseList;
    readonly waitS: number;
    readonly expectedRelayPublicKey?: string;
    readonly origin: URL;
    readonly receiptText: string;
    readonly receipt: Awaited<ReturnType<typeof verifyResponseReceiptText>>;
    readonly receivedBody: Uint8Array;
    readonly responseBytes?: Uint8Array;
    readonly templates: readonly TemplateText[];
    readonly ca: string | undefined;
    readonly nowSecs: bigint;
    readonly quoteVerifier: QuoteVerifier;
    readonly signal?: AbortSignal;
    readonly expectedSpkiSha256?: string;
  },
): Promise<PeerReceiptsVerification> {
  const parsed = parseReceiptTextForPeers(input.receiptText);
  const unsupportedBlocksPeers = input.receipt.verdict === "unsupported" && !isPriceGuardOnlyUnsupported(input.receipt);
  if (input.receipt.verdict === "fail" || unsupportedBlocksPeers || !parsed.ok || input.receipt.receiptId === null) {
    return {
      ok: false,
      checks: [{ id: "peers", status: "skip", detail: unsupportedBlocksPeers ? "not checked: the outer receipt uses an unsupported feature" : "not checked: the outer receipt did not verify" }],
      peers: [],
      expired: [],
      tied: null,
      collateralUnreachable: false,
      unsupported: unsupportedBlocksPeers,
    };
  }
  const outer = parsed.value;
  const answers = new Map<string, PeerAnswer | PeerAnswerError>();
  const sleep = transport.sleep ?? (NODE_NET.sleep as NonNullable<CliNet["sleep"]>);
  let waitedS = 0;
  for (const n of peerNumbersToFetch(outer)) {
    const url = new URL(`/v1/aci/receipts/${encodeURIComponent(input.receipt.receiptId)}/peers/${n}`, input.origin);
    let fetched: FetchedText;
    let waitedHereS = 0;
    try {
      for (;;) {
        fetched = await transport.getWithKey(url, input.apiKey, input.ca, MAX_PEER_ANSWER_BYTES, input.signal, input.expectedSpkiSha256);
        if (!askAgain(fetched)) break;
        const leftS = input.waitS - waitedS;
        if (leftS <= 0) break;
        const retryS = Math.min(retryAfterSeconds(fetched.headers?.["retry-after"]), leftS);
        await sleep(retryS * 1000, input.signal);
        waitedS += retryS;
        waitedHereS += retryS;
      }
    } catch (error) {
      if (input.signal?.aborted || isKeyedDispatchExpiredError(error)) throw error;
      answers.set(n.toString(), { error: `cannot fetch ${url.pathname}: ${messageOf(error)}` });
      continue;
    }
    if (fetched.status !== 200) {
      const code = exactErrorCode(fetched.text);
      const still = askAgain(fetched) ? `, still after ${String(waitedHereS)} s: ask again later, or give --wait more seconds` : "";
      answers.set(n.toString(), { error: `${url.pathname} answered ${fetched.status}${errorCodeOf(fetched.text)}${still}`, status: fetched.status, code });
      continue;
    }
    const read = readPeerAnswerText(fetched.text);
    answers.set(n.toString(), read.ok ? read.answer : { error: `${url.pathname} is not a peer record: ${read.message}` });
  }
  return verifyPeerReceipts({
    outer,
    receivedBody: input.receivedBody,
    ...(input.responseBytes === undefined ? {} : { responseBytes: input.responseBytes }),
    templates: input.templates,
    releaseList: input.list,
    quoteVerifier: input.quoteVerifier,
    nowSecs: input.nowSecs,
    answers,
    ...(input.expectedRelayPublicKey === undefined ? {} : { expectedRelayPublicKey: input.expectedRelayPublicKey }),
  });
}

/**
 * 1.26.0: `fidesQuoteVerifierFor` for Node: dcap-qvl over the Intel collateral an entry kept, loaded only when a fides
 * session's evidence is checked.
 */
export function nodeFidesQuoteVerifierFor(collateral: Json, nowSecs: number): QuoteVerifier {
  return async (request) => (await import("../dcap.ts")).fidesKeptCollateralQuoteVerifier(collateral, nowSecs)(request);
}

/** The receipt's own `receipt_id`, or null for a text that is not a receipt. */
function receiptIdOf(text: string): string | null {
  try {
    const id = get(parseSerde(text), "receipt_id");
    return typeof id === "string" ? id : null;
  } catch {
    return null;
  }
}

/**
 * 1.26.0: the evidence an entry kept of one fides session the receipt cites, read with the key that made the request
 * (`GET /v1/aci/receipts/<receipt id>/upstream-evidence/<session id>`). The entry's 404 codes say whether it no longer
 * keeps it or does not give it out.
 */
export async function fetchFidesEvidenceWithKey(
  transport: CliNet,
  input: { readonly origin: URL; readonly receiptId: string; readonly sessionId: string; readonly apiKey: string; readonly ca: string | undefined; readonly signal?: AbortSignal; readonly expectedSpkiSha256?: string },
): Promise<FetchAttestedSessionResult> {
  if (!SESSION_ID_PATTERN.test(input.sessionId)) return { ok: false, reason: "invalid_session_id", retryable: false };
  const url = new URL(fidesEvidencePath(input.receiptId, input.sessionId), input.origin.origin);
  let fetched: FetchedText;
  try {
    fetched = await transport.getWithKey(url, input.apiKey, input.ca, FIDES_EVIDENCE_LIMITS.MAX_BUNDLE_BYTES, input.signal, input.expectedSpkiSha256);
  } catch (error) {
    if (input.signal?.aborted || isKeyedDispatchExpiredError(error)) throw error;
    return { ok: false, reason: `network_error: ${messageOf(error)}`, retryable: true };
  }
  if (fetched.status === 200) return { ok: true, text: fetched.text };
  const code = exactErrorCode(fetched.text);
  if (fetched.status === 404 && code === FIDES_EVIDENCE_NOT_KEPT) return { ok: false, reason: "not_kept", retryable: false };
  if (fetched.status === 404 && code === FIDES_EVIDENCE_NOT_SERVED) return { ok: false, reason: "not_served", retryable: false };
  return { ok: false, reason: `http_${String(fetched.status)}${errorCodeOf(fetched.text)}`, retryable: fetched.status >= 500 };
}

export interface RunCheckCoreInput {
  readonly origin: URL;
  readonly laneOriginGiven: URL | null;
  readonly receiptId: string | null;
  readonly savedReceiptText: string | null;
  readonly bootReport: { readonly path: string; readonly text: string } | null;
  readonly apiKey: string | null;
  readonly receivedBody: Uint8Array;
  readonly responseBytes?: Uint8Array;
  readonly templates: readonly TemplateText[];
  readonly protocol?: ReceiptProtocol;
  readonly release: ReleaseList;
  /** Signed release list validity deadline (Unix seconds); keyed GETs are refused at or after this time. */
  readonly releaseCurrentUntil?: bigint | null;
  readonly pins: PinPolicy;
  readonly ca: string | undefined;
  readonly waitS: number;
  readonly nowSecs: bigint | (() => bigint);
  readonly expectedRelayPublicKey?: string;
  readonly skipPeersOnIdMismatch?: boolean;
  readonly signal?: AbortSignal;
  readonly attestOrigin: (
    target: URL,
    forceRefresh: boolean,
  ) => Promise<{ readonly attested: AttestedKeyset; readonly fromCache: boolean }>;
  /** Called when a cached attestation expires before dispatch or fails a TLS SPKI pin check. */
  readonly onStalePin?: (target: URL) => void;
  readonly quoteVerifier: QuoteVerifier;
  readonly quoteVerifierFor: (collateral: StoredCollateral | null, checkedAt: bigint | null) => Promise<QuoteVerifier>;
  readonly loadPeerList?: () => Promise<PeerReleaseList | null>;
  readonly onReceiptTransportError?: (asked: URL, pathname: string, error: unknown) => Error;
  readonly attestedSessions?: ReadonlyMap<string, string> | Readonly<Record<string, string>>;
  readonly fetchAttestedSession?: (
    sessionId: string,
    origin: URL,
    expectedSpkiSha256?: string,
  ) => Promise<FetchAttestedSessionResult>;
  /** 1.26.0: `fides-evidence-bundle/1` texts by session id (`--fides-evidence`); others are fetched with the key. */
  readonly fidesEvidence?: ReadonlyMap<string, string>;
  /** 1.26.0: a DCAP quote verifier over an entry's kept Intel collateral at a time; without it fides lines stay PARTIAL. */
  readonly fidesQuoteVerifierFor?: (collateral: Json, nowSecs: number) => QuoteVerifier;
}

export type RunCheckCoreResult =
  | {
    readonly kind: "initial_attestation_failed";
    readonly attested: AttestedKeyset;
    readonly collateralUnreachable: boolean;
    readonly initialAttestAt: URL;
    readonly apiKeySent: boolean;
  }
  | {
    readonly kind: "receipt_fetch_failed";
    readonly attested: AttestedKeyset;
    readonly initialAttestAt: URL;
    readonly fetch: Extract<ReceiptFetch, { ok: false }>;
    readonly apiKeySent: boolean;
  }
  | {
    readonly kind: "replica_attestation_failed";
    readonly attested: AttestedKeyset;
    readonly initialAttestAt: URL;
    readonly attestAt: URL;
    readonly laneOrigin: URL | null;
    /** `laneOrigin` was named by the attestation answer, and every keyed request went to it (`replicaNamedBy`). */
    readonly laneOriginPinned: boolean;
    readonly fetched: Extract<ReceiptFetch, { ok: true }> | null;
    readonly apiKeySent: boolean;
  }
  | {
    readonly kind: "stored_boot_failed";
    readonly attested: AttestedKeyset | null;
    readonly attestedOk: boolean;
    readonly attestAt: URL;
    readonly laneOrigin: URL | null;
    readonly laneOriginPinned: boolean;
    readonly fetched: Extract<ReceiptFetch, { ok: true }> | null;
    readonly stored: Extract<StoredBoot, { ok: false }>;
    readonly apiKeySent: boolean;
  }
  | {
    readonly kind: "evaluated";
    readonly attested: AttestedKeyset | null;
    readonly used: AttestedKeyset;
    readonly stored: StoredBoot | null;
    readonly fetched: Extract<ReceiptFetch, { ok: true }> | null;
    readonly laneOrigin: URL | null;
    readonly laneOriginPinned: boolean;
    readonly attestAt: URL;
    readonly receipt: Awaited<ReturnType<typeof verifyResponseReceiptText>>;
    readonly idCheck: VerifyCheck | null;
    readonly peers: PeerReceiptsVerification | null;
    readonly liveCollateralUnreachable: boolean;
    readonly storedCollateralUnreachable: boolean;
    readonly finalAttestedOk: boolean;
    readonly apiKeyWithheld: boolean;
    readonly apiKeyWithheldDetail: string | null;
    readonly apiKeySent: boolean;
    readonly outcome: ReturnType<typeof receiptOutcome>;
    readonly ok: boolean;
  };

/**
 * Shared online and saved-receipt verification sequence for both `gray-lane-verify check` and
 * `createLaneVerifier`.
 *
 * Enforces:
 * 1. Live origin attestation BEFORE sending the API key anywhere.
 * 2. TLS SPKI pinning on every keyed GET (receipt, stored boot report, and peer records).
 * 3. Replica attestation on `x-gray-lane-origin` redirects BEFORE any further keyed fetch.
 * 4. `receipt_id` binding BEFORE stored-boot follow-ups (and before peer fetches when requested).
 * 5. Precedence: FAIL > UNVERIFIED > UNSUPPORTED > PARTIAL > EXPIRED > NOT END TO END > PASS.
 */
/**
 * When entry DCAP attestation could not complete solely because Intel collateral was unreachable,
 * session fetching is intentionally withheld (zero network calls to `/v1/aci/sessions/{id}`).
 * Reconcile only `session_missing:` failures on `attested_upstream` checks into `skip` so a
 * genuine receipt resolves to `UNVERIFIED` while forged signatures, tampered bodies, malformed
 * `upstream.verified` events, or tampered offline `--sessions` documents still resolve to `FAIL`
 * (preserving FAIL-over-UNVERIFIED without issuing any session fetch).
 */
export function reconcileUnverifiedAttestedSessionChecks(
  receipt: ResponseReceiptVerification,
  attestationCollateralUnreachable: boolean,
): ResponseReceiptVerification {
  if (!attestationCollateralUnreachable) return receipt;
  let changed = false;
  const checks: ReceiptCheck[] = receipt.checks.map((check) => {
    if (
      (check.id === "attested_upstream" || check.id.startsWith("attested_upstream:")) &&
      check.status === "fail" &&
      check.detail.startsWith("session_missing:")
    ) {
      changed = true;
      return {
        id: check.id,
        status: "skip",
        detail: "not checked: entry attestation did not verify (collateral unreachable)",
      };
    }
    return check;
  });
  if (!changed) {
    return receipt.attestedUpstreams.length === 0
      ? receipt
      : { ...receipt, ok: false, attestedUpstreams: [] };
  }
  const verdict = receiptVerdictOf(checks);
  return {
    ...receipt,
    ok: false,
    verdict,
    checks,
    attestedUpstreams: [],
  };
}

/**
 * The replica of `origin` an attestation answer named in `x-gray-lane-origin` (`lane-origin.ts`), or null. A shared
 * name may spread connections over several entry replicas, each with its own per-boot TLS key, so a later connection
 * to it can meet another key than the one attested: the TLS SPKI pin of a keyed request then refuses it. Every later
 * request goes instead to the replica's own name, attested there before any key is sent. The pin stays strict: a
 * request meets the key of the replica it was attested at, or is refused. An unreadable name is not followed, and the
 * requests stay at `origin`.
 */
export function replicaNamedBy(attested: AttestedKeyset, origin: URL): URL | null {
  if (attested.laneOriginHeader === undefined) return null;
  const read = readLaneOrigin(attested.laneOriginHeader, origin);
  return read.ok ? read.origin : null;
}

export async function runCheckCore(
  transport: CliNet,
  input: RunCheckCoreInput,
): Promise<RunCheckCoreResult> {
  const currentNowSecs = (): bigint => (typeof input.nowSecs === "function" ? input.nowSecs() : input.nowSecs);
  const initialAttestAt = input.laneOriginGiven ?? input.origin;
  let attested: AttestedKeyset | null = null;
  let fromCache = false;

  const guarded = createGuardedKeyedTransport(transport, {
    nowSecs: currentNowSecs,
    releaseCurrentUntil: input.releaseCurrentUntil ?? null,
  });
  const guardedTransport = guarded.transport;

  if (input.bootReport === null) {
    const initial = await input.attestOrigin(initialAttestAt, false);
    attested = initial.attested;
    fromCache = initial.fromCache;
  }
  // Where every later request goes: the origin attested first, or the replica its answer named (`replicaNamedBy`).
  let attestedAt = initialAttestAt;
  let pinnedReplica: URL | null = null;
  if (input.laneOriginGiven === null && attested !== null && attestedOkFrom(attested, input.pins) && attested.sealed !== null) {
    const replica = replicaNamedBy(attested, input.origin);
    if (replica !== null && replica.origin !== initialAttestAt.origin) {
      const pinned = await input.attestOrigin(replica, false);
      attested = pinned.attested;
      fromCache = pinned.fromCache;
      attestedAt = replica;
      pinnedReplica = replica;
    }
  }
  let sealed = attested?.sealed ?? null;
  guarded.setKeyedNotAfter(sealed?.keyset.not_after ?? null);
  let attestedOk = attested !== null && attestedOkFrom(attested, input.pins) && sealed !== null;
  let liveCollateralUnreachable = attested !== null && !attestedOk && attestedCollateralUnreachable(attested, input.pins);
  let apiKeyWithheld = false;
  let apiKeyWithheldDetail: string | null = null;

  if (pinnedReplica !== null && attested !== null && !attestedOk && !liveCollateralUnreachable) {
    return { kind: "replica_attestation_failed", attested, initialAttestAt, attestAt: pinnedReplica, laneOrigin: pinnedReplica, laneOriginPinned: true, fetched: null, apiKeySent: guarded.getApiKeySent() };
  }
  if (attested !== null && !attestedOk && !liveCollateralUnreachable) {
    return { kind: "initial_attestation_failed", attested, collateralUnreachable: false, initialAttestAt, apiKeySent: guarded.getApiKeySent() };
  }
  if (liveCollateralUnreachable && input.receiptId !== null && attested !== null) {
    return { kind: "initial_attestation_failed", attested, collateralUnreachable: true, initialAttestAt, apiKeySent: guarded.getApiKeySent() };
  }

  let receiptText: string;
  let laneOrigin = input.laneOriginGiven ?? pinnedReplica;
  let fetched: Extract<ReceiptFetch, { ok: true }> | null = null;
  if (input.receiptId !== null) {
    // Re-check keyset expiry right before sending the keyed receipt request.
    if (attested !== null && sealed !== null && currentNowSecs() >= sealed.keyset.not_after) {
      input.onStalePin?.(attestedAt);
      const refreshed = await input.attestOrigin(attestedAt, true);
      attested = refreshed.attested;
      fromCache = false;
      sealed = attested.sealed ?? null;
      guarded.setKeyedNotAfter(sealed?.keyset.not_after ?? null);
      attestedOk = attestedOkFrom(attested, input.pins) && sealed !== null;
      liveCollateralUnreachable = !attestedOk && attestedCollateralUnreachable(attested, input.pins);
      if (!attestedOk) {
        return { kind: "initial_attestation_failed", attested, collateralUnreachable: liveCollateralUnreachable, initialAttestAt: attestedAt, apiKeySent: guarded.getApiKeySent() };
      }
    }

    const doReceiptFetch = () => fetchReceiptWithWait(guardedTransport, {
      origin: input.origin,
      laneOrigin,
      receiptId: input.receiptId as string,
      apiKey: input.apiKey as string,
      ca: input.ca,
      waitS: input.waitS,
      ...(input.signal === undefined ? {} : { signal: input.signal }),
      ...(attested?.verification.tlsSpkiSha256 ? { expectedSpkiSha256: attested.verification.tlsSpkiSha256 } : {}),
      ...(input.onReceiptTransportError === undefined ? {} : { onTransportError: input.onReceiptTransportError }),
    });

    let answer: ReceiptFetch;
    try {
      answer = await doReceiptFetch();
    } catch (error) {
      if (isTlsSpkiMismatchError(error) && fromCache) {
        // Cached TLS SPKI pin went stale (e.g. legitimate TLS key rotation). Invalidate and re-attest once
        // BEFORE retrying; Authorization was never transmitted on the mismatched connection.
        input.onStalePin?.(attestedAt);
        const refreshed = await input.attestOrigin(attestedAt, true);
        attested = refreshed.attested;
        fromCache = false;
        sealed = attested.sealed ?? null;
        guarded.setKeyedNotAfter(sealed?.keyset.not_after ?? null);
        attestedOk = attestedOkFrom(attested, input.pins) && sealed !== null;
        liveCollateralUnreachable = !attestedOk && attestedCollateralUnreachable(attested, input.pins);
        if (!attestedOk) {
          return { kind: "initial_attestation_failed", attested, collateralUnreachable: liveCollateralUnreachable, initialAttestAt: attestedAt, apiKeySent: guarded.getApiKeySent() };
        }
        try {
          answer = await doReceiptFetch();
        } catch (retryError) {
          if (
            input.onReceiptTransportError === undefined &&
            !input.signal?.aborted &&
            !isKeyedDispatchExpiredError(retryError) &&
            !isTlsSpkiMismatchError(retryError)
          ) {
            return {
              kind: "receipt_fetch_failed",
              attested: attested as AttestedKeyset,
              initialAttestAt: attestedAt,
              fetch: { ok: false, asked: attestedAt, status: 0, pending: 0, unavailable: 0, waitedS: 0, detail: messageOf(retryError) },
              apiKeySent: guarded.getApiKeySent(),
            };
          }
          throw retryError;
        }
      } else if (
        input.onReceiptTransportError === undefined &&
        !input.signal?.aborted &&
        !isKeyedDispatchExpiredError(error) &&
        !isTlsSpkiMismatchError(error)
      ) {
        return {
          kind: "receipt_fetch_failed",
          attested: attested as AttestedKeyset,
          initialAttestAt: attestedAt,
          fetch: { ok: false, asked: attestedAt, status: 0, pending: 0, unavailable: 0, waitedS: 0, detail: messageOf(error) },
          apiKeySent: guarded.getApiKeySent(),
        };
      } else {
        throw error;
      }
    }
    if (!answer.ok) {
      return { kind: "receipt_fetch_failed", attested: attested as AttestedKeyset, initialAttestAt: attestedAt, fetch: answer, apiKeySent: guarded.getApiKeySent() };
    }
    fetched = answer;
    receiptText = answer.text;
    laneOrigin = answer.laneOrigin;
  } else {
    receiptText = input.savedReceiptText as string;
  }

  // If the receipt answer named a distinct replica (`x-gray-lane-origin`), attest that replica
  // BEFORE sending the API key to it for stored boot reports or peer records.
  const attestAt = laneOrigin ?? input.origin;
  if (input.bootReport === null && attestAt.origin !== attestedAt.origin) {
    const replica = await input.attestOrigin(attestAt, false);
    attested = replica.attested;
    fromCache = replica.fromCache;
    sealed = attested.sealed ?? null;
    guarded.setKeyedNotAfter(sealed?.keyset.not_after ?? null);
    attestedOk = attestedOkFrom(attested, input.pins) && sealed !== null;
    liveCollateralUnreachable = !attestedOk && attestedCollateralUnreachable(attested, input.pins);
    if ((!attestedOk || sealed === null) && !liveCollateralUnreachable) {
      return { kind: "replica_attestation_failed", attested, initialAttestAt: attestedAt, attestAt, laneOrigin, laneOriginPinned: pinnedReplica !== null, fetched, apiKeySent: guarded.getApiKeySent() };
    }
  }

  const outer = parseReceiptTextForPeers(receiptText);
  const peerCount = outer.ok ? peerNumbersToFetch(outer.value).length : 0;
  if (liveCollateralUnreachable && (input.apiKey !== null || peerCount > 0)) {
    apiKeyWithheld = true;
    apiKeyWithheldDetail = !guarded.getApiKeySent()
      ? `API key was not sent: Intel PCS/PCCS collateral was unreachable, so ${attestAt.origin} could not be attested.\n`
      : `Further keyed requests to ${attestAt.origin} were blocked: Intel PCS/PCCS collateral was unreachable.\n`;
  }

  // Bind the requested receipt_id BEFORE issuing any stored-boot `/attestation` follow-up so a
  // swapped receipt cannot redirect a keyed fetch to a different receipt id.
  const bootClaim = receiptBootOf(receiptText);
  const earlyReceiptIdMismatch = input.receiptId !== null && bootClaim !== null && bootClaim.receiptId !== input.receiptId;

  // Refresh a cached live attestation once when a valid receipt names a newer/rotated keyset.
  if (
    !earlyReceiptIdMismatch &&
    !liveCollateralUnreachable &&
    input.bootReport === null &&
    fromCache &&
    attested !== null &&
    sealed !== null &&
    olderBootOf(receiptText, sealed.digest) !== null
  ) {
    const refreshed = await input.attestOrigin(attestAt, true);
    if (attestedOkFrom(refreshed.attested, input.pins) && refreshed.attested.sealed !== null) {
      attested = refreshed.attested;
      fromCache = false;
      sealed = refreshed.attested.sealed;
      guarded.setKeyedNotAfter(sealed.keyset.not_after);
      attestedOk = true;
    }
  }

  let stored: StoredBoot | null = null;
  if (input.bootReport !== null) {
    const older = receiptBootOf(receiptText);
    if (older === null) {
      const detail = "the receipt does not read as a receipt with an id, a keyset digest and a served_at, so no boot report can be matched to it";
      stored = { ok: false, checks: [{ id: "stored_attestation", status: "fail", detail }], lines: [], machine: null, waitedS: 0, collateralUnreachable: false };
    } else {
      stored = await verifyStoredBoot(guardedTransport, {
        source: { kind: "file", path: input.bootReport.path, text: input.bootReport.text },
        older,
        list: input.release,
        pins: input.pins,
        nowSecs: currentNowSecs(),
        quoteVerifierFor: input.quoteVerifierFor,
        ...(input.signal === undefined ? {} : { signal: input.signal }),
      });
    }
  } else if (!liveCollateralUnreachable && !earlyReceiptIdMismatch && attested !== null && sealed !== null) {
    const older = olderBootOf(receiptText, sealed.digest);
    if (older !== null) {
      // Re-check keyset expiry right before sending the keyed stored-boot request.
      if (currentNowSecs() >= sealed.keyset.not_after) {
        input.onStalePin?.(attestAt);
        const refreshed = await input.attestOrigin(attestAt, true);
        attested = refreshed.attested;
        fromCache = false;
        sealed = attested.sealed ?? null;
        guarded.setKeyedNotAfter(sealed?.keyset.not_after ?? null);
        attestedOk = attestedOkFrom(attested, input.pins) && sealed !== null;
        liveCollateralUnreachable = !attestedOk && attestedCollateralUnreachable(attested, input.pins);
        if (!attestedOk || sealed === null) {
          return { kind: "replica_attestation_failed", attested, initialAttestAt: attestedAt, attestAt, laneOrigin, laneOriginPinned: pinnedReplica !== null, fetched, apiKeySent: guarded.getApiKeySent() };
        }
      }
      stored = await verifyStoredBoot(guardedTransport, {
        source: {
          kind: "fetch",
          origin: attestAt,
          liveDigest: sealed.digest,
          apiKey: input.apiKey,
          ca: input.ca,
          waitS: Math.max(input.waitS - (fetched?.waitedS ?? 0), 0),
          ...(attested.verification.tlsSpkiSha256 ? { expectedSpkiSha256: attested.verification.tlsSpkiSha256 } : {}),
        },
        older,
        list: input.release,
        pins: input.pins,
        nowSecs: currentNowSecs(),
        quoteVerifierFor: input.quoteVerifierFor,
        ...(input.signal === undefined ? {} : { signal: input.signal }),
      });
    }
  }

  if (stored !== null && !stored.ok && !stored.collateralUnreachable) {
    return { kind: "stored_boot_failed", attested, attestedOk, attestAt, laneOrigin, laneOriginPinned: pinnedReplica !== null, fetched, stored, apiKeySent: guarded.getApiKeySent() };
  }

  const storedCollateralUnreachable = stored !== null && !stored.ok && stored.collateralUnreachable;
  const used = stored === null ? (attested as AttestedKeyset) : stored.ok ? stored.attested : (stored.unverifiedAttested as AttestedKeyset);
  const attestationCollateralUnreachable = liveCollateralUnreachable || storedCollateralUnreachable;
  const finalAttestedOk = !attestationCollateralUnreachable;
  const keyset = used.sealed as SealedKeyset;

  const relayImage = await expectedRelayImageFor(used);
  const requireStackTransparency = releaseRequiresStackTransparency(releaseEntryForCompose(input.release, used.verification.composeHash));
  const sessionExpectedSpki = attested?.verification.tlsSpkiSha256 ?? undefined;
  let sessionWaitedS = 0;
  const fetchAttestedSession =
    input.bootReport !== null || earlyReceiptIdMismatch || !finalAttestedOk
      ? undefined
      : input.fetchAttestedSession !== undefined
        ? (sessionId: string) => input.fetchAttestedSession!(sessionId, attestAt, sessionExpectedSpki)
        : (sessionId: string) =>
            fetchAttestedSessionWithWait(guardedTransport, {
              origin: attestAt,
              sessionId,
              ca: input.ca,
              waitS: Math.max(input.waitS - (fetched?.waitedS ?? 0) - (stored?.waitedS ?? 0) - sessionWaitedS, 0),
              ...(input.signal === undefined ? {} : { signal: input.signal }),
              ...(sessionExpectedSpki === undefined ? {} : { expectedSpkiSha256: sessionExpectedSpki }),
              nowMs: () => Number(currentNowSecs()) * 1000,
              onWait: (seconds) => {
                sessionWaitedS += seconds;
              },
            });
  // 1.26.0: the evidence of a fides session, read with the key that made the request, for the receipt it is about.
  const evidenceReceiptId = receiptIdOf(receiptText);
  const fetchFidesEvidence =
    input.apiKey === null || evidenceReceiptId === null || input.bootReport !== null || earlyReceiptIdMismatch || !finalAttestedOk
      ? undefined
      : (sessionId: string) =>
          fetchFidesEvidenceWithKey(guardedTransport, {
            origin: attestAt,
            receiptId: evidenceReceiptId,
            sessionId,
            apiKey: input.apiKey!,
            ca: input.ca,
            ...(input.signal === undefined ? {} : { signal: input.signal }),
            ...(sessionExpectedSpki === undefined ? {} : { expectedSpkiSha256: sessionExpectedSpki }),
          });
  const rawReceipt = await verifyResponseReceiptText(receiptText, {
    receivedBody: input.receivedBody,
    templates: input.templates,
    keyset,
    expectedKeysetDigest: keyset.digest,
    attestedUpstreams: input.release.attestedUpstreams,
    ...(input.attestedSessions === undefined ? {} : { attestedSessions: input.attestedSessions }),
    ...(fetchAttestedSession === undefined ? {} : { fetchAttestedSession }),
    ...(input.fidesEvidence === undefined ? {} : { fidesEvidence: input.fidesEvidence }),
    ...(fetchFidesEvidence === undefined ? {} : { fetchFidesEvidence }),
    ...(input.fidesQuoteVerifierFor === undefined ? {} : { fidesQuoteVerifierFor: input.fidesQuoteVerifierFor }),
    ...(relayImage === undefined ? {} : { expectedRelayImage: relayImage }),
    ...(requireStackTransparency ? { requireStackTransparency: true } : {}),
    ...(input.responseBytes === undefined ? {} : { responseBytes: input.responseBytes }),
    ...(input.protocol === undefined ? {} : { protocol: input.protocol }),
  });
  if (input.signal?.aborted) throw abortedError();
  const receipt = reconcileUnverifiedAttestedSessionChecks(rawReceipt, attestationCollateralUnreachable);

  const idCheck: VerifyCheck | null = input.receiptId === null
    ? null
    : receipt.receiptId === input.receiptId
      ? { id: "receipt_id", status: "pass", detail: `${input.receiptId}, the id asked for` }
      : { id: "receipt_id", status: "fail", detail: `asked for ${input.receiptId}, the entry answered the receipt ${receipt.receiptId === null ? "(none)" : safeToken(receipt.receiptId)}` };

  let peers: PeerReceiptsVerification | null = null;
  const skipPeers = input.skipPeersOnIdMismatch === true && idCheck?.status === "fail";
  const unsupportedBlocksPeers = receipt.verdict === "unsupported" && !isPriceGuardOnlyUnsupported(receipt);
  if (peerCount > 0 && !liveCollateralUnreachable && !unsupportedBlocksPeers && !skipPeers) {
    if (receipt.verdict === "fail" && attested !== null) {
      // Never issue peer-list or peer-record network I/O after a confirmed outer receipt forgery:
      // a network timeout could otherwise mask the confirmed FAIL as UNVERIFIED.
      peers = {
        ok: false,
        checks: [{ id: "peers", status: "skip", detail: "not checked: the outer receipt did not verify" }],
        peers: [],
        expired: [],
        tied: null,
        collateralUnreachable: false,
        unsupported: false,
      };
    } else if (input.apiKey === null) {
      peers = {
        ok: false,
        peers: [],
        expired: [],
        tied: null,
        collateralUnreachable: false,
        unsupported: false,
        partialReason: null,
        checks: [{ id: "peers", status: "fail", detail: `the receipt names ${String(peerCount)} attempt(s) in a provider's VM, whose records are read with the key that made the request: set GRAY_API_KEY` }],
      };
    } else if (!input.loadPeerList) {
      peers = {
        ok: false,
        peers: [],
        expired: [],
        tied: null,
        collateralUnreachable: false,
        unsupported: false,
        partialReason: null,
        checks: [{ id: "peers", status: "fail", detail: `the receipt names ${String(peerCount)} attempt(s) in a provider's VM: pass --allow-stack <Gray's signed stack release list> to check them` }],
      };
    } else {
      let peerOriginPassCheck: ReceiptCheck | null = null;
      let peerOriginBlocked = false;
      let peerExpectedSpki = attested?.verification.tlsSpkiSha256 ?? undefined;
      if (attested === null || (attested.sealed !== null && currentNowSecs() >= attested.sealed.keyset.not_after)) {
        if (attested !== null) input.onStalePin?.(attestAt);
        const peerOriginAttested = (await input.attestOrigin(attestAt, attested !== null)).attested;
        const peerOriginOk = attestedOkFrom(peerOriginAttested, input.pins) && peerOriginAttested.sealed !== null;
        const peerOriginCollateralUnreachable = !peerOriginOk && attestedCollateralUnreachable(peerOriginAttested, input.pins);
        if (!peerOriginOk) {
          peerOriginBlocked = true;
          apiKeyWithheld = true;
          const alreadySent = guarded.getApiKeySent();
          apiKeyWithheldDetail = alreadySent
            ? (peerOriginCollateralUnreachable
              ? `Peer lookup to ${attestAt.origin} was blocked: Intel PCS/PCCS collateral was unreachable.\n`
              : `Peer lookup to ${attestAt.origin} was blocked: origin attestation failed.\n`)
            : (peerOriginCollateralUnreachable
              ? `API key was not sent: Intel PCS/PCCS collateral was unreachable, so ${attestAt.origin} could not be attested.\n`
              : `API key was not sent to ${attestAt.origin}: origin attestation failed.\n`);
          peers = {
            ok: false,
            peers: [],
            expired: [],
            tied: null,
            collateralUnreachable: peerOriginCollateralUnreachable,
            unsupported: false,
            partialReason: null,
            checks: [
              ...peerOriginAttested.verification.checks.map((c) => ({ ...c, id: `peer_origin:${c.id}` })),
              { id: "peer_origin_attestation", status: "fail", detail: attestationFailure(peerOriginAttested.verification, input.pins, peerOriginAttested.sealed?.digest ?? null) },
            ],
          };
        } else {
          peerExpectedSpki = peerOriginAttested.verification.tlsSpkiSha256 ?? undefined;
          guarded.setKeyedNotAfter(peerOriginAttested.sealed!.keyset.not_after);
          if (attested === null) {
            peerOriginPassCheck = {
              id: "peer_origin_attestation",
              status: "pass",
              detail: `${peerOriginAttested.sealed!.digest}; compose ${peerOriginAttested.verification.composeHash ?? "(unpinned)"}${peerOriginAttested.verification.osPinned ? "" : " (OS unpinned, accepted)"}`,
            };
          }
        }
      }
      if (!peerOriginBlocked) {
        if (receipt.verdict === "fail") {
          peers = {
            ok: false,
            checks: [
              ...(peerOriginPassCheck === null ? [] : [peerOriginPassCheck]),
              { id: "peers", status: "skip", detail: "not checked: the outer receipt did not verify" },
            ],
            peers: [],
            expired: [],
            tied: null,
            collateralUnreachable: false,
            unsupported: false,
          };
        } else {
          const peerList = await input.loadPeerList();
          if (peerList === null) {
            peers = {
              ok: false,
              peers: [],
              expired: [],
              tied: null,
              collateralUnreachable: false,
              unsupported: false,
              partialReason: null,
              checks: [{ id: "peers", status: "fail", detail: `the receipt names ${String(peerCount)} attempt(s) in a provider's VM: pass --allow-stack <Gray's signed stack release list> to check them` }],
            };
          } else {
            const checkedPeers = await fetchAndVerifyPeers(guardedTransport, {
              apiKey: input.apiKey,
              list: peerList,
              waitS: Math.max(input.waitS - (fetched?.waitedS ?? 0) - (stored?.waitedS ?? 0) - sessionWaitedS, 0),
              ...(input.expectedRelayPublicKey === undefined ? {} : { expectedRelayPublicKey: input.expectedRelayPublicKey }),
              origin: attestAt,
              receiptText,
              receipt,
              receivedBody: input.receivedBody,
              ...(input.responseBytes === undefined ? {} : { responseBytes: input.responseBytes }),
              templates: input.templates,
              ca: input.ca,
              nowSecs: currentNowSecs(),
              quoteVerifier: input.quoteVerifier,
              ...(input.signal === undefined ? {} : { signal: input.signal }),
              ...(peerExpectedSpki === undefined ? {} : { expectedSpkiSha256: peerExpectedSpki }),
            });
            peers = peerOriginPassCheck === null ? checkedPeers : { ...checkedPeers, checks: [peerOriginPassCheck, ...checkedPeers.checks] };
          }
        }
      }
    }
  }

  const anyCollateralUnreachable = attestationCollateralUnreachable || peers?.collateralUnreachable === true;
  const anyUnsupported = receipt.verdict === "unsupported" || peers?.unsupported === true;
  const combinedPartialReason = mergePartialReason(receipt.partialReason, peers?.partialReason ?? null);
  const idOk = idCheck === null || idCheck.status !== "fail";
  const ok = finalAttestedOk && receipt.ok && idOk && (peers === null || peers.ok);
  const outcome = receiptOutcome(
    receipt,
    idOk && !peersFailed(peers),
    peersExpired(peers),
    used.verification.osPinned,
    anyCollateralUnreachable,
    combinedPartialReason,
    anyUnsupported,
  );
  return {
    kind: "evaluated",
    attested,
    used,
    stored,
    fetched,
    laneOrigin,
    laneOriginPinned: pinnedReplica !== null,
    attestAt,
    receipt,
    idCheck,
    peers,
    liveCollateralUnreachable,
    storedCollateralUnreachable,
    finalAttestedOk,
    apiKeyWithheld,
    apiKeyWithheldDetail,
    apiKeySent: guarded.getApiKeySent(),
    outcome,
    ok,
  };
}
