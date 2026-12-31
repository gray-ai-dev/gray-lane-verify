#!/usr/bin/env node
/**
 * `gray-lane-verify` — the customer's command line for Gray's confidential lane.
 *
 *     gray-lane-verify attest (<origin> | --via <entry> --provider <deployment id>)
 *         [(--allow <release-list.json> --release-key <64 hex>
 *           [--allow-freshness <release-list.freshness.json> --freshness-key <64 hex>]) | --allow-unpinned [--accept-unpinned]]
 *         [--accept-os-unpinned] [--provider <deployment id>] [--provider-image <image ref>]
 *         [--ca <pem>] [--nonce <64 hex>] [--now <unix>] [--pccs <url>] [--collateral-cache <dir>] [--verifier-module <file>]
 *
 *     gray-lane-verify receipt <receipt.json> --request <body file>
 *         (--origin <lane origin> [--lane-origin <x-gray-lane-origin>] | --report <report.json> --nonce <64 hex>)
 *         --allow <release-list.json> --release-key <64 hex> [--accept-os-unpinned]
 *         [--allow-freshness <release-list.freshness.json> --freshness-key <64 hex>]
 *         [--response <raw response file>] [--templates <texts.json>]
 *         [--protocol <anthropic_messages|open_ai_chat|open_ai_responses|gemini|a standard API's name>]
 *         [--peers --allow-stack <stack release-list.json> [--allow-stack-freshness <file>] [--wait <seconds>]]
 *         [--ca <pem>] [--now <unix>] [--pccs <url>] [--collateral-cache <dir>] [--verifier-module <file>]
 *
 *     gray-lane-verify check (<receipt id> | --receipt <receipt.json>) --request <body file>
 *         [--origin <entry origin, default https://api.gray.ai>] [--lane-origin <x-gray-lane-origin>]
 *         [--response <raw response file>] [--wait <seconds>] [--templates <texts.json>] [--protocol <...>]
 *         [--allow <list file or https URL> --release-key <64 hex> [--allow-freshness <file or URL> --freshness-key <64 hex>]]
 *         [--allow-stack <file or URL> [--allow-stack-freshness <file or URL>]] [--accept-os-unpinned]
 *         [--ca <pem>] [--now <unix>] [--pccs <url>] [--collateral-cache <dir>] [--verifier-module <file>]
 *
 * `check` is a customer's whole check of one answer in one command. With a receipt id (the answer's `x-receipt-id`)
 * it fetches the receipt with the key that made the request (`GRAY_API_KEY`, never a flag): at `--lane-origin` when
 * given (the answer's `x-gray-lane-origin`), else at `--origin`, where an entry with replicas names the replica that
 * answered in the same header and that replica is the one attested. Without `--lane-origin`, the replica the first
 * attestation answer names (`replicaNamedBy`) is attested at its own name and takes every later request: one shared
 * name reaches replicas with distinct per-boot TLS keys, and each request stays pinned to the key attested for the
 * host it goes to. A `503 receipt_pending` is asked again after its
 * `Retry-After`, for up to `--wait` seconds (default 30), and the same seconds cover the provider VM's records below.
 * With `--receipt` it reads a saved one. Then it does what
 * `receipt --origin [--lane-origin] --peers` does: attests the origin the receipt came from against Gray's signed
 * release list, verifies the receipt under the keyset that attestation shows, and, when the receipt names attempts in
 * a provider's confidential VM, fetches each `/peers/<n>` record and checks the VM's attestation against Gray's signed
 * stack list and its inner receipt, Gray's declared request changes and answer rewrites included. For Gray's own entry
 * (`entries.ts`) the two lists are fetched from where Gray publishes them and held to the keys built in; for any other
 * origin they are flags. It prints the checks, a summary of what they covered, `VERDICT:` and the machine line.
 *
 * `attest` generates a fresh 32-byte nonce unless `--nonce` is given (tests use the flag), fetches
 * `GET /v1/aci/attestation?nonce=...` over TLS, records the leaf certificate's SPKI with Node's
 * `tls`, and runs `verifyAttestation` with the `@phala/dcap-qvl` adapter. `--ca` **replaces** Node's
 * default WebPKI roots (it is not added to them), so pass a bundle that contains both the private
 * lane CA and the public roots if you need both. There is no insecure mode.
 *
 * Pinning policy (owner decision):
 * - plain `PASS` requires the measured compose hash and an OS image measurement from `--allow`;
 * - a release list without `os_images` prints `PASS (OS UNPINNED)` and exits 1 unless
 *   `--accept-os-unpinned` is given;
 * - `--allow` always needs `--release-key`: D22 removes the unsigned-list path entirely (pre-launch,
 *   no compatibility). A list that carries no signature is refused, so a customer cannot pin a
 *   document an intermediary could have written.
 * - without `--allow`, `attest` prints `UNPINNED` and fails; `--allow-unpinned` acknowledges it and
 *   still exits 1 unless `--accept-unpinned` is also given.
 * - D138: `--allow-freshness` with `--freshness-key` applies the relay's rule (D137) to the `--allow`
 *   list: past its own 86 400 s it stays current while the freshness document for its exact bytes counts,
 *   and never past its `expires_at`. Without them a list is current for 86 400 s after `issued_at`. Both
 *   commands print a `release_list` line with what made the list current and until when.
 *
 * `receipt` never trusts a report or keyset given to it. It requires an attested source of the receipt
 * key: `--origin <lane origin>` (fetch and fully verify a fresh attestation) or `--report` plus
 * `--nonce` (fully re-verify the saved report: ACI binding, DCAP quote, release list). A bare keyset
 * file is refused. `--allow` is required in both modes. It reads the receipt with `@gray/attest`'s
 * strict text reader and runs `verifyResponseReceiptText`. It never prints request or response
 * content, only hashes and check lines. A relay-stack receipt (S26) gets one forwarded-body check per
 * attempt, by value (`body_jcs_sha256`; its appended texts from `--templates`, SKIP when they are not
 * given), the attempt that served the answer (S32), and, with `--response`, the `events_sha256` chain
 * or `body_sha256` over the bytes received, against the receipt and against the served attempt; the
 * machine output's `stack` member lists the attempts and the served one. A receipt whose record of the
 * relay's calls stopped early (S26 `relay_stack.feed_incomplete`) prints a `relay_record` line saying
 * where and why, and `stack.feed_incomplete` carries the reason.
 *
 * `attest --via <entry> --provider <deployment id>` (docs/design/relay-outbound-only.md §5, §6) attests a relay-stack VM that
 * takes no inbound connection. It opens the entry's tunnel route (`wss://<entry>/v1/peer/tunnel/<relay>`, the wire form
 * gray-assistant uses), runs TLS inside it to the VM's workerd and fetches the report there (`tunnel.ts`). The entry's own
 * certificate is checked with WebPKI (`--ca` replaces the roots), which only gets the bytes to the entry; the VM's is
 * self-signed per boot, so the only check of it is the attestation: the same `verifyAttestation` as `attest <origin>`,
 * with no host, so the VM's keyset must bind the observed key to no domain (a key bound to a public name is a VM that
 * has not moved; attest it by its origin), and `--provider` (required) is the identity rule (`relay_pin`). The machine
 * output's `origin` is the tunnel origin `https://<entry>/v1/peer/tunnel/<relay>`, and `via` the entry.
 *
 * A relay-stack lane (plan S52) measured, after `system-ready`, which relay it serves and the image that
 * relay chose and signed for this boot. `attest` checks the relay's signature, prints the relay id, its
 * key, its token service, the lane's TLS name (and checks it is the host connected to) and the image, and
 * pins them with `--provider` and `--provider-image` (a lane without them fails the pin; `--relay` and
 * `--relay-image` are their old names, accepted but no longer documented, and one flag under both names is a usage
 * error). `receipt` requires a stack lane's receipt to name exactly the attested image (`relay_image`) and a default
 * lane's to name none.
 *
 * `receipt --peers` (docs/confidential-lane-stack-routing.md §4.8) checks a request the entry forwarded to relay stack
 * VMs. The entry's (outer) receipt names each stack VM only by a commitment; for each attempt number it names, the CLI
 * fetches `GET <origin>/v1/aci/receipts/<id>/peers/<n>` with the key that made the request (from the environment's
 * `GRAY_API_KEY`, never a flag: a command line is visible to other processes) and checks, with lines `peer:<n>:…`:
 * the stack VM's report against Gray's signed stack list (`--allow-stack`, the same `--release-key`, and with a
 * `--freshness-key` the freshness document `--allow-stack-freshness` names or, without it, the one beside the list,
 * which counts as absent when it cannot be read), that the commitment opens to that boot, and the stack VM's
 * inner receipt under its attested keyset, tied to this receipt by its `peer.entry`, with the same request in and,
 * for the attempt that served, the same answer out. The inner receipt's attempts print what the relay changed in the
 * same form as a direct receipt's (`peer:<n>:attempt:<k>:relay_changes: unchanged…` or `changed by the deployment: …`).
 * A missing inner receipt fails where the stack VM must have made one. The outer receipt holds no upstream.response for
 * an attempt a stack VM answered, so its `served_attempt` passes on `peer:<n>`, naming it, when that attempt's checks
 * tie the answer (`withPeerTie`), and is skipped otherwise. A `502 peer_receipt_unavailable` (the stack VM has not
 * signed its receipt yet) is asked again after its `Retry-After` (1 to 10 s, cut to what is left), for up to `--wait`
 * seconds (default 30); every other answer is taken as it is. `--peers` needs `--origin`. Without it the outer receipt
 * is checked as before and the machine output has no `peers` member.
 *
 * `receipt --lane-origin` (docs/design/entry-replicas.md ER6, EI8): an entry with replicas names the replica that
 * served in the response header `x-gray-lane-origin`, and only that replica holds the receipt and its peer records.
 * With the header's value, `receipt` attests that origin and fetches `peers/<n>` there instead of at `--origin`. The
 * value is not signed, so it only chooses where to ask: it must be `https://<one label>.<zone of --origin>` on port 443
 * with no credentials or path (`lane-origin.ts`), else the command fails and says why, fetching nothing; and the
 * receipt still verifies only against the keyset attested there, which must hold a TLS record for that host. Without
 * the flag (a single entry sends no header) nothing changes.
 *
 * `attest <origin>` and `attest --via <entry>` for Gray's own entry with neither `--allow` nor `--allow-unpinned` pin
 * the list Gray publishes for it (the entry's own list for an origin, the stack list for `--via`) under the built-in
 * keys, as `check` does.
 *
 * `receipt` and `check` on a receipt of a request that reached the VM through Gray's API (docs/design/one-address.md:
 * `api_version` `aci/1+gray-api`, `arrival: "gray_api"`) run every check as for any receipt; the one more,
 * `client_connection`, fails, because the client's TLS ended at Cloudflare and not in the VM. When it is the only failure
 * the verdict is `VALID, NOT END TO END: arrived through Gray's API` and the exit code 3: the receipt is genuine, and the
 * leg from the client to the VM is not covered. The machine output's `ok` is false and its `arrival` is `gray_api`.
 *
 * `receipt` and `check` on a receipt of a request Gray translated onto another text API for a provider's own API
 * (`request.translated`, docs/design/lane-provider-routes.md section 10) replay the translation (receipt.ts): the
 * `translation` line names the two APIs and the dropped fields, and `forwarded_body_hash` passes when the forwarded
 * body is that translation of the customer's bytes with Gray's declared ops. The verdict is as for any receipt. The
 * machine output gains `translation` (`from`, `to`, `dropped`, `output_cap`), only on such receipts, and `check`'s
 * `covered:` block two `translated` lines: what the replay proves for the request, and that the answer's translation
 * back is not replayed.
 *
 * `receipt` and `check` on a receipt of a standard API (docs/design/standard-media-at-entry.md section 2.4: embeddings,
 * rerank, images, speech, transcriptions, translations, videos, System One) replay Gray's declared ops under
 * `gray-lane-rewrites-v2` (receipt.ts). When the request was a `multipart/form-data` form and Gray changed a field of
 * it (`set_form_field`, `remove_form_field`), the replay reads the form by the boundary of its own first line, so the
 * command takes nothing more than for a JSON request: `--request` is the whole body as sent, files included. A body
 * that does not begin with its boundary line does not replay.
 *
 * `receipt --peers` and `check` always ask the entry for each `/peers/<n>` record, whatever the time (1.7.1). The entry
 * keeps a receipt and its peer records for the outer receipt's signed `retention_seconds` after the answer ends (30
 * days for an entry that persists its receipts, 1.8.0), and an hour, in memory, for a receipt without the member. When
 * it answers `404 receipt_not_found` for a record after the outer receipt's signed `served_at` plus that retention plus
 * 3 900 s (the longest request and 300 s of clock difference; 7 500 s in all without the member, as in 1.7.1), the line
 * is `EXPIRED peer:<n>:fetch` and, when no check failed, the verdict is `EXPIRED`, exit code 4: that attempt was not
 * checked, and nothing says it was changed. Inside that window the same answer is a FAIL, and so is every other
 * answer. Only a saved receipt gets there: `check <receipt id>` has no signed time before it holds the receipt, so a
 * receipt the entry no longer gives is a FAIL.
 *
 * An earlier boot's receipt (1.8.0, docs/design/persisted-receipts.md sections 6 and 7): when the receipt's
 * `workload_keyset_digest` is not the keyset the live attestation of the origin shows, `receipt --origin` and `check`
 * fetch `GET <origin>/v1/aci/receipts/<id>/attestation` with the key that made the request (GRAY_API_KEY): the boot
 * report the entry stored for that boot. Its `keyset_digest` must be the receipt's and its nonce
 * `hex(SHA-256("gray-lane-boot-report/v1" || keyset_digest))`. The report is verified as `--report --nonce` verifies
 * one, with the quote checked against the collateral the boot stored, at its `collateral_check.checked_at`, or, when it
 * stored none, against live collateral (the line says which), its keyset's `not_after` at the receipt's `served_at`,
 * and its compose taken from the release list at `served_at`: a current release, or one in the list's `superseded`
 * array whose `superseded_at` + 300 s is not before `served_at` (`release_at`). The live attestation must still pass.
 * The transcript says `attested at boot, stored report` with the collateral's issue date and TCB status, and the
 * machine output has `stored_attestation`. A `503 receipt_lookup_unavailable` (the entry's receipt store did not
 * answer) is asked again after its `Retry-After` within `--wait`, for the receipt, its stored report and its peer
 * records. A stack VM's record is checked against the stack list at the outer receipt's `served_at` the same way, and
 * its keyset's `not_after` at that time too.
 *
 * The stored collateral's time (`collateral_window`): with A = `attested_at`, C = `collateral_check.checked_at`, S =
 * `served_at` and N = now, A - 300 <= C <= N + 300 and C >= S - 2 days - 300 (the entry refreshes it daily). Online,
 * `retention_window`: S >= N - (`retention_seconds` + 3 900). `collateralWindowCheck` says why.
 *
 * `--boot-report <file>` (1.8.0): the receipt's saved `/attestation` answer, for `receipt` (in place of `--origin` or
 * `--report`) and `check --receipt`. Nothing is asked of the entry for it and no origin is attested, so a saved receipt
 * stays checkable after the entry's retention or a move to another app id, with the signed release list kept beside
 * it (`--allow`). `retention_window` does not apply and says so; `collateral_window` does.
 *
 * A receipt whose answer the client left (`served_as: client_left`, 1.7.1) commits to every event or body byte the
 * entry queued for the client. With `--response` bytes shorter than that, which do not end the answer by its protocol,
 * the digest line is `PARTIAL` and, when no check failed, the verdict is `PARTIAL`, exit code 5: the receipt and the
 * request verified, and the answer's digest could not be recomputed from the bytes held. The raw `body_hash` is not
 * compared on such a receipt, since keep-alive comments the entry queued are in it. Bytes that end the answer
 * ([DONE], response.completed, response.incomplete, response.failed, message_stop, a whole JSON body) and do not match
 * stay a FAIL, and so do any bytes of a receipt with another `served_as` or `replaced_error: true`, and an event against
 * a receipt of a client that left before any answer. Precedence: FAIL (1), then UNVERIFIED (6), then UNSUPPORTED (7),
 * then PARTIAL (5), then EXPIRED (4), then VALID, NOT END TO END (3), then PASS.
 *
 * Exit codes: 0 every check passed and the requested pinning was accepted, 1 a check failed or the
 * pinning was not accepted (for `check`, also: the entry did not give the receipt), 2 usage or I/O error,
 * 3 (`receipt`, `check`) the receipt is valid but the request arrived through Gray's API, so it is not end to end,
 * 4 (`receipt --peers`, `check`) no check failed, and the entry no longer holds a peer record past its retention,
 * 5 (`receipt`, `check`) no check failed, and the `--response` bytes are shorter than what the entry queued for a client
 * that left (`served_as: client_left`), or a mandatory stack transparency check was missing/truncated, or the entry
 * withholds a peer record (`peer_receipt_withheld`), or a `fides-cvm/v1` machine's attestation was checked by the entry,
 * not by this verifier (`upstream_checked_by_entry`),
 * 6 (`attest`, `receipt`, `check`) Intel PCS/PCCS collateral could not be reached and no non-collateral check failed,
 * 7 (`receipt`, `check`) the receipt's signature and keyset digest verified, no other check failed, and the receipt uses
 * a receipt version, translation policy, rewrite policy, refusal code, price_guard reason, or event kind this version
 * of gray-lane-verify does not know.
 */
import { randomBytes } from "node:crypto";
import { readFileSync, realpathSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseAttestationReportText, RECEIPT_ARRIVAL_GRAY_API, sha256BareHex, utf8Bytes, type RelayStackChanges, type RelayStackChangesOverflow, type SealedKeyset } from "@gray/attest";
import { get, isObject, parseStrict, toJsonString, type Json, type JsonObject } from "@gray/json";
import { isRewriteApi } from "@gray/lane";
import type { AttestationVerification, QuoteVerifier, VerifyCheck } from "../attestation.ts";
import { ATTESTED_SESSION_VERSION, SESSION_ID_PATTERN, earlierAnchorText, type VerifiedAttestedUpstream, type VerifiedC8sUpstream, type VerifiedFidesUpstream } from "../c8s/session.ts";
import { FIDES_SESSION_VERSION } from "../fides/session.ts";
import { LANE_ORIGIN_HEADER, readLaneOrigin } from "../lane-origin.ts";
import { isPriceGuardOnlyUnsupported, mergePartialReason, verifyResponseReceiptText, type PartialReason, type ReceiptCheck, type ReceiptProtocol, type StackReceiptSummary, type TemplateText } from "../receipt.ts";
import type { PeerReleaseList } from "../peer.ts";
import { peerNumbersToFetch, type PeerReceiptsVerification } from "../peer-receipt.ts";
import { isStackRelayImage, STACK_RELAY_ID_PATTERN, type StackBootResult } from "../stack-boot.ts";
import { MAX_RELEASE_LIST_BYTES, isUncheckedReleaseList, readReleaseListText, releaseEntryForCompose, releaseRequiresStackTransparency, type ReleaseList } from "../release-list.ts";
import type { StoredCollateral } from "../stored-attestation.ts";
import { releaseFreshnessLocation } from "../release-freshness.ts";
import { defaultStateDirectory, entryListName, readListMemory, writeListMemory } from "./list-memory.ts";
import {
  DEFAULT_WAIT_S,
  EXIT_EXPIRED,
  EXIT_NOT_END_TO_END,
  EXIT_PARTIAL,
  EXIT_UNSUPPORTED,
  EXIT_UNVERIFIED,
  EXPIRED_VERDICT,
  MAX_STORED_RETENTION_SECONDS,
  MAX_WAIT_S,
  NOT_END_TO_END_VERDICT,
  PARTIAL_VERDICT,
  RECEIPT_ID_FORM,
  STORED_NOTE,
  UNSUPPORTED_VERDICT,
  UNVERIFIED_VERDICT,
  attestationFailure,
  attestedCollateralUnreachable,
  attestedOkFrom,
  expectedRelayImageFor,
  fetchAndVerifyPeers,
  fetchAttestationFromOrigin,
  fetchAttestedSessionWithWait,
  joinedReceipt,
  messageOf,
  olderBootOf,
  peersExpired,
  peersFailed,
  receiptBootOf,
  receiptOutcome,
  reconcileUnverifiedAttestedSessionChecks,
  runCheckCore,
  createGuardedKeyedTransport,
  isKeyedDispatchExpiredError,
  safeToken,
  sealedFromReport,
  transcriptText,
  verifyReport,
  nodeFidesQuoteVerifierFor,
  verifyStoredBoot,
  type AttestedKeyset,
  type CheckLine,
  type ReceiptFetch,
  type StoredBoot,
} from "./check-core.ts";
import { DEFAULT_ORIGIN, KNOWN_ENTRIES, knownEntry, knownEntryForLaneOrigin, type KnownEntry } from "./entries.ts";
import { MAX_REPORT_BYTES, NODE_NET, type CliNet, type FetchedReport, type FetchedText } from "./http.ts";
import { fetchThroughTunnel, TunnelRefusedError, tunnelOrigin } from "./tunnel.ts";
import { VERSION, versionLine } from "./version.ts";
import { FIDES_EVIDENCE_LIMITS, parseFidesEvidenceBundle } from "../fides/evidence-record.ts";

export {
  EXIT_EXPIRED,
  EXIT_NOT_END_TO_END,
  EXIT_PARTIAL,
  EXIT_UNSUPPORTED,
  EXIT_UNVERIFIED,
  EXPIRED_VERDICT,
  MAX_STORED_RETENTION_SECONDS,
  NODE_NET,
  NOT_END_TO_END_VERDICT,
  PARTIAL_VERDICT,
  UNSUPPORTED_VERDICT,
  UNVERIFIED_VERDICT,
  type CliNet,
  type FetchedReport,
  type FetchedText,
};

/** Flags that take no value; every other `--name` consumes the next argument. */
const BOOLEAN_FLAGS: ReadonlySet<string> = new Set([
  "help",
  "version",
  "allow-unpinned",
  "accept-unpinned",
  "accept-os-unpinned",
  "peers",
]);

/**
 * Old flag names, still accepted and no longer documented (user-facing text names providers and their deployments,
 * owner decision 2026-11-16). The parser files a value under the new name; giving both names of one flag is an error.
 */
const FLAG_ALIASES: ReadonlyMap<string, string> = new Map([
  ["relay", "provider"],
  ["relay-image", "provider-image"],
  ["relay-key", "provider-key"],
]);

/** The entry's own list could not be taken for a reason of time or a missing document: nothing was checked. */
class ListUncheckedError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

class UsageError extends Error {
  override readonly name = "UsageError";
}

interface ParsedArgs {
  readonly command: string;
  readonly positional: readonly string[];
  /** Keyed by the new name of an aliased flag. */
  readonly flags: ReadonlyMap<string, string>;
  /** The name each valued flag was given under (an old name for an alias), for messages. */
  readonly spelled: ReadonlyMap<string, string>;
}

/** Where the CLI writes: the process's streams by default; a test passes collectors (D60). */
export interface CliIo {
  out(text: string): void;
  err(text: string): void;
}

const PROCESS_IO: CliIo = {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
};

let sink: CliIo = PROCESS_IO;

function out(text: string): void {
  sink.out(text);
}

function err(text: string): void {
  sink.err(text);
}

let net: CliNet = NODE_NET;

/**
 * The CLI's entry point, exported so a test runs the cases in-process (D60): `io` collects the
 * output, the default writes to the process's streams; `transport` is how it reaches an origin.
 * Returns the exit code; it never exits.
 */
export async function main(argv: readonly string[], io: CliIo = PROCESS_IO, transport: CliNet = NODE_NET): Promise<number> {
  const previous = sink;
  const previousNet = net;
  sink = io;
  net = transport;
  try {
    return await run(argv);
  } finally {
    sink = previous;
    net = previousNet;
  }
}

async function run(argv: readonly string[]): Promise<number> {
  let args: ParsedArgs;
  try {
    args = parseArgs(argv);
  } catch (error) {
    err(`gray-lane-verify: ${messageOf(error)}\n${usage()}`);
    return 2;
  }
  if (args.flags.has("help") || args.command === "help") {
    out(usage());
    return 0;
  }
  if (args.flags.has("version")) {
    out(`${versionLine()}\n`);
    return 0;
  }
  try {
    if (args.command === "attest") return await attestCommand(args);
    if (args.command === "receipt") return await receiptCommand(args);
    if (args.command === "check") return await checkCommand(args);
    err(`gray-lane-verify: unknown command ${JSON.stringify(args.command)}\n${usage()}`);
    return 2;
  } catch (error) {
    if (error instanceof ListUncheckedError) {
      out(`release_list: ${error.message}\n`);
      out(`Nothing was checked, and no API key was sent.\nVERDICT: ${UNVERIFIED_VERDICT}\n`);
      out(`${toJsonString({ command: args.command, ok: false, verdict: UNVERIFIED_VERDICT, release_list: { error: error.code }, api_key_sent: false })}\n`);
      return EXIT_UNVERIFIED;
    }
    if (error instanceof UsageError) {
      err(`gray-lane-verify: ${error.message}\n`);
      return 2;
    }
    err(`gray-lane-verify: ${messageOf(error)}\n`);
    return 1;
  }
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  const positional: string[] = [];
  const flags = new Map<string, string>();
  const spelled = new Map<string, string>();
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index] as string;
    if (arg === "--help" || arg === "-h") {
      flags.set("help", "true");
      continue;
    }
    if (arg === "--version") {
      flags.set("version", "true");
      continue;
    }
    if (arg.startsWith("--")) {
      const equals = arg.indexOf("=");
      const name = equals < 0 ? arg.slice(2) : arg.slice(2, equals);
      if (name === "") throw new UsageError("an empty option name");
      if (BOOLEAN_FLAGS.has(name)) {
        if (equals >= 0) throw new UsageError(`--${name} takes no value`);
        flags.set(name, "true");
        continue;
      }
      const key = FLAG_ALIASES.get(name) ?? name;
      const earlier = spelled.get(key);
      if (earlier !== undefined && earlier !== name) throw new UsageError(`--${key === name ? earlier : name} is the old name of --${key}: give one of them`);
      spelled.set(key, name);
      if (equals >= 0) {
        flags.set(key, arg.slice(equals + 1));
        continue;
      }
      const value = argv[index + 1];
      if (value === undefined || value.startsWith("--")) throw new UsageError(`--${name} needs a value`);
      flags.set(key, value);
      index += 1;
      continue;
    }
    positional.push(arg);
  }
  if (positional.length === 0) {
    if (flags.has("help")) return { command: "help", positional: [], flags, spelled };
    if (flags.has("version")) return { command: "version", positional: [], flags, spelled };
    throw new UsageError("missing command");
  }
  return { command: positional[0] as string, positional: positional.slice(1), flags, spelled };
}

function usage(): string {
  return [
    "usage: gray-lane-verify attest (<origin> | --via <entry> --provider <deployment id>)",
    "           [(--allow <release-list.json> --release-key <64 hex>",
    "             [--allow-freshness <file> --freshness-key <64 hex>]) | --allow-unpinned [--accept-unpinned]]",
    "           [--accept-os-unpinned] [--provider <deployment id>] [--provider-image <image ref>]",
    "           [--ca <pem>] [--nonce <64 hex>] [--now <unix>] [--pccs <url>] [--collateral-cache <dir>] [--verifier-module <file>]",
    "       gray-lane-verify receipt <receipt.json> --request <body file>",
    "           (--origin <lane origin> [--lane-origin <url>] | --report <report.json> --nonce <64 hex>",
    "            | --boot-report <file>)",
    "           --allow <release-list.json> --release-key <64 hex> [--accept-os-unpinned]",
    "           [--allow-freshness <file> --freshness-key <64 hex>]",
    "           [--response <raw response file>] [--templates <texts.json>] [--sessions <sessions.json>]",
    "           [--protocol <anthropic_messages|open_ai_chat|open_ai_responses|gemini|...>]",
    "           [--peers --allow-stack <stack release-list.json> [--allow-stack-freshness <file>] [--provider-key <64 hex>] [--wait <seconds>]]",
    "           [--ca <pem>] [--now <unix>] [--pccs <url>] [--collateral-cache <dir>] [--verifier-module <file>]",
    "       gray-lane-verify check (<receipt id> | --receipt <receipt.json>) --request <body file>",
    "           [--boot-report <file>, with --receipt]",
    "           [--origin <entry origin>] [--lane-origin <url>] [--response <raw response file>] [--wait <seconds>]",
    "           [--templates <texts.json>] [--sessions <sessions.json>] [--protocol <...>] [--accept-os-unpinned]",
    "           [--allow <file or URL> --release-key <64 hex> [--allow-freshness <file or URL> --freshness-key <64 hex>]]",
    "           [--allow-stack <file or URL> [--allow-stack-freshness <file or URL>]] [--provider-key <64 hex>]",
    "           [--ca <pem>] [--now <unix>] [--pccs <url>] [--collateral-cache <dir>] [--verifier-module <file>]",
    "",
    "check (one answer, every step):",
    "  <receipt id>            the answer's x-receipt-id; fetched with the key that made the request,",
    "                          taken from the environment as GRAY_API_KEY (never a flag, never printed)",
    "  --receipt <file>        a receipt you saved instead; GRAY_API_KEY is then needed only when the",
    "                          receipt names attempts in a provider's VM",
    "  --request <file>        the exact request body you sent (a multipart form whole, files included)",
    "  --response <file>       the raw bytes you received (SSE framing included): also checks the answer",
    `  --origin <url>          the entry you sent the request to (default ${DEFAULT_ORIGIN}; inferred from`,
    "                          --lane-origin when it matches a built-in entry's zone)",
    "  --lane-origin <url>     the answer's x-gray-lane-origin header, when it had one",
    "  --wait <seconds>        how long to keep asking while the entry answers 503 receipt_pending or",
    "                          receipt_lookup_unavailable, or 502 peer_receipt_unavailable for a provider",
    "                          VM's record (default 30, in all)",
    `  For ${KNOWN_ENTRIES.map((entry) => entry.origin).join(" and ")} the release lists are fetched from where Gray publishes them and accepted`,
    "  only under the release and freshness keys built into this tool (--version names its source commit).",
    "  For another origin pass --allow, --release-key and, for a provider's VM, --allow-stack.",
    "",
    "pinning:",
    "  --allow <file>          pin the measured compose hash and OS image(s) from the signed release list",
    "                          (a file, or an https URL it is fetched from; the signature decides, not the host)",
    "  --release-key <64 hex>  Gray's release-signing public key; required with --allow (D22)",
    "  --allow-freshness <file>  the freshness document Gray publishes beside the list",
    "                          (release-list.freshness.json): keeps a list older than a day current",
    "  --freshness-key <64 hex>  Gray's freshness public key; required with --allow-freshness (D138)",
    "  --allow-unpinned        no release list: print UNPINNED, fail unless --accept-unpinned",
    "  --accept-unpinned       with --allow-unpinned: exit 0 on PASS (UNPINNED)",
    "  --accept-os-unpinned    with a release list that has no os_images: exit 0 on",
    "                          PASS (OS UNPINNED); without it that verdict exits 1",
    "",
    "  --via <entry>           attest: reach a provider's deployment VM through Gray's entry (https://<entry>),",
    "                          TLS end to end through its tunnel; needs --provider, and takes no <origin>",
    "  --provider <deployment id>  the lane must serve this deployment (its measured identity)",
    "  --provider-image <ref>  and run this image, signed by the provider (<registry>/<repo>@sha256:<64 hex>)",
    "",
    "  --lane-origin <url>     receipt: the response's x-gray-lane-origin header, the entry replica that",
    "                          served; attest it and ask it for the receipt's records instead of --origin.",
    "                          Only https://<name>.<zone of --origin> on port 443; anything else fails",
    "",
    "  --peers                 receipt: also check each deployment VM the entry forwarded to, with the",
    "                          records the entry serves for the receipt (needs --origin, and the key that",
    "                          made the request in the environment as GRAY_API_KEY)",
    "  --allow-stack <file>    with --peers: Gray's signed stack release list (lane/stack/release-list.json),",
    "                          under the same --release-key",
    "  --allow-stack-freshness <file>  its freshness document, under the same --freshness-key. Without it, when a",
    "                          freshness key is pinned, the .freshness.json beside --allow-stack is read, and",
    "                          one that cannot be read leaves the list current for a day after its issued_at",
    "  --provider-key <64 hex> optional out-of-band Ed25519 deployment signing key pin for peer attempts",
    "                          (never required; defaults automatically to the outer receipt's signed key pin)",
    "  --wait <seconds>        with --origin: how long to keep asking while the entry answers 503",
    "                          receipt_lookup_unavailable for an earlier boot's stored report, or, with",
    "                          --peers, 502 peer_receipt_unavailable for a VM's record (default 30)",
    "",
    "  A receipt whose keyset is not the one the origin attests now was signed by an earlier boot: receipt",
    "  --origin and check then verify the boot report the entry stored for it (GRAY_API_KEY reads it)",
    "  and print 'attested at boot, stored report' with the collateral's issue date and TCB status.",
    "  --boot-report <file>    receipt, and check with --receipt: the receipt's saved",
    "                          GET /v1/aci/receipts/<id>/attestation answer, used instead of asking the",
    "                          entry; no origin is attested. With the receipt and the signed release list",
    "                          (--allow, a file) it checks a receipt after the entry's 30 days or after",
    "                          the entry moved to another app id. The stored collateral must still have",
    "                          been checked at most two days before the receipt was served",
    "  --sessions <file>       pre-supplied attested upstream session document(s) for offline verification",
    "                          or local overrides: one raw canonical c8s-session/1 or fides-session/1 JSON",
    "                          file, or a JSON object mapping 64-hex session_id to its canonical JSON",
    "                          string (raw bytes are never re-serialized)",
    "",
    "  --pccs <url>            Intel PCS/PCCS base URL (https only; defaults to GRAY_PCCS_URL, else Intel PCS)",
    "  --collateral-cache <dir>  cache verified DCAP collateral on disk until its signed nextUpdate",
    "                          (defaults to GRAY_COLLATERAL_CACHE; written only after verification passes)",
    "",
    "  Plain PASS requires both a pinned compose hash and a pinned OS image.",
    "  --ca <pem> replaces Node's default trust store; it is not added to it.",
    "  --verifier-module is an advanced test/relying-party seam.",
    "",
    "exit codes: 0 all checks passed and pinning accepted, 1 a check failed or pinning was not",
    "            accepted (check: or the entry did not give the receipt), 2 usage/IO error,",
    "            3 (receipt, check) VALID, NOT END TO END: the receipt is genuine, and the request",
    "            arrived through Gray's API, so your connection did not end in the attested VM,",
    "            4 (receipt --peers, check) EXPIRED: no check failed, and the entry no longer holds",
    "            a provider VM's record: asked after the saved receipt's served_at + its signed",
    "            retention_seconds + 3900 s (an hour of retention on a receipt without the member,",
    "            7500 s in all), so it was not checked,",
    "            5 (receipt, check) PARTIAL: no check failed, and either the client left mid-answer",
    "            (client_response_short), provider request edits were truncated without an overflow",
    "            commitment, or a mandatory stack transparency check was missing",
    "            (mandatory_check_missing), or the entry withholds a provider's",
    "            record (peer_receipt_withheld), or a fides-cvm/v1 machine's attestation was",
    "            checked by the entry, not by this verifier (upstream_checked_by_entry),",
    "            6 (attest, receipt, check) UNVERIFIED: Intel PCS/PCCS collateral was unreachable",
    "            and no non-collateral check failed (machine JSON carries collateral_unreachable: true;",
    "            GRAY_API_KEY is never sent to an unattested origin), or (attest, check) Gray's",
    "            built-in release list cannot be trusted right now: it is older than one accepted",
    "            before, signed with an inactive key, or missing a current freshness record (try again",
    "            later),",
    "            7 (receipt, check) UNSUPPORTED: the receipt's signature and keyset digest verified,",
    "            no other check failed, and the receipt uses a receipt version, translation policy,",
    "            rewrite policy, refusal code, price_guard reason, or event kind this version of",
    "            gray-lane-verify does not know",
    "",
  ].join("\n");
}

interface PinFlags {
  readonly allowPath: string | null;
  readonly allowUnpinned: boolean;
  readonly acceptUnpinned: boolean;
  readonly acceptOsUnpinned: boolean;
  /** Gray's release-signing key: required with `--allow` (D22, no unsigned-list path). */
  readonly releaseKey: Uint8Array | null;
  /** D138: the freshness document and Gray's freshness key, both or neither. */
  readonly freshnessPath: string | null;
  readonly freshnessKey: Uint8Array | null;
}

function readPinFlags(args: ParsedArgs, command: "attest" | "receipt"): PinFlags {
  const allowPath = args.flags.get("allow") ?? null;
  const allowUnpinned = args.flags.has("allow-unpinned");
  const acceptUnpinned = args.flags.has("accept-unpinned");
  const acceptOsUnpinned = args.flags.has("accept-os-unpinned");
  const releaseKey = args.flags.has("release-key") ? parseKey(args.flags.get("release-key") as string, "--release-key") : null;
  const freshnessPath = args.flags.get("allow-freshness") ?? null;
  const freshnessKey = args.flags.has("freshness-key") ? parseKey(args.flags.get("freshness-key") as string, "--freshness-key") : null;
  if (allowPath !== null && allowUnpinned) throw new UsageError("pass --allow or --allow-unpinned, not both");
  if (command === "receipt" && allowUnpinned) {
    throw new UsageError("receipt needs an attested, pinned build: pass --allow <release-list.json>");
  }
  if (acceptUnpinned && !allowUnpinned) throw new UsageError("--accept-unpinned is only meaningful with --allow-unpinned");
  if (command === "receipt" && acceptUnpinned) throw new UsageError("receipt does not accept --accept-unpinned");
  if (acceptOsUnpinned && allowPath === null) throw new UsageError("--accept-os-unpinned is only meaningful with --allow");
  if (releaseKey !== null && allowPath === null) throw new UsageError("--release-key is only meaningful with --allow");
  // D22: `--allow` is only ever a signed list. Without a key there is no way to tell Gray's list
  // from a document an intermediary wrote, so it is a usage refusal, never a silent unsigned read.
  if (allowPath !== null && releaseKey === null) {
    throw new UsageError("--allow needs --release-key <64 hex>: the signed release list Gray publishes");
  }
  if ((freshnessPath === null) !== (freshnessKey === null)) {
    throw new UsageError("--allow-freshness and --freshness-key go together: the document Gray publishes beside the list and its freshness public key");
  }
  if (freshnessPath !== null && allowPath === null) throw new UsageError("--allow-freshness is only meaningful with --allow");
  if (freshnessKey !== null && releaseKey !== null && freshnessKey.every((byte, index) => byte === releaseKey[index])) {
    throw new UsageError("--freshness-key is Gray's freshness public key, not the release key (D134)");
  }
  return { allowPath, allowUnpinned, acceptUnpinned, acceptOsUnpinned, releaseKey, freshnessPath, freshnessKey };
}

/** A pinned Ed25519 public key: 32 bytes as 64 lower-case hex. */
function parseKey(text: string, flag: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/.test(text)) throw new UsageError(`${flag} must be 32 bytes as 64 lower-case hex digits`);
  const key = new Uint8Array(32);
  for (let index = 0; index < 32; index += 1) key[index] = Number.parseInt(text.slice(index * 2, index * 2 + 2), 16);
  return key;
}

async function attestCommand(given: ParsedArgs): Promise<number> {
  assertFlags(given, ["allow", "allow-unpinned", "accept-unpinned", "accept-os-unpinned", "release-key", "allow-freshness", "freshness-key", "provider", "provider-image", "ca", "nonce", "now", "pccs", "collateral-cache", "verifier-module", "via"]);
  const target = readAttestTarget(given);
  // Gray's own entry: its published list (the stack list for a provider's VM, --via) under the built-in keys.
  const defaults = entryDefaults(given, target.via ?? target.origin, target.via === null ? "entry" : "stack");
  const args = defaults.args;
  const pins = readPinFlags(args, "attest");
  const relayPins = readRelayPins(args);
  const nonce = parseNonce(args.flags.get("nonce") ?? randomBytes(32).toString("hex"));
  const ca = args.flags.has("ca") ? readText(args.flags.get("ca") as string, "CA certificate") : undefined;
  const nowSecs = args.flags.has("now") ? parseUnixSeconds(args.flags.get("now") as string) : nowSeconds();
  const pinned = pins.allowPath === null || pins.releaseKey === null ? null : await loadReleaseList(pins.allowPath, pins.releaseKey, nowSecs, { ...pins, freshnessOptional: defaults.entry !== null, entryList: defaults.list === "entry" ? defaults.entry : null, remember: !args.flags.has("now") });
  const release = pinned?.list ?? null;
  const quoteVerifier = await loadQuoteVerifier(args, nowSecs, ca);
  let fetched: FetchedReport;
  try {
    fetched = target.via === null ? await fetchAttestation(target.origin, nonce, ca) : await fetchAttestationVia(target.via, target.relayId as string, nonce, ca);
  } catch (error) {
    if (error instanceof TunnelRefusedError) throw new UsageError(`cannot attest ${target.shown}: ${error.message}`);
    throw new UsageError(`cannot fetch ${target.shown}/v1/aci/attestation: ${messageOf(error)}`);
  }
  const report = parseReportText(fetched.text, "the attestation report");
  const verification = await verifyReport(report, {
    nonce,
    release,
    tlsSpkiSha256: fetched.spkiSha256,
    // relay-outbound-only §3.3, §5: through the entry the client connected to the entry's name, which no VM identity
    // names. No host: the keyset must bind the observed key to no domain, and --provider is the identity rule.
    ...(target.via === null ? { host: target.origin.hostname } : {}),
    nowSecs,
    quoteVerifier,
    ...relayPins,
  });

  out(`gray-lane-verify attest ${target.via === null ? target.shown : `--via ${target.via.origin} --provider ${target.relayId as string}`}\n`);
  out(`nonce ${nonce}\n`);
  if (defaults.line !== null) out(`${defaults.line}\n`);
  if (pinned !== null) out(`${pinned.line}\n`);
  printChecks(verification.checks);
  printRelay(verification.stackBoot);
  if (!verification.composePinned) {
    out("UNPINNED: no release list; the measured compose hash and the OS image are not pinned.\n");
  } else if (!verification.osPinned) {
    out("OS UNPINNED: the release list pins the compose hash but no OS image measurement.\n");
  }
  const outcome = attestOutcome(verification, pins);
  out(`VERDICT: ${outcome.verdict}\n`);
  const machine: JsonObject = {
    command: "attest",
    ok: outcome.accepted,
    verdict: outcome.verdict,
    ...(outcome.collateralUnreachable ? { collateral_unreachable: true } : {}),
    origin: target.shown,
    ...(target.via === null ? {} : { via: target.via.origin }),
    nonce,
    pinned: verification.pinned,
    compose_pinned: verification.composePinned,
    os_pinned: verification.osPinned,
    tee_type: verification.teeType,
    keyset_digest: verification.keysetDigest,
    report_data: verification.reportData,
    compose_hash: verification.composeHash,
    os_image_hash: verification.osImageHash,
    tls_spki_sha256: verification.tlsSpkiSha256,
    relay: relayMachine(verification.stackBoot),
    checks: verification.checks.map(checkValue),
    ...(pinned === null ? {} : { release_list: pinned.machine }),
  };
  out(`${toJsonString(machine)}\n`);
  return outcome.code;
}

/** What `attest` dials: an origin, or a relay's VM through an entry (`--via`, `--relay`). */
interface AttestTarget {
  /** The origin printed and put in the machine output: the lane's, or the tunnel origin `https://<entry>/v1/peer/tunnel/<relay>`. */
  readonly shown: string;
  /** The lane's origin; with `--via`, the entry's. */
  readonly origin: URL;
  /** The entry with `--via`, else null. */
  readonly via: URL | null;
  readonly relayId: string | null;
}

/** `attest <origin>` or `attest --via <entry> --provider <deployment id>`, never both (relay-outbound-only §5). */
function readAttestTarget(args: ParsedArgs): AttestTarget {
  const via = args.flags.get("via");
  if (via === undefined) {
    if (args.positional.length !== 1) throw new UsageError("attest needs exactly one origin, or --via <entry> --provider <deployment id>");
    const origin = normalizeOrigin(args.positional[0] as string);
    return { shown: origin.origin, origin, via: null, relayId: null };
  }
  if (args.positional.length !== 0) throw new UsageError("attest takes an origin or --via <entry>, not both");
  const relayId = args.flags.get("provider");
  if (relayId === undefined) throw new UsageError("--via needs --provider <deployment id>: the deployment whose VM the entry's tunnel reaches, and the identity it must serve");
  if (!STACK_RELAY_ID_PATTERN.test(relayId) || relayId === "." || relayId === "..") throw new UsageError(DEPLOYMENT_ID_FORM);
  const entry = normalizeOrigin(via);
  return { shown: tunnelOrigin(entry, relayId), origin: entry, via: entry, relayId };
}

/** `GET /v1/aci/attestation?nonce=…` from a relay's VM through the entry's tunnel (`tunnel.ts`). */
async function fetchAttestationVia(entry: URL, relayId: string, nonce: string, ca: string | undefined): Promise<FetchedReport> {
  const fetched = await fetchThroughTunnel({
    entry,
    relayId,
    path: `/v1/aci/attestation?nonce=${nonce}`,
    ...(ca === undefined ? {} : { ca }),
    userAgent: `gray-lane-verify/${VERSION}`,
    timeoutMs: 20_000,
    maxBytes: MAX_REPORT_BYTES,
  });
  if (fetched.status !== 200) throw new Error(`the VM answered ${String(fetched.status)} through the entry`);
  return { text: fetched.text, spkiSha256: fetched.spkiSha256 };
}

const DEPLOYMENT_ID_FORM = "--provider must be a deployment id: 1-128 characters of A-Z a-z 0-9 _ . : -";

/** `--provider` and `--provider-image` (S52; old names `--relay`, `--relay-image`), checked for their forms before anything is fetched. */
function readRelayPins(args: ParsedArgs): { readonly expectedRelayId?: string; readonly expectedRelayImage?: string } {
  const relay = args.flags.get("provider");
  const image = args.flags.get("provider-image");
  if (relay !== undefined && !STACK_RELAY_ID_PATTERN.test(relay)) throw new UsageError(DEPLOYMENT_ID_FORM);
  if (image !== undefined && !isStackRelayImage(image)) throw new UsageError("--provider-image must be <registry>/<repository>@sha256:<64 hex>");
  return { ...(relay === undefined ? {} : { expectedRelayId: relay }), ...(image === undefined ? {} : { expectedRelayImage: image }) };
}

/** The sealed boot's relay identity and image (S52), when the lane is a relay-stack lane whose events verified. */
function sealedRelay(stackBoot: StackBootResult | null) {
  return stackBoot !== null && stackBoot.ok && stackBoot.facts !== null && stackBoot.facts.phase === "sealed" ? stackBoot.facts : null;
}

function printRelay(stackBoot: StackBootResult | null): void {
  const facts = sealedRelay(stackBoot);
  if (facts === null) return;
  out(`deployment ${transcriptText(facts.identity.relayId)}\n`);
  out(`deployment key ${transcriptText(facts.identity.publicKey)}\n`);
  out(`deployment token service ${transcriptText(facts.identity.tokenUrl)}\n`);
  out(`deployment tls domain ${facts.identity.tlsDomain === null ? "(none: reached through the entry)" : transcriptText(facts.identity.tlsDomain)}\n`);
  out(`provider image ${transcriptText(facts.image.image)} (signed by the deployment key)\n`);
}

function relayMachine(stackBoot: StackBootResult | null): JsonObject | null {
  const facts = sealedRelay(stackBoot);
  if (facts === null) return null;
  return {
    relay_id: facts.identity.relayId,
    public_key: facts.identity.publicKey,
    token_url: facts.identity.tokenUrl,
    tls_domain: facts.identity.tlsDomain,
    image: facts.image.image,
  };
}

interface Verdict {
  readonly accepted: boolean;
  readonly verdict: string;
  readonly code: number;
  readonly collateralUnreachable: boolean;
}

/**
 * What the CLI's pinning policy says about an attestation. The library's `ok` only says that every
 * check it ran passed; this function adds the owner's pinning requirement (F-04, F-05).
 */
function attestOutcome(verification: AttestationVerification, pins: PinFlags): Verdict {
  if (!verification.ok) {
    if (verification.collateralUnreachable) {
      // Pinning refusals that are already known locally still fail closed with exit 1.
      if (pins.allowPath === null) {
        if (!pins.allowUnpinned) return { accepted: false, verdict: "FAIL (UNPINNED)", code: 1, collateralUnreachable: false };
        if (!pins.acceptUnpinned) return { accepted: false, verdict: "UNPINNED", code: 1, collateralUnreachable: false };
      } else {
        if (!verification.composePinned) return { accepted: false, verdict: "FAIL (UNPINNED)", code: 1, collateralUnreachable: false };
        if (!verification.osPinned && !pins.acceptOsUnpinned) return { accepted: false, verdict: "FAIL", code: 1, collateralUnreachable: false };
      }
      return { accepted: false, verdict: UNVERIFIED_VERDICT, code: EXIT_UNVERIFIED, collateralUnreachable: true };
    }
    return { accepted: false, verdict: "FAIL", code: 1, collateralUnreachable: false };
  }
  if (pins.allowPath === null) {
    if (!pins.allowUnpinned) return { accepted: false, verdict: "FAIL (UNPINNED)", code: 1, collateralUnreachable: false };
    if (!pins.acceptUnpinned) return { accepted: false, verdict: "UNPINNED", code: 1, collateralUnreachable: false };
    return { accepted: true, verdict: "PASS (UNPINNED)", code: 0, collateralUnreachable: false };
  }
  if (!verification.composePinned) return { accepted: false, verdict: "FAIL (UNPINNED)", code: 1, collateralUnreachable: false };
  if (!verification.osPinned) {
    return { accepted: pins.acceptOsUnpinned, verdict: "PASS (OS UNPINNED)", code: pins.acceptOsUnpinned ? 0 : 1, collateralUnreachable: false };
  }
  return { accepted: true, verdict: "PASS", code: 0, collateralUnreachable: false };
}

function fetchAttestation(origin: URL, nonce: string, ca: string | undefined): Promise<FetchedReport> {
  return fetchAttestationFromOrigin(net, origin, nonce, ca);
}

async function loadQuoteVerifier(args: ParsedArgs, nowSecs: bigint, ca?: string): Promise<QuoteVerifier> {
  const modulePath = args.flags.get("verifier-module");
  if (modulePath === undefined) {
    const rawPccs = args.flags.get("pccs");
    if (rawPccs !== undefined && rawPccs.trim() === "") {
      throw new UsageError("--pccs needs an https URL");
    }
    const rawCache = args.flags.get("collateral-cache");
    if (rawCache !== undefined && rawCache.trim() === "") {
      throw new UsageError("--collateral-cache needs a directory path");
    }
    // Loaded only when a real quote is appraised: the DCAP library is the largest thing this CLI can
    // load, and a usage refusal (a missing --release-key, an unsigned list) must not pay for it. The
    // same applies to `--verifier-module`, which the tests use for a fake appraisal.
    const { dcapQuoteVerifier, normalizePccsBaseUrl, resolvePccsUrl } = await import("./dcap.ts");
    const resolvedPccs = resolvePccsUrl(rawPccs);
    try {
      normalizePccsBaseUrl(resolvedPccs);
    } catch (error) {
      throw new UsageError(messageOf(error));
    }
    return dcapQuoteVerifier({
      ...(rawPccs === undefined ? {} : { pccsUrl: rawPccs }),
      ...(rawCache === undefined ? {} : { cacheDir: rawCache }),
      ...(ca === undefined ? {} : { ca }),
      nowSecs: () => Number(nowSecs),
    });
  }
  return (await importVerifierModule(modulePath)).quoteVerifier;
}

/** What `--verifier-module` exports: `quoteVerifier`, and optionally `collateralQuoteVerifier` in `../dcap.ts`'s shape. */
interface VerifierModule {
  readonly quoteVerifier: QuoteVerifier;
  readonly collateralQuoteVerifier?: (options: { readonly collateral: (quote: Uint8Array) => unknown; readonly nowSecs?: () => number }) => QuoteVerifier;
}

async function importVerifierModule(modulePath: string): Promise<VerifierModule> {
  let imported: { readonly quoteVerifier?: unknown; readonly collateralQuoteVerifier?: unknown };
  try {
    imported = (await import(pathToFileURL(resolve(modulePath)).href)) as { readonly quoteVerifier?: unknown; readonly collateralQuoteVerifier?: unknown };
  } catch (error) {
    throw new UsageError(`cannot load quote verifier module ${modulePath}: ${messageOf(error)}`);
  }
  if (typeof imported.quoteVerifier !== "function") {
    throw new UsageError(`${modulePath} does not export a quoteVerifier function`);
  }
  return {
    quoteVerifier: imported.quoteVerifier as QuoteVerifier,
    ...(typeof imported.collateralQuoteVerifier === "function" ? { collateralQuoteVerifier: imported.collateralQuoteVerifier as NonNullable<VerifierModule["collateralQuoteVerifier"]> } : {}),
  };
}

/**
 * 1.8.0: the quote verifier for an earlier boot's stored report. With the collateral the boot stored, dcap-qvl with that
 * collateral at the boot's `checked_at` (`../dcap.ts` `collateralQuoteVerifier`); without it, the live path. With
 * `--verifier-module`, the module's `collateralQuoteVerifier` when it exports one, else its `quoteVerifier`.
 */
async function storedQuoteVerifier(args: ParsedArgs, collateral: StoredCollateral | null, checkedAt: bigint | null, nowSecs: bigint, ca?: string): Promise<QuoteVerifier> {
  const modulePath = args.flags.get("verifier-module");
  if (collateral === null || checkedAt === null) return loadQuoteVerifier(args, nowSecs, ca);
  if (modulePath !== undefined) {
    const module = await importVerifierModule(modulePath);
    return module.collateralQuoteVerifier === undefined ? module.quoteVerifier : module.collateralQuoteVerifier({ collateral: () => collateral, nowSecs: () => Number(checkedAt) });
  }
  const { storedCollateralQuoteVerifier } = await import("../dcap.ts");
  return storedCollateralQuoteVerifier(collateral, checkedAt);
}

function normalizeOrigin(text: string): URL {
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw new UsageError(`not a URL: ${text}`);
  }
  if (url.protocol !== "https:") throw new UsageError("the origin must be https");
  if (url.username !== "" || url.password !== "") throw new UsageError("the origin must not carry credentials");
  if (url.pathname !== "/" && url.pathname !== "") throw new UsageError("the origin must not carry a path");
  if (url.search !== "" || url.hash !== "") throw new UsageError("the origin must not carry a query or fragment");
  return url;
}

/** The `--allow` list, with the line and machine member that say what made it current (D138). */
interface PinnedList {
  readonly list: ReleaseList;
  readonly currentUntil: bigint | null;
  readonly line: string;
  readonly machine: JsonObject;
}

async function loadReleaseList(
  path: string,
  publicKey: Uint8Array,
  nowSecs: bigint,
  freshness: Pick<PinFlags, "freshnessPath" | "freshnessKey"> & {
    /** The built-in document of a known entry: one that cannot be fetched is absent (the list's own day), not an error. */
    readonly freshnessOptional?: boolean;
    /** The built-in entry whose own list this is: it may be signed under a key grant. A list given with --allow may not. */
    readonly entryList?: KnownEntry | null;
    /** Compare with, and keep, the newest list accepted before; off under --now, which asks about another time. */
    readonly remember?: boolean;
  },
): Promise<PinnedList> {
  const entry = freshness.entryList ?? null;
  const stateDir = entry === null || freshness.remember !== true ? null : defaultStateDirectory();
  const readOnce = async () => {
    const text = await readSource(path, "release list");
    const document = freshness.freshnessPath === null
      ? null
      : freshness.freshnessOptional === true
        ? await readSource(freshness.freshnessPath, "freshness document").catch(() => null)
        : await readSource(freshness.freshnessPath, "freshness document");
    return readReleaseListText(text, {
      now: nowSecs,
      publicKey,
      ...(freshness.freshnessKey === null ? {} : { freshness: { publicKey: freshness.freshnessKey, text: document } }),
      ...(entry === null ? {} : { grants: { environment: entry.environment ?? null } }),
      ...(entry === null || stateDir === null ? {} : { remembered: readListMemory(stateDir, entryListName(entry)) }),
    });
  };
  let read = await readOnce();
  // The list may have been published between the two fetches.
  if (!read.ok && read.code === "grant_needs_freshness") read = await readOnce();
  if (!read.ok) {
    if (isUncheckedReleaseList(read.code)) throw new ListUncheckedError(read.code, `${read.code}: ${read.message}`);
    const hint = read.staleness === "list_stale" ? "; a list older than a day needs --allow-freshness <its .freshness.json> --freshness-key <64 hex>" : "";
    const detail = read.code === "missing_key"
      ? "the list is signed; pass --release-key <64 hex> (Gray's release-signing public key)"
      : `${read.staleness === undefined ? "" : `${read.staleness}: `}${read.message}${hint}`;
    throw new UsageError(`invalid release list ${path}: ${read.code}: ${detail}`);
  }
  // D22: an unsigned document is refused even with a key, because the key proves nothing about it.
  if (!read.signed) {
    throw new UsageError(`invalid release list ${path}: --allow needs the signed envelope Gray publishes (D22)`);
  }
  // D20/D36: --allow asks this verifier to pin the OS image, so its entry must carry the measurements
  // that bind it to the quote's MRTD/RTMR0-2. The signed-envelope reader now refuses such a list
  // already (`missing_os_measurements`); this stays as the CLI's own rule for any list it is handed.
  for (let index = 0; index < read.list.osImages.length; index += 1) {
    if (read.list.osImages[index]!.measurements === null) {
      throw new UsageError(`invalid release list ${path}: os_images[${index}] has no mrtd/rtmr0/rtmr1/rtmr2; an OS image pinned by --allow needs its measurements (D20)`);
    }
  }
  if (entry !== null && stateDir !== null && read.memory !== null) writeListMemory(stateDir, entryListName(entry), read.memory);
  const by = read.currentBy === "freshness" ? `the freshness document issued ${String(read.freshness?.issuedAt)}` : "its own issued_at";
  const state = read.freshness === null || read.freshness.state === "ok" || read.freshness.state === "not_configured" ? "" : `; freshness document ${read.freshness.state}`;
  const line = `release_list issued_at ${String(read.issuedAt)}, expires_at ${read.expiresAt === null ? "none" : String(read.expiresAt)}, current until ${String(read.currentUntil)} by ${by}${state}${read.grant === null ? "" : `; signed by key ${read.grant.publicKey} under key grant ${String(read.grant.number)} for ${read.grant.environment}, until ${String(read.grant.expiresAt)}`}`;
  const machine: JsonObject = {
    issued_at: read.issuedAt,
    expires_at: read.expiresAt,
    current_until: read.currentUntil,
    current_by: read.currentBy,
    freshness: read.freshness?.state ?? null,
    ...(read.grant === null ? {} : { signed_by: "granted", key_grant: { number: read.grant.number, environment: read.grant.environment, public_key: read.grant.publicKey, expires_at: read.grant.expiresAt } }),
  };
  return { list: read.list, currentUntil: read.currentUntil, line, machine };
}

function parseUnixSeconds(text: string): bigint {
  if (!/^[0-9]+$/.test(text)) throw new UsageError("--now must be a non-negative integer (Unix seconds)");
  return BigInt(text);
}

function nowSeconds(): bigint {
  return BigInt(Math.floor(Date.now() / 1000));
}

function makeCommandClock(args: ParsedArgs): {
  readonly startSecs: bigint;
  readonly now: () => bigint;
} {
  if (!args.flags.has("now")) {
    const startSecs = nowSeconds();
    return { startSecs, now: nowSeconds };
  }
  const startSecs = parseUnixSeconds(args.flags.get("now") as string);
  const monoStartMs = performance.now();
  return {
    startSecs,
    now: () => {
      const elapsedSecs = BigInt(Math.max(0, Math.floor((performance.now() - monoStartMs) / 1000)));
      return startSecs + elapsedSecs;
    },
  };
}

function parseNonce(text: string): string {
  if (!/^[0-9a-f]{64}$/.test(text)) throw new UsageError("--nonce must be 32 bytes as 64 lower-case hex digits");
  return text;
}

function parseJsonText(text: string, what: string): Json {
  try {
    return parseStrict(text) as Json;
  } catch {
    throw new UsageError(`${what} is not JSON`);
  }
}

function parseReportText(text: string, what: string): Json {
  const parsed = parseAttestationReportText(text);
  if (!parsed.ok) throw new UsageError(`${what} is not an ACI attestation report: ${parsed.message}`);
  return parsed.value;
}

function readText(path: string, what: string): string {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    throw new UsageError(`cannot read ${what} ${path}: ${messageOf(error)}`);
  }
}

function assertFlags(args: ParsedArgs, allowed: readonly string[]): void {
  for (const name of args.flags.keys()) {
    if (!allowed.includes(name)) throw new UsageError(`unknown option --${args.spelled.get(name) ?? name}`);
  }
}

function printChecks(checks: readonly CheckLine[]): void {
  for (const check of checks) {
    out(`${transcriptText(check.status.toUpperCase().padEnd(4))} ${transcriptText(check.id)}: ${transcriptText(check.detail)}\n`);
  }
}

function checkValue(check: CheckLine): JsonObject {
  return { id: transcriptText(check.id), status: check.status, detail: transcriptText(check.detail) };
}

function emitKeyedExpiryFailure(input: {
  readonly writeHeader: () => void;
  readonly sayNotSent: boolean;
  readonly error: { readonly message: string; readonly apiKeySent: boolean };
  readonly machine: JsonObject;
}): number {
  input.writeHeader();
  if (input.sayNotSent && !input.error.apiKeySent) {
    out(`API key was not sent: ${transcriptText(input.error.message)}.\n`);
  }
  printChecks([{ id: "keyset_expiry", status: "fail", detail: input.error.message }]);
  out("VERDICT: FAIL\n");
  out(`${toJsonString({
    ...input.machine,
    ok: false,
    verdict: "FAIL",
    api_key_sent: input.error.apiKeySent,
    checks: [{ id: "keyset_expiry", status: "fail", detail: transcriptText(input.error.message) }],
  })}\n`);
  return 1;
}

async function receiptCommand(args: ParsedArgs): Promise<number> {
  assertFlags(args, ["request", "origin", "lane-origin", "report", "nonce", "boot-report", "allow", "accept-os-unpinned", "release-key", "allow-freshness", "freshness-key", "response", "templates", "sessions", "fides-evidence", "protocol", "ca", "now", "pccs", "collateral-cache", "verifier-module", "peers", "allow-stack", "allow-stack-freshness", "provider-key", "wait"]);
  if (args.positional.length !== 1) throw new UsageError("receipt needs exactly one receipt file");
  const receiptPath = args.positional[0] as string;
  const receiptText = readText(receiptPath, "receipt");
  const requestPath = requiredFlag(args, "request");
  const pins = readPinFlags(args, "receipt");
  const sharedOrigin = args.flags.has("origin") ? normalizeOrigin(requiredFlag(args, "origin")) : null;
  const reportPath = args.flags.get("report");
  // 1.8.0: --boot-report, a saved /attestation answer: the receipt's own boot, no origin attested.
  const bootReportPath = args.flags.get("boot-report");
  if ([sharedOrigin !== null, reportPath !== undefined, bootReportPath !== undefined].filter(Boolean).length !== 1) {
    throw new UsageError("receipt needs exactly one attested source: --origin <lane origin>, --report <report.json>, or --boot-report <the receipt's saved /attestation answer>");
  }
  // ER6: the replica that served is where the receipt's keyset is attested and its peer records are asked for.
  const laneOrigin = readLaneOriginFlag(args, sharedOrigin);
  const origin = laneOrigin ?? sharedOrigin;
  if (pins.allowPath === null) {
    throw new UsageError("receipt needs --allow <release-list.json>: a receipt key is only accepted from a pinned build");
  }
  if (reportPath !== undefined && !args.flags.has("nonce")) {
    throw new UsageError("receipt --report needs --nonce <64 hex>: the nonce the report was issued for");
  }
  if (bootReportPath !== undefined && args.flags.has("nonce")) {
    throw new UsageError("receipt --boot-report reads the nonce from the saved answer; --nonce is only for --report");
  }
  if (origin !== null && args.flags.has("nonce")) {
    throw new UsageError("receipt --origin generates a fresh nonce; --nonce is only for --report");
  }
  const peerFlags = readPeerFlags(args, origin, pins);
  const waitS = args.flags.has("wait") ? parseWait(args.flags.get("wait") as string) : DEFAULT_WAIT_S;
  const ca = args.flags.has("ca") ? readText(args.flags.get("ca") as string, "CA certificate") : undefined;
  const attestedSessions = args.flags.has("sessions") ? loadAttestedSessionsFile(args.flags.get("sessions") as string) : undefined;
  const fidesEvidence = args.flags.has("fides-evidence") ? loadFidesEvidenceFile(args.flags.get("fides-evidence") as string) : undefined;
  const clock = makeCommandClock(args);
  const nowSecs = clock.startSecs;
  if (pins.releaseKey === null) throw new UsageError("--allow needs --release-key <64 hex>: the signed release list Gray publishes");
  const pinned = await loadReleaseList(pins.allowPath, pins.releaseKey, nowSecs, pins);
  const release = pinned.list;
  const laneLine = laneOrigin === null || sharedOrigin === null ? "" : `lane_origin: ${laneOrigin.origin} (${LANE_ORIGIN_HEADER}, a replica of ${sharedOrigin.origin})\n`;
  const quoteVerifier = await loadQuoteVerifier(args, nowSecs, ca);
  // The live keyset: attested at --origin, or the --report given. None with --boot-report.
  let live: AttestedKeyset | null = null;
  let liveCollateralUnreachable = false;
  if (bootReportPath === undefined) {
    const attested = origin !== null
      ? await attestFromOrigin(origin, release, ca, nowSecs, quoteVerifier)
      : await attestFromReport(parseReportText(readText(reportPath as string, "attestation report"), "the attestation report"), parseNonce(args.flags.get("nonce") as string), release, nowSecs, quoteVerifier);
    const liveOk = attestedOkFrom(attested, pins) && attested.sealed !== null;
    liveCollateralUnreachable = !liveOk && attestedCollateralUnreachable(attested, pins);
    if (!liveOk && !liveCollateralUnreachable) {
      out(`gray-lane-verify receipt ${receiptPath}\n`);
      out(`${pinned.line}\n`);
      out(laneLine);
      if (origin !== null && (peerFlags !== null || apiKeyFromEnvironment() !== null)) {
        out("API key was not sent: origin attestation failed.\n");
      }
      printChecks(attested.verification.checks);
      printChecks([{
        id: "keyset_attestation",
        status: "fail",
        detail: attestationFailure(attested.verification, pins, attested.sealed?.digest ?? null),
      }]);
      out("VERDICT: FAIL\n");
      out(`${toJsonString({
        ...withLaneOrigin(receiptMachine({ attested, attestedOk: false, pins, receipt: null }), laneOrigin),
        ...(origin !== null && (peerFlags !== null || apiKeyFromEnvironment() !== null) ? { api_key_sent: false } : {}),
      })}\n`);
      return 1;
    }
    live = attested;
  }

  const receivedBody = readBytes(requestPath, "request body");
  const responseBytes = args.flags.has("response") ? readBytes(args.flags.get("response") as string, "response body") : undefined;
  const templates = args.flags.has("templates") ? loadTemplates(args.flags.get("templates") as string) : [];
  const protocol = args.flags.has("protocol") ? parseProtocol(args.flags.get("protocol") as string) : undefined;
  // Never send GRAY_API_KEY to an unattested origin (including when collateral is unreachable).
  const apiKeyWithheld = origin !== null && liveCollateralUnreachable && (peerFlags !== null || apiKeyFromEnvironment() !== null);

  // Guard keyed stored-boot and peer requests with the same live expiry + TLS callback enforcement
  // used by `check` and `createLaneVerifier`.
  const guardedReceiptNet = createGuardedKeyedTransport(net, {
    nowSecs: clock.now,
    releaseCurrentUntil: pinned.currentUntil,
    initialKeyedNotAfter: live?.sealed?.keyset.not_after ?? null,
  });

  // 1.8.0: a receipt of an earlier boot is verified under the keyset of the boot report the entry stored for it, read
  // from the entry or from the file --boot-report names.
  let stored: StoredBoot | null;
  try {
    stored = liveCollateralUnreachable && bootReportPath === undefined
      ? null
      : await storedFor({
          transport: guardedReceiptNet.transport,
          receiptText,
          live,
          bootReportPath: bootReportPath ?? null,
          origin,
          apiKey: peerFlags?.apiKey ?? apiKeyFromEnvironment(),
          ca,
          waitS,
          list: release,
          pins,
          args,
          nowSecs: clock.now(),
        });
  } catch (error) {
    if (isKeyedDispatchExpiredError(error)) {
      const machine = live === null ? { command: "receipt", receipt_id: null, keyset_digest: null } : withLaneOrigin(receiptMachine({ attested: live, attestedOk: !liveCollateralUnreachable, pins, receipt: null }), laneOrigin);
      return emitKeyedExpiryFailure({
        writeHeader: () => { out(`gray-lane-verify receipt ${receiptPath}\n`); out(`${pinned.line}\n`); out(laneLine); },
        sayNotSent: origin !== null && (peerFlags !== null || apiKeyFromEnvironment() !== null),
        error,
        machine,
      });
    }
    throw error;
  }
  if (stored !== null && !stored.ok && !stored.collateralUnreachable) {
    out(`gray-lane-verify receipt ${receiptPath}\n`);
    out(`${pinned.line}\n`);
    out(laneLine);
    printChecks(stored.checks);
    out("VERDICT: FAIL\n");
    const machine = live === null ? { command: "receipt", receipt_id: null, keyset_digest: null } : withLaneOrigin(receiptMachine({ attested: live, attestedOk: !liveCollateralUnreachable, pins, receipt: null }), laneOrigin);
    out(`${toJsonString({ ...machine, ok: false, checks: stored.checks.map(checkValue), ...(stored.machine === null ? {} : { stored_attestation: stored.machine }) })}\n`);
    return 1;
  }
  const storedCollateralUnreachable = stored !== null && !stored.ok && stored.collateralUnreachable;
  const used = stored === null ? (live as AttestedKeyset) : stored.ok ? stored.attested : (stored.unverifiedAttested as AttestedKeyset);
  const attestationCollateralUnreachable = liveCollateralUnreachable || storedCollateralUnreachable;
  const attestedOk = !attestationCollateralUnreachable;
  const keyset = used.sealed as SealedKeyset;

  // The receipt key must be the one the verified report bound: pass the sealed keyset and its digest
  // as the independent expectations (F-02, F-03). S55: and its relay image the attested boot's.
  const relayImage = await expectedRelayImageFor(used);
  const requireStackTransparency = releaseRequiresStackTransparency(releaseEntryForCompose(release, used.verification.composeHash));
  let sessionWaitedS = 0;
  const rawReceipt = await verifyResponseReceiptText(receiptText, {
    receivedBody,
    templates,
    keyset,
    expectedKeysetDigest: keyset.digest,
    attestedUpstreams: release.attestedUpstreams,
    ...(attestedSessions === undefined ? {} : { attestedSessions }),
    ...(fidesEvidence === undefined ? {} : { fidesEvidence }),
    fidesQuoteVerifierFor: nodeFidesQuoteVerifierFor,
    ...(origin !== null && attestedOk
      ? {
          fetchAttestedSession: (sessionId: string) =>
            fetchAttestedSessionWithWait(guardedReceiptNet.transport, {
              origin,
              sessionId,
              ca,
              waitS: Math.max(waitS - (stored?.waitedS ?? 0) - sessionWaitedS, 0),
              nowMs: () => Number(clock.now()) * 1000,
              onWait: (seconds) => {
                sessionWaitedS += seconds;
              },
              ...(live?.verification.tlsSpkiSha256 ? { expectedSpkiSha256: live.verification.tlsSpkiSha256 } : {}),
            }),
        }
      : {}),
    ...(relayImage === undefined ? {} : { expectedRelayImage: relayImage }),
    ...(requireStackTransparency ? { requireStackTransparency: true } : {}),
    ...(responseBytes === undefined ? {} : { responseBytes }),
    ...(protocol === undefined ? {} : { protocol }),
  });
  const receipt = reconcileUnverifiedAttestedSessionChecks(rawReceipt, attestationCollateralUnreachable);

  let peers: PeerReceiptsVerification | null;
  const unsupportedBlocksPeers = receipt.verdict === "unsupported" && !isPriceGuardOnlyUnsupported(receipt);
  try {
    peers = peerFlags === null || origin === null || liveCollateralUnreachable || unsupportedBlocksPeers
      ? null
      : await peerChecks({
          transport: guardedReceiptNet.transport,
          // What the stored report's and attested session fetches left of --wait.
          flags: { ...peerFlags, waitS: Math.max(peerFlags.waitS - (stored?.waitedS ?? 0) - sessionWaitedS, 0) },
          origin,
          receiptText,
          receipt,
          receivedBody,
          ...(responseBytes === undefined ? {} : { responseBytes }),
          templates,
          ca,
          nowSecs: clock.now(),
          quoteVerifier,
          ...(live?.verification.tlsSpkiSha256 ? { expectedSpkiSha256: live.verification.tlsSpkiSha256 } : {}),
        });
  } catch (error) {
    if (isKeyedDispatchExpiredError(error)) {
      return emitKeyedExpiryFailure({
        writeHeader: () => { out(`gray-lane-verify receipt ${receiptPath}\n`); out(`${pinned.line}\n`); out(laneLine); },
        sayNotSent: true,
        error,
        machine: withLaneOrigin(receiptMachine({ attested: used, attestedOk, pins, receipt }), laneOrigin),
      });
    }
    throw error;
  }

  const anyCollateralUnreachable = attestationCollateralUnreachable || peers?.collateralUnreachable === true;
  const anyUnsupported = receipt.verdict === "unsupported" || peers?.unsupported === true;
  const combinedPartialReason = mergePartialReason(receipt.partialReason, peers?.partialReason ?? null);
  const ok = attestedOk && receipt.ok && (peers === null || peers.ok);
  const outcome = receiptOutcome(receipt, !peersFailed(peers), peersExpired(peers), used.verification.osPinned, anyCollateralUnreachable, combinedPartialReason, anyUnsupported);
  const shown = joinedReceipt(receipt, peers);
  const note = stored === null ? "" : STORED_NOTE;
  const failedAttestation = liveCollateralUnreachable && live !== null ? live : used;
  out(`gray-lane-verify receipt ${receiptPath}\n`);
  out(`${pinned.line}\n`);
  out(laneLine);
  if (apiKeyWithheld) {
    out(`API key was not sent: Intel PCS/PCCS collateral was unreachable, so ${origin.origin} could not be attested.\n`);
  }
  if (attestedOk) {
    printChecks([{
      id: "keyset_attestation",
      status: "pass",
      detail: `${keyset.digest}; compose ${used.verification.composeHash ?? "(unpinned)"}${used.verification.osPinned ? "" : " (OS unpinned, accepted)"}${note}`,
    }]);
  } else {
    if (liveCollateralUnreachable && live !== null) printChecks(live.verification.checks);
    printChecks([{
      id: "keyset_attestation",
      status: "fail",
      detail: attestationFailure(failedAttestation.verification, pins, failedAttestation.sealed?.digest ?? null),
    }]);
  }
  if (stored !== null) {
    printChecks(stored.checks);
    for (const line of stored.lines) out(line);
  }
  printChecks(shown.checks);
  if (peers !== null) printChecks(peers.checks);
  const showAttestedUpstreams =
    attestedOk &&
    (outcome.code === 0 || outcome.code === EXIT_NOT_END_TO_END || outcome.code === EXIT_PARTIAL) &&
    receipt.attestedUpstreams.length > 0;
  if (showAttestedUpstreams) printAttestedUpstreams(receipt.attestedUpstreams);
  const relayChanged = relayChangedFields(shown.stack, peers);
  if (relayChanged > 0) out(`relay_changes: the provider's deployment changed ${fieldsText(relayChanged)} of the request; listed above\n`);
  out(`VERDICT: ${outcome.verdict}\n`);
  const machine: JsonObject = {
    relay_changed_fields: BigInt(relayChanged),
    ...withLaneOrigin(receiptMachine({ attested: used, attestedOk, pins, receipt: shown, note, extra: stored?.checks ?? [], failureSource: failedAttestation, includeAttestedUpstreams: showAttestedUpstreams }), laneOrigin),
    ...(stored === null || stored.machine === null ? {} : { stored_attestation: stored.machine }),
    ...(outcome.collateralUnreachable ? { verdict: outcome.verdict, collateral_unreachable: true } : {}),
    ...(outcome.code === EXIT_UNSUPPORTED ? { verdict: UNSUPPORTED_VERDICT } : {}),
    ...(apiKeyWithheld ? { api_key_sent: false } : {}),
  };
  const partialJson = outcome.code === EXIT_PARTIAL ? partialMachine(receipt, combinedPartialReason) : {};
  out(`${toJsonString(peers === null ? { ...machine, ...partialJson } : { ...machine, ok: machine.ok === true && peers.ok, peers: peersMachine(peers), ...expiredMachine(peers), ...partialJson })}\n`);
  return ok ? 0 : outcome.code;
}

/**
 * The machine output's `partial_reason` and `partial_response`, only for a `partial` verdict (exit 5),
 * so every other machine line is as it was.
 */
function partialMachine(
  receipt: Awaited<ReturnType<typeof verifyResponseReceiptText>>,
  reason: PartialReason | null = receipt.partialReason,
): JsonObject {
  const partial = receipt.partialResponse;
  if (partial === null && reason === null) return {};
  return {
    ...(reason === null ? {} : { partial_reason: reason }),
    ...(partial === null
      ? {}
      : {
          partial_response: {
            served_as: partial.served_as,
            served_attempt: safeToken(partial.served_attempt),
            bytes_received: BigInt(partial.bytes_received),
            events_received: partial.events_received === null ? null : BigInt(partial.events_received),
          },
        }),
  };
}

/** The machine output's `expired_peers`, only when a record had expired, so every other machine line is as it was. */
function expiredMachine(peers: PeerReceiptsVerification | null): JsonObject {
  return peers === null || peers.expired.length === 0 ? {} : { expired_peers: peers.expired.map(safeToken) };
}

/**
 * `--lane-origin`: the `x-gray-lane-origin` value of the response (ER6), read by the rule of `lane-origin.ts`. Only
 * with `--origin`, the shared name it must be a replica of. A refused value is an error that says why, and nothing is
 * fetched: falling back to `--origin` would ask a replica that may not hold the receipt, and hide why.
 */
function readLaneOriginFlag(args: ParsedArgs, sharedOrigin: URL | null): URL | null {
  const value = args.flags.get("lane-origin");
  if (value === undefined) return null;
  if (sharedOrigin === null) throw new UsageError("--lane-origin needs --origin <lane origin>: it names the replica of that origin that served");
  const read = readLaneOrigin(value, sharedOrigin);
  if (!read.ok) throw new Error(`--lane-origin (${LANE_ORIGIN_HEADER}) refused: ${read.reason}; nothing was fetched from it or from any other origin`);
  return read.origin;
}

/** The machine output names the replica asked, when one was (`--lane-origin`); otherwise it is as before. */
function withLaneOrigin(machine: JsonObject, laneOrigin: URL | null): JsonObject {
  return laneOrigin === null ? machine : { ...machine, lane_origin: laneOrigin.origin };
}

/** Optional out-of-band `--provider-key <64 hex>` flag: never required; defaults to outer `peer_relay_keys`. */
function parseRelayKeyFlag(args: ParsedArgs): string | undefined {
  const raw = args.flags.get("provider-key");
  if (raw === undefined) return undefined;
  const normalized = raw.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    throw new UsageError("--provider-key must be a 32-byte Ed25519 public key as 64 hex digits");
  }
  return normalized;
}

/** `--peers` and its stack list: checked before anything is fetched. */
interface PeerFlags {
  readonly apiKey: string;
  readonly list: PeerReleaseList;
  /** How long, in seconds of `Retry-After`, the records may still be asked again (`--wait`, or what `check` left of it). */
  readonly waitS: number;
  /** Optional out-of-band Ed25519 deployment signing key pin (`--provider-key`). */
  readonly expectedRelayPublicKey?: string;
}

function readPeerFlags(args: ParsedArgs, origin: URL | null, pins: PinFlags): PeerFlags | null {
  const stackPath = args.flags.get("allow-stack");
  const stackFreshness = args.flags.get("allow-stack-freshness");
  const relayKey = parseRelayKeyFlag(args);
  if (!args.flags.has("peers")) {
    if (stackPath !== undefined || stackFreshness !== undefined || relayKey !== undefined) {
      throw new UsageError("--allow-stack, --allow-stack-freshness, and --provider-key are only meaningful with --peers");
    }
    // 1.8.0: with --origin, --wait also bounds the asks for an earlier boot's stored report.
    if (args.flags.has("wait") && origin === null) throw new UsageError("--wait is only meaningful with --origin: it bounds the asks to the entry for an earlier boot's stored report and, with --peers, a provider VM's records");
    return null;
  }
  if (origin === null) throw new UsageError("receipt --peers needs --origin <lane origin>: the entry serves each peer attempt's records for the receipt");
  if (stackPath === undefined) throw new UsageError("receipt --peers needs --allow-stack <stack release-list.json>: Gray's signed list of stack releases");
  if (pins.releaseKey === null) throw new UsageError("--allow-stack needs --release-key <64 hex>");
  if (stackFreshness !== undefined && pins.freshnessKey === null) throw new UsageError("--allow-stack-freshness needs --freshness-key <64 hex>");
  // The key that made the request reads the receipt's records (ACI §7.6). Never a flag: a command line is visible to other processes.
  const apiKey = process.env.GRAY_API_KEY;
  if (apiKey === undefined || apiKey === "") throw new UsageError("receipt --peers needs the key that made the request in the environment: GRAY_API_KEY");
  if (!/^[\x21-\x7e]{1,4096}$/.test(apiKey)) throw new UsageError("GRAY_API_KEY is not an API key (printable ASCII without spaces)");
  const freshnessFrom = stackFreshnessSource(stackPath, stackFreshness ?? null, pins.freshnessKey);
  let freshnessText: string | null = null;
  if (freshnessFrom !== null) {
    try {
      freshnessText = readText(freshnessFrom.source, "stack freshness document");
    } catch (error) {
      if (!freshnessFrom.optional) throw error;
    }
  }
  const list: PeerReleaseList = {
    text: readText(stackPath, "stack release list"),
    publicKey: pins.releaseKey,
    ...(freshnessFrom === null || pins.freshnessKey === null ? {} : { freshness: { text: freshnessText, publicKey: pins.freshnessKey } }),
  };
  const waitS = args.flags.has("wait") ? parseWait(args.flags.get("wait") as string) : DEFAULT_WAIT_S;
  return { apiKey, list, waitS, ...(relayKey === undefined ? {} : { expectedRelayPublicKey: relayKey }) };
}

/**
 * Where the stack list's freshness document is read from (D135, D137). With no freshness key pinned there is none, and
 * the list is current for a day after its `issued_at`. `--allow-stack-freshness` names it, and one that cannot be read
 * is an error. Without that flag it is the document beside the list (`releaseFreshnessLocation`: `.json` replaced by
 * `.freshness.json`, where Gray's signer writes it), as for the built-in lists; one that cannot be read counts as absent,
 * so the list keeps only its own day and an older list still fails.
 */
function stackFreshnessSource(list: string, given: string | null, freshnessKey: Uint8Array | null): { readonly source: string; readonly optional: boolean } | null {
  if (freshnessKey === null) return null;
  return given !== null ? { source: given, optional: false } : { source: releaseFreshnessLocation(list), optional: true };
}

async function peerChecks(input: {
  readonly transport?: CliNet;
  readonly flags: PeerFlags;
  readonly origin: URL;
  readonly receiptText: string;
  readonly receipt: Awaited<ReturnType<typeof verifyResponseReceiptText>>;
  readonly receivedBody: Uint8Array;
  readonly responseBytes?: Uint8Array;
  readonly templates: readonly TemplateText[];
  readonly ca: string | undefined;
  readonly nowSecs: bigint;
  readonly quoteVerifier: QuoteVerifier;
  readonly expectedSpkiSha256?: string;
}): Promise<PeerReceiptsVerification> {
  return fetchAndVerifyPeers(input.transport ?? net, {
    apiKey: input.flags.apiKey,
    list: input.flags.list,
    waitS: input.flags.waitS,
    ...(input.flags.expectedRelayPublicKey === undefined ? {} : { expectedRelayPublicKey: input.flags.expectedRelayPublicKey }),
    origin: input.origin,
    receiptText: input.receiptText,
    receipt: input.receipt,
    receivedBody: input.receivedBody,
    ...(input.responseBytes === undefined ? {} : { responseBytes: input.responseBytes }),
    templates: input.templates,
    ca: input.ca,
    nowSecs: input.nowSecs,
    quoteVerifier: input.quoteVerifier,
    ...(input.expectedSpkiSha256 === undefined ? {} : { expectedSpkiSha256: input.expectedSpkiSha256 }),
  });
}

function peersMachine(peers: PeerReceiptsVerification): Json {
  const nullableToken = (text: string | null): string | null => (text === null ? null : safeToken(text));
  return peers.peers.map((peer) => ({
    n: safeToken(peer.n),
    host: nullableToken(peer.host),
    relay_id: nullableToken(peer.relay_id),
    relay_image: peer.relay_image,
    keyset_digest: nullableToken(peer.keyset_digest),
    compose_hash: nullableToken(peer.compose_hash),
    inner_receipt_id: nullableToken(peer.inner_receipt_id),
    inner_receipt_sha256: nullableToken(peer.inner_receipt_sha256),
    stack: peer.stack === null ? null : stackMachine(peer.stack),
  })) as unknown as Json;
}

async function attestFromOrigin(origin: URL, release: ReleaseList, ca: string | undefined, nowSecs: bigint, quoteVerifier: QuoteVerifier): Promise<AttestedKeyset> {
  const nonce = randomBytes(32).toString("hex");
  let fetched: FetchedReport;
  try {
    fetched = await fetchAttestation(origin, nonce, ca);
  } catch (error) {
    throw new UsageError(`cannot fetch ${origin.origin}/v1/aci/attestation: ${messageOf(error)}`);
  }
  const report = parseReportText(fetched.text, "the attestation report");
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

async function attestFromReport(report: Json, nonce: string, release: ReleaseList, nowSecs: bigint, quoteVerifier: QuoteVerifier): Promise<AttestedKeyset> {
  const sealed = sealedFromReport(report);
  const verification = await verifyReport(report, { nonce, release, nowSecs, quoteVerifier });
  return { verification, sealed, nonce, report };
}

// ---------------------------------------------------------------------------------------------------------------
// 1.8.0: a receipt of an earlier boot, verified with the boot report the entry stored for it
// ---------------------------------------------------------------------------------------------------------------

/**
 * The earlier boot's report a receipt is verified with: the file `--boot-report` names (the receipt's own boot,
 * whatever runs now), else, when the receipt names a keyset other than the live one, the entry's `/attestation` at
 * `origin`. Null when neither applies: the receipt is the live boot's, or `--report` attested it.
 */
async function storedFor(input: {
  readonly transport?: CliNet;
  readonly receiptText: string;
  readonly live: AttestedKeyset | null;
  readonly bootReportPath: string | null;
  readonly origin: URL | null;
  readonly apiKey: string | null;
  readonly ca: string | undefined;
  readonly waitS: number;
  readonly list: ReleaseList;
  readonly pins: PinFlags;
  readonly args: ParsedArgs;
  readonly nowSecs: bigint;
}): Promise<StoredBoot | null> {
  const transport = input.transport ?? net;
  const quoteVerifierFor = (collateral: StoredCollateral | null, checkedAt: bigint | null) =>
    storedQuoteVerifier(input.args, collateral, checkedAt, input.nowSecs, input.ca);
  const common = { list: input.list, pins: input.pins, nowSecs: input.nowSecs, quoteVerifierFor };
  if (input.bootReportPath !== null) {
    const text = readText(input.bootReportPath, "boot report");
    const older = receiptBootOf(input.receiptText);
    if (older === null) {
      const detail = "the receipt does not read as a receipt with an id, a keyset digest and a served_at, so no boot report can be matched to it";
      return { ok: false, checks: [{ id: "stored_attestation", status: "fail", detail }], lines: [], machine: null, waitedS: 0, collateralUnreachable: false };
    }
    return verifyStoredBoot(transport, { source: { kind: "file", path: input.bootReportPath, text }, older, ...common });
  }
  const liveDigest = input.live?.sealed?.digest;
  if (input.origin === null || liveDigest === undefined) return null;
  const older = olderBootOf(input.receiptText, liveDigest);
  if (older === null) return null;
  return verifyStoredBoot(transport, {
    source: {
      kind: "fetch",
      origin: input.origin,
      liveDigest,
      apiKey: input.apiKey,
      ca: input.ca,
      waitS: input.waitS,
      ...(input.live?.verification.tlsSpkiSha256 ? { expectedSpkiSha256: input.live.verification.tlsSpkiSha256 } : {}),
    },
    older,
    ...common,
  });
}

/**
 * What a `fides-cvm/v1` line can claim. The entry verified the machine's evidence; the receipt check verifies the
 * entry's signed record of it against the release list, not the evidence.
 */
export const FIDES_UPSTREAM_CHECKED_BY =
  "the entry verified this machine's attestation evidence when it connected; this check verifies the entry's signed record against the release list, not the evidence itself";

function printAttestedUpstreams(upstreams: readonly VerifiedAttestedUpstream[]): void {
  for (const upstream of upstreams) {
    if (upstream.protocol === "fides-cvm/v1") {
      out(
        `attested_upstream: protocol=fides-cvm/v1 anchor=${safeToken(upstream.anchorId)} model=${transcriptText(upstream.modelId)} build=${transcriptText(upstream.model)}@${transcriptText(upstream.revision)} allowlist_version=${String(upstream.allowlistVersion)} session=${safeToken(upstream.sessionId)}\n`,
      );
      out(`  checked_by: ${FIDES_UPSTREAM_CHECKED_BY}\n`);
      continue;
    }
    const scopePart = upstream.cacheScopeSha256 === undefined ? "" : ` cache_scope_sha256=${safeToken(upstream.cacheScopeSha256)}`;
    out(
      `attested_upstream: cluster=${safeToken(upstream.providerCluster)} anchor=${safeToken(upstream.anchorId)} model=${transcriptText(upstream.modelId)} seq=${String(upstream.logSeq)} session=${safeToken(upstream.sessionId)}${scopePart}\n`,
    );
    if (upstream.earlierAnchor !== undefined) out(`  ${earlierAnchorText(upstream.earlierAnchor)}\n`);
  }
}

/**
 * A receipt's verified upstreams for the JSON line: `attested_upstreams` keeps its `c8s/attest-lb/v1` shape, and the
 * `fides-cvm/v1` ones go under `fides_upstreams`. Each key is present only when it has an entry.
 */
function upstreamsMachine(upstreams: readonly VerifiedAttestedUpstream[]): JsonObject {
  const c8s = upstreams.filter((upstream): upstream is VerifiedC8sUpstream => upstream.protocol !== "fides-cvm/v1");
  const fides = upstreams.filter((upstream): upstream is VerifiedFidesUpstream => upstream.protocol === "fides-cvm/v1");
  return {
    ...(c8s.length > 0 ? { attested_upstreams: attestedUpstreamsMachine(c8s) } : {}),
    ...(fides.length > 0 ? { fides_upstreams: fidesUpstreamsMachine(fides) } : {}),
  };
}

function fidesUpstreamsMachine(upstreams: readonly VerifiedFidesUpstream[]): Json {
  return upstreams.map((upstream) => ({
      protocol: "fides-cvm/v1",
      session_id: safeToken(upstream.sessionId),
      model_id: transcriptText(upstream.modelId),
      anchor_id: safeToken(upstream.anchorId),
      allowlist_version: BigInt(upstream.allowlistVersion),
      allowlist_sha256: safeToken(upstream.allowlistSha256),
      serving_spki_sha256: safeToken(upstream.servingSpkiSha256),
      model: transcriptText(upstream.model),
      revision: transcriptText(upstream.revision),
      manifest_sha256: safeToken(upstream.manifestSha256),
      not_before_ms: BigInt(upstream.notBeforeMs),
      not_after_ms: BigInt(upstream.notAfterMs),
      checked_by: FIDES_UPSTREAM_CHECKED_BY,
    })) as unknown as Json;
}

function attestedUpstreamsMachine(upstreams: readonly VerifiedC8sUpstream[]): Json {
  return upstreams.map((upstream) => ({
    session_id: safeToken(upstream.sessionId),
    provider_cluster: safeToken(upstream.providerCluster),
    model_id: transcriptText(upstream.modelId),
    anchor_id: safeToken(upstream.anchorId),
    log_genesis: safeToken(upstream.logGenesis),
    log_seq: BigInt(upstream.logSeq),
    anchor_set_digest: safeToken(upstream.anchorSetDigest),
    not_before_ms: BigInt(upstream.notBeforeMs),
    not_after_ms: BigInt(upstream.notAfterMs),
    ...(upstream.cacheScopeSha256 === undefined ? {} : { cache_scope_sha256: safeToken(upstream.cacheScopeSha256) }),
    ...(upstream.earlierAnchor === undefined
      ? {}
      : {
          earlier_anchor: {
            operator_keys: BigInt(upstream.earlierAnchor.operatorKeys),
            operator_keys_listed: BigInt(upstream.earlierAnchor.operatorKeysListed),
            ta_images: BigInt(upstream.earlierAnchor.taImages),
            ta_images_listed: BigInt(upstream.earlierAnchor.taImagesListed),
          },
        }),
  })) as unknown as Json;
}

function receiptMachine(input: {
  readonly attested: AttestedKeyset;
  readonly attestedOk: boolean;
  readonly pins: PinFlags;
  readonly receipt: Awaited<ReturnType<typeof verifyResponseReceiptText>> | null;
  /** 1.8.0: STORED_NOTE for a keyset an earlier boot's stored report shows, and its `release_at` check. */
  readonly note?: string;
  readonly extra?: readonly CheckLine[];
  /** When `attestedOk` is false because live attestation failed while a stored report succeeded, report the live failure. */
  readonly failureSource?: AttestedKeyset;
  /** Emit verdict-level `attested_upstreams` metadata only on non-failing verdicts when verified upstreams are present. */
  readonly includeAttestedUpstreams?: boolean;
}): JsonObject {
  const verification = input.attested.verification;
  const failed = input.failureSource ?? input.attested;
  const receipt = input.receipt;
  const checks: CheckLine[] = [
    {
      id: "keyset_attestation",
      status: input.attestedOk ? "pass" : "fail",
      detail: input.attestedOk
        ? `${input.attested.sealed?.digest ?? "(no keyset)"}; compose ${verification.composeHash ?? "(unpinned)"}${verification.osPinned ? "" : " (OS unpinned, accepted)"}${input.note ?? ""}`
        : attestationFailure(failed.verification, input.pins, failed.sealed?.digest ?? null),
    },
    ...(input.extra ?? []),
    ...(receipt?.checks ?? []),
  ];
  return {
    command: "receipt",
    ok: input.attestedOk && receipt !== null && receipt.ok,
    receipt_id: receipt?.receiptId ?? null,
    keyset_digest: receipt?.keysetDigest ?? input.attested.sealed?.digest ?? null,
    protocol: receipt?.protocol ?? null,
    relay_policy: receipt?.relayPolicy ?? "absent",
    received_body_sha256: receipt?.receivedBodyHash ?? null,
    forwarded_body_sha256: receipt?.forwardedBodyHash ?? null,
    response_body_sha256: receipt?.responseBodyHash ?? null,
    relay_image: receipt?.relayImage ?? null,
    // docs/design/one-address.md: only on a receipt that names it, so every other machine line is as it was.
    ...(receipt?.arrival === null || receipt?.arrival === undefined ? {} : { arrival: safeToken(receipt.arrival) }),
    // Signed price-guard disclosure (OD-270 Option C): only on a receipt that names it, so every other machine line is as it was.
    ...(receipt?.priceGuard === null || receipt?.priceGuard === undefined
      ? {}
      : {
          price_guard: {
            reason: receipt.priceGuard.reason,
            multiple_bps: receipt.priceGuard.multiple_bps,
          },
        }),
    // A translated request (`request.translated`): only on a receipt that names one, as `arrival`. The APIs are a closed
    // vocabulary and the dropped names lower-case identifiers (the event's schema).
    ...(receipt?.translation === null || receipt?.translation === undefined
      ? {}
      : {
          translation: {
            from: receipt.translation.from,
            to: receipt.translation.to,
            dropped: [...receipt.translation.dropped],
            output_cap: receipt.translation.output_cap,
          },
        }),
    // A request sent in its endpoint's dialect (`request.dialect`): only on a receipt that names one. The dialect and
    // encoder are closed vocabularies, the dropped names lower-case identifiers and the commitment hex (the event's schema).
    ...(receipt?.dialect === null || receipt?.dialect === undefined
      ? {}
      : {
          dialect: {
            dialect: receipt.dialect.dialect,
            declared_in: safeToken(receipt.dialect.declared_in),
            dropped: [...receipt.dialect.dropped],
            upstream_model_commitment: receipt.dialect.upstream_model_commitment,
          },
        }),
    appended: (receipt?.appended ?? []).map((append) => ({
      // Template ids are attacker-controlled signed data; a token-only form keeps a fake verdict
      // out of the machine JSON as well as out of the printed transcript.
      template_id: safeToken(append.template_id),
      position: safeToken(append.position),
      text_sha256: safeToken(append.text_sha256),
    })),
    // Gray's declared rewrites, in log order. `op` and `declared_in` are closed vocabularies and
    // `path` is schema-checked; `value` is customer or Gray content, and stays a JSON value here
    // (never a printed line, so no transcript escaping is needed).
    request_modified: (receipt?.modified ?? []).map((event) => ({
      op: event.op,
      path: event.path,
      ...(event.value === undefined ? {} : { value: event.value }),
      ...(event.value_sha256 === undefined ? {} : { value_sha256: event.value_sha256 }),
      declared_in: event.declared_in,
    })),
    // A relay-stack receipt's attempts (S26). Ids are schema-checked printable ASCII, and still
    // token-only here for the same reason as template ids.
    stack: receipt?.stack === null || receipt?.stack === undefined ? null : stackMachine(receipt.stack),
    ...(input.includeAttestedUpstreams === true && receipt !== null && receipt.attestedUpstreams.length > 0
      ? upstreamsMachine(receipt.attestedUpstreams)
      : {}),
    attestation: {
      ok: input.attestedOk,
      nonce: input.attested.nonce,
      pinned: verification.pinned,
      compose_pinned: verification.composePinned,
      os_pinned: verification.osPinned,
      compose_hash: verification.composeHash,
      os_image_hash: verification.osImageHash,
      keyset_digest: input.attested.sealed?.digest ?? null,
      relay: relayMachine(verification.stackBoot),
    },
    checks: checks.map(checkValue),
  };
}

/** `1 field` or `N fields`. */
function fieldsText(count: number): string {
  return count === 1 ? "1 field" : `${String(count)} fields`;
}

/**
 * The request fields the providers' deployments changed themselves (`relay_stack.changed`,
 * docs/relay-request-changes.md), over the receipt's attempts and those of each provider's record: every body and header
 * entry listed, and those the receipt counts without listing (`omitted`). Gray's own declared ops are not among them.
 */
function relayChangedFields(stack: StackReceiptSummary | null, peers: PeerReceiptsVerification | null): number {
  let fields = 0;
  const add = (summary: StackReceiptSummary | null | undefined): void => {
    for (const attempt of summary?.attempts ?? []) {
      if (attempt.changed === null) continue;
      fields += attempt.changed.body.length + attempt.changed.headers.length + Number(attempt.changed.omitted);
    }
  };
  add(stack);
  for (const peer of peers?.peers ?? []) add(peer.stack);
  return fields;
}

function stackMachine(stack: StackReceiptSummary): JsonObject {
  const nullableToken = (text: string | null): string | null => (text === null ? null : safeToken(text));
  return {
    attempts: stack.attempts.map((attempt) => ({
      n: safeToken(attempt.n),
      outcome: attempt.outcome,
      refused_code: nullableToken(attempt.refused_code),
      refused_header: nullableToken(attempt.refused_header),
      status: nullableToken(attempt.status),
      end_reason: nullableToken(attempt.end_reason),
      upstream_events_sha256: nullableToken(attempt.upstream_events_sha256),
      upstream_body_sha256: nullableToken(attempt.upstream_body_sha256),
      forwarded_body_sha256: nullableToken(attempt.forwarded_body_hash),
      forwarded_body_jcs_sha256: nullableToken(attempt.forwarded_body_jcs_sha256),
      request_modified: attempt.modified.map((event) => ({
        op: event.op,
        path: event.path,
        ...(event.value === undefined ? {} : { value: event.value }),
        ...(event.value_sha256 === undefined ? {} : { value_sha256: event.value_sha256 }),
        declared_in: event.declared_in,
      })),
      appended: attempt.appended.map((append) => ({
        template_id: safeToken(append.template_id),
        position: append.position,
        text_sha256: append.text_sha256,
      })),
      // The relay's own changes (docs/relay-request-changes.md), null when it changed nothing. Paths and
      // values are the relay's content and stay JSON strings (never a printed line); names are schema-checked tokens.
      relay_changes: attempt.changed === null ? null : relayChangesMachine(attempt.changed),
      ...(attempt.changes_overflow === null ? {} : { changes_overflow: relayChangesOverflowMachine(attempt.changes_overflow) }),
      ...(attempt.model === null ? {} : { model: { requested_model: attempt.model.requested_model, upstream_model: attempt.model.upstream_model } }),
      tls_hello: attempt.tls_hello,
    })),
    status: nullableToken(stack.status),
    events_sha256: nullableToken(stack.events_sha256),
    body_sha256: nullableToken(stack.body_sha256),
    dropped: stack.dropped.map((entry) => ({ seq: safeToken(entry.seq), kind: safeToken(entry.kind) })),
    replaced_error: stack.replaced_error,
    served_attempt: nullableToken(stack.served_attempt),
    served_as: nullableToken(stack.served_as),
    // Gray's declared changes to the served answer (gray-lane-response-rewrites-v1 and -v2): ops and paths of their closed lists.
    rewrites: stack.rewrites.map((rewrite) => ({ seq: nullableToken(rewrite.seq), op: safeToken(rewrite.op), path: rewrite.path })),
    feed_incomplete: nullableToken(stack.feed_incomplete),
    ...(stack.appended_texts.length === 0 && stack.appended_texts_omitted === 0n
      ? {}
      : {
          appended_texts: stack.appended_texts.map((entry) => ({
            template_id: safeToken(entry.template_id),
            position: entry.position,
            text_sha256: entry.text_sha256,
            text: entry.text,
          })),
          appended_texts_omitted: stack.appended_texts_omitted,
        }),
  };
}

function relayChangesOverflowMachine(ov: RelayStackChangesOverflow): JsonObject {
  return {
    values_omitted: ov.values_omitted,
    total_body_changes: ov.total_body_changes,
    total_header_changes: ov.total_header_changes,
    omitted_body_changes: ov.omitted_body_changes,
    omitted_header_changes: ov.omitted_header_changes,
    omitted_body_added_bytes: ov.omitted_body_added_bytes,
    omitted_body_removed_bytes: ov.omitted_body_removed_bytes,
    omitted_header_added_bytes: ov.omitted_header_added_bytes,
    omitted_header_removed_bytes: ov.omitted_header_removed_bytes,
    total_header_added_bytes: ov.total_header_added_bytes,
    total_header_removed_bytes: ov.total_header_removed_bytes,
    changes_sha256: ov.changes_sha256,
    body_changes_sha256: ov.body_changes_sha256,
    header_changes_sha256: ov.header_changes_sha256,
    body_jcs_sha256: ov.body_jcs_sha256,
  };
}

function relayChangesMachine(changed: RelayStackChanges): JsonObject {
  const counts = (entry: { readonly removed_bytes: bigint; readonly added_bytes: bigint }) => ({ removed_bytes: entry.removed_bytes, added_bytes: entry.added_bytes });
  return {
    body: changed.body.map((entry) => ({ op: entry.op, path: entry.path, ...counts(entry), ...(entry.value_jcs === undefined ? {} : { value_jcs: entry.value_jcs }) })),
    headers: changed.headers.map((entry) => ({ op: entry.op, name: entry.name, ...counts(entry), ...(entry.value === undefined ? {} : { value: entry.value }) })),
    added_bytes: changed.added_bytes,
    removed_bytes: changed.removed_bytes,
    omitted: changed.omitted,
    values: changed.values,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Release lists from a file or a URL, and Gray's own entry
// ---------------------------------------------------------------------------------------------------------------

/**
 * A release list or freshness document: a file, or an https URL read with Node's own trust store (never `--ca`, which
 * is the entry's). Where a list came from decides nothing: it counts only under the release key (release-list.ts).
 * The bound is the signer's own (MAX_RELEASE_LIST_BYTES).
 */
async function readSource(source: string, what: string): Promise<string> {
  if (!/^https:\/\//i.test(source)) {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(source)) throw new UsageError(`${what} ${source}: give a file or an https URL`);
    return readText(source, what);
  }
  let url: URL;
  try {
    url = new URL(source);
  } catch {
    throw new UsageError(`${what} ${source} is not a URL`);
  }
  if (url.username !== "" || url.password !== "") throw new UsageError(`${what} ${url.host}: the URL must not carry credentials`);
  const get = net.getPublic ?? (NODE_NET.getPublic as NonNullable<CliNet["getPublic"]>);
  let fetched: FetchedText;
  try {
    fetched = await get(url, MAX_RELEASE_LIST_BYTES);
  } catch (error) {
    throw new UsageError(`cannot fetch ${what} ${url.href}: ${messageOf(error)}`);
  }
  if (fetched.status !== 200) throw new UsageError(`cannot fetch ${what} ${url.href}: it answered ${String(fetched.status)}`);
  return fetched.text;
}

/** The pinning flags a command line names itself; any one of them turns the built-in lists off. */
const PIN_FLAG_NAMES: readonly string[] = ["allow", "allow-unpinned", "accept-unpinned", "release-key", "allow-freshness", "freshness-key"];

interface EntryDefaults {
  readonly args: ParsedArgs;
  /** The known entry whose list and keys were filled in, or null when none was. */
  readonly entry: KnownEntry | null;
  /** Which of the entry's two lists was filled in. */
  readonly list: "entry" | "stack";
  /** The transcript line that says so, or null. */
  readonly line: string | null;
}

/**
 * For Gray's own entry (`entries.ts`) and a command line that names no list or key: the list Gray publishes for it
 * (`entry`: the entry's own releases; `stack`: a provider's VM), its freshness document, and the built-in keys, as if
 * given as `--allow`, `--release-key`, `--allow-freshness` and `--freshness-key`.
 */
function entryDefaults(args: ParsedArgs, origin: URL, list: "entry" | "stack"): EntryDefaults {
  const entry = knownEntry(origin);
  if (entry === null || PIN_FLAG_NAMES.some((name) => args.flags.has(name))) return { args, entry: null, list, line: null };
  const url = list === "entry" ? entry.releaseList : entry.stackList;
  const flags = new Map(args.flags);
  const spelled = new Map(args.spelled);
  const filled: readonly (readonly [string, string])[] = [
    ["allow", url],
    ["release-key", entry.releaseKey],
    ["allow-freshness", releaseFreshnessLocation(url)],
    ["freshness-key", entry.freshnessKey],
  ];
  for (const [name, value] of filled) {
    flags.set(name, value);
    spelled.set(name, name);
  }
  return {
    args: { ...args, flags, spelled },
    entry,
    list,
    line: `release_list_source ${url}, release key ${entry.releaseKey}, freshness key ${entry.freshnessKey} (built in for ${entry.origin})`,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// check: one answer, every step
// ---------------------------------------------------------------------------------------------------------------

/** The key that made the request, from the environment only (a command line is visible to other processes); null when unset. */
function apiKeyFromEnvironment(): string | null {
  const apiKey = process.env.GRAY_API_KEY;
  if (apiKey === undefined || apiKey === "") return null;
  if (!/^[\x21-\x7e]{1,4096}$/.test(apiKey)) throw new UsageError("GRAY_API_KEY is not an API key (printable ASCII without spaces)");
  return apiKey;
}

function parseWait(text: string): number {
  if (!/^[0-9]{1,4}$/.test(text) || Number(text) > MAX_WAIT_S) throw new UsageError(`--wait is whole seconds, 0 to ${MAX_WAIT_S}`);
  return Number(text);
}

/** ` after 2 pending answer(s) (4 s)` and the like, or nothing when the receipt came at once. */
function fetchWaits(fetched: { readonly pending: number; readonly unavailable: number; readonly waitedS: number }): string {
  const parts = [
    ...(fetched.pending === 0 ? [] : [`${String(fetched.pending)} pending answer(s)`]),
    ...(fetched.unavailable === 0 ? [] : [`${String(fetched.unavailable)} receipt_lookup_unavailable answer(s)`]),
  ];
  return parts.length === 0 ? "" : ` after ${parts.join(" and ")} (${String(fetched.waitedS)} s)`;
}

async function checkCommand(given: ParsedArgs): Promise<number> {
  assertFlags(given, ["receipt", "boot-report", "request", "origin", "lane-origin", "response", "wait", "templates", "sessions", "fides-evidence", "protocol", "allow", "release-key", "allow-freshness", "freshness-key", "allow-stack", "allow-stack-freshness", "provider-key", "accept-os-unpinned", "ca", "now", "pccs", "collateral-cache", "verifier-module"]);
  if (given.positional.length > 1) throw new UsageError("check takes one receipt id");
  const receiptId = given.positional[0] ?? null;
  const savedPath = given.flags.get("receipt") ?? null;
  if ((receiptId === null) === (savedPath === null)) throw new UsageError("check needs a receipt id (the answer's x-receipt-id) or --receipt <saved receipt.json>: one of the two");
  if (receiptId !== null && !RECEIPT_ID_FORM.test(receiptId)) throw new UsageError("a receipt id is rcpt_ and 32 lower-case hex digits, as the answer's x-receipt-id names it");
  const bootReportPath = given.flags.get("boot-report") ?? null;
  if (bootReportPath !== null && savedPath === null) throw new UsageError("--boot-report goes with --receipt: a saved receipt and the /attestation answer saved for it");
  const requestPath = requiredFlag(given, "request");
  const originGiven = given.flags.get("origin");
  const laneOriginValue = given.flags.get("lane-origin");
  const inferredEntry = originGiven === undefined && laneOriginValue !== undefined
    ? knownEntryForLaneOrigin(laneOriginValue)
    : null;
  const origin = normalizeOrigin(originGiven ?? inferredEntry?.entry.origin ?? DEFAULT_ORIGIN);
  const laneOriginGiven = readLaneOriginFlag(given, origin);
  const waitS = given.flags.has("wait") ? parseWait(given.flags.get("wait") as string) : DEFAULT_WAIT_S;
  const apiKey = apiKeyFromEnvironment();
  if (receiptId !== null && apiKey === null) throw new UsageError("check <receipt id> needs the key that made the request in the environment: GRAY_API_KEY");
  const expectedRelayPublicKey = parseRelayKeyFlag(given);

  const defaults = entryDefaults(given, origin, "entry");
  const args = defaults.args;
  const pins = readPinFlags(args, "receipt");
  if (pins.allowPath === null || pins.releaseKey === null) {
    throw new UsageError(`check needs Gray's signed release list for ${origin.origin}: pass --allow <file or URL> --release-key <64 hex> (built in only for ${KNOWN_ENTRIES.map((entry) => entry.origin).join(", ")})`);
  }
  const stackGiven = args.flags.get("allow-stack") ?? null;
  const stackFreshnessGiven = args.flags.get("allow-stack-freshness") ?? null;
  if (stackFreshnessGiven !== null && stackGiven === null) throw new UsageError("--allow-stack-freshness goes with --allow-stack");
  if (stackFreshnessGiven !== null && pins.freshnessKey === null) throw new UsageError("--allow-stack-freshness needs --freshness-key <64 hex>");
  const stack = stackGiven !== null
    ? { list: stackGiven, freshness: stackFreshnessGiven }
    : defaults.entry !== null
      ? { list: defaults.entry.stackList, freshness: null }
      : null;
  const ca = args.flags.has("ca") ? readText(args.flags.get("ca") as string, "CA certificate") : undefined;
  const clock = makeCommandClock(args);
  const nowSecs = clock.startSecs;
  const receivedBody = readBytes(requestPath, "request body");
  const responseBytes = args.flags.has("response") ? readBytes(args.flags.get("response") as string, "response body") : undefined;
  const templates = args.flags.has("templates") ? loadTemplates(args.flags.get("templates") as string) : [];
  const attestedSessions = args.flags.has("sessions") ? loadAttestedSessionsFile(args.flags.get("sessions") as string) : undefined;
  const fidesEvidence = args.flags.has("fides-evidence") ? loadFidesEvidenceFile(args.flags.get("fides-evidence") as string) : undefined;
  const protocol = args.flags.has("protocol") ? parseProtocol(args.flags.get("protocol") as string) : undefined;
  const savedText = savedPath === null ? null : readText(savedPath, "receipt");
  const bootReport = bootReportPath === null ? null : { path: bootReportPath, text: readText(bootReportPath, "boot report") };
  const releaseKeyHex = args.flags.get("release-key") as string;
  const pinned = await loadReleaseList(pins.allowPath, pins.releaseKey, nowSecs, { ...pins, freshnessOptional: defaults.entry !== null, entryList: defaults.list === "entry" ? defaults.entry : null, remember: !args.flags.has("now") });
  const quoteVerifier = await loadQuoteVerifier(args, nowSecs, ca);

  const title = `gray-lane-verify check ${receiptId ?? savedPath}\n`;
  const preamble = (): void => {
    out(title);
    out(`origin ${origin.origin}\n`);
    if (defaults.line !== null) out(`${defaults.line}\n`);
    out(`${pinned.line}\n`);
  };

  let core: Awaited<ReturnType<typeof runCheckCore>>;
  try {
    core = await runCheckCore(net, {
      origin,
      laneOriginGiven,
      receiptId,
      savedReceiptText: savedText,
      bootReport,
      apiKey,
      receivedBody,
      ...(responseBytes === undefined ? {} : { responseBytes }),
      templates,
      ...(attestedSessions === undefined ? {} : { attestedSessions }),
      ...(fidesEvidence === undefined ? {} : { fidesEvidence }),
      fidesQuoteVerifierFor: nodeFidesQuoteVerifierFor,
      ...(protocol === undefined ? {} : { protocol }),
      release: pinned.list,
      releaseCurrentUntil: pinned.currentUntil,
      pins,
      ca,
      waitS,
      nowSecs: clock.now,
      ...(expectedRelayPublicKey === undefined ? {} : { expectedRelayPublicKey }),
      attestOrigin: async (target) => ({
        attested: await attestFromOrigin(target, pinned.list, ca, clock.now(), quoteVerifier),
        fromCache: false,
      }),
      quoteVerifier,
      quoteVerifierFor: (collateral, checkedAt) => storedQuoteVerifier(args, collateral, checkedAt, clock.now(), ca),
      ...(stack === null
        ? {}
        : {
            loadPeerList: async (): Promise<PeerReleaseList> => {
              const freshnessFrom = stackFreshnessSource(stack.list, stack.freshness, pins.freshnessKey);
              const freshnessText = freshnessFrom === null
                ? null
                : freshnessFrom.optional
                  ? await readSource(freshnessFrom.source, "stack freshness document").catch(() => null)
                  : await readSource(freshnessFrom.source, "stack freshness document");
              return {
                text: await readSource(stack.list, "stack release list"),
                publicKey: pins.releaseKey as Uint8Array,
                ...(freshnessFrom === null || pins.freshnessKey === null ? {} : { freshness: { text: freshnessText, publicKey: pins.freshnessKey } }),
              };
            },
          }),
      onReceiptTransportError: (asked, pathname, error) => new UsageError(`cannot fetch ${asked.origin}${pathname}: ${messageOf(error)}`),
    });
  } catch (error) {
    if (isKeyedDispatchExpiredError(error)) {
      return emitKeyedExpiryFailure({
        writeHeader: () => {
          preamble();
          if (laneOriginGiven !== null) {
            out(`lane_origin: ${laneOriginGiven.origin} (${LANE_ORIGIN_HEADER}, a replica of ${origin.origin})\n`);
          }
        },
        sayNotSent: receiptId !== null || apiKey !== null,
        error,
        machine: {
          command: "check",
          ...(receiptId === null ? {} : { receipt_id: receiptId }),
          origin: origin.origin,
          ...(laneOriginGiven === null ? {} : { lane_origin: laneOriginGiven.origin }),
          release_key: releaseKeyHex,
          release_list: pinned.machine,
          peers: [],
        },
      });
    }
    throw error;
  }

  if (core.kind === "initial_attestation_failed") {
    const { attested, collateralUnreachable, initialAttestAt, apiKeySent } = core;
    const sealed = attested.sealed;
    if (!collateralUnreachable) {
      const hadKey = receiptId !== null || apiKey !== null;
      preamble();
      if (laneOriginGiven !== null) {
        out(`lane_origin: ${laneOriginGiven.origin} (${LANE_ORIGIN_HEADER}, a replica of ${origin.origin})\n`);
      }
      if (hadKey && !apiKeySent) out(`API key was not sent: origin attestation of ${initialAttestAt.origin} failed.\n`);
      printChecks(attested.verification.checks);
      printChecks([{ id: "keyset_attestation", status: "fail", detail: attestationFailure(attested.verification, pins, sealed?.digest ?? null) }]);
      out("VERDICT: FAIL\n");
      out(`${toJsonString({
        ...receiptMachine({ attested, attestedOk: false, pins, receipt: null }),
        command: "check",
        ok: false,
        verdict: "FAIL",
        ...(receiptId === null ? {} : { receipt_id: receiptId }),
        origin: origin.origin,
        ...(laneOriginGiven === null ? {} : { lane_origin: laneOriginGiven.origin }),
        fetch: null,
        release_key: releaseKeyHex,
        release_list: pinned.machine,
        peers: [],
        ...(hadKey ? { api_key_sent: apiKeySent } : {}),
      })}\n`);
      return 1;
    }
    preamble();
    if (laneOriginGiven !== null) {
      out(`lane_origin: ${laneOriginGiven.origin} (${LANE_ORIGIN_HEADER}, a replica of ${origin.origin})\n`);
    }
    out(`API key was not sent: Intel PCS/PCCS collateral was unreachable, so ${initialAttestAt.origin} could not be attested.\n`);
    printChecks(attested.verification.checks);
    printChecks([{ id: "keyset_attestation", status: "fail", detail: attestationFailure(attested.verification, pins, sealed?.digest ?? null) }]);
    out(`VERDICT: ${UNVERIFIED_VERDICT}\n`);
    out(`${toJsonString({
      ...receiptMachine({ attested, attestedOk: false, pins, receipt: null }),
      command: "check",
      ok: false,
      verdict: UNVERIFIED_VERDICT,
      collateral_unreachable: true,
      api_key_sent: false,
      receipt_id: receiptId,
      origin: origin.origin,
      ...(laneOriginGiven === null ? {} : { lane_origin: laneOriginGiven.origin }),
      fetch: null,
      release_key: releaseKeyHex,
      release_list: pinned.machine,
      peers: [],
    })}\n`);
    return EXIT_UNVERIFIED;
  }

  if (core.kind === "receipt_fetch_failed") {
    const answer = core.fetch;
    preamble();
    printChecks([{ id: "receipt_fetch", status: "fail", detail: answer.detail }]);
    out("VERDICT: FAIL\n");
    out(`${toJsonString({
      command: "check",
      ok: false,
      verdict: "FAIL",
      receipt_id: receiptId,
      origin: origin.origin,
      ...(laneOriginGiven === null ? {} : { lane_origin: laneOriginGiven.origin }),
      fetch: { from: answer.asked.origin, status: BigInt(answer.status), pending_answers: BigInt(answer.pending), unavailable_answers: BigInt(answer.unavailable), waited_s: BigInt(answer.waitedS) },
      checks: [{ id: "receipt_fetch", status: "fail", detail: transcriptText(answer.detail) }],
    })}\n`);
    return 1;
  }

  const fetched = core.fetched;
  const laneOrigin = core.laneOrigin;
  const laneOriginPinned = core.laneOriginPinned;
  const attestAt = core.attestAt;
  const fetchLine = (fetched === null
    ? (savedPath === null ? "" : `receipt read from ${savedPath}\n`)
    : `receipt fetched from ${fetched.asked.origin}${fetchWaits(fetched)}\n`)
    + (bootReportPath === null ? "" : `boot_report: ${transcriptText(bootReportPath)} (a saved /attestation answer): ${origin.origin} is not attested; the receipt is verified under that boot report and the release list alone\n`);
  const laneLine = laneOrigin === null
    ? ""
    : laneOriginPinned
      ? `lane_origin: ${laneOrigin.origin} (a replica of ${origin.origin}, named by the ${LANE_ORIGIN_HEADER} header of the attestation answer; attested there, and every later request went to it)\n`
      : `lane_origin: ${laneOrigin.origin} (${fetched?.named === true ? `named by the answer's ${LANE_ORIGIN_HEADER}` : LANE_ORIGIN_HEADER}, a replica of ${origin.origin})\n`;
  const checkMachine = (base: JsonObject, ok: boolean, verdict: string, peers: PeerReceiptsVerification | null): JsonObject => ({
    ...base,
    command: "check",
    ok,
    verdict,
    origin: origin.origin,
    ...(laneOrigin === null ? {} : { lane_origin: laneOrigin.origin }),
    ...(laneOriginPinned ? { lane_origin_pinned: true } : {}),
    fetch: fetched === null ? null : { from: fetched.asked.origin, status: 200n, pending_answers: BigInt(fetched.pending), unavailable_answers: BigInt(fetched.unavailable), waited_s: BigInt(fetched.waitedS), lane_origin_named: fetched.named },
    release_key: releaseKeyHex,
    release_list: pinned.machine,
    peers: peers === null ? [] : peersMachine(peers),
  });

  if (core.kind === "replica_attestation_failed") {
    const { attested, apiKeySent } = core;
    preamble();
    out(fetchLine);
    out(laneLine);
    if (apiKey !== null && !apiKeySent) {
      out(`API key was not sent to ${attestAt.origin}: origin attestation failed.\n`);
    } else if (apiKey !== null) {
      out(`Further keyed requests to ${attestAt.origin} were blocked: origin attestation failed.\n`);
    }
    printChecks(attested.verification.checks);
    printChecks([{ id: "keyset_attestation", status: "fail", detail: attestationFailure(attested.verification, pins, attested.sealed?.digest ?? null) }]);
    out("VERDICT: FAIL\n");
    out(`${toJsonString({
      ...checkMachine(receiptMachine({ attested, attestedOk: false, pins, receipt: null }), false, "FAIL", null),
      ...(apiKey !== null && (fetched === null || apiKeySent) ? { api_key_sent: apiKeySent } : {}),
    })}\n`);
    return 1;
  }

  if (core.kind === "stored_boot_failed") {
    const { attested, attestedOk, stored } = core;
    preamble();
    out(fetchLine);
    out(laneLine);
    printChecks(stored.checks);
    out("VERDICT: FAIL\n");
    const base = checkMachine(attested === null ? { receipt_id: null, keyset_digest: null } : receiptMachine({ attested, attestedOk, pins, receipt: null }), false, "FAIL", null);
    out(`${toJsonString({ ...base, checks: stored.checks.map(checkValue), ...(stored.machine === null ? {} : { stored_attestation: stored.machine }) })}\n`);
    return 1;
  }

  const {
    attested,
    used,
    stored,
    receipt,
    idCheck: maybeIdCheck,
    peers,
    liveCollateralUnreachable,
    finalAttestedOk,
    apiKeyWithheld,
    apiKeyWithheldDetail,
    outcome,
    ok,
  } = core;
  const idCheck: VerifyCheck[] = maybeIdCheck === null ? [] : [maybeIdCheck];
  const keyset = used.sealed as SealedKeyset;
  const combinedPartialReason = mergePartialReason(receipt.partialReason, peers?.partialReason ?? null);
  const verdict = outcome.verdict;
  const note = stored === null ? "" : STORED_NOTE;
  const failedAttestation = liveCollateralUnreachable && attested !== null ? attested : used;
  preamble();
  out(fetchLine);
  out(laneLine);
  if (apiKeyWithheldDetail !== null) out(apiKeyWithheldDetail);
  if (finalAttestedOk) {
    printChecks([{
      id: "keyset_attestation",
      status: "pass",
      detail: `${keyset.digest}; compose ${used.verification.composeHash ?? "(unpinned)"}${used.verification.osPinned ? "" : " (OS unpinned, accepted)"}${note}`,
    }]);
  } else {
    if (liveCollateralUnreachable && attested !== null) printChecks(attested.verification.checks);
    printChecks([{
      id: "keyset_attestation",
      status: "fail",
      detail: attestationFailure(failedAttestation.verification, pins, failedAttestation.sealed?.digest ?? null),
    }]);
  }
  if (stored !== null) {
    printChecks(stored.checks);
    for (const line of stored.lines) out(line);
  }
  const shown = joinedReceipt(receipt, peers);
  const showAttestedUpstreams =
    finalAttestedOk &&
    (outcome.code === 0 || outcome.code === EXIT_NOT_END_TO_END || outcome.code === EXIT_PARTIAL) &&
    receipt.attestedUpstreams.length > 0;
  printChecks(idCheck);
  printChecks(shown.checks);
  if (peers !== null) printChecks(peers.checks);
  if (showAttestedUpstreams) printAttestedUpstreams(receipt.attestedUpstreams);
  if (outcome.valid) {
    printCheckSummary({
      receiptId: receipt.receiptId,
      fetched,
      savedPath,
      attestAt,
      digest: keyset.digest,
      verification: used.verification,
      storedAttestedAt: stored === null || !stored.ok ? null : stored.attestedAt,
      bootReportPath,
      releaseKeyHex,
      receipt: shown,
      peers,
      responseGiven: responseBytes !== undefined,
    });
  }
  // Disclosed beside the verdict, which it does not change: a change the release allows passes, and the customer still
  // sees that the provider's deployment made it. The VERDICT line itself stays one word for those who read it.
  const relayChanged = relayChangedFields(shown.stack, peers);
  if (relayChanged > 0) out(`relay_changes: the provider's deployment changed ${fieldsText(relayChanged)} of the request; listed above\n`);
  out(`VERDICT: ${verdict}\n`);
  const machine = checkMachine(receiptMachine({ attested: used, attestedOk: finalAttestedOk, pins, receipt: shown, note, extra: stored?.checks ?? [], failureSource: failedAttestation, includeAttestedUpstreams: showAttestedUpstreams }), ok, verdict, peers);
  const partialJson = outcome.code === EXIT_PARTIAL ? partialMachine(receipt, combinedPartialReason) : {};
  out(`${toJsonString({
    ...machine,
    ...(outcome.collateralUnreachable ? { collateral_unreachable: true } : {}),
    ...(apiKeyWithheld ? { api_key_sent: core.apiKeySent } : {}),
    ...(stored === null || stored.machine === null ? {} : { stored_attestation: stored.machine }),
    ...expiredMachine(peers),
    ...partialJson,
    relay_changed_fields: BigInt(relayChanged),
    checks: [...idCheck.map(checkValue), ...(machine.checks as Json[])],
  })}\n`);
  return ok ? 0 : outcome.code;
}

/** What a passing `check` covered, in plain lines (facts from the checks above, never a verdict of their own). */
function printCheckSummary(input: {
  readonly receiptId: string | null;
  readonly fetched: Extract<ReceiptFetch, { ok: true }> | null;
  readonly savedPath: string | null;
  readonly attestAt: URL;
  readonly digest: string;
  readonly verification: AttestationVerification;
  /** 1.8.0: when the keyset came from an earlier boot's stored report, that boot's `attested_at`; else null. */
  readonly storedAttestedAt: bigint | null;
  /** 1.8.0: the saved `/attestation` answer (`--boot-report`) the stored report was read from; null when fetched. */
  readonly bootReportPath: string | null;
  readonly releaseKeyHex: string;
  readonly receipt: Awaited<ReturnType<typeof verifyResponseReceiptText>>;
  readonly peers: PeerReceiptsVerification | null;
  readonly responseGiven: boolean;
}): void {
  const id = input.receiptId === null ? "(no id)" : safeToken(input.receiptId);
  const where = input.fetched === null
    ? `read from ${input.savedPath as string}`
    : `fetched from ${input.fetched.asked.origin}${input.fetched.named ? `, which named ${input.attestAt.origin} as the copy that holds it` : ""}`;
  const verification = input.verification;
  out("covered:\n");
  out(`  receipt    ${id}, ${where}\n`);
  out(input.storedAttestedAt === null
    ? `  signature  signed with a key of keyset ${input.digest}, which remote attestation of ${input.attestAt.origin} shows\n`
    : `  signature  signed with a key of keyset ${input.digest}, which the boot report ${input.bootReportPath === null ? `${input.attestAt.origin} stored for an earlier boot` : `saved in ${transcriptText(input.bootReportPath)}`} shows (attested at boot, ${String(input.storedAttestedAt)}; that boot need not run now)\n`);
  out(`  release    that confidential VM runs compose ${verification.composeHash ?? "(none)"}, listed in Gray's release list signed by ${input.releaseKeyHex}`
    + `${verification.osPinned ? `; OS image ${verification.osImageHash ?? "(none)"} pinned` : "; OS image not pinned (accepted with --accept-os-unpinned)"}\n`);
  const rewrites: string[] = [];
  const requestOps = (input.receipt.modified.length) + (input.receipt.stack?.attempts.reduce((sum, attempt) => sum + attempt.modified.length, 0) ?? 0);
  for (const rewrite of input.receipt.stack?.rewrites ?? []) rewrites.push(rewrite.path);
  const served = input.peers?.peers ?? [];
  if (served.length === 0) {
    out("  provider   the receipt names no attempt in a provider's VM\n");
  }
  let peerOps = 0;
  for (const peer of served) {
    out(`  provider   attempt ${safeToken(peer.n)}: deployment ${peer.relay_id === null ? "(unnamed)" : safeToken(peer.relay_id)}, image ${peer.relay_image === null ? "(none)" : transcriptText(peer.relay_image)}; `
      + `its VM's attestation (compose ${peer.compose_hash === null ? "(none)" : safeToken(peer.compose_hash)}) and its own receipt ${peer.inner_receipt_id === null ? "(none)" : safeToken(peer.inner_receipt_id)} checked\n`);
    for (const attempt of peer.stack?.attempts ?? []) peerOps += attempt.modified.length;
    for (const rewrite of peer.stack?.rewrites ?? []) rewrites.push(rewrite.path);
  }
  const counted = new Map<string, number>();
  for (const path of rewrites) counted.set(path, (counted.get(path) ?? 0) + 1);
  const rewritten = [...counted].map(([path, count]) => (count === 1 ? transcriptText(path) : `${transcriptText(path)} (${String(count)} events)`)).join(", ");
  const relayChanged = relayChangedFields(input.receipt.stack, input.peers);
  out(`  changes    Gray declared ${String(requestOps + peerOps)} change(s) to the request; `
    + `the provider's deployment changed ${fieldsText(relayChanged)}${relayChanged === 0 ? "" : " (listed above under relay_changes)"}; answer rewrites: ${rewritten === "" ? "none" : rewritten}\n`);
  const formOps = input.receipt.modified.filter((op) => op.op === "set_form_field" || op.op === "remove_form_field");
  if (formOps.length > 0) {
    out(`  form       Gray changed the field(s) ${formOps.map((op) => transcriptText(op.path)).join(", ")} of your multipart form and no other byte, files included; `
      + "replayed on the form as the boundary of its first line reads it. The receipt does not carry the content-type Gray sent the provider\n");
  }
  const translation = input.receipt.translation;
  if (translation !== null) {
    const cap = translation.output_cap === null ? "" : `, output cap ${translation.output_cap.toString()} written by Gray`;
    out(`  translated your request, by Gray from ${translation.from} to ${translation.to}${cap}, dropped: ${translation.dropped.length === 0 ? "none" : translation.dropped.join(", ")}; `
      + "the forwarded body is exactly that translation of your bytes with Gray's declared ops, replayed here with the same open-source code\n");
    out(`  translated the answer, back to ${translation.from}: not replayed; the receipt hashes the answer as you received it, and a receipt of a provider's API carries no digest of the provider's answer\n`);
  }
  const dialect = input.receipt.dialect;
  if (dialect !== null) {
    // The replay is claimed only when it ran and passed: a receipt of an expanded continuation encodes a body sealed in the entry.
    const replayed = input.receipt.checks.find((check) => check.id === "forwarded_body_hash")?.status === "pass";
    out(`  dialect    Gray sent your request to the provider's API in the ${dialect.dialect} dialect (${dialect.declared_in}), dropped: ${dialect.dropped.length === 0 ? "none" : dialect.dropped.join(", ")}; `
      + (replayed
        ? "the forwarded body is exactly that encoding of your bytes with Gray's declared ops, replayed here with the same open-source code. "
        : "forwarded body not replayed (encodes the expanded body, which stays sealed in the entry). ")
      + `The provider's model is named only by its commitment ${dialect.upstream_model_commitment}; converting the provider's answer back is not replayed\n`);
  }
  out(`  answer     ${input.responseGiven ? "the bytes you received match what the receipt records" : "not compared: pass --response <the raw bytes you received> to compare them"}\n`);
  if (input.receipt.arrival === RECEIPT_ARRIVAL_GRAY_API) {
    out("  client     not covered: the request arrived through Gray's API, where your TLS connection ended at Cloudflare; send it to the entry itself for a connection that ends in the VM\n");
  }
}

const MAX_SESSIONS_FILE_BYTES = 4 * 1024 * 1024;

/**
 * 1.26.0: `--fides-evidence <file>`: one `fides-evidence-bundle/1` as the entry gives it (its owner's
 * `GET /v1/aci/receipts/<id>/upstream-evidence/<session id>`), keyed by the session its record names.
 */
export function loadFidesEvidenceFile(path: string): Map<string, string> {
  let text: string;
  try {
    const info = statSync(path);
    if (info.isFile() && info.size > FIDES_EVIDENCE_LIMITS.MAX_BUNDLE_BYTES) throw new UsageError(`--fides-evidence ${path} is larger than ${FIDES_EVIDENCE_LIMITS.MAX_BUNDLE_BYTES} bytes`);
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(readFileSync(path));
  } catch (error) {
    if (error instanceof UsageError) throw error;
    throw new UsageError(`cannot read fides evidence ${path}: ${messageOf(error)}`);
  }
  const bundle = parseFidesEvidenceBundle(text);
  if (bundle === null) throw new UsageError(`--fides-evidence ${path} is not a fides-evidence-bundle/1`);
  return new Map([[bundle.record.session_id, text]]);
}

/**
 * Load `--sessions <file>`: either one raw canonical `c8s-session/1` JSON document (stored
 * verbatim under the SHA-256 of its raw UTF-8 bytes) or a JSON object mapping 64-hex `session_id`
 * to its canonical JSON string. Never re-serializes object values; fails closed on oversize files,
 * invalid UTF-8, duplicate/invalid JSON, or non-string map entries.
 */
export function loadAttestedSessionsFile(path: string): Map<string, string> {
  let rawBytes: Uint8Array;
  try {
    const info = statSync(path);
    if (info.isFile() && info.size > MAX_SESSIONS_FILE_BYTES) {
      throw new UsageError(`--sessions ${path} is larger than ${MAX_SESSIONS_FILE_BYTES} bytes`);
    }
    rawBytes = new Uint8Array(readFileSync(path));
  } catch (error) {
    if (error instanceof UsageError) throw error;
    throw new UsageError(`cannot read attested sessions ${path}: ${messageOf(error)}`);
  }
  if (rawBytes.byteLength > MAX_SESSIONS_FILE_BYTES) {
    throw new UsageError(`--sessions ${path} is larger than ${MAX_SESSIONS_FILE_BYTES} bytes`);
  }
  let rawText: string;
  try {
    rawText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(rawBytes);
  } catch {
    throw new UsageError(`--sessions ${path} is not valid UTF-8`);
  }
  let parsed: Json;
  try {
    parsed = parseStrict(rawText);
  } catch (error) {
    throw new UsageError(`--sessions ${path} is not valid JSON: ${messageOf(error)}`);
  }
  if (!isObject(parsed)) {
    throw new UsageError(
      `--sessions ${path} must be a single ${ATTESTED_SESSION_VERSION} or ${FIDES_SESSION_VERSION} JSON document or a JSON object mapping 64-hex session_id to canonical JSON string`,
    );
  }
  const sessions = new Map<string, string>();
  if (get(parsed, "version") === ATTESTED_SESSION_VERSION || get(parsed, "version") === FIDES_SESSION_VERSION) {
    sessions.set(sha256BareHex(utf8Bytes(rawText)), rawText);
    return sessions;
  }
  for (const key of Object.keys(parsed)) {
    if (!SESSION_ID_PATTERN.test(key)) {
      throw new UsageError(`--sessions ${path}: key ${JSON.stringify(key)} is not a 64-hex session_id`);
    }
    const value = get(parsed, key);
    if (typeof value !== "string") {
      throw new UsageError(
        `--sessions ${path}: entry for ${key} must be a canonical JSON string (object values are never re-serialized)`,
      );
    }
    sessions.set(key, value);
  }
  return sessions;
}

function loadTemplates(path: string): TemplateText[] {
  const value = parseJsonText(readText(path, "template texts"), "the template texts");
  let entries: Json | undefined = value;
  if (isObject(value) && value.templates !== undefined) entries = value.templates;
  const templates: TemplateText[] = [];
  if (Array.isArray(entries)) {
    for (const entry of entries) {
      if (!isObject(entry) || typeof entry.template_id !== "string" || typeof entry.text !== "string") {
        throw new UsageError("each template needs a string template_id and a string text");
      }
      templates.push({ template_id: entry.template_id, text: entry.text });
    }
    return templates;
  }
  if (isObject(entries)) {
    for (const key of Object.keys(entries)) {
      const text = entries[key];
      if (typeof text !== "string") throw new UsageError(`template ${key} is not a string`);
      templates.push({ template_id: key, text });
    }
    return templates;
  }
  throw new UsageError("templates must be an array, a {template_id: text} object, or {templates: ...}");
}

function parseProtocol(value: string): ReceiptProtocol {
  if (value !== "gemini" && !isRewriteApi(value)) throw new UsageError(`unknown protocol ${JSON.stringify(value)}`);
  return value;
}

function requiredFlag(args: ParsedArgs, name: string): string {
  const value = args.flags.get(name);
  if (value === undefined) throw new UsageError(`missing --${name}`);
  return value;
}

function readBytes(path: string, what: string): Uint8Array {
  try {
    return new Uint8Array(readFileSync(path));
  } catch (error) {
    throw new UsageError(`cannot read ${what} ${path}: ${messageOf(error)}`);
  }
}

// Only as a script: a test imports `main` and calls it in-process (D60). The `bin` is a symlink and
// the spawn cases go through one, so argv[1] names the link while the ESM loader reports the real
// path in `import.meta.url`; compare real paths (D81). An argv[1] that cannot be resolved
// makes the guard false, so an import can never start a run.
function invokedAsScript(): boolean {
  if (process.argv[1] === undefined) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
}

if (invokedAsScript()) {
  main(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
