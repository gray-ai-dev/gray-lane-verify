/**
 * Owned Intel PCS / PCCS collateral fetcher and optional disk cache for `gray-lane-verify`.
 *
 * Replaces `@phala/dcap-qvl`'s unbounded `getCollateral` (which uses global `fetch` with no
 * timeout, no response size cap, no retry on transient 5xx/429/network errors, and no custom CA
 * support) with bounded `node:https` GETs (plus `pckcert` for cert_type 2/3 quotes):
 *
 *   1. `GET <base>/sgx/certification/v4/pckcrl?ca=<ca>&encoding=der`
 *   2. `GET <base>/<tee>/certification/v4/tcb?fmspc=<fmspc>`
 *   3. `GET <base>/<tee>/certification/v4/qe/identity?update=standard`
 *   4. `GET <base>/sgx/certification/v4/rootcacrl` (non-PCS PCCS, hex) or the pinned Intel Root CA
 *      certificate's CRL distribution point (`https://certificates.trustedservices.intel.com/...`)
 *
 * Network, timeout, TLS, HTTP, and truncation failures throw `CollateralUnreachableError` so the
 * CLI can distinguish an unreachable Intel PCS/PCCS (`VERDICT: UNVERIFIED`, exit code 6,
 * `collateral_unreachable: true`) from a cryptographic or policy failure (`VERDICT: FAIL`, exit 1).
 * Quote parsing errors, plaintext quote pre-check failures, untrusted root CA chains, and invalid
 * PCCS URLs throw plain `Error` (never `CollateralUnreachableError`).
 *
 * Optional disk cache (`--collateral-cache <dir>` or `GRAY_COLLATERAL_CACHE`): keyed by
 * `(normalizedPccsUrl, tee, fmspc, ca)`. Entries are written atomically (mode 0600) only after
 * DCAP quote verification succeeds, and read only while
 * `nowSecs < min(tcbInfo.nextUpdate, qeIdentity.nextUpdate, pckCrl.nextUpdate, rootCaCrl.nextUpdate)`
 * as derived straight from the Intel-signed payloads and CRLs.
 */
import { createHash, createVerify, randomBytes, X509Certificate } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import type { IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { join } from "node:path";
import { bytesToLowerHex, reportDataSlot } from "@gray/attest";
import { get, isArray, isObject, parsePlain, parseStrict, toJsonString, type Json, type JsonObject } from "@gray/json";
import { INTEL_PCS_URL, Quote, constants, utils, type Collateral } from "@phala/dcap-qvl";
import { collateralWithChain } from "../dcap.ts";
import { VERSION } from "./version.ts";

/** Environment variable overriding the default Intel PCS URL when `--pccs` is omitted. */
export const GRAY_PCCS_URL_ENV = "GRAY_PCCS_URL";
/** Environment variable enabling the optional on-disk collateral cache when `--collateral-cache` is omitted. */
export const GRAY_COLLATERAL_CACHE_ENV = "GRAY_COLLATERAL_CACHE";

/** Per-GET timeout against Intel PCS/PCCS (ms). */
export const COLLATERAL_REQUEST_TIMEOUT_MS = 10_000;
/** Maximum response bytes accepted from any single collateral GET (1 MiB). */
export const COLLATERAL_MAX_BYTES = 1024 * 1024;
/** Bounded backoff waits (ms) on transient network/timeout/408/429/5xx failures (3 attempts total). */
export const COLLATERAL_RETRY_WAITS_MS: readonly number[] = Object.freeze([300, 900]);

/** Only host allowed for Root CA CRL distribution-point fallback (prevents CDP SSRF). */
export const INTEL_CERTIFICATES_ORIGIN = "https://certificates.trustedservices.intel.com";

const PCK_ID_ENCRYPTED_PPID_2048 = 2;
const PCK_ID_ENCRYPTED_PPID_3072 = 3;
const PCK_ID_PCK_CERT_CHAIN = 5;
const PROCESSOR_ISSUER = "Intel SGX PCK Processor CA";
const PLATFORM_ISSUER = "Intel SGX PCK Platform CA";
const PROCESSOR_ISSUER_ID = "processor";
const PLATFORM_ISSUER_ID = "platform";
const TRANSIENT_STATUSES = new Set([408, 429, 500, 502, 503, 504]);
const ISO_UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

/** Runtime methods on `@phala/dcap-qvl`'s `Quote` that exist in `src/quote.js` but are absent from `src/index.d.ts`. */
interface RuntimeQuote extends Quote {
  innerCertType(): number;
  encryptedPpidParams(): {
    readonly qeid: Uint8Array;
    readonly encryptedPpid: Uint8Array;
    readonly cpusvn: Uint8Array;
    readonly pcesvn: number;
    readonly pceid: Uint8Array;
  };
}

/** Error thrown when Intel PCS/PCCS collateral cannot be fetched due to reachability or availability. */
export class CollateralUnreachableError extends Error {
  readonly code = "collateral_unreachable" as const;
  override readonly name = "CollateralUnreachableError";
  readonly retryable: boolean;
  constructor(message: string, options: { readonly retryable?: boolean } = {}) {
    super(message);
    this.retryable = options.retryable ?? true;
  }
}

/** True when `error` represents an unreachable/unavailable Intel PCS/PCCS collateral fetch. */
export function isCollateralUnreachableError(error: unknown): error is CollateralUnreachableError {
  if (error instanceof CollateralUnreachableError) return true;
  if (typeof error === "object" && error !== null) {
    const rec = error as { readonly code?: unknown; readonly name?: unknown };
    return rec.code === "collateral_unreachable" || rec.name === "CollateralUnreachableError";
  }
  return false;
}

/** Resolves the PCCS base URL: explicit `--pccs` wins, then `GRAY_PCCS_URL`, then Intel PCS. */
export function resolvePccsUrl(explicit?: string, env: Readonly<Record<string, string | undefined>> = process.env): string {
  const fromFlag = explicit?.trim();
  if (fromFlag !== undefined && fromFlag !== "") return fromFlag;
  const fromEnv = env[GRAY_PCCS_URL_ENV]?.trim();
  if (fromEnv !== undefined && fromEnv !== "") return fromEnv;
  return INTEL_PCS_URL;
}

/** Resolves the optional collateral disk cache directory: explicit flag wins, then `GRAY_COLLATERAL_CACHE`. */
export function resolveCollateralCacheDir(explicit?: string, env: Readonly<Record<string, string | undefined>> = process.env): string | undefined {
  const fromFlag = explicit?.trim();
  if (fromFlag !== undefined && fromFlag !== "") return fromFlag;
  const fromEnv = env[GRAY_COLLATERAL_CACHE_ENV]?.trim();
  if (fromEnv !== undefined && fromEnv !== "") return fromEnv;
  return undefined;
}

/**
 * Validates and normalizes a PCS/PCCS base URL. Requires `https:` with no embedded credentials,
 * query string (including bare `?`), or fragment (including bare `#`). Throws a plain `Error`
 * (configuration error, never `CollateralUnreachableError`).
 */
export function normalizePccsBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (trimmed.includes("?") || trimmed.includes("#")) {
    throw new Error("PCCS URL must not include a query or fragment");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`invalid PCCS URL: ${rawUrl}`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("PCCS URL must not embed credentials");
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`PCCS URL must use https (got ${parsed.protocol})`);
  }
  return `${parsed.origin}${parsed.pathname}`
    .replace(/\/+$/, "")
    .replace(/\/sgx\/certification\/v4$/, "")
    .replace(/\/tdx\/certification\/v4$/, "");
}

function validateIntelCdpUrl(rawUrl: string): URL {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("invalid Root CA CRL distribution point URL");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("Root CA CRL distribution point URL must not embed credentials");
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`Root CA CRL distribution point URL must use https (got ${parsed.protocol})`);
  }
  if (parsed.origin !== INTEL_CERTIFICATES_ORIGIN) {
    throw new Error(`Root CA CRL distribution point origin ${parsed.origin} is not ${INTEL_CERTIFICATES_ORIGIN}`);
  }
  return parsed;
}

/**
 * Extracts and validates the Root CA CRL distribution point URL from `qeIdentityIssuerChain`.
 * Requires the chain's root certificate to equal Intel's pinned `TRUSTED_ROOT_CA_DER` and the
 * extracted CDP URL's origin to equal `https://certificates.trustedservices.intel.com`.
 * Throws a plain `Error` (never `CollateralUnreachableError`) on any violation without dialing.
 */
export function extractTrustedRootCrlUrl(qeIdentityIssuerChain: string): URL {
  const certs = utils.extractCerts(Buffer.from(qeIdentityIssuerChain, "utf8"));
  if (certs.length === 0) {
    throw new Error("no certificates found in QE identity issuer chain");
  }
  const rootCertDer = Buffer.from(certs[certs.length - 1]!);
  if (!rootCertDer.equals(constants.TRUSTED_ROOT_CA_DER)) {
    throw new Error("QE identity issuer chain does not terminate at Intel's trusted root CA");
  }
  const crlUrlText = utils.extractCrlUrl(rootCertDer);
  if (crlUrlText === null || crlUrlText === "") {
    throw new Error("root certificate carries no CRL distribution point");
  }
  return validateIntelCdpUrl(crlUrlText);
}

/** Result of one raw HTTPS GET used by the collateral fetcher. */
export interface CollateralHttpAnswer {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}

/** Pluggable transport seam for unit tests without real sockets. */
export type CollateralHttpGet = (
  url: URL,
  options: { readonly timeoutMs: number; readonly maxBytes: number; readonly ca?: string; readonly signal?: AbortSignal },
) => Promise<CollateralHttpAnswer>;

export interface FetchCollateralOptions {
  /** Custom CA certificate PEM (e.g. local test server or enterprise PCCS). */
  readonly ca?: string;
  /** Per-request timeout in ms (default `COLLATERAL_REQUEST_TIMEOUT_MS`). */
  readonly timeoutMs?: number;
  /** Maximum response size per GET in bytes (default `COLLATERAL_MAX_BYTES`). */
  readonly maxBytes?: number;
  /** Backoff waits in ms between retries on transient failures (default `COLLATERAL_RETRY_WAITS_MS`). */
  readonly retryWaitsMs?: readonly number[];
  /** Sleep hook for deterministic tests. */
  readonly sleep?: (ms: number) => Promise<void>;
  /** Custom HTTP transport hook for deterministic unit tests. */
  readonly httpGet?: CollateralHttpGet;
  /** Optional AbortSignal to cancel in-flight collateral requests and retry waits. */
  readonly signal?: AbortSignal;
}

/** Cache lookup key for one FMSPC/CA/TEE collateral bundle from a specific PCCS origin. */
export interface CollateralCacheKey {
  readonly baseUrl: string;
  readonly tee: "sgx" | "tdx";
  readonly fmspc: string;
  readonly ca: string;
}

/** Quote metadata extracted locally without network calls. */
export interface QuoteCollateralTarget {
  readonly pckChain: string;
  readonly fmspc: string;
  readonly ca: string;
  readonly forSgx: boolean;
}

/**
 * Parses the earliest `nextUpdate` (Unix seconds) across the Intel-signed `tcb_info`,
 * `qe_identity`, and (when present) ASN.1 DER `pck_crl` and `root_ca_crl`.
 * Returns `null` if any present timestamp is missing or malformed.
 */
export function collateralNextUpdateSecs(
  collateral: Pick<Collateral, "tcb_info" | "qe_identity"> & Partial<Pick<Collateral, "pck_crl" | "root_ca_crl">>,
): number | null {
  const tcbNext = isoFieldSeconds(collateral.tcb_info, "nextUpdate");
  const qeNext = isoFieldSeconds(collateral.qe_identity, "nextUpdate");
  if (tcbNext === null || qeNext === null) return null;
  let earliest = Math.min(tcbNext, qeNext);
  if (collateral.pck_crl !== undefined) {
    const pckCrlNext = crlNextUpdateSecs(collateral.pck_crl);
    if (pckCrlNext === null) return null;
    earliest = Math.min(earliest, pckCrlNext);
  }
  if (collateral.root_ca_crl !== undefined) {
    const rootCrlNext = crlNextUpdateSecs(collateral.root_ca_crl);
    if (rootCrlNext === null) return null;
    earliest = Math.min(earliest, rootCrlNext);
  }
  return earliest;
}

function crlNextUpdateSecs(crlField: number[] | string): number | null {
  const buf = rawBytesBuffer(crlField);
  if (buf === null || buf.length === 0) return null;
  try {
    const decoded = utils.CertificateList.decode(buf, "der") as {
      readonly tbsCertList?: { readonly nextUpdate?: { readonly value?: unknown } };
    };
    const ms = decoded.tbsCertList?.nextUpdate?.value;
    if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return null;
    return Math.floor(ms / 1000);
  } catch {
    return null;
  }
}

function isoFieldSeconds(jsonText: string, field: string): number | null {
  try {
    const parsed = parseStrict(jsonText);
    if (!isObject(parsed)) return null;
    const raw = get(parsed, field);
    if (typeof raw !== "string" || !ISO_UTC_TIMESTAMP.test(raw)) return null;
    const ms = Date.parse(raw);
    if (!Number.isFinite(ms) || ms < 0) return null;
    return Math.floor(ms / 1000);
  } catch {
    return null;
  }
}

function rawBytesBuffer(value: number[] | string): Buffer | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.length === 0 || trimmed.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(trimmed)) return null;
    return Buffer.from(trimmed, "hex");
  }
  if (!Array.isArray(value)) return null;
  for (const byte of value) {
    if (typeof byte !== "number" || !Number.isInteger(byte) || byte < 0 || byte > 255) return null;
  }
  return Buffer.from(value);
}

/**
 * Cryptographically verifies ONLY the collateral bundle (CRLs, issuer certificate chains,
 * `tcb_info` and `qe_identity` ECDSA signatures, validity windows, and optional `(tee, fmspc)`
 * binding) against Intel's pinned `TRUSTED_ROOT_CA_DER` at `nowSecs`, without inspecting any quote.
 *
 * Used before treating an on-disk cache hit as valid so corrupted/expired cache entries cleanly
 * trigger a fresh fetch while quote failures on authentic warm collateral NEVER downgrade to
 * `UNVERIFIED`.
 */
export function isCollateralValidAt(
  collateral: Collateral,
  nowSecs: number,
  expected?: Pick<CollateralCacheKey, "tee" | "fmspc"> & { readonly ca?: string },
): boolean {
  try {
    const tcbParsed = parseStrict(collateral.tcb_info);
    const qeParsed = parseStrict(collateral.qe_identity);
    if (!isObject(tcbParsed) || !isObject(qeParsed)) return false;

    const tcbIssue = isoFieldSeconds(collateral.tcb_info, "issueDate");
    const tcbNext = isoFieldSeconds(collateral.tcb_info, "nextUpdate");
    const qeIssue = isoFieldSeconds(collateral.qe_identity, "issueDate");
    const qeNext = isoFieldSeconds(collateral.qe_identity, "nextUpdate");
    if (tcbIssue === null || tcbNext === null || qeIssue === null || qeNext === null) return false;
    if (nowSecs < tcbIssue || nowSecs >= tcbNext || nowSecs < qeIssue || nowSecs >= qeNext) return false;

    if (expected !== undefined) {
      const fmspc = get(tcbParsed, "fmspc");
      const tcbId = get(tcbParsed, "id");
      const tcbVersion = get(tcbParsed, "version");
      const qeId = get(qeParsed, "id");
      const qeVersion = get(qeParsed, "version");
      if (typeof fmspc !== "string" || fmspc.toUpperCase() !== expected.fmspc.toUpperCase()) return false;
      if (tcbId !== (expected.tee === "sgx" ? "SGX" : "TDX")) return false;
      if (typeof tcbVersion !== "bigint" || tcbVersion < (expected.tee === "sgx" ? 2n : 3n)) return false;
      if (qeId !== (expected.tee === "sgx" ? "QE" : "TD_QE")) return false;
      if (typeof qeVersion !== "bigint" || (expected.tee === "sgx" ? qeVersion !== 2n : qeVersion !== 2n && qeVersion !== 3n)) return false;
      if (expected.ca !== undefined) {
        const pckCrlCerts = utils.extractCerts(Buffer.from(collateral.pck_crl_issuer_chain, "utf8"));
        if (pckCrlCerts.length === 0) return false;
        const subject = new X509Certificate(pckCrlCerts[0]!).subject;
        const expectedIssuer = expected.ca === PLATFORM_ISSUER_ID ? PLATFORM_ISSUER : PROCESSOR_ISSUER;
        if (!subject.includes(expectedIssuer)) return false;
      }
    }

    const rootCaCrl = rawBytesBuffer(collateral.root_ca_crl);
    const pckCrl = rawBytesBuffer(collateral.pck_crl);
    const tcbSig = rawBytesBuffer(collateral.tcb_info_signature);
    const qeSig = rawBytesBuffer(collateral.qe_identity_signature);
    if (rootCaCrl === null || pckCrl === null || tcbSig === null || qeSig === null) return false;

    const rootCrlNext = crlNextUpdateSecs(collateral.root_ca_crl);
    const pckCrlNext = crlNextUpdateSecs(collateral.pck_crl);
    if (rootCrlNext === null || pckCrlNext === null || nowSecs >= rootCrlNext || nowSecs >= pckCrlNext) return false;

    const crls = utils.validateCollateralCrls(
      constants.TRUSTED_ROOT_CA_DER,
      collateral.pck_crl_issuer_chain,
      rootCaCrl,
      pckCrl,
      nowSecs,
    );

    const tcbCerts = utils.extractCerts(Buffer.from(collateral.tcb_info_issuer_chain, "utf8"));
    if (tcbCerts.length < 2) return false;
    utils.verifyCertificateChain(tcbCerts[0]!, tcbCerts.slice(1), nowSecs, crls, constants.TRUSTED_ROOT_CA_DER);
    if (!verifyP256Signature(tcbCerts[0]!, Buffer.from(collateral.tcb_info, "utf8"), tcbSig)) return false;

    const qeCerts = utils.extractCerts(Buffer.from(collateral.qe_identity_issuer_chain, "utf8"));
    if (qeCerts.length < 2) return false;
    utils.verifyCertificateChain(qeCerts[0]!, qeCerts.slice(1), nowSecs, crls, constants.TRUSTED_ROOT_CA_DER);
    if (!verifyP256Signature(qeCerts[0]!, Buffer.from(collateral.qe_identity, "utf8"), qeSig)) return false;

    return true;
  } catch {
    return false;
  }
}

function verifyP256Signature(certDer: Buffer, payload: Buffer, rawSig: Buffer): boolean {
  const sigDer = utils.encodeAsDer(rawSig);
  const cert = new X509Certificate(utils.derToPem(certDer, "CERTIFICATE"));
  const verifier = createVerify("SHA256");
  verifier.update(payload);
  return verifier.verify(cert.publicKey, sigDer);
}

// Intel TDX Module ABI Table 3.23 reserved MBZ mask (mirrors `@phala/dcap-qvl/src/verify.js`).
function bitRangeMask(start: number, end: number): bigint {
  const first = BigInt(start);
  const last = BigInt(end);
  return ((1n << (last - first + 1n)) - 1n) << first;
}

const TD_ATTRIBUTES_RESERVED_MBZ_MASK =
  bitRangeMask(1, 3) | bitRangeMask(7, 15) | bitRangeMask(23, 26) | bitRangeMask(32, 61);

/**
 * Validates unverified plaintext TDX quote fields locally BEFORE touching the network so SGX
 * quotes, debug/migratable/profiling TD quotes, unsupported versions/key types, and replayed quotes
 * with mismatched `report_data` fail closed (`FAIL`, exit 1) even on a cold cache when PCS is down.
 */
export function precheckTdxQuotePlaintext(
  quoteBytes: Uint8Array,
  expectedReportData: Uint8Array,
): { readonly ok: true } | { readonly ok: false; readonly problem: string } {
  let quote: Quote;
  try {
    quote = Quote.parse(Buffer.from(quoteBytes));
  } catch (error) {
    return { ok: false, problem: `DCAP quote verification failed: ${messageOf(error)}` };
  }
  if (quote.header.teeType !== constants.TEE_TYPE_TDX) {
    return { ok: false, problem: "the quote is not a TDX report (the lane accepts TDX only)" };
  }
  if (quote.header.version !== 4 && quote.header.version !== 5) {
    return { ok: false, problem: `TDX quote version ${quote.header.version} is not supported (expected 4 or 5)` };
  }
  if (quote.header.attestationKeyType !== constants.ATTESTATION_KEY_TYPE_ECDSA256_WITH_P256_CURVE) {
    return { ok: false, problem: "Unsupported DCAP attestation key type" };
  }
  const td15 = quote.report.asTd15() ?? quote.report.asTd15Ex()?.base ?? null;
  const td = quote.report.asTd10() ?? td15?.base ?? null;
  if (td === null) {
    return { ok: false, problem: "the quote is not a TDX report (the lane accepts TDX only)" };
  }
  const expectedSlot = expectedReportData.length === 64
    ? expectedReportData
    : expectedReportData.length === 32
      ? reportDataSlot(expectedReportData)
      : null;
  if (expectedSlot === null || bytesToLowerHex(td.reportData) !== bytesToLowerHex(expectedSlot)) {
    return { ok: false, problem: "the quote's report_data slot does not equal the reportData the caller requested" };
  }
  const attrBytes = Uint8Array.from(td.tdAttributes);
  if (attrBytes.length !== 8) {
    return { ok: false, problem: "TD attributes have unexpected length" };
  }
  const attrs = new DataView(attrBytes.buffer, attrBytes.byteOffset, 8).getBigUint64(0, true);
  const tud = attrBytes[0]!;
  if ((tud & 0x01) !== 0) {
    return { ok: false, problem: "DCAP quote verification failed: Debug mode is enabled" };
  }
  if ((tud & 0x70) !== 0) {
    return { ok: false, problem: "DCAP quote verification failed: TD profiling is enabled" };
  }
  if ((attrs & TD_ATTRIBUTES_RESERVED_MBZ_MASK) !== 0n) {
    return { ok: false, problem: "DCAP quote verification failed: Reserved bits in TD attributes are set" };
  }
  if ((attrs & (1n << 29n)) !== 0n) {
    return { ok: false, problem: "DCAP quote verification failed: TD migration is enabled" };
  }
  if ((attrs & (1n << 17n)) !== 0n) {
    return { ok: false, problem: "DCAP quote verification failed: SERVTD_EXT is enabled" };
  }
  if ((attrs & (1n << 28n)) === 0n) {
    return { ok: false, problem: "DCAP quote verification failed: SEPT_VE_DISABLE is not enabled" };
  }
  if (td15 !== null && !td15.mrServiceTd.every((byte) => byte === 0)) {
    return { ok: false, problem: "DCAP quote verification failed: Invalid mr service td" };
  }
  return { ok: true };
}

/** Default `node:https` GET with hard deadline timeout, 1 MiB response cap, abort support, and no redirects. */
export function nodeCollateralHttpGet(
  url: URL,
  options: { readonly timeoutMs: number; readonly maxBytes: number; readonly ca?: string; readonly signal?: AbortSignal },
): Promise<CollateralHttpAnswer> {
  if (url.protocol !== "https:") {
    return Promise.reject(new Error(`collateral request URL must use https (got ${url.protocol})`));
  }
  if (options.signal?.aborted) {
    return Promise.reject(new CollateralUnreachableError(`request to ${url.origin}${url.pathname} aborted`, { retryable: false }));
  }
  return new Promise((resolvePromise, rejectPromise) => {
    const requestOptions = {
      method: "GET",
      headers: { "user-agent": `gray-lane-verify/${VERSION}` },
      timeout: options.timeoutMs,
      ...(options.ca !== undefined ? { ca: options.ca } : {}),
    };
    let settled = false;
    let activeResponse: IncomingMessage | null = null;
    const onAbort = (): void => {
      const err = new CollateralUnreachableError(`request to ${url.origin}${url.pathname} aborted`, { retryable: false });
      activeResponse?.destroy(err);
      request.destroy(err);
      finishErr(err);
    };
    const cleanup = (): void => {
      clearTimeout(deadline);
      options.signal?.removeEventListener("abort", onAbort);
    };
    const finishErr = (err: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectPromise(err);
    };
    const finishOk = (answer: CollateralHttpAnswer): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(answer);
    };

    const deadline = setTimeout(() => {
      const err = new CollateralUnreachableError(`request to ${url.origin}${url.pathname} timed out after ${options.timeoutMs} ms`);
      activeResponse?.destroy(err);
      request.destroy(err);
      finishErr(err);
    }, options.timeoutMs);
    deadline.unref?.();

    const request = httpsRequest(url.toString(), requestOptions, (response: IncomingMessage) => {
      activeResponse = response;
      const chunks: Buffer[] = [];
      let size = 0;

      // Attach error/close handlers BEFORE any `response.destroy(err)` so an early size-cap reject
      // can never emit an uncaught `'error'` event on the response stream.
      response.on("error", (err) => {
        finishErr(isCollateralUnreachableError(err) ? err : new CollateralUnreachableError(`response error from ${url.origin}${url.pathname}: ${messageOf(err)}`));
      });
      response.on("close", () => {
        if (!settled && !response.complete) {
          finishErr(new CollateralUnreachableError(`response from ${url.origin}${url.pathname} closed prematurely`));
        }
      });

      const declaredLength = response.headers["content-length"];
      if (typeof declaredLength === "string" && /^\d+$/.test(declaredLength.trim())) {
        const expected = Number(declaredLength.trim());
        if (expected > options.maxBytes) {
          const err = new CollateralUnreachableError(
            `response from ${url.origin}${url.pathname} exceeded ${options.maxBytes} bytes`,
            { retryable: false },
          );
          response.destroy(err);
          request.destroy();
          finishErr(err);
          return;
        }
      }
      response.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > options.maxBytes) {
          const err = new CollateralUnreachableError(
            `response from ${url.origin}${url.pathname} exceeded ${options.maxBytes} bytes`,
            { retryable: false },
          );
          response.destroy(err);
          request.destroy();
          finishErr(err);
          return;
        }
        chunks.push(chunk);
      });
      response.on("end", () => {
        if (settled) return;
        if (!response.complete) {
          finishErr(new CollateralUnreachableError(`response from ${url.origin}${url.pathname} ended incomplete`));
          return;
        }
        const headers: Record<string, string> = {};
        for (const [name, value] of Object.entries(response.headers)) {
          if (typeof value === "string") headers[name.toLowerCase()] = value;
          else if (Array.isArray(value)) headers[name.toLowerCase()] = value.join(", ");
        }
        finishOk({ status: response.statusCode ?? 0, headers, body: Buffer.concat(chunks) });
      });
    });
    request.on("timeout", () => {
      const err = new CollateralUnreachableError(`request to ${url.origin}${url.pathname} timed out after ${options.timeoutMs} ms`);
      request.destroy(err);
      finishErr(err);
    });
    request.on("error", (err) => {
      finishErr(isCollateralUnreachableError(err) ? err : new CollateralUnreachableError(`request to ${url.origin}${url.pathname} failed: ${messageOf(err)}`));
    });
    options.signal?.addEventListener("abort", onAbort, { once: true });
    request.end();
  });
}

async function sleepWithSignal(ms: number, sleepFn: (ms: number) => Promise<void>, signal?: AbortSignal): Promise<void> {
  if (signal === undefined) {
    await sleepFn(ms);
    return;
  }
  if (signal.aborted) {
    throw new CollateralUnreachableError("collateral fetch aborted", { retryable: false });
  }
  let onAbort: (() => void) | undefined;
  try {
    await Promise.race([
      sleepFn(ms),
      new Promise<never>((_resolve, reject) => {
        onAbort = () => reject(new CollateralUnreachableError("collateral fetch aborted", { retryable: false }));
        signal.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
  } finally {
    if (onAbort !== undefined) signal.removeEventListener("abort", onAbort);
  }
}

async function getWithRetry(
  url: URL,
  label: string,
  options: {
    readonly ca?: string;
    readonly timeoutMs: number;
    readonly maxBytes: number;
    readonly retryWaitsMs: readonly number[];
    readonly sleep: (ms: number) => Promise<void>;
    readonly httpGet: CollateralHttpGet;
    readonly signal?: AbortSignal;
  },
): Promise<CollateralHttpAnswer> {
  let lastError: CollateralUnreachableError | null = null;
  for (let attempt = 0; attempt <= options.retryWaitsMs.length; attempt += 1) {
    if (options.signal?.aborted) {
      throw new CollateralUnreachableError(`${label} from ${url.origin} aborted`, { retryable: false });
    }
    let answer: CollateralHttpAnswer;
    try {
      answer = await options.httpGet(url, {
        timeoutMs: options.timeoutMs,
        maxBytes: options.maxBytes,
        ...(options.ca === undefined ? {} : { ca: options.ca }),
        ...(options.signal === undefined ? {} : { signal: options.signal }),
      });
    } catch (error) {
      const err = isCollateralUnreachableError(error)
        ? error
        : new CollateralUnreachableError(`${label} from ${url.origin} failed: ${messageOf(error)}`);
      if (!err.retryable || attempt >= options.retryWaitsMs.length) throw err;
      lastError = err;
      await sleepWithSignal(options.retryWaitsMs[attempt]!, options.sleep, options.signal);
      continue;
    }
    if (answer.status === 200) return answer;
    const retryable = TRANSIENT_STATUSES.has(answer.status);
    const err = new CollateralUnreachableError(`${label} from ${url.origin} answered HTTP ${answer.status}`, { retryable });
    if (!retryable || attempt >= options.retryWaitsMs.length) throw err;
    lastError = err;
    await sleepWithSignal(options.retryWaitsMs[attempt]!, options.sleep, options.signal);
  }
  throw lastError ?? new CollateralUnreachableError(`${label} from ${url.origin} failed`);
}

function requiredDecodedHeader(headers: Readonly<Record<string, string>>, names: readonly string[], label: string): string {
  for (const name of names) {
    const value = headers[name.toLowerCase()];
    if (value !== undefined && value !== "") {
      try {
        return decodeURIComponent(value);
      } catch {
        throw new CollateralUnreachableError(`malformed ${name} header in ${label}`, { retryable: false });
      }
    }
  }
  throw new CollateralUnreachableError(`missing ${names[0]} header in ${label}`, { retryable: false });
}

function extractFmspcAndCa(pemChain: string): { readonly fmspc: string; readonly ca: string } {
  const certs = utils.extractCerts(Buffer.from(pemChain, "utf8"));
  if (certs.length === 0) throw new Error("empty PCK certificate chain");
  const leaf = certs[0]!;
  const extension = utils.getIntelExtension(leaf);
  const fmspc = utils.getFmspc(extension);
  const fmspcHex = Buffer.from(fmspc).toString("hex").toUpperCase();
  const issuer = new X509Certificate(leaf).issuer;
  let ca: string;
  if (issuer.includes(PROCESSOR_ISSUER)) ca = PROCESSOR_ISSUER_ID;
  else if (issuer.includes(PLATFORM_ISSUER)) ca = PLATFORM_ISSUER_ID;
  else ca = PROCESSOR_ISSUER_ID;
  return { fmspc: fmspcHex, ca };
}

function parseSignedEnvelope(
  rawText: string,
  payloadKey: "tcbInfo" | "enclaveIdentity",
  label: string,
): { readonly payloadJson: string; readonly signature: number[] } {
  let strict: Json;
  try {
    strict = parseStrict(rawText);
  } catch {
    throw new CollateralUnreachableError(`${label} answer is not valid JSON`, { retryable: false });
  }
  if (!isObject(strict)) throw new CollateralUnreachableError(`${label} answer is not a JSON object`, { retryable: false });
  const inner = get(strict, payloadKey);
  const sig = get(strict, "signature");
  if (!isObject(inner) || typeof sig !== "string" || !/^[0-9a-fA-F]+$/.test(sig) || sig.length % 2 !== 0) {
    throw new CollateralUnreachableError(`${label} answer is missing ${payloadKey} or hex signature`, { retryable: false });
  }
  // Preserve Intel's original key insertion order and JS number serialization (matching dcap-qvl's
  // `JSON.stringify(parsed[payloadKey])`). `toJsonString` sorts keys alphabetically and would break
  // Intel's ECDSA signature over `tcbInfo` / `enclaveIdentity`.
  const plain = parsePlain(rawText) as Record<string, unknown>;
  return {
    payloadJson: JSON.stringify(plain[payloadKey]),
    signature: Array.from(Buffer.from(sig, "hex")),
  };
}

/**
 * Extracts the PCK certificate chain (if embedded in the quote, cert_type 5) and `(fmspc, ca, forSgx)`.
 * Returns `null` when the quote requires a network `pckcert` fetch (cert_type 2/3).
 * Throws a plain `Error` (never `CollateralUnreachableError`) if the quote bytes are corrupt.
 */
export function extractEmbeddedQuoteTarget(quoteBytes: Uint8Array): QuoteCollateralTarget | null {
  const quote = Quote.parse(Buffer.from(quoteBytes)) as RuntimeQuote;
  if (quote.innerCertType() !== PCK_ID_PCK_CERT_CHAIN) return null;
  const pckChain = Buffer.from(quote.rawCertChain()).toString("utf8");
  const { fmspc, ca } = extractFmspcAndCa(pckChain);
  return { pckChain, fmspc, ca, forSgx: quote.header.isSgx() };
}

/**
 * Fetches Intel DCAP collateral for `quoteBytes` using owned `node:https` requests with bounded
 * timeouts, size caps, and transient retries. Network/HTTP failures throw `CollateralUnreachableError`.
 */
export async function fetchCollateralOwned(
  pccsUrl: string,
  quoteBytes: Uint8Array,
  options: FetchCollateralOptions = {},
): Promise<Collateral> {
  // Parse the quote before touching the network: corrupt quote bytes are a local verification
  // failure, never collateral_unreachable.
  const quote = Quote.parse(Buffer.from(quoteBytes)) as RuntimeQuote;
  const baseUrl = normalizePccsBaseUrl(pccsUrl);
  const netOpts = {
    ...(options.ca === undefined ? {} : { ca: options.ca }),
    ...(options.signal === undefined ? {} : { signal: options.signal }),
    timeoutMs: options.timeoutMs ?? COLLATERAL_REQUEST_TIMEOUT_MS,
    maxBytes: options.maxBytes ?? COLLATERAL_MAX_BYTES,
    retryWaitsMs: options.retryWaitsMs ?? COLLATERAL_RETRY_WAITS_MS,
    sleep: options.sleep ?? defaultSleep,
    httpGet: options.httpGet ?? nodeCollateralHttpGet,
  };

  let pckChain: string;
  const certType = quote.innerCertType();
  if (certType === PCK_ID_PCK_CERT_CHAIN) {
    pckChain = Buffer.from(quote.rawCertChain()).toString("utf8");
  } else if (certType === PCK_ID_ENCRYPTED_PPID_2048 || certType === PCK_ID_ENCRYPTED_PPID_3072) {
    const params = quote.encryptedPpidParams();
    const qeid = Buffer.from(params.qeid).toString("hex").toUpperCase();
    const encryptedPpid = Buffer.from(params.encryptedPpid).toString("hex").toUpperCase();
    const cpusvn = Buffer.from(params.cpusvn).toString("hex").toUpperCase();
    const pcesvnBuf = Buffer.alloc(2);
    pcesvnBuf.writeUInt16LE(params.pcesvn, 0);
    const pcesvn = pcesvnBuf.toString("hex").toUpperCase();
    const pceid = Buffer.from(params.pceid).toString("hex").toUpperCase();
    const pckUrl = new URL(`${baseUrl}/sgx/certification/v4/pckcert?qeid=${qeid}&encrypted_ppid=${encryptedPpid}&cpusvn=${cpusvn}&pcesvn=${pcesvn}&pceid=${pceid}`);
    const pckResp = await getWithRetry(pckUrl, "PCK certificate", netOpts);
    const tcbmHeader = pckResp.headers["sgx-tcbm"];
    if (tcbmHeader !== undefined && tcbmHeader !== "") {
      const tcbmBytes = Buffer.from(tcbmHeader, "hex");
      if (tcbmBytes.length < 18) {
        throw new CollateralUnreachableError(`SGX-TCBm header too short: expected 18 bytes, got ${tcbmBytes.length}`, { retryable: false });
      }
      const matchedCpusvn = tcbmBytes.subarray(0, 16);
      const matchedPcesvn = tcbmBytes.readUInt16LE(16);
      const paramCpusvn = Buffer.from(params.cpusvn);
      if (!matchedCpusvn.equals(paramCpusvn) || matchedPcesvn !== params.pcesvn) {
        throw new Error(
          `TCB level mismatch: platform TCB (cpusvn=${paramCpusvn.toString("hex")}, pcesvn=${params.pcesvn}) `
          + `did not match Intel PCS PCK certificate (cpusvn=${matchedCpusvn.toString("hex")}, pcesvn=${matchedPcesvn})`,
        );
      }
    }
    const issuerChain = requiredDecodedHeader(pckResp.headers, ["sgx-pck-certificate-issuer-chain"], "PCK certificate");
    pckChain = `${pckResp.body.toString("utf8")}\n${issuerChain}`;
  } else {
    throw new Error(`unsupported quote certification data type: ${certType}`);
  }

  const { fmspc, ca } = extractFmspcAndCa(pckChain);
  const collateral = await fetchCollateralForFmspcOwned(baseUrl, fmspc, ca, quote.header.isSgx(), netOpts);
  return collateralWithChain(collateral, pckChain);
}

/** Fetches the 4 FMSPC-scoped collateral pieces (without per-quote PCK chain) over owned `node:https`. */
export async function fetchCollateralForFmspcOwned(
  rawPccsUrl: string,
  fmspc: string,
  ca: string,
  forSgx: boolean,
  options: FetchCollateralOptions = {},
): Promise<Collateral> {
  const baseUrl = normalizePccsBaseUrl(rawPccsUrl);
  const baseNetOpts = {
    ...(options.ca === undefined ? {} : { ca: options.ca }),
    ...(options.signal === undefined ? {} : { signal: options.signal }),
    timeoutMs: options.timeoutMs ?? COLLATERAL_REQUEST_TIMEOUT_MS,
    maxBytes: options.maxBytes ?? COLLATERAL_MAX_BYTES,
    retryWaitsMs: options.retryWaitsMs ?? COLLATERAL_RETRY_WAITS_MS,
    sleep: options.sleep ?? defaultSleep,
    httpGet: options.httpGet ?? nodeCollateralHttpGet,
  };
  const tee = forSgx ? "sgx" : "tdx";
  const isIntelPcs = new URL(baseUrl).origin === INTEL_PCS_URL;

  const pckCrlUrl = new URL(`${baseUrl}/sgx/certification/v4/pckcrl?ca=${encodeURIComponent(ca)}&encoding=der`);
  const tcbUrl = new URL(`${baseUrl}/${tee}/certification/v4/tcb?fmspc=${encodeURIComponent(fmspc)}`);
  const qeUrl = new URL(`${baseUrl}/${tee}/certification/v4/qe/identity?update=standard`);

  // Abort sibling sockets immediately on the first failure so stalled peers never hold CLI exit open.
  const parallelAbort = new AbortController();
  const parallelSignal = options.signal ? AbortSignal.any([options.signal, parallelAbort.signal]) : parallelAbort.signal;
  const parallelOpts = { ...baseNetOpts, signal: parallelSignal };
  const abortOnFail = <T>(p: Promise<T>): Promise<T> => p.catch((error) => {
    parallelAbort.abort();
    throw error;
  });

  const [pckCrlResp, tcbResp, qeResp] = await Promise.all([
    abortOnFail(getWithRetry(pckCrlUrl, "PCK CRL", parallelOpts)),
    abortOnFail(getWithRetry(tcbUrl, "TCB info", parallelOpts)),
    abortOnFail(getWithRetry(qeUrl, "QE identity", parallelOpts)),
  ]);

  const pckCrlIssuerChain = requiredDecodedHeader(pckCrlResp.headers, ["sgx-pck-crl-issuer-chain"], "PCK CRL");
  const tcbInfoIssuerChain = requiredDecodedHeader(tcbResp.headers, ["sgx-tcb-info-issuer-chain", "tcb-info-issuer-chain"], "TCB info");
  const qeIdentityIssuerChain = requiredDecodedHeader(qeResp.headers, ["sgx-enclave-identity-issuer-chain"], "QE identity");

  const tcbParsed = parseSignedEnvelope(tcbResp.body.toString("utf8"), "tcbInfo", "TCB info");
  const qeParsed = parseSignedEnvelope(qeResp.body.toString("utf8"), "enclaveIdentity", "QE identity");

  let rootCaCrl: Buffer | null = null;
  if (!isIntelPcs) {
    try {
      const rootUrl = new URL(`${baseUrl}/sgx/certification/v4/rootcacrl`);
      const resp = await getWithRetry(rootUrl, "Root CA CRL", baseNetOpts);
      const hexStr = resp.body.toString("utf8").trim();
      if (/^[0-9a-fA-F]+$/.test(hexStr) && hexStr.length % 2 === 0 && hexStr.length > 0) {
        rootCaCrl = Buffer.from(hexStr, "hex");
      }
    } catch (error) {
      if (options.signal?.aborted) throw error;
      // Fall back to the pinned Intel Root CA certificate's CRL distribution point.
    }
  }
  if (rootCaCrl === null) {
    // Pin root cert to Intel's TRUSTED_ROOT_CA_DER and restrict CDP origin to Intel's
    // certificates.trustedservices.intel.com before dialing (prevents SSRF from untrusted PCCS).
    const crlUrl = extractTrustedRootCrlUrl(qeIdentityIssuerChain);
    const crlResp = await getWithRetry(crlUrl, "Root CA CRL", baseNetOpts);
    rootCaCrl = crlResp.body;
  }

  return {
    pck_crl_issuer_chain: pckCrlIssuerChain,
    root_ca_crl: Array.from(rootCaCrl),
    pck_crl: Array.from(pckCrlResp.body),
    tcb_info_issuer_chain: tcbInfoIssuerChain,
    tcb_info: tcbParsed.payloadJson,
    tcb_info_signature: tcbParsed.signature,
    qe_identity_issuer_chain: qeIdentityIssuerChain,
    qe_identity: qeParsed.payloadJson,
    qe_identity_signature: qeParsed.signature,
  };
}

// ---------------------------------------------------------------- optional disk cache

function cacheFilePath(cacheDir: string, key: CollateralCacheKey): string {
  const digest = createHash("sha256")
    .update(`${key.baseUrl}|${key.tee}|${key.fmspc}|${key.ca}`)
    .digest("hex")
    .slice(0, 32);
  return join(cacheDir, `collateral-${digest}.json`);
}

function byteArrayOf(value: Json | undefined): number[] | null {
  if (!isArray(value)) return null;
  const out: number[] = [];
  for (const item of value) {
    const n = typeof item === "bigint" ? Number(item) : item;
    if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 255) return null;
    out.push(n);
  }
  return out;
}

function normalizeBytesField(value: number[] | string): bigint[] | null {
  const buf = rawBytesBuffer(value);
  if (buf === null) return null;
  const out: bigint[] = [];
  for (let i = 0; i < buf.length; i += 1) out.push(BigInt(buf[i]!));
  return out;
}

function stringOf(value: Json | undefined): string | null {
  return typeof value === "string" ? value : null;
}

/**
 * Reads a cached FMSPC collateral bundle if present, well-formed, and strictly before
 * `min(tcbInfo.nextUpdate, qeIdentity.nextUpdate, pckCrl.nextUpdate, rootCaCrl.nextUpdate)` at
 * `nowSecs`. Returns `null` on any miss, parse error, or expiry.
 */
export function readCachedCollateral(cacheDir: string, key: CollateralCacheKey, nowSecs: number): Collateral | null {
  const path = cacheFilePath(cacheDir, key);
  let text: string;
  try {
    const info = statSync(path);
    if (!info.isFile() || info.size > COLLATERAL_MAX_BYTES * 2) return null;
    text = readFileSync(path, "utf8");
  } catch {
    return null;
  }
  let parsed: Json;
  try {
    parsed = parseStrict(text);
  } catch {
    return null;
  }
  if (!isObject(parsed)) return null;
  const pckCrlIssuerChain = stringOf(get(parsed, "pck_crl_issuer_chain"));
  const tcbInfoIssuerChain = stringOf(get(parsed, "tcb_info_issuer_chain"));
  const tcbInfo = stringOf(get(parsed, "tcb_info"));
  const qeIdentityIssuerChain = stringOf(get(parsed, "qe_identity_issuer_chain"));
  const qeIdentity = stringOf(get(parsed, "qe_identity"));
  const rootCaCrl = byteArrayOf(get(parsed, "root_ca_crl"));
  const pckCrl = byteArrayOf(get(parsed, "pck_crl"));
  const tcbInfoSig = byteArrayOf(get(parsed, "tcb_info_signature"));
  const qeIdentitySig = byteArrayOf(get(parsed, "qe_identity_signature"));
  if (
    pckCrlIssuerChain === null ||
    tcbInfoIssuerChain === null ||
    tcbInfo === null ||
    qeIdentityIssuerChain === null ||
    qeIdentity === null ||
    rootCaCrl === null ||
    pckCrl === null ||
    tcbInfoSig === null ||
    qeIdentitySig === null
  ) {
    return null;
  }
  const collateral: Collateral = {
    pck_crl_issuer_chain: pckCrlIssuerChain,
    root_ca_crl: rootCaCrl,
    pck_crl: pckCrl,
    tcb_info_issuer_chain: tcbInfoIssuerChain,
    tcb_info: tcbInfo,
    tcb_info_signature: tcbInfoSig,
    qe_identity_issuer_chain: qeIdentityIssuerChain,
    qe_identity: qeIdentity,
    qe_identity_signature: qeIdentitySig,
  };
  const nextUpdate = collateralNextUpdateSecs(collateral);
  if (nextUpdate === null || nowSecs >= nextUpdate) return null;
  return collateral;
}

/**
 * Atomically writes an FMSPC collateral bundle (mode 0600, without per-quote `pck_certificate_chain`)
 * only when `nowSecs < min(tcbInfo.nextUpdate, qeIdentity.nextUpdate, pckCrl.nextUpdate, rootCaCrl.nextUpdate)`.
 * Best-effort: disk errors are ignored so a read-only directory never breaks verification.
 */
export function writeCachedCollateral(cacheDir: string, key: CollateralCacheKey, collateral: Collateral, nowSecs: number): void {
  const nextUpdate = collateralNextUpdateSecs(collateral);
  if (nextUpdate === null || nowSecs >= nextUpdate) return;
  const rootCaCrl = normalizeBytesField(collateral.root_ca_crl);
  const pckCrl = normalizeBytesField(collateral.pck_crl);
  const tcbInfoSig = normalizeBytesField(collateral.tcb_info_signature);
  const qeIdentitySig = normalizeBytesField(collateral.qe_identity_signature);
  if (rootCaCrl === null || pckCrl === null || tcbInfoSig === null || qeIdentitySig === null) return;
  const target = cacheFilePath(cacheDir, key);
  const tmp = `${target}.${randomBytes(6).toString("hex")}.tmp`;
  const payload: JsonObject = {
    pck_crl_issuer_chain: collateral.pck_crl_issuer_chain,
    root_ca_crl: rootCaCrl,
    pck_crl: pckCrl,
    tcb_info_issuer_chain: collateral.tcb_info_issuer_chain,
    tcb_info: collateral.tcb_info,
    tcb_info_signature: tcbInfoSig,
    qe_identity_issuer_chain: collateral.qe_identity_issuer_chain,
    qe_identity: collateral.qe_identity,
    qe_identity_signature: qeIdentitySig,
  };
  try {
    mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
    writeFileSync(tmp, `${toJsonString(payload)}\n`, { mode: 0o600, flag: "wx" });
    renameSync(tmp, target);
  } catch {
    try {
      unlinkSync(tmp);
    } catch {
      // ignore cleanup error
    }
  }
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
