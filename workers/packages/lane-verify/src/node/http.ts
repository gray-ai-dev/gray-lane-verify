/**
 * Shared Node HTTPS transport and TLS SPKI helpers for `gray-lane-verify` CLI and programmatic
 * verifiers. Every request enforces HTTPS (for callers passing https URLs), byte bounds, timeouts,
 * and optional `AbortSignal` cancellation without module-global state.
 */
import { createHash, X509Certificate } from "node:crypto";
import { request as httpsRequest } from "node:https";
import { checkServerIdentity as defaultCheckServerIdentity, type PeerCertificate, type TLSSocket } from "node:tls";
import { LANE_ORIGIN_HEADER } from "../lane-origin.ts";
import { VERSION } from "./version.ts";

/** Largest attestation report body read over HTTPS. */
export const MAX_REPORT_BYTES = 1024 * 1024;
const DEFAULT_REQUEST_TIMEOUT_MS = 20_000;

export interface FetchedReport {
  readonly text: string;
  readonly spkiSha256: string;
  /**
   * The answer's `x-gray-lane-origin`, as sent and not yet read (`lane-origin.ts` reads it): the replica of an entry
   * that answered. Absent when the answer had none.
   */
  readonly laneOrigin?: string;
}

/** One GET answer read up to a bound. */
export interface FetchedText {
  readonly status: number;
  readonly text: string;
  /** The answer's headers, names in lower case (`check` reads `retry-after` and `x-gray-lane-origin`). */
  readonly headers?: Readonly<Record<string, string>>;
}

/**
 * How the verifier asks an origin over TLS: `GET <url>` for an attestation report (with the leaf
 * certificate's SPKI), `GET <url>` with the customer's key (optionally pinned to the attested
 * leaf SPKI before any `Authorization` header is transmitted), and `getOriginPublic` for
 * unauthenticated origin endpoints (such as `/v1/aci/sessions/<id>`, with `--ca` and optional
 * leaf SPKI pinning, never sending an `Authorization` header); `getPublic` reads a published file
 * (a release list) with Node's own trust store, never `--ca`; `sleep` waits out a `Retry-After`.
 * Node's `https` and timers by default; tests pass a stub recording each URL (D60).
 */
export interface CliNet {
  attestation(url: URL, ca: string | undefined, signal?: AbortSignal): Promise<FetchedReport>;
  getWithKey(
    url: URL,
    apiKey: string,
    ca: string | undefined,
    maxBytes: number,
    signal?: AbortSignal,
    expectedSpkiSha256?: string,
    beforeAuthorize?: () => Error | undefined,
  ): Promise<FetchedText>;
  getPublic?(url: URL, maxBytes: number, signal?: AbortSignal): Promise<FetchedText>;
  getOriginPublic?(
    url: URL,
    ca: string | undefined,
    maxBytes: number,
    signal?: AbortSignal,
    expectedSpkiSha256?: string,
  ): Promise<FetchedText>;
  sleep?(ms: number, signal?: AbortSignal): Promise<void>;
}

/**
 * SHA-256 over the DER SubjectPublicKeyInfo of the certificate a TLS peer presented.
 *
 * Not `PeerCertificate.pubkey`: that member is the SPKI DER for an RSA key, but the raw 65-byte EC
 * point for P-256 and absent for Ed25519, so hashing it silently records a value no keyset can
 * contain for EC certificates. `X509Certificate(raw).publicKey.export({type: "spki"})` is the same
 * value `@gray/attest`'s keyset publishes (`tls_public_keys[].spki_sha256`), for every key type Node
 * terminates TLS with.
 */
export function spkiOf(certificate: PeerCertificate): string {
  if (certificate.raw === undefined) throw new Error("the peer certificate has no DER bytes");
  const spki = new X509Certificate(certificate.raw).publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(spki).digest("hex");
}

function abortError(): Error {
  const err = new Error("the verification request was aborted");
  err.name = "AbortError";
  return err;
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

const SPKI_HEX_FORM = /^[0-9a-f]{64}$/i;

/** Thrown when a TLS peer presents a leaf certificate whose DER SPKI SHA-256 does not match the attested pin. */
export class TlsSpkiMismatchError extends Error {
  readonly code = "TLS_SPKI_MISMATCH";
  readonly expectedSpkiSha256: string;
  readonly actualSpkiSha256: string;

  constructor(hostname: string, expectedSpkiSha256: string, actualSpkiSha256: string) {
    super(`TLS peer SPKI mismatch for ${hostname}: expected ${expectedSpkiSha256}, got ${actualSpkiSha256}`);
    this.name = "TlsSpkiMismatchError";
    this.expectedSpkiSha256 = expectedSpkiSha256;
    this.actualSpkiSha256 = actualSpkiSha256;
  }
}

export function isTlsSpkiMismatchError(error: unknown): error is TlsSpkiMismatchError {
  return error instanceof TlsSpkiMismatchError || (error instanceof Error && error.name === "TlsSpkiMismatchError");
}

function pinnedCheckServerIdentity(expectedSpkiSha256: string): (hostname: string, cert: PeerCertificate) => Error | undefined {
  const expected = expectedSpkiSha256.toLowerCase();
  return (hostname: string, cert: PeerCertificate): Error | undefined => {
    const identityError = defaultCheckServerIdentity(hostname, cert);
    if (identityError !== undefined) return identityError;
    let actual: string;
    try {
      actual = spkiOf(cert);
    } catch (error) {
      return new Error(`cannot read the server's TLS SPKI: ${messageOf(error)}`);
    }
    if (actual !== expected) {
      return new TlsSpkiMismatchError(hostname, expected, actual);
    }
    return undefined;
  };
}

/** One GET for `/v1/aci/attestation` over TLS, recording the leaf certificate's DER SPKI SHA-256. */
export function httpsAttestation(
  url: URL,
  ca: string | undefined,
  signal?: AbortSignal,
  timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
): Promise<FetchedReport> {
  if (url.protocol !== "https:") return Promise.reject(new Error(`refusing non-https URL: ${url.origin}`));
  return new Promise((resolvePromise, rejectPromise) => {
    if (signal?.aborted) {
      rejectPromise(abortError());
      return;
    }
    let settled = false;
    let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
    const settle = (fn: () => void): void => {
      if (settled) return;
      settled = true;
      if (deadlineTimer !== undefined) clearTimeout(deadlineTimer);
      signal?.removeEventListener("abort", onAbort);
      fn();
    };
    const request = httpsRequest(
      url.toString(),
      {
        method: "GET",
        rejectUnauthorized: true,
        ...(ca === undefined ? {} : { ca }),
        headers: { accept: "application/json", "user-agent": `gray-lane-verify/${VERSION}` },
        timeout: timeoutMs,
      },
      (response) => {
        const socket = response.socket as TLSSocket;
        const certificate = socket.getPeerCertificate(false);
        if (certificate === null || certificate === undefined || certificate.raw === undefined) {
          response.resume();
          settle(() => rejectPromise(new Error("the server presented no TLS certificate")));
          return;
        }
        let spkiSha256: string;
        try {
          spkiSha256 = spkiOf(certificate);
        } catch (error) {
          response.resume();
          settle(() => rejectPromise(new Error(`cannot read the server's TLS SPKI: ${messageOf(error)}`)));
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_REPORT_BYTES) {
            response.destroy(new Error(`the attestation report is larger than ${MAX_REPORT_BYTES} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        response.on("error", (error) => settle(() => rejectPromise(error)));
        response.on("end", () => {
          if (response.statusCode !== 200) {
            settle(() => rejectPromise(new Error(`${url.origin} answered ${String(response.statusCode)}`)));
            return;
          }
          const named = response.headers[LANE_ORIGIN_HEADER];
          const laneOrigin = typeof named === "string" ? named : undefined;
          settle(() => resolvePromise({ text: Buffer.concat(chunks, size).toString("utf8"), spkiSha256, ...(laneOrigin === undefined ? {} : { laneOrigin }) }));
        });
      },
    );
    const onAbort = (): void => {
      request.destroy(abortError());
    };
    deadlineTimer = setTimeout(() => {
      request.destroy(new Error("the attestation request timed out"));
    }, timeoutMs);
    deadlineTimer.unref?.();
    signal?.addEventListener("abort", onAbort, { once: true });
    request.on("timeout", () => request.destroy(new Error("the attestation request timed out")));
    request.on("error", (error) => settle(() => rejectPromise(error)));
    request.end();
  });
}

/**
 * One GET over TLS, with the customer's key as a bearer credential when given; status, headers and
 * body up to `maxBytes`. Never follows HTTP 3xx redirects. When `expectedSpkiSha256` is supplied,
 * disables connection pooling (`agent: false`) and pins the peer leaf certificate's DER SPKI SHA-256
 * inside `checkServerIdentity` BEFORE any HTTP request headers (including `Authorization`) are written.
 */
export function httpsGet(
  url: URL,
  apiKey: string | undefined,
  ca: string | undefined,
  maxBytes: number,
  signal?: AbortSignal,
  expectedSpkiSha256?: string,
  timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
  beforeAuthorize?: () => Error | undefined,
): Promise<FetchedText> {
  if (url.protocol !== "https:") return Promise.reject(new Error(`refusing non-https URL: ${url.origin}`));
  if (expectedSpkiSha256 !== undefined && !SPKI_HEX_FORM.test(expectedSpkiSha256)) {
    return Promise.reject(new Error("refusing invalid expected TLS SPKI pin"));
  }
  const preAuthError = beforeAuthorize?.();
  if (preAuthError !== undefined) return Promise.reject(preAuthError);
  const pinnedIdentity = expectedSpkiSha256 === undefined ? null : pinnedCheckServerIdentity(expectedSpkiSha256);
  const useCustomIdentityCheck = pinnedIdentity !== null || beforeAuthorize !== undefined;
  return new Promise((resolvePromise, rejectPromise) => {
    if (signal?.aborted) {
      rejectPromise(abortError());
      return;
    }
    let settled = false;
    let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
    const settle = (fn: () => void): void => {
      if (settled) return;
      settled = true;
      if (deadlineTimer !== undefined) clearTimeout(deadlineTimer);
      signal?.removeEventListener("abort", onAbort);
      fn();
    };
    const request = httpsRequest(
      url.toString(),
      {
        method: "GET",
        rejectUnauthorized: true,
        ...(ca === undefined ? {} : { ca }),
        ...(useCustomIdentityCheck
          ? {
              agent: false,
              checkServerIdentity: (hostname: string, cert: PeerCertificate): Error | undefined => {
                const identityError = pinnedIdentity !== null
                  ? pinnedIdentity(hostname, cert)
                  : defaultCheckServerIdentity(hostname, cert);
                if (identityError !== undefined) return identityError;
                return beforeAuthorize?.();
              },
            }
          : {}),
        headers: {
          accept: "application/json",
          ...(apiKey === undefined ? {} : { authorization: `Bearer ${apiKey}` }),
          "user-agent": `gray-lane-verify/${VERSION}`,
        },
        timeout: timeoutMs,
      },
      (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > maxBytes) {
            response.destroy(new Error(`the answer is larger than ${maxBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        response.on("error", (error) => settle(() => rejectPromise(error)));
        response.on("end", () => {
          const headers: Record<string, string> = {};
          for (const [name, value] of Object.entries(response.headers)) {
            if (typeof value === "string") headers[name.toLowerCase()] = value;
            else if (Array.isArray(value)) headers[name.toLowerCase()] = value.join(", ");
          }
          settle(() => resolvePromise({ status: response.statusCode ?? 0, text: Buffer.concat(chunks, size).toString("utf8"), headers }));
        });
      },
    );
    const onAbort = (): void => {
      request.destroy(abortError());
    };
    deadlineTimer = setTimeout(() => {
      request.destroy(new Error("the request timed out"));
    }, timeoutMs);
    deadlineTimer.unref?.();
    signal?.addEventListener("abort", onAbort, { once: true });
    request.on("timeout", () => request.destroy(new Error("the request timed out")));
    request.on("error", (error) => settle(() => rejectPromise(error)));
    request.end();
  });
}

/** One GET over TLS with the customer's key as a bearer credential (never in the URL), the body read up to `maxBytes`. */
export function httpsWithKey(
  url: URL,
  apiKey: string,
  ca: string | undefined,
  maxBytes: number,
  signal?: AbortSignal,
  expectedSpkiSha256?: string,
  timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
  beforeAuthorize?: () => Error | undefined,
): Promise<FetchedText> {
  return httpsGet(url, apiKey, ca, maxBytes, signal, expectedSpkiSha256, timeoutMs, beforeAuthorize);
}

/** Sleep that resolves after `ms`, or rejects immediately if `signal` aborts. */
export function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return signal?.aborted ? Promise.reject(abortError()) : Promise.resolve();
  return new Promise((resolvePromise, rejectPromise) => {
    if (signal?.aborted) {
      rejectPromise(abortError());
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolvePromise();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      rejectPromise(abortError());
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export const NODE_NET: CliNet = {
  attestation: (url, ca, signal) => httpsAttestation(url, ca, signal),
  getWithKey: (url, apiKey, ca, maxBytes, signal, expectedSpkiSha256, beforeAuthorize) =>
    httpsWithKey(url, apiKey, ca, maxBytes, signal, expectedSpkiSha256, undefined, beforeAuthorize),
  getPublic: (url, maxBytes, signal) => httpsGet(url, undefined, undefined, maxBytes, signal),
  getOriginPublic: (url, ca, maxBytes, signal, expectedSpkiSha256) =>
    httpsGet(url, undefined, ca, maxBytes, signal, expectedSpkiSha256),
  sleep: (ms, signal) => abortableSleep(ms, signal),
};
