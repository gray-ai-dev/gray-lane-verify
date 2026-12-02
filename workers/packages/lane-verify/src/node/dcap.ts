/**
 * The Node-side Intel DCAP adapter for `verifyAttestation`'s `quoteVerifier` seam: `../dcap.ts`'s
 * `collateralQuoteVerifier` (dcap-qvl with the collateral supplied) backed by our owned `node:https`
 * collateral fetcher (`./collateral.ts`) and optional disk cache (`--collateral-cache` /
 * `GRAY_COLLATERAL_CACHE`).
 *
 * Defaults to `GRAY_PCCS_URL` when set, else Intel PCS (`https://api.trustedservices.intel.com`).
 * The fetch is a network operation, which is why this is a Node-only subpath rather than part of the
 * workerd-safe entry points; a lane passes the collateral the bridge delivered to
 * `collateralQuoteVerifier` itself.
 *
 * Disk cache writes happen strictly AFTER `verifyQuote` succeeds so unverified or tampered PCCS
 * answers can never poison the cache. Cache reads honor
 * `min(tcbInfo.nextUpdate, qeIdentity.nextUpdate, pckCrl.nextUpdate, rootCaCrl.nextUpdate)` and
 * verify collateral authenticity against Intel's pinned root CA before trusting a warm cache hit;
 * once a cache hit is authentic, quote verification failures (forged/revoked PCK cert, revoked TCB,
 * bad signature) fail immediately with `FAIL` and never downgrade to `UNVERIFIED`.
 */
import { type Collateral, type VerifiedReport } from "@phala/dcap-qvl";
import type { QuoteAppraisal, QuoteVerifier } from "../attestation.ts";
import { collateralQuoteVerifier, collateralWithChain } from "../dcap.ts";
import {
  CollateralUnreachableError,
  extractEmbeddedQuoteTarget,
  fetchCollateralOwned,
  isCollateralUnreachableError,
  isCollateralValidAt,
  normalizePccsBaseUrl,
  precheckTdxQuotePlaintext,
  readCachedCollateral,
  resolveCollateralCacheDir,
  resolvePccsUrl,
  writeCachedCollateral,
  type CollateralCacheKey,
  type FetchCollateralOptions,
} from "./collateral.ts";

export { appraise } from "../dcap.ts";
export {
  COLLATERAL_MAX_BYTES,
  COLLATERAL_REQUEST_TIMEOUT_MS,
  COLLATERAL_RETRY_WAITS_MS,
  CollateralUnreachableError,
  GRAY_COLLATERAL_CACHE_ENV,
  GRAY_PCCS_URL_ENV,
  INTEL_CERTIFICATES_ORIGIN,
  collateralNextUpdateSecs,
  extractTrustedRootCrlUrl,
  fetchCollateralForFmspcOwned,
  fetchCollateralOwned,
  isCollateralUnreachableError,
  isCollateralValidAt,
  normalizePccsBaseUrl,
  precheckTdxQuotePlaintext,
  readCachedCollateral,
  resolveCollateralCacheDir,
  resolvePccsUrl,
  writeCachedCollateral,
  type CollateralCacheKey,
  type CollateralHttpAnswer,
  type CollateralHttpGet,
  type FetchCollateralOptions,
} from "./collateral.ts";

export interface DcapQuoteVerifierOptions {
  /** PCCS base URL; defaults to `GRAY_PCCS_URL` env var or Intel PCS (`https://api.trustedservices.intel.com`). */
  readonly pccsUrl?: string;
  /** Optional directory for on-disk collateral caching (honors signed TCB/QE/CRL `nextUpdate`). */
  readonly cacheDir?: string;
  /** Custom CA PEM for TLS to a private PCCS or test server. */
  readonly ca?: string;
  /** Optional environment map for `GRAY_PCCS_URL` / `GRAY_COLLATERAL_CACHE` lookup. */
  readonly env?: Readonly<Record<string, string | undefined>>;
  /** The verifier's clock in Unix seconds; defaults to `Date.now()`. */
  readonly nowSecs?: () => number;
  /** Options forwarded to `fetchCollateralOwned` (timeouts, size caps, retries, custom transport). */
  readonly fetchOptions?: FetchCollateralOptions;
  /** Collateral fetch injection (tests never reach the network). */
  readonly fetchCollateral?: (pccsUrl: string, quote: Uint8Array) => Promise<Collateral>;
  /** Quote verification injection (tests that exercise the mapping without real collateral). */
  readonly verifyQuote?: (quote: Uint8Array, collateral: Collateral, nowSecs: number) => VerifiedReport;
}

/** Build the injected `QuoteVerifier` that uses `@phala/dcap-qvl` and owned Intel PCS/PCCS collateral fetch. */
export function dcapQuoteVerifier(options: DcapQuoteVerifierOptions = {}): QuoteVerifier {
  const pccsUrl = resolvePccsUrl(options.pccsUrl, options.env);
  const customFetch = options.fetchCollateral;
  // When a caller injects its own `fetchCollateral` (such as relay-kit's in-memory cache or tests)
  // and omits `cacheDir`, do not implicitly read `GRAY_COLLATERAL_CACHE` from the environment.
  const cacheDir = customFetch !== undefined && options.cacheDir === undefined
    ? undefined
    : resolveCollateralCacheDir(options.cacheDir, options.env);
  const nowSecs = options.nowSecs ?? (() => Math.floor(Date.now() / 1000));
  const fetchOptions: FetchCollateralOptions = {
    ...(options.ca === undefined ? {} : { ca: options.ca }),
    ...(options.fetchOptions ?? {}),
  };

  const fetchFresh = async (quote: Uint8Array): Promise<Collateral> => {
    try {
      return customFetch !== undefined
        ? await customFetch(pccsUrl, quote)
        : await fetchCollateralOwned(pccsUrl, quote, fetchOptions);
    } catch (error) {
      if (isCollateralUnreachableError(error)) {
        throw new CollateralUnreachableError(`collateral fetch from ${pccsUrl} failed: ${messageOf(error)}`, { retryable: error.retryable });
      }
      throw new Error(`collateral fetch from ${pccsUrl} failed: ${messageOf(error)}`);
    }
  };

  const runOnce = (collateral: (quote: Uint8Array) => Promise<Collateral> | Collateral, fixedNow: number): QuoteVerifier =>
    collateralQuoteVerifier({
      collateral,
      nowSecs: () => fixedNow,
      ...(options.verifyQuote === undefined ? {} : { verifyQuote: options.verifyQuote }),
    });

  return async (input): Promise<QuoteAppraisal> => {
    const now = nowSecs();
    // On the real owned-fetcher DCAP path, reject invalid plaintext quote fields (SGX, debug TD,
    // unsupported version/key type, mismatched report_data) locally BEFORE touching the cache or
    // network so they always fail closed (`FAIL`, exit 1) even on cold cache when PCS is offline.
    if (customFetch === undefined && options.verifyQuote === undefined) {
      const precheck = precheckTdxQuotePlaintext(input.quote, input.reportData);
      if (!precheck.ok) {
        return { ok: false, problems: [precheck.problem] };
      }
    }

    let cacheKey: CollateralCacheKey | null = null;
    if (cacheDir !== undefined) {
      let target: ReturnType<typeof extractEmbeddedQuoteTarget>;
      try {
        // Parse quote target before network/cache lookup; corrupt quotes fail locally, never UNVERIFIED.
        target = extractEmbeddedQuoteTarget(input.quote);
      } catch (error) {
        return { ok: false, problems: [`DCAP quote verification failed: ${messageOf(error)}`] };
      }
      if (target !== null) {
        try {
          cacheKey = {
            baseUrl: normalizePccsBaseUrl(pccsUrl),
            tee: target.forSgx ? "sgx" : "tdx",
            fmspc: target.fmspc,
            ca: target.ca,
          };
        } catch (error) {
          return { ok: false, problems: [messageOf(error)] };
        }
        const hit = readCachedCollateral(cacheDir, cacheKey, now);
        // Validate cached collateral independently against Intel's pinned root CA before using it.
        // An expired/corrupted/tampered disk cache file is ignored as a cache miss (refetched below),
        // whereas an authentic, current cache hit is trusted: any failure in `verifyQuote` is then
        // strictly a quote failure (forged/revoked PCK cert, revoked TCB, invalid signature) and
        // MUST return FAIL without retrying or downgrading to UNVERIFIED.
        const hitAuthentic = hit !== null && (options.verifyQuote !== undefined || isCollateralValidAt(hit, now, cacheKey));
        if (hitAuthentic) {
          return runOnce(() => collateralWithChain(hit, target.pckChain), now)(input);
        }
      }
    }

    let fetched: Collateral | null = null;
    const appraisal = await runOnce(async (quote) => {
      fetched = await fetchFresh(quote);
      return fetched;
    }, now)(input);
    // Persist collateral to disk cache strictly AFTER DCAP quote verification succeeds.
    if (appraisal.ok && cacheDir !== undefined && cacheKey !== null && fetched !== null) {
      writeCachedCollateral(cacheDir, cacheKey, fetched, now);
    }
    return appraisal;
  };
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
