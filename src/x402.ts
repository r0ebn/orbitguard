/**
 * Adapter from x402 v2 wire terms to OrbitGuard policy terms.
 *
 * Structural types only: the core stays dependency-free, while examples wire
 * this to @x402/core, @x402/express, @x402/fetch and @x402/stellar. The
 * point of the adapter is ordering: decode the 402 challenge, run the guard,
 * and only sign a payment payload when the guard allows it. An auto-paying
 * fetch wrapper signs first and asks never; OrbitGuard asks first.
 */
import type { PaymentRequest } from "./policy.ts";
import { formatAmount } from "./policy.ts";
import type { PaymentTerms } from "./differential.ts";

/** One entry of `accepts` in an x402 v2 PAYMENT-REQUIRED challenge. */
export interface X402Accept {
  scheme: string;
  network: string; // CAIP-2, e.g. "stellar:testnet"
  amount: string; // base units (7 decimals on Stellar)
  asset: string; // SEP-41 contract address (C...)
  payTo: string; // recipient account (G...)
  maxTimeoutSeconds: number;
  extra?: Record<string, unknown> | null;
}

/** Known Stellar testnet SEP-41 contracts mapped to asset codes. */
export const KNOWN_TESTNET_ASSETS: Record<string, string> = {
  // Native XLM Stellar Asset Contract on testnet.
  CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC: "XLM",
  // Circle USDC on testnet (issuer GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5).
  CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA: "USDC",
};

/** Base units (integer string) to a decimal string at 7 decimals. Null if invalid. */
export function baseUnitsToDecimal(baseUnits: string): string | null {
  if (!/^\d+$/.test(baseUnits.trim())) return null;
  return formatAmount(BigInt(baseUnits.trim()));
}

/** CAIP-2 network id to the policy network label, e.g. stellar:testnet -> stellar-testnet. */
export function policyNetwork(caip2: string): string {
  return caip2.replace(":", "-");
}

/**
 * Asset code for a contract address. Unknown contracts keep their full
 * address as the code, so a policy allowlist of codes rejects them by
 * default instead of silently trusting an unrecognised token.
 */
export function assetCodeFor(
  contractAddress: string,
  known: Record<string, string> = KNOWN_TESTNET_ASSETS,
): string {
  return known[contractAddress] ?? contractAddress;
}

export interface GuardedTermsOptions {
  agentId: string;
  resource: string;
  nonce: string;
  quotedAmount?: string;
  quoteExpiresAt?: number;
  nowSeconds?: number;
  knownAssets?: Record<string, string>;
}

/** Convert one x402 `accepts` entry into a guard PaymentRequest. */
export function paymentRequestFromAccept(
  accept: X402Accept,
  opts: GuardedTermsOptions,
): PaymentRequest {
  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  return {
    agentId: opts.agentId,
    recipient: accept.payTo,
    resource: opts.resource,
    // Invalid base units become an unparsable amount, which the policy
    // engine blocks as AMOUNT_INVALID rather than throwing here.
    amount: baseUnitsToDecimal(accept.amount) ?? `invalid:${accept.amount}`,
    asset: assetCodeFor(accept.asset, opts.knownAssets),
    network: policyNetwork(accept.network),
    nonce: opts.nonce,
    expiresAt: now + accept.maxTimeoutSeconds,
    quotedAmount: opts.quotedAmount,
    quoteExpiresAt: opts.quoteExpiresAt,
  };
}

/** Preview terms for the differential guard, from the same accept entry. */
export function previewTermsFromAccept(
  accept: X402Accept,
  resource: string,
  knownAssets?: Record<string, string>,
): PaymentTerms {
  return {
    recipient: accept.payTo,
    amount: baseUnitsToDecimal(accept.amount) ?? `invalid:${accept.amount}`,
    asset: assetCodeFor(accept.asset, knownAssets),
    network: policyNetwork(accept.network),
    resource,
  };
}
