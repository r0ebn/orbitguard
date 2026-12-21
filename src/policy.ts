/**
 * OrbitGuard policy engine.
 *
 * Pure, dependency-free evaluation of an x402 payment request against a
 * declarative policy. Amounts are decimal strings (e.g. "1.25") parsed to
 * BigInt minor units at 7 decimal places (Stellar's precision), so no
 * floating-point rounding can smuggle an over-limit payment through.
 */

export interface Policy {
  /** Stellar account addresses (G...) the agent may pay. Empty = deny all. */
  allowedRecipients: string[];
  /** Hostnames the agent may pay (exact or subdomain match). Empty = deny all. */
  allowedDomains: string[];
  /** Asset codes allowed, e.g. ["USDC"]. Case-insensitive. */
  allowedAssets: string[];
  /** Networks allowed, e.g. ["stellar-testnet"]. */
  allowedNetworks: string[];
  /** Max amount for a single payment, decimal string. */
  maxPerTransaction: string;
  /** Max total amount per UTC day across all agents, decimal string. */
  maxDailyTotal: string;
  /** Default max per agent per UTC day, decimal string. */
  maxDailyPerAgent: string;
  /** Optional per-agent overrides of maxDailyPerAgent. */
  perAgentDailyLimits?: Record<string, string>;
  /**
   * How far the charged price may exceed the quoted price, in basis points.
   * 0 = charged price must not exceed the quote at all.
   */
  maxQuoteDeviationBps: number;
  /** Reject requests whose expiry is further than this many seconds ahead. */
  maxValiditySeconds: number;
  /**
   * Optional velocity cap: max allowed payments per agent in any rolling
   * 60-second window. Stops drain-by-many-small-payments even when every
   * single payment is inside the amount limits. Omit = no velocity cap
   * (backward compatible).
   */
  maxPaymentsPerMinutePerAgent?: number;
}

export interface PaymentRequest {
  agentId: string;
  recipient: string;
  /** URL or bare hostname of the paid resource. */
  resource: string;
  /** Decimal string amount the server demands. */
  amount: string;
  asset: string;
  network: string;
  /** Unique nonce / payment identifier; reuse after a success is replay. */
  nonce: string;
  /** Unix seconds after which this request must not be paid. */
  expiresAt: number;
  /** Price the agent was quoted before the 402 challenge, if any. */
  quotedAmount?: string;
  /** Unix seconds after which the quote is stale, if any. */
  quoteExpiresAt?: number;
}

export interface GuardState {
  /** Total allowed spend today (minor units). */
  spentTodayMinor: bigint;
  /** Allowed spend today per agent (minor units). */
  spentByAgentMinor: Map<string, bigint>;
  /** Nonces of payments already allowed (replay protection). */
  seenNonces: Set<string>;
  /** Unix-second timestamps of allowed payments per agent (velocity cap). */
  allowedAtByAgent?: Map<string, number[]>;
}

export type ReasonCode =
  | "AMOUNT_INVALID"
  | "RECIPIENT_NOT_ALLOWED"
  | "DOMAIN_NOT_ALLOWED"
  | "ASSET_NOT_ALLOWED"
  | "NETWORK_NOT_ALLOWED"
  | "PER_TRANSACTION_LIMIT"
  | "DAILY_LIMIT"
  | "AGENT_DAILY_LIMIT"
  | "PRICE_ABOVE_QUOTE"
  | "QUOTE_EXPIRED"
  | "REPLAY_NONCE"
  | "EXPIRED"
  | "EXPIRY_TOO_FAR"
  | "VELOCITY_LIMIT";

export interface Violation {
  code: ReasonCode;
  message: string;
}

export interface Decision {
  allowed: boolean;
  violations: Violation[];
  /** Parsed amount in minor units, or null when unparsable. */
  amountMinor: bigint | null;
  checkedAt: number;
}

const SCALE = 7; // Stellar amounts carry 7 decimal places.

/** Parse a non-negative decimal string to minor units. Null when invalid. */
export function parseAmount(value: string): bigint | null {
  if (typeof value !== "string") return null;
  const m = /^(\d+)(?:\.(\d{1,7}))?$/.exec(value.trim());
  if (!m) return null;
  const whole = BigInt(m[1]) * 10n ** BigInt(SCALE);
  const frac = BigInt((m[2] ?? "").padEnd(SCALE, "0") || "0");
  return whole + frac;
}

/** Format minor units back to a trimmed decimal string. */
export function formatAmount(minor: bigint): string {
  const base = 10n ** BigInt(SCALE);
  const whole = minor / base;
  const frac = (minor % base).toString().padStart(SCALE, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}`;
}

function hostnameOf(resource: string): string | null {
  try {
    return new URL(resource).hostname.toLowerCase();
  } catch {
    const bare = resource.trim().toLowerCase().replace(/\/.*$/, "");
    return /^[a-z0-9.-]+$/.test(bare) ? bare : null;
  }
}

function domainAllowed(host: string, allowed: string[]): boolean {
  return allowed.some((d) => {
    const domain = d.trim().toLowerCase();
    return host === domain || host.endsWith(`.${domain}`);
  });
}

/**
 * Evaluate one payment request. Collects every violation (not just the
 * first) so the audit log explains the full picture in one decision.
 * Pure: does not mutate state; OrbitGuard records allowed payments.
 */
export function evaluatePayment(
  policy: Policy,
  request: PaymentRequest,
  state: GuardState,
  nowSeconds: number,
): Decision {
  const violations: Violation[] = [];
  const add = (code: ReasonCode, message: string) => violations.push({ code, message });

  const amountMinor = parseAmount(request.amount);
  if (amountMinor === null || amountMinor <= 0n) {
    add("AMOUNT_INVALID", `amount "${request.amount}" is not a positive decimal`);
  }

  if (!policy.allowedRecipients.includes(request.recipient)) {
    add("RECIPIENT_NOT_ALLOWED", `recipient ${request.recipient} is not on the allowlist`);
  }

  const host = hostnameOf(request.resource);
  if (!host || !domainAllowed(host, policy.allowedDomains)) {
    add("DOMAIN_NOT_ALLOWED", `resource ${request.resource} is not on the domain allowlist`);
  }

  if (!policy.allowedAssets.some((a) => a.toUpperCase() === request.asset.toUpperCase())) {
    add("ASSET_NOT_ALLOWED", `asset ${request.asset} is not allowed`);
  }

  if (!policy.allowedNetworks.includes(request.network)) {
    add("NETWORK_NOT_ALLOWED", `network ${request.network} is not allowed`);
  }

  if (request.expiresAt <= nowSeconds) {
    add("EXPIRED", `request expired at ${request.expiresAt} (now ${nowSeconds})`);
  } else if (request.expiresAt - nowSeconds > policy.maxValiditySeconds) {
    add(
      "EXPIRY_TOO_FAR",
      `expiry is ${request.expiresAt - nowSeconds}s ahead, max ${policy.maxValiditySeconds}s`,
    );
  }

  if (state.seenNonces.has(request.nonce)) {
    add("REPLAY_NONCE", `nonce ${request.nonce} was already used for an allowed payment`);
  }

  if (policy.maxPaymentsPerMinutePerAgent !== undefined) {
    const cap = policy.maxPaymentsPerMinutePerAgent;
    if (!Number.isInteger(cap) || cap <= 0) {
      add("VELOCITY_LIMIT", `velocity cap ${cap} is not a positive integer; failing closed`);
    } else {
      const recent = (state.allowedAtByAgent?.get(request.agentId) ?? []).filter(
        (t) => t > nowSeconds - 60 && t <= nowSeconds,
      ).length;
      if (recent >= cap) {
        add(
          "VELOCITY_LIMIT",
          `agent ${request.agentId} already had ${recent} allowed payments in the last 60s, cap ${cap}/min`,
        );
      }
    }
  }

  if (request.quoteExpiresAt !== undefined && request.quoteExpiresAt <= nowSeconds) {
    add("QUOTE_EXPIRED", `quote expired at ${request.quoteExpiresAt} (now ${nowSeconds})`);
  }

  if (amountMinor !== null && amountMinor > 0n) {
    const perTx = parseAmount(policy.maxPerTransaction);
    if (perTx !== null && amountMinor > perTx) {
      add(
        "PER_TRANSACTION_LIMIT",
        `amount ${formatAmount(amountMinor)} exceeds per-transaction limit ${policy.maxPerTransaction}`,
      );
    }

    const daily = parseAmount(policy.maxDailyTotal);
    if (daily !== null && state.spentTodayMinor + amountMinor > daily) {
      add(
        "DAILY_LIMIT",
        `daily total would reach ${formatAmount(state.spentTodayMinor + amountMinor)}, limit ${policy.maxDailyTotal}`,
      );
    }

    const agentLimitRaw =
      policy.perAgentDailyLimits?.[request.agentId] ?? policy.maxDailyPerAgent;
    const agentLimit = parseAmount(agentLimitRaw);
    const agentSpent = state.spentByAgentMinor.get(request.agentId) ?? 0n;
    if (agentLimit !== null && agentSpent + amountMinor > agentLimit) {
      add(
        "AGENT_DAILY_LIMIT",
        `agent ${request.agentId} daily total would reach ${formatAmount(agentSpent + amountMinor)}, limit ${agentLimitRaw}`,
      );
    }

    if (request.quotedAmount !== undefined) {
      const quoted = parseAmount(request.quotedAmount);
      if (quoted === null) {
        add("PRICE_ABOVE_QUOTE", `quoted amount "${request.quotedAmount}" is unparsable`);
      } else {
        // amount <= quote * (1 + bps/10000), in integer arithmetic.
        const ceiling = (quoted * BigInt(10_000 + policy.maxQuoteDeviationBps)) / 10_000n;
        if (amountMinor > ceiling) {
          add(
            "PRICE_ABOVE_QUOTE",
            `charged ${formatAmount(amountMinor)} exceeds quote ${request.quotedAmount} (+${policy.maxQuoteDeviationBps}bps max)`,
          );
        }
      }
    }
  }

  return { allowed: violations.length === 0, violations, amountMinor, checkedAt: nowSeconds };
}
