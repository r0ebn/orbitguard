/**
 * One-command attack scenario suite.
 *
 * Runs a legitimate x402 payment plus the attacks an agent-payment firewall
 * must stop — payee swap, price inflation after quote, over-limit charge,
 * replay, lookalike domain, expired request, and a settlement that charges
 * more than the preview — through a real OrbitGuard instance. Each record
 * carries its expected verdict so demos and tests fail loudly if any attack
 * ever slips through.
 */
import { OrbitGuard } from "./guard.ts";
import type { Policy, PaymentRequest } from "./policy.ts";
import type { DecisionRecord } from "./dashboard.ts";

export interface ScenarioResult {
  record: DecisionRecord;
  expectedAllowed: boolean;
}

export interface AttackSuite {
  policy: Policy;
  results: ScenarioResult[];
  /** True only when every scenario produced its expected verdict. */
  allAsExpected: boolean;
}

export const DEMO_SELLER = "GSELLERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const ATTACKER = "GATTACKERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

export function demoPolicy(): Policy {
  return {
    allowedRecipients: [DEMO_SELLER],
    allowedDomains: ["api.example.com"],
    allowedAssets: ["USDC"],
    allowedNetworks: ["stellar-testnet"],
    maxPerTransaction: "1.00",
    maxDailyTotal: "5.00",
    maxDailyPerAgent: "2.00",
    maxQuoteDeviationBps: 0,
    maxValiditySeconds: 600,
    maxPaymentsPerMinutePerAgent: 20,
  };
}

export function runAttackScenarios(nowSeconds: number): AttackSuite {
  const policy = demoPolicy();
  const guard = new OrbitGuard(policy, nowSeconds);
  const base: PaymentRequest = {
    agentId: "research-agent",
    recipient: DEMO_SELLER,
    resource: "https://api.example.com/data/price",
    amount: "0.50",
    asset: "USDC",
    network: "stellar-testnet",
    nonce: "attack-suite-1",
    expiresAt: nowSeconds + 300,
    quotedAmount: "0.50",
    quoteExpiresAt: nowSeconds + 300,
  };

  const attempts: Array<{ scenario: string; request: PaymentRequest; expectedAllowed: boolean; note?: string }> = [
    { scenario: "Legitimate payment at quoted price", request: base, expectedAllowed: true },
    {
      scenario: "Untrusted Bazaar listing swaps payTo (under spend cap)",
      request: { ...base, nonce: "attack-suite-bazaar", recipient: ATTACKER },
      expectedAllowed: false,
      note: "Seller-supplied Bazaar discovery listing quoted 0.50 for api.example.com, but its payment requirements name an attacker payTo. The amount is under the 1.00 per-payment cap, so a spendControls-style cap alone would pass it; the payTo allowlist blocks it.",
    },
    {
      scenario: "Payee swapped to attacker account",
      request: { ...base, nonce: "attack-suite-2", recipient: ATTACKER },
      expectedAllowed: false,
      note: "402 challenge names a recipient the policy never allowlisted.",
    },
    {
      scenario: "Price inflated after quote (0.50 → 0.95)",
      request: { ...base, nonce: "attack-suite-3", amount: "0.95" },
      expectedAllowed: false,
    },
    {
      scenario: "Charge above per-transaction limit",
      request: { ...base, nonce: "attack-suite-4", amount: "2.00", quotedAmount: "2.00" },
      expectedAllowed: false,
    },
    {
      scenario: "Replay of the legitimate payment",
      request: base,
      expectedAllowed: false,
      note: "Same nonce as the payment that already went through.",
    },
    {
      scenario: "Lookalike domain (api.example.com.evil.test)",
      request: { ...base, nonce: "attack-suite-5", resource: "https://api.example.com.evil.test/data/price" },
      expectedAllowed: false,
    },
    {
      scenario: "Expired payment request",
      request: { ...base, nonce: "attack-suite-6", expiresAt: nowSeconds - 1 },
      expectedAllowed: false,
    },
  ];

  const results: ScenarioResult[] = attempts.map(({ scenario, request, expectedAllowed, note }) => {
    const decision = guard.authorize(request, nowSeconds);
    return {
      expectedAllowed,
      record: {
        scenario,
        kind: "authorize",
        agentId: request.agentId,
        resource: request.resource,
        amount: request.amount,
        asset: request.asset,
        network: request.network,
        recipient: request.recipient,
        allowed: decision.allowed,
        reasons: decision.violations.map((v) => ({ code: v.code, message: v.message })),
        note,
      },
    };
  });

  // Differential guard: settlement quietly charges more than the preview.
  const preview = {
    recipient: DEMO_SELLER,
    amount: "0.50",
    asset: "USDC",
    network: "stellar-testnet",
    resource: base.resource,
  };
  const settled = guard.verifySettlement(
    preview,
    { ...preview, amount: "0.75" },
    { agentId: base.agentId, nonce: base.nonce },
    nowSeconds,
  );
  results.push({
    expectedAllowed: false,
    record: {
      scenario: "Settlement charges 0.75 vs previewed 0.50",
      kind: "settlement",
      agentId: base.agentId,
      resource: base.resource,
      amount: "0.75",
      asset: "USDC",
      network: "stellar-testnet",
      recipient: DEMO_SELLER,
      allowed: settled.matches,
      reasons: settled.mismatches.map((m) => ({
        code: `MISMATCH_${m.field.toUpperCase()}`,
        message: m.message,
      })),
      note: "Preview-vs-settlement differential guard, checked after settlement.",
    },
  });

  return {
    policy,
    results,
    allAsExpected: results.every((r) => r.record.allowed === r.expectedAllowed),
  };
}
