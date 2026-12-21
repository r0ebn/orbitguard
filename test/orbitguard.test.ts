import { test } from "node:test";
import assert from "node:assert/strict";
import {
  OrbitGuard,
  parseAmount,
  formatAmount,
  diffSettlement,
  type Policy,
  type PaymentRequest,
} from "../src/index.ts";

const NOW = 1_800_000_000; // fixed clock for deterministic tests
const SELLER = "GSELLERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const ATTACKER = "GATTACKERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

const policy: Policy = {
  allowedRecipients: [SELLER],
  allowedDomains: ["api.example.com"],
  allowedAssets: ["USDC"],
  allowedNetworks: ["stellar-testnet"],
  maxPerTransaction: "1.00",
  maxDailyTotal: "5.00",
  maxDailyPerAgent: "2.00",
  perAgentDailyLimits: { "agent-vip": "4.00" },
  maxQuoteDeviationBps: 100, // +1%
  maxValiditySeconds: 600,
};

let seq = 0;
function req(overrides: Partial<PaymentRequest> = {}): PaymentRequest {
  seq += 1;
  return {
    agentId: "agent-1",
    recipient: SELLER,
    resource: "https://api.example.com/data/price",
    amount: "0.50",
    asset: "USDC",
    network: "stellar-testnet",
    nonce: `nonce-${seq}`,
    expiresAt: NOW + 300,
    quotedAmount: "0.50",
    quoteExpiresAt: NOW + 300,
    ...overrides,
  };
}

function codes(d: { violations: { code: string }[] }): string[] {
  return d.violations.map((v) => v.code);
}

test("legitimate payment is allowed", () => {
  const guard = new OrbitGuard(policy, NOW);
  const d = guard.authorize(req(), NOW);
  assert.equal(d.allowed, true);
  assert.deepEqual(d.violations, []);
});

test("subdomain of an allowlisted domain is allowed", () => {
  const guard = new OrbitGuard(policy, NOW);
  const d = guard.authorize(req({ resource: "https://v2.api.example.com/x" }), NOW);
  assert.equal(d.allowed, true);
});

test("swapped recipient is blocked", () => {
  const guard = new OrbitGuard(policy, NOW);
  const d = guard.authorize(req({ recipient: ATTACKER }), NOW);
  assert.equal(d.allowed, false);
  assert.ok(codes(d).includes("RECIPIENT_NOT_ALLOWED"));
});

test("lookalike domain is blocked", () => {
  const guard = new OrbitGuard(policy, NOW);
  for (const resource of [
    "https://api.example.com.evil.io/x",
    "https://evilapi.example.com.attacker.net/x",
    "https://notexample.com/x",
  ]) {
    const d = guard.authorize(req({ resource }), NOW);
    assert.equal(d.allowed, false, resource);
    assert.ok(codes(d).includes("DOMAIN_NOT_ALLOWED"), resource);
  }
});

test("wrong asset and wrong network are blocked", () => {
  const guard = new OrbitGuard(policy, NOW);
  assert.ok(codes(guard.authorize(req({ asset: "XLM" }), NOW)).includes("ASSET_NOT_ALLOWED"));
  assert.ok(
    codes(guard.authorize(req({ network: "stellar-mainnet" }), NOW)).includes(
      "NETWORK_NOT_ALLOWED",
    ),
  );
});

test("over per-transaction limit is blocked; exactly at limit passes", () => {
  const guard = new OrbitGuard(policy, NOW);
  const over = guard.authorize(req({ amount: "1.0000001", quotedAmount: "1.0000001" }), NOW);
  assert.ok(codes(over).includes("PER_TRANSACTION_LIMIT"));
  const at = guard.authorize(req({ amount: "1.00", quotedAmount: "1.00" }), NOW);
  assert.equal(at.allowed, true);
});

test("price above quote beyond tolerance is blocked; within +1% passes", () => {
  const guard = new OrbitGuard(policy, NOW);
  const inflated = guard.authorize(req({ amount: "0.60", quotedAmount: "0.50" }), NOW);
  assert.ok(codes(inflated).includes("PRICE_ABOVE_QUOTE"));
  const within = guard.authorize(req({ amount: "0.505", quotedAmount: "0.50" }), NOW);
  assert.equal(within.allowed, true);
});

test("expired request, stale quote, and far-future expiry are blocked", () => {
  const guard = new OrbitGuard(policy, NOW);
  assert.ok(codes(guard.authorize(req({ expiresAt: NOW - 1 }), NOW)).includes("EXPIRED"));
  assert.ok(
    codes(guard.authorize(req({ quoteExpiresAt: NOW - 1 }), NOW)).includes("QUOTE_EXPIRED"),
  );
  assert.ok(
    codes(guard.authorize(req({ expiresAt: NOW + 86_400 }), NOW)).includes("EXPIRY_TOO_FAR"),
  );
});

test("replay of an allowed nonce is blocked", () => {
  const guard = new OrbitGuard(policy, NOW);
  const first = req({ nonce: "replay-me" });
  assert.equal(guard.authorize(first, NOW).allowed, true);
  const second = guard.authorize(req({ nonce: "replay-me" }), NOW);
  assert.equal(second.allowed, false);
  assert.ok(codes(second).includes("REPLAY_NONCE"));
});

test("blocked attempt does not burn nonce or budget; corrected retry passes", () => {
  const guard = new OrbitGuard(policy, NOW);
  const bad = guard.authorize(req({ nonce: "retry-me", recipient: ATTACKER }), NOW);
  assert.equal(bad.allowed, false);
  const good = guard.authorize(req({ nonce: "retry-me" }), NOW);
  assert.equal(good.allowed, true);
  assert.equal(guard.snapshot().spentTodayMinor, parseAmount("0.50"));
});

test("per-agent daily limit blocks the agent, not others; override raises it", () => {
  const guard = new OrbitGuard(policy, NOW);
  for (let i = 0; i < 4; i++) {
    assert.equal(guard.authorize(req(), NOW).allowed, true); // 4 x 0.50 = 2.00 cap
  }
  const fifth = guard.authorize(req(), NOW);
  assert.ok(codes(fifth).includes("AGENT_DAILY_LIMIT"));
  // Another agent still has budget (daily total 2.00 of 5.00 used).
  assert.equal(guard.authorize(req({ agentId: "agent-2" }), NOW).allowed, true);
  // VIP override: 4.00 cap, so it can spend past the 2.00 default.
  for (let i = 0; i < 4; i++) {
    assert.equal(guard.authorize(req({ agentId: "agent-vip" }), NOW).allowed, true);
  }
});

test("global daily limit blocks across agents", () => {
  const tight: Policy = { ...policy, maxDailyTotal: "1.00", maxDailyPerAgent: "10.00" };
  const guard = new OrbitGuard(tight, NOW);
  assert.equal(guard.authorize(req({ agentId: "a" }), NOW).allowed, true);
  assert.equal(guard.authorize(req({ agentId: "b" }), NOW).allowed, true);
  const third = guard.authorize(req({ agentId: "c" }), NOW);
  assert.ok(codes(third).includes("DAILY_LIMIT"));
});

test("daily budget resets next UTC day; nonce replay protection does not", () => {
  const guard = new OrbitGuard(policy, NOW);
  assert.equal(guard.authorize(req({ nonce: "day1", amount: "1.00", quotedAmount: "1.00" }), NOW).allowed, true);
  assert.equal(guard.authorize(req({ amount: "1.00", quotedAmount: "1.00" }), NOW).allowed, true);
  assert.ok(codes(guard.authorize(req(), NOW)).includes("AGENT_DAILY_LIMIT"));
  const tomorrow = NOW + 86_400;
  const fresh = guard.authorize(
    req({ expiresAt: tomorrow + 300, quoteExpiresAt: tomorrow + 300 }),
    tomorrow,
  );
  assert.equal(fresh.allowed, true);
  const replay = guard.authorize(
    req({ nonce: "day1", expiresAt: tomorrow + 300, quoteExpiresAt: tomorrow + 300 }),
    tomorrow,
  );
  assert.ok(codes(replay).includes("REPLAY_NONCE"));
});

test("invalid amounts are blocked (zero, negative, exponent, excess precision)", () => {
  const guard = new OrbitGuard(policy, NOW);
  for (const amount of ["0", "-1", "1e3", "0.12345678", "abc", ""]) {
    const d = guard.authorize(req({ amount, quotedAmount: amount }), NOW);
    assert.equal(d.allowed, false, amount);
    assert.ok(codes(d).includes("AMOUNT_INVALID"), amount);
  }
});

test("multiple violations are reported together with reasons", () => {
  const guard = new OrbitGuard(policy, NOW);
  const d = guard.authorize(
    req({ recipient: ATTACKER, asset: "XLM", network: "solana", amount: "9.99", quotedAmount: "0.10" }),
    NOW,
  );
  assert.equal(d.allowed, false);
  for (const code of [
    "RECIPIENT_NOT_ALLOWED",
    "ASSET_NOT_ALLOWED",
    "NETWORK_NOT_ALLOWED",
    "PER_TRANSACTION_LIMIT",
    "PRICE_ABOVE_QUOTE",
  ]) {
    assert.ok(codes(d).includes(code), code);
  }
  assert.ok(d.violations.every((v) => v.message.length > 0));
});

test("amount parsing is exact at Stellar precision", () => {
  assert.equal(parseAmount("1"), 10_000_000n);
  assert.equal(parseAmount("0.0000001"), 1n);
  assert.equal(parseAmount("1.2345678"), 12_345_678n);
  assert.equal(parseAmount("1.23456789"), null);
  assert.equal(formatAmount(12_345_678n), "1.2345678");
  assert.equal(formatAmount(10_000_000n), "1");
});

const preview = {
  recipient: SELLER,
  amount: "0.50",
  asset: "USDC",
  network: "stellar-testnet",
  resource: "https://api.example.com/data/price",
};

test("differential: identical settlement matches", () => {
  const r = diffSettlement(preview, { ...preview });
  assert.equal(r.matches, true);
  assert.deepEqual(r.mismatches, []);
});

test("differential: payee swap at settlement is caught", () => {
  const r = diffSettlement(preview, { ...preview, recipient: ATTACKER });
  assert.equal(r.matches, false);
  assert.equal(r.mismatches[0].field, "recipient");
});

test("differential: inflated settlement amount is caught; lower amount only noted", () => {
  const inflated = diffSettlement(preview, { ...preview, amount: "0.51" });
  assert.equal(inflated.matches, false);
  assert.ok(inflated.mismatches.some((m) => m.field === "amount"));
  const lower = diffSettlement(preview, { ...preview, amount: "0.49" });
  assert.equal(lower.matches, true);
  assert.equal(lower.notes.length, 1);
});

test("differential: asset, network, and domain swaps are caught", () => {
  for (const [field, change] of [
    ["asset", { asset: "XLM" }],
    ["network", { network: "stellar-mainnet" }],
    ["resource", { resource: "https://api.evil.io/data/price" }],
  ] as const) {
    const r = diffSettlement(preview, { ...preview, ...change });
    assert.equal(r.matches, false, field);
    assert.ok(r.mismatches.some((m) => m.field === field), field);
  }
});

test("audit log records allow, block, and settlement outcomes", () => {
  const guard = new OrbitGuard(policy, NOW);
  guard.authorize(req({ nonce: "a1" }), NOW);
  guard.authorize(req({ nonce: "a2", recipient: ATTACKER }), NOW);
  guard.verifySettlement(preview, { ...preview, recipient: ATTACKER }, { agentId: "agent-1", nonce: "a1" }, NOW);
  assert.equal(guard.auditLog.length, 3);
  assert.deepEqual(
    guard.auditLog.map((e) => [e.kind, e.allowed]),
    [
      ["authorize", true],
      ["authorize", false],
      ["settlement", false],
    ],
  );
  assert.ok(guard.auditLog[1].reasons.includes("RECIPIENT_NOT_ALLOWED"));
  assert.ok(guard.auditLog[2].reasons.includes("MISMATCH_RECIPIENT"));
});
