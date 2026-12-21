import assert from "node:assert/strict";
import test from "node:test";
import { OrbitGuard, verifyAuditLog } from "../src/guard.ts";
import { demoPolicy, DEMO_SELLER } from "../src/scenarios.ts";
import type { PaymentRequest } from "../src/policy.ts";

const NOW = 1_767_225_600;

function request(nonce: string, patch: Partial<PaymentRequest> = {}): PaymentRequest {
  return {
    agentId: "research-agent",
    recipient: DEMO_SELLER,
    resource: "https://api.example.com/data/price",
    amount: "0.10",
    asset: "USDC",
    network: "stellar-testnet",
    nonce,
    expiresAt: NOW + 300,
    quotedAmount: "0.10",
    ...patch,
  };
}

test("audit log is hash-chained and verifies end to end", () => {
  const guard = new OrbitGuard(demoPolicy(), NOW);
  guard.authorize(request("a1"), NOW);
  guard.authorize(request("a2", { recipient: "GATTACKER" }), NOW);
  guard.verifySettlement(
    { recipient: DEMO_SELLER, amount: "0.10", asset: "USDC", network: "stellar-testnet", resource: "https://api.example.com/x" },
    { recipient: DEMO_SELLER, amount: "0.20", asset: "USDC", network: "stellar-testnet", resource: "https://api.example.com/x" },
    { agentId: "research-agent", nonce: "a1" },
    NOW,
  );
  assert.equal(guard.auditLog.length, 3);
  assert.equal(guard.auditLog[0].prevHash, "0".repeat(64));
  assert.equal(guard.auditLog[1].prevHash, guard.auditLog[0].hash);
  assert.deepEqual(guard.verifyAuditLog(), { valid: true, checked: 3, firstInvalidSeq: null });
  assert.equal(guard.auditHead(), guard.auditLog[2].hash);
});

test("audit tampering is detected: edit, delete, reorder, truncate-and-extend", () => {
  const guard = new OrbitGuard(demoPolicy(), NOW);
  guard.authorize(request("b1"), NOW);
  guard.authorize(request("b2", { recipient: "GATTACKER" }), NOW);
  guard.authorize(request("b3"), NOW);
  const original = guard.auditLog.map((e) => ({ ...e, reasons: [...e.reasons] }));
  assert.equal(verifyAuditLog(original).valid, true);

  const edited = original.map((e) => ({ ...e, reasons: [...e.reasons] }));
  edited[1].allowed = true; // attacker flips a BLOCK into an ALLOW
  edited[1].reasons = [];
  assert.equal(verifyAuditLog(edited).valid, false);
  assert.equal(verifyAuditLog(edited).firstInvalidSeq, 1);

  const deleted = [original[0], original[2]];
  assert.equal(verifyAuditLog(deleted).valid, false);

  const reordered = [original[1], original[0], original[2]];
  assert.equal(verifyAuditLog(reordered).valid, false);

  // Truncation alone keeps a valid prefix; the anchored head exposes it.
  const truncated = original.slice(0, 2);
  assert.equal(verifyAuditLog(truncated).valid, true);
  assert.notEqual(truncated.at(-1)!.hash, guard.auditHead());
});

test("velocity cap blocks drain-by-many-small-payments, then recovers", () => {
  const policy = { ...demoPolicy(), maxPaymentsPerMinutePerAgent: 3 };
  const guard = new OrbitGuard(policy, NOW);
  for (let i = 0; i < 3; i++) {
    assert.equal(guard.authorize(request(`v${i}`), NOW).allowed, true);
  }
  const burst = guard.authorize(request("v3"), NOW);
  assert.equal(burst.allowed, false);
  assert.ok(burst.violations.some((v) => v.code === "VELOCITY_LIMIT"));
  // A different agent is unaffected; the same agent recovers after 60s.
  assert.equal(guard.authorize(request("v4", { agentId: "other-agent" }), NOW).allowed, true);
  assert.equal(guard.authorize(request("v5"), NOW + 61).allowed, true);
});

test("velocity cap is opt-in: policies without it behave as before", () => {
  const policy = demoPolicy();
  delete policy.maxPaymentsPerMinutePerAgent;
  const guard = new OrbitGuard(policy, NOW);
  for (let i = 0; i < 10; i++) {
    assert.equal(guard.authorize(request(`w${i}`, { amount: "0.01", quotedAmount: "0.01" }), NOW).allowed, true);
  }
});
