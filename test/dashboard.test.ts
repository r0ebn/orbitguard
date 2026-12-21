import assert from "node:assert/strict";
import test from "node:test";
import {
  renderDashboardHtml,
  renderDashboardSvg,
  runAttackScenarios,
  summarize,
  type DashboardData,
} from "../src/index.ts";

const NOW = 1_767_225_600; // fixed clock: deterministic suite

function sampleData(): DashboardData {
  const suite = runAttackScenarios(NOW);
  return {
    generatedAt: "2026-12-21 09:10:00 UTC",
    policySummary: [{ label: "Per-transaction limit", value: "1.00" }],
    records: suite.results.map((r) => r.record),
    receipt: {
      txHash: "5eb71a1a6e45e7fcbb26f147c028f5a373c1bde83f6451e03b750fa9b5e6b26a",
      ledger: 6307032,
      network: "stellar-testnet",
      amount: "0.01",
      asset: "XLM",
      balanceEffect: "seller +0.01 XLM exactly",
      explorerUrl:
        "https://stellar.expert/explorer/testnet/tx/5eb71a1a6e45e7fcbb26f147c028f5a373c1bde83f6451e03b750fa9b5e6b26a",
      horizonUrl:
        "https://horizon-testnet.stellar.org/transactions/5eb71a1a6e45e7fcbb26f147c028f5a373c1bde83f6451e03b750fa9b5e6b26a",
      verification: "Re-verified live against Horizon in this run.",
    },
  };
}

test("attack suite: legitimate payment allowed, every attack blocked", () => {
  const suite = runAttackScenarios(NOW);
  assert.equal(suite.allAsExpected, true);
  assert.equal(suite.results.length, 9);
  const codes = suite.results.flatMap((r) => r.record.reasons.map((x) => x.code));
  for (const code of [
    "RECIPIENT_NOT_ALLOWED",
    "PRICE_ABOVE_QUOTE",
    "PER_TRANSACTION_LIMIT",
    "REPLAY_NONCE",
    "DOMAIN_NOT_ALLOWED",
    "EXPIRED",
    "MISMATCH_AMOUNT",
  ]) {
    assert.ok(codes.includes(code), `expected reason ${code}`);
  }
  assert.deepEqual(summarize(suite.results.map((r) => r.record)), {
    total: 9,
    allowed: 1,
    blocked: 8,
    blockRatePercent: 89,
  });
  // Bazaar listing attack: amount under the per-payment cap, still blocked.
  const bazaar = suite.results.find((r) => r.record.scenario.includes("Bazaar"));
  assert.ok(bazaar);
  assert.equal(bazaar.record.allowed, false);
  assert.equal(bazaar.record.amount, "0.50");
  assert.ok(bazaar.record.reasons.some((x) => x.code === "RECIPIENT_NOT_ALLOWED"));
});

test("dashboard html shows verdicts, reasons, policy, and receipt links", () => {
  const html = renderDashboardHtml(sampleData());
  assert.match(html, />ALLOW</);
  assert.match(html, />BLOCK</);
  assert.match(html, />MISMATCH</);
  assert.match(html, /RECIPIENT_NOT_ALLOWED/);
  assert.match(html, /not on the allowlist/);
  assert.match(html, /Per-transaction limit/);
  assert.match(html, /stellar\.expert\/explorer\/testnet\/tx\/5eb71a1a/);
  assert.match(html, /ledger|Ledger/);
  assert.match(html, /6307032/);
  // Self-contained: no external scripts or stylesheets.
  assert.doesNotMatch(html, /<script src=/);
  assert.doesNotMatch(html, /<link[^>]+stylesheet/);
});

test("dashboard escapes hostile scenario text", () => {
  const data = sampleData();
  data.records[0] = {
    ...data.records[0],
    scenario: '<script>alert("x")</script> & friends',
    reasons: [{ code: "X<Y", message: "a & b < c" }],
  };
  const html = renderDashboardHtml(data);
  assert.doesNotMatch(html, /<script>alert/);
  assert.match(html, /&lt;script&gt;alert/);
  assert.match(html, /a &amp; b &lt; c/);
  const svg = renderDashboardSvg(data);
  assert.doesNotMatch(svg, /<script>alert/);
  assert.match(svg, /&lt;script&gt;/);
});

test("dashboard svg snapshot carries verdicts and receipt", () => {
  const svg = renderDashboardSvg(sampleData());
  assert.match(svg, /^<svg /);
  assert.match(svg, />ALLOW</);
  assert.match(svg, />BLOCK</);
  assert.match(svg, /On-chain receipt/);
  assert.match(svg, /6307032/);
  assert.match(svg, /REPLAY_NONCE/);
});
