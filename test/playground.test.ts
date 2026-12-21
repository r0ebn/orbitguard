import assert from "node:assert/strict";
import test from "node:test";
import type { AddressInfo } from "node:net";
import {
  createDashboardServer,
  evaluatePlayground,
  playgroundPresets,
  renderDashboardHtml,
  runAttackScenarios,
  type DashboardData,
} from "../src/index.ts";

const NOW = 1_767_225_600;

function sampleData(): DashboardData {
  const suite = runAttackScenarios(NOW);
  return {
    generatedAt: "2026-12-21 09:10:00 UTC",
    policySummary: [{ label: "Per-transaction limit", value: "1.00" }],
    records: suite.results.map((r) => r.record),
  };
}

test("playground evaluate: legitimate ALLOW, attacks BLOCK with reasons", () => {
  const legit = evaluatePlayground({ preset: "legitimate" }, NOW);
  assert.equal(legit.verdict, "ALLOW");
  assert.deepEqual(legit.violations, []);
  assert.equal(legit.audit.valid, true);

  const swap = evaluatePlayground({ preset: "payee-swap" }, NOW);
  assert.equal(swap.verdict, "BLOCK");
  assert.ok(swap.violations.some((v) => v.code === "RECIPIENT_NOT_ALLOWED"));

  const replay = evaluatePlayground({ preset: "replay" }, NOW);
  assert.equal(replay.verdict, "BLOCK");
  assert.ok(replay.violations.some((v) => v.code === "REPLAY_NONCE"));

  const velocity = evaluatePlayground({ preset: "velocity-burst" }, NOW);
  assert.equal(velocity.verdict, "BLOCK");
  assert.ok(velocity.violations.some((v) => v.code === "VELOCITY_LIMIT"));

  const mismatch = evaluatePlayground({ preset: "settlement-mismatch" }, NOW);
  assert.equal(mismatch.differential?.matches, false);
  assert.ok(mismatch.differential?.mismatches.some((m) => m.field === "amount"));
});

test("playground evaluate: judge-pasted JSON is decided by the real guard", () => {
  const preset = playgroundPresets(NOW)[0];
  const edited = {
    request: { ...preset.request, amount: "0.99" }, // quote stays 0.50
  };
  const result = evaluatePlayground(edited, NOW);
  assert.equal(result.verdict, "BLOCK");
  assert.ok(result.violations.some((v) => v.code === "PRICE_ABOVE_QUOTE"));

  assert.throws(() => evaluatePlayground({ request: { amount: "0.50" } }, NOW), /recipient/);
  assert.throws(() => evaluatePlayground({ preset: "nope" }, NOW), /unknown preset/);
  assert.throws(() => evaluatePlayground("junk", NOW), /JSON object/);
});

test("dashboard server: page, presets, evaluate endpoint, error handling", async () => {
  const server = createDashboardServer(sampleData());
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    const page = await fetch(`${base}/`);
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.match(html, /Judge playground/);
    assert.match(html, /id="pg-json"/);
    assert.doesNotMatch(html, /controls below are disabled/);

    const presets = (await (await fetch(`${base}/api/presets`)).json()) as {
      presets: Array<{ id: string }>;
    };
    assert.ok(presets.presets.some((p) => p.id === "payee-swap"));

    const legit = (await (
      await fetch(`${base}/api/evaluate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ preset: "legitimate" }),
      })
    ).json()) as { verdict: string };
    assert.equal(legit.verdict, "ALLOW");

    const attack = (await (
      await fetch(`${base}/api/evaluate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          request: {
            recipient: "GATTACKERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            resource: "https://api.example.com/data/price",
            amount: "0.50",
            asset: "USDC",
            network: "stellar-testnet",
            quotedAmount: "0.50",
          },
        }),
      })
    ).json()) as { verdict: string; violations: Array<{ code: string }> };
    assert.equal(attack.verdict, "BLOCK");
    assert.ok(attack.violations.some((v) => v.code === "RECIPIENT_NOT_ALLOWED"));

    const badJson = await fetch(`${base}/api/evaluate`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{not json",
    });
    assert.equal(badJson.status, 400);

    const badShape = await fetch(`${base}/api/evaluate`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ request: { amount: 5 } }),
    });
    assert.equal(badShape.status, 400);

    assert.equal((await fetch(`${base}/nope`)).status, 404);
  } finally {
    server.close();
  }
});

test("static dashboard keeps playground honest: visible but disabled", () => {
  const html = renderDashboardHtml(sampleData());
  assert.match(html, /Judge playground/);
  assert.match(html, /npm run dashboard/);
  assert.match(html, /disabled/);
  assert.doesNotMatch(html, /fetch\("\/api\/evaluate"/);
});
