import { test } from "node:test";
import assert from "node:assert/strict";
import {
  OrbitGuard,
  baseUnitsToDecimal,
  paymentRequestFromAccept,
  previewTermsFromAccept,
  type Policy,
  type X402Accept,
} from "../src/index.ts";

const SELLER = "GSELLERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const XLM_CONTRACT = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const NOW = 1_800_000_000;

const accept: X402Accept = {
  scheme: "exact",
  network: "stellar:testnet",
  amount: "100000", // 0.01 at 7 decimals
  asset: XLM_CONTRACT,
  payTo: SELLER,
  maxTimeoutSeconds: 60,
};

const policy: Policy = {
  allowedRecipients: [SELLER],
  allowedDomains: ["localhost"],
  allowedAssets: ["XLM"],
  allowedNetworks: ["stellar-testnet"],
  maxPerTransaction: "1.00",
  maxDailyTotal: "5.00",
  maxDailyPerAgent: "2.00",
  maxQuoteDeviationBps: 0,
  maxValiditySeconds: 600,
};

test("base units convert exactly at Stellar precision", () => {
  assert.equal(baseUnitsToDecimal("100000"), "0.01");
  assert.equal(baseUnitsToDecimal("10000000"), "1");
  assert.equal(baseUnitsToDecimal("1"), "0.0000001");
  assert.equal(baseUnitsToDecimal("-5"), null);
  assert.equal(baseUnitsToDecimal("1.5"), null);
});

test("legitimate x402 accept passes the guard", () => {
  const guard = new OrbitGuard(policy, NOW);
  const req = paymentRequestFromAccept(accept, {
    agentId: "agent",
    resource: "http://localhost:4021/data/price",
    nonce: "n1",
    quotedAmount: "0.01",
    nowSeconds: NOW,
  });
  assert.equal(req.amount, "0.01");
  assert.equal(req.asset, "XLM");
  assert.equal(req.network, "stellar-testnet");
  assert.equal(guard.authorize(req, NOW).allowed, true);
});

test("swapped payTo in the 402 challenge is blocked before signing", () => {
  const guard = new OrbitGuard(policy, NOW);
  const req = paymentRequestFromAccept(
    { ...accept, payTo: "GATTACKERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
    { agentId: "agent", resource: "http://localhost/data", nonce: "n2", nowSeconds: NOW },
  );
  const d = guard.authorize(req, NOW);
  assert.equal(d.allowed, false);
  assert.ok(d.violations.some((v) => v.code === "RECIPIENT_NOT_ALLOWED"));
});

test("inflated amount above quote and per-transaction limit is blocked", () => {
  const guard = new OrbitGuard(policy, NOW);
  const req = paymentRequestFromAccept(
    { ...accept, amount: "50000000" }, // 5.00 vs 0.01 quoted
    {
      agentId: "agent",
      resource: "http://localhost/data",
      nonce: "n3",
      quotedAmount: "0.01",
      nowSeconds: NOW,
    },
  );
  const codes = guard.authorize(req, NOW).violations.map((v) => v.code);
  assert.ok(codes.includes("PRICE_ABOVE_QUOTE"));
  assert.ok(codes.includes("PER_TRANSACTION_LIMIT"));
});

test("unknown token contract is blocked by default", () => {
  const guard = new OrbitGuard(policy, NOW);
  const req = paymentRequestFromAccept(
    { ...accept, asset: "CUNKNOWNTOKENCONTRACTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
    { agentId: "agent", resource: "http://localhost/data", nonce: "n4", nowSeconds: NOW },
  );
  const d = guard.authorize(req, NOW);
  assert.equal(d.allowed, false);
  assert.ok(d.violations.some((v) => v.code === "ASSET_NOT_ALLOWED"));
});

test("preview terms match the accept entry for the differential guard", () => {
  const preview = previewTermsFromAccept(accept, "http://localhost/data/price");
  assert.deepEqual(preview, {
    recipient: SELLER,
    amount: "0.01",
    asset: "XLM",
    network: "stellar-testnet",
    resource: "http://localhost/data/price",
  });
});
