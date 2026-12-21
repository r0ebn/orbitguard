/**
 * OrbitGuard demo: one legitimate x402 payment and four attacks.
 * Run: npm run demo
 */
import { OrbitGuard, type Policy, type PaymentRequest } from "../src/index.ts";

const NOW = Math.floor(Date.now() / 1000);
const SELLER = "GSELLERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

const policy: Policy = {
  allowedRecipients: [SELLER],
  allowedDomains: ["api.example.com"],
  allowedAssets: ["USDC"],
  allowedNetworks: ["stellar-testnet"],
  maxPerTransaction: "1.00",
  maxDailyTotal: "5.00",
  maxDailyPerAgent: "2.00",
  maxQuoteDeviationBps: 0,
  maxValiditySeconds: 600,
};

const guard = new OrbitGuard(policy, NOW);
const base: PaymentRequest = {
  agentId: "research-agent",
  recipient: SELLER,
  resource: "https://api.example.com/data/price",
  amount: "0.50",
  asset: "USDC",
  network: "stellar-testnet",
  nonce: "demo-1",
  expiresAt: NOW + 300,
  quotedAmount: "0.50",
  quoteExpiresAt: NOW + 300,
};

const scenarios: Array<[string, PaymentRequest]> = [
  ["legitimate payment", base],
  ["payee swapped", { ...base, nonce: "demo-2", recipient: "GATTACKERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }],
  ["price inflated after quote", { ...base, nonce: "demo-3", amount: "0.95" }],
  ["over per-transaction limit", { ...base, nonce: "demo-4", amount: "2.00", quotedAmount: "2.00" }],
  ["replay of the legitimate payment", base],
];

for (const [name, request] of scenarios) {
  const d = guard.authorize(request, NOW);
  const verdict = d.allowed ? "ALLOW" : "BLOCK";
  const reasons = d.violations.map((v) => v.code).join(", ") || "-";
  console.log(`${verdict}  ${name}  [${reasons}]`);
}

const preview = {
  recipient: SELLER,
  amount: "0.50",
  asset: "USDC",
  network: "stellar-testnet",
  resource: base.resource,
};
const settled = guard.verifySettlement(
  preview,
  { ...preview, amount: "0.75" },
  { agentId: base.agentId, nonce: "demo-1" },
  NOW,
);
console.log(
  `${settled.matches ? "MATCH" : "MISMATCH"}  settlement charged 0.75 vs previewed 0.50  [${settled.mismatches.map((m) => m.field).join(", ")}]`,
);
