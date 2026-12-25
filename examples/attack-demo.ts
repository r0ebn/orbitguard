/**
 * OrbitGuard one-command attack demo + decision dashboard.
 *
 *   npm run demo:attack   # run scenarios, write dashboard.html/.svg, print verdicts
 *   npm run dashboard     # same, then serve the dashboard on http://127.0.0.1:4173
 *
 * Offline-safe: scenarios run against the local policy engine. The on-chain
 * receipt is the verified live testnet settlement from 24 Dec 2026 (after
 * the signed auth-entry gate was added); when
 * Horizon is reachable the script re-verifies it live and says so, otherwise
 * it labels the receipt as recorded. Exits non-zero if any attack is allowed.
 */
import { spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import {
  createDashboardServer,
  renderDashboardHtml,
  renderDashboardSvg,
  runAttackScenarios,
  summarize,
  type DashboardData,
  type OnChainReceipt,
} from "../src/index.ts";

const RECEIPT_TX = "88392a4214684d1b345bae5f53af751023f4ccf94563c717c38039fcc2cc92c8";
const RECEIPT_LEDGER = 6410388;

async function buildReceipt(): Promise<OnChainReceipt> {
  const horizonUrl = `https://horizon-testnet.stellar.org/transactions/${RECEIPT_TX}`;
  let verification =
    "Recorded from the verified live testnet run on 24 Dec 2026 (signed auth entry MATCH, seller +0.0100000 XLM exactly). Horizon was not reachable in this run, so it was not re-verified just now.";
  try {
    const res = await fetch(horizonUrl, { signal: AbortSignal.timeout(6000) });
    if (res.ok) {
      const tx = (await res.json()) as { successful?: boolean; ledger?: number };
      if (tx.successful && tx.ledger === RECEIPT_LEDGER) {
        verification = `Re-verified live against Horizon in this run: transaction successful in ledger ${tx.ledger}. Originally settled 24 Dec 2026 via the OpenZeppelin testnet facilitator, after the signed auth-entry gate check matched.`;
      }
    }
  } catch {
    // Offline run: keep the recorded-verification label above.
  }
  return {
    txHash: RECEIPT_TX,
    ledger: RECEIPT_LEDGER,
    network: "stellar-testnet",
    amount: "0.01",
    asset: "XLM",
    balanceEffect: "seller +0.0100000 XLM exactly",
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${RECEIPT_TX}`,
    horizonUrl,
    verification,
  };
}

const now = Math.floor(Date.now() / 1000);
const suite = runAttackScenarios(now);
const records = suite.results.map((r) => r.record);
const summary = summarize(records);

for (const { record, expectedAllowed } of suite.results) {
  const verdict = record.kind === "settlement" ? (record.allowed ? "MATCH   " : "MISMATCH") : record.allowed ? "ALLOW   " : "BLOCK   ";
  const codes = record.reasons.map((r) => r.code).join(", ") || "-";
  const flag = record.allowed === expectedAllowed ? "" : "  <-- UNEXPECTED VERDICT";
  console.log(`${verdict}  ${record.scenario}  [${codes}]${flag}`);
}
console.log(
  `\n${summary.total} decisions: ${summary.allowed} allowed, ${summary.blocked} blocked before signing.`,
);

const data: DashboardData = {
  generatedAt: new Date(now * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC",
  policySummary: [
    { label: "Allowed recipients", value: `${suite.policy.allowedRecipients.length} account (seller)` },
    { label: "Allowed domains", value: suite.policy.allowedDomains.join(", ") },
    { label: "Allowed assets", value: suite.policy.allowedAssets.join(", ") },
    { label: "Allowed networks", value: suite.policy.allowedNetworks.join(", ") },
    { label: "Per-transaction limit", value: suite.policy.maxPerTransaction },
    { label: "Daily limit (all agents)", value: suite.policy.maxDailyTotal },
    { label: "Daily limit (per agent)", value: suite.policy.maxDailyPerAgent },
    { label: "Quote deviation allowed", value: `${suite.policy.maxQuoteDeviationBps} bps` },
    {
      label: "Velocity cap (per agent)",
      value: `${suite.policy.maxPaymentsPerMinutePerAgent ?? "off"}/min`,
    },
  ],
  records,
  receipt: await buildReceipt(),
};
console.log(`Receipt: ${data.receipt!.verification}`);

const html = renderDashboardHtml(data);
writeFileSync("dashboard.html", html);
writeFileSync("dashboard.svg", renderDashboardSvg(data));
console.log("Wrote dashboard.html and dashboard.svg (self-contained, open from file://).");

// Optional PNG snapshot when ImageMagick is present; never required.
const png = spawnSync("convert", ["dashboard.svg", "dashboard.png"], { encoding: "utf8" });
if (png.status === 0) console.log("Wrote dashboard.png snapshot via ImageMagick.");

if (!suite.allAsExpected) {
  console.error("\nFAIL: at least one scenario produced an unexpected verdict.");
  process.exit(1);
}
console.log("All attack scenarios blocked as expected; legitimate payment allowed.");

if (process.argv.includes("--serve")) {
  const port = Number(process.env.PORT ?? 4173);
  createDashboardServer(data).listen(port, "127.0.0.1", () => {
    console.log(`Dashboard + judge playground at http://127.0.0.1:${port}  (Ctrl+C to stop)`);
    console.log("Playground evaluates with the real OrbitGuard server-side (POST /api/evaluate).");
  });
}
