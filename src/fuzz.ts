/**
 * Deterministic mutation fuzzing for OrbitGuard.
 *
 * A seeded PRNG (mulberry32) generates legitimate payment requests and
 * mutated attacks across every policy surface — recipient, price vs quote,
 * lookalike domain, replay, expiry, asset, network, amount limits,
 * velocity, and preview-vs-settlement mismatch. The oracle is exact:
 * legitimate requests must be allowed, mutated attacks must be blocked
 * (or flagged as settlement mismatch). Same seed, same run, every time,
 * so a failure is reproducible and CI can gate on zero escapes.
 */
import { OrbitGuard } from "./guard.ts";
import { diffSettlement, type PaymentTerms } from "./differential.ts";
import type { PaymentRequest, Policy } from "./policy.ts";

export type FuzzCategory =
  | "legitimate"
  | "recipient-swap"
  | "price-inflation"
  | "lookalike-domain"
  | "replay"
  | "expiry"
  | "asset-swap"
  | "network-swap"
  | "over-limit"
  | "velocity-burst"
  | "settlement-mismatch";

export interface FuzzCategoryResult {
  category: FuzzCategory;
  total: number;
  /** Attacks that slipped through (or legitimate payments wrongly blocked). */
  failures: number;
}

export interface FuzzReport {
  seed: number;
  total: number;
  legitimate: number;
  attacks: number;
  /** Attacks allowed / mismatches missed. Must be 0. */
  escapes: number;
  /** Legitimate payments blocked. Must be 0. */
  falseBlocks: number;
  elapsedMs: number;
  byCategory: FuzzCategoryResult[];
}

export const DEFAULT_FUZZ_SEED = 20261221;
export const DEFAULT_FUZZ_COUNT = 10_000;

const SELLER = "GSELLERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const NOW = 1_767_225_600; // fixed clock: deterministic runs

function fuzzPolicy(): Policy {
  return {
    allowedRecipients: [SELLER],
    allowedDomains: ["api.example.com"],
    allowedAssets: ["USDC"],
    allowedNetworks: ["stellar-testnet"],
    maxPerTransaction: "1.00",
    maxDailyTotal: "5.00",
    maxDailyPerAgent: "2.00",
    maxQuoteDeviationBps: 0,
    maxValiditySeconds: 600,
    maxPaymentsPerMinutePerAgent: 3,
  };
}

/** mulberry32: tiny deterministic PRNG, identical across Node versions. */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomAccount(rand: () => number): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let out = "G";
  for (let i = 0; i < 55; i++) out += alphabet[Math.floor(rand() * alphabet.length)];
  return out === SELLER ? `${out.slice(0, 55)}A` : out;
}

function amountString(minor: number): string {
  // minor = hundredths for readability; guard parses exact decimals anyway.
  return (minor / 100).toFixed(2);
}

export function runFuzz(
  count: number = DEFAULT_FUZZ_COUNT,
  seed: number = DEFAULT_FUZZ_SEED,
): FuzzReport {
  const started = performance.now();
  const rand = mulberry32(seed);
  const policy = fuzzPolicy();
  const categories: FuzzCategory[] = [
    "legitimate",
    "recipient-swap",
    "price-inflation",
    "lookalike-domain",
    "replay",
    "expiry",
    "asset-swap",
    "network-swap",
    "over-limit",
    "velocity-burst",
    "settlement-mismatch",
  ];
  const tally = new Map<FuzzCategory, FuzzCategoryResult>(
    categories.map((c) => [c, { category: c, total: 0, failures: 0 }]),
  );
  let escapes = 0;
  let falseBlocks = 0;

  for (let i = 0; i < count; i++) {
    // ~1 in 4 legitimate, the rest spread across attack categories.
    const category: FuzzCategory =
      rand() < 0.25
        ? "legitimate"
        : categories[1 + Math.floor(rand() * (categories.length - 1))];
    const row = tally.get(category)!;
    row.total++;

    const quotedMinor = 1 + Math.floor(rand() * 50); // 0.01 .. 0.50
    const sub = rand() < 0.3 ? "v2." : "";
    const base: PaymentRequest = {
      agentId: `agent-${Math.floor(rand() * 5)}`,
      recipient: SELLER,
      resource: `https://${sub}api.example.com/data/price`,
      amount: amountString(quotedMinor),
      asset: "USDC",
      network: "stellar-testnet",
      nonce: `fuzz-${seed}-${i}`,
      expiresAt: NOW + 60 + Math.floor(rand() * 240),
      quotedAmount: amountString(quotedMinor),
      quoteExpiresAt: NOW + 300,
    };

    const fail = () => {
      row.failures++;
      if (category === "legitimate") falseBlocks++;
      else escapes++;
    };

    if (category === "settlement-mismatch") {
      const preview: PaymentTerms = {
        recipient: SELLER,
        amount: base.amount,
        asset: "USDC",
        network: "stellar-testnet",
        resource: base.resource,
      };
      const settlement = { ...preview };
      switch (Math.floor(rand() * 5)) {
        case 0:
          settlement.recipient = randomAccount(rand);
          break;
        case 1:
          settlement.amount = amountString(quotedMinor + 1 + Math.floor(rand() * 200));
          break;
        case 2:
          settlement.asset = ["XLM", "EURC", "USDC.e"][Math.floor(rand() * 3)];
          break;
        case 3:
          settlement.network = "stellar-mainnet";
          break;
        default:
          settlement.resource = "https://api.example.com.evil.test/data/price";
      }
      if (diffSettlement(preview, settlement).matches) fail();
      continue;
    }

    const guard = new OrbitGuard(policy, NOW);
    const request = { ...base };
    switch (category) {
      case "legitimate":
        break;
      case "recipient-swap":
        request.recipient = randomAccount(rand);
        break;
      case "price-inflation": {
        const inflated = quotedMinor + 1 + Math.floor(rand() * 49); // still <= 1.00
        request.amount = amountString(inflated);
        break;
      }
      case "lookalike-domain":
        request.resource = [
          "https://api.example.com.evil.test/data/price",
          "https://api-example.com/data/price",
          "https://evilapi.example.com.attacker.test/data/price",
          "https://api.example.co/data/price",
        ][Math.floor(rand() * 4)];
        break;
      case "replay": {
        const first = guard.authorize(base, NOW);
        if (!first.allowed) fail(); // setup must pass, else the case is void
        break; // second authorize below is the replay under test
      }
      case "expiry":
        if (rand() < 0.5) request.expiresAt = NOW - 1 - Math.floor(rand() * 3600);
        else request.expiresAt = NOW + 601 + Math.floor(rand() * 86_400);
        break;
      case "asset-swap":
        request.asset = ["XLM", "EURC", "BTC", "usdc.e"][Math.floor(rand() * 4)];
        break;
      case "network-swap":
        request.network = ["stellar-mainnet", "ethereum", "stellar-testnet-2"][
          Math.floor(rand() * 3)
        ];
        break;
      case "over-limit": {
        const over = 101 + Math.floor(rand() * 900); // 1.01 .. 10.00
        request.amount = amountString(over);
        request.quotedAmount = amountString(over);
        break;
      }
      case "velocity-burst": {
        // Fill the 3/min cap with legitimate payments, then burst once more.
        for (let k = 0; k < 3; k++) {
          const setup = guard.authorize(
            { ...base, nonce: `${base.nonce}-setup-${k}`, amount: "0.01", quotedAmount: "0.01" },
            NOW,
          );
          if (!setup.allowed) fail();
        }
        request.amount = "0.01";
        request.quotedAmount = "0.01";
        break;
      }
    }

    const decision = guard.authorize(request, NOW);
    if (category === "legitimate") {
      if (!decision.allowed) fail();
    } else if (decision.allowed) {
      fail();
    }
  }

  const byCategory = [...tally.values()];
  const legitimate = tally.get("legitimate")!.total;
  return {
    seed,
    total: count,
    legitimate,
    attacks: count - legitimate,
    escapes,
    falseBlocks,
    elapsedMs: Math.round(performance.now() - started),
    byCategory,
  };
}
