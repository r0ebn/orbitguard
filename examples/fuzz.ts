/**
 * Deterministic mutation fuzz run.
 *
 *   npm run fuzz                 # 10,000 requests, seed 20261221
 *   npm run fuzz -- --count 50000 --seed 42
 *
 * Exits non-zero if any attack escapes or any legitimate payment is blocked.
 */
import { runFuzz, DEFAULT_FUZZ_COUNT, DEFAULT_FUZZ_SEED } from "../src/fuzz.ts";

function argValue(name: string, fallback: number): number {
  const idx = process.argv.indexOf(name);
  if (idx === -1) return fallback;
  const value = Number(process.argv[idx + 1]);
  if (!Number.isInteger(value) || value <= 0) {
    console.error(`Invalid ${name}: ${process.argv[idx + 1]}`);
    process.exit(2);
  }
  return value;
}

const count = argValue("--count", DEFAULT_FUZZ_COUNT);
const seed = argValue("--seed", DEFAULT_FUZZ_SEED);
const report = runFuzz(count, seed);

console.log(`OrbitGuard fuzz: ${report.total} requests, seed ${report.seed}, ${report.elapsedMs}ms\n`);
console.log("category              total  failures");
for (const row of report.byCategory) {
  console.log(
    `${row.category.padEnd(22)}${String(row.total).padStart(5)}  ${row.failures}`,
  );
}
console.log(
  `\n${report.legitimate} legitimate (${report.falseBlocks} wrongly blocked), ` +
    `${report.attacks} attacks (${report.escapes} escaped).`,
);
if (report.escapes > 0 || report.falseBlocks > 0) {
  console.error("FAIL: fuzz oracle violated.");
  process.exit(1);
}
console.log("PASS: zero attacks escaped, zero legitimate payments blocked.");
