import assert from "node:assert/strict";
import test from "node:test";
import { runFuzz } from "../src/fuzz.ts";

test("fuzz: 10,000 deterministic mutated requests, zero escapes, zero false blocks", () => {
  const report = runFuzz(10_000, 20261221);
  assert.equal(report.total, 10_000);
  assert.equal(report.escapes, 0);
  assert.equal(report.falseBlocks, 0);
  assert.ok(report.legitimate > 1_000, `legitimate sample too small: ${report.legitimate}`);
  for (const row of report.byCategory) {
    assert.ok(row.total > 0, `category ${row.category} never exercised`);
    assert.equal(row.failures, 0, `category ${row.category} had failures`);
  }
});

test("fuzz: same seed reproduces the same category counts", () => {
  const a = runFuzz(2_000, 42);
  const b = runFuzz(2_000, 42);
  assert.deepEqual(
    a.byCategory.map((r) => r.total),
    b.byCategory.map((r) => r.total),
  );
  assert.equal(a.escapes + a.falseBlocks, 0);
});
