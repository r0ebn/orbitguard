/**
 * Signet402: stateful firewall in front of an agent's x402 payments.
 *
 * authorize() runs the policy engine and, only when allowed, records the
 * nonce and spend so replay and daily-limit checks see it. Blocked attempts
 * are logged but never burn a nonce or budget, so a corrected retry with
 * the same nonce can still succeed. verifySettlement() runs the
 * preview-vs-settlement differential check and logs the outcome. Every
 * audit entry is SHA-256 hash-chained to the previous one, so a decision
 * log that was edited after the fact fails verifyAuditLog().
 */
import { createHash } from "node:crypto";
import {
  evaluatePayment,
  type Decision,
  type GuardState,
  type PaymentRequest,
  type Policy,
} from "./policy.ts";
import { diffSettlement, type DifferentialResult, type PaymentTerms } from "./differential.ts";

export interface AuditEntry {
  /** Monotonic sequence number, starting at 0. */
  seq: number;
  at: number;
  kind: "authorize" | "settlement";
  agentId: string;
  nonce: string;
  allowed: boolean;
  reasons: string[];
  /** Hash of the previous entry (genesis = 64 zeroes). */
  prevHash: string;
  /** SHA-256 over this entry's fields including prevHash. */
  hash: string;
}

export interface AuditVerification {
  valid: boolean;
  checked: number;
  /** Sequence number of the first entry that fails, when invalid. */
  firstInvalidSeq: number | null;
}

export const AUDIT_GENESIS_HASH = "0".repeat(64);

function auditHash(e: Omit<AuditEntry, "hash">): string {
  const canonical = JSON.stringify([
    e.seq, e.at, e.kind, e.agentId, e.nonce, e.allowed, e.reasons, e.prevHash,
  ]);
  return createHash("sha256").update(canonical).digest("hex");
}

/**
 * Verify a hash-chained audit log: sequence numbers are contiguous from 0,
 * every prevHash links to the previous entry, and every hash recomputes.
 * Editing, deleting, inserting, or reordering any entry breaks the chain.
 * Tamper-evident, not tamper-proof: anchor the head hash somewhere the
 * attacker cannot rewrite (see SECURITY.md).
 */
export function verifyAuditLog(entries: readonly AuditEntry[]): AuditVerification {
  let prevHash = AUDIT_GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.seq !== i || e.prevHash !== prevHash || auditHash(e) !== e.hash) {
      return { valid: false, checked: entries.length, firstInvalidSeq: e.seq };
    }
    prevHash = e.hash;
  }
  return { valid: true, checked: entries.length, firstInvalidSeq: null };
}

export class Signet402 {
  readonly #policy: Policy;
  #state: GuardState = {
    spentTodayMinor: 0n,
    spentByAgentMinor: new Map(),
    seenNonces: new Set(),
    allowedAtByAgent: new Map(),
  };
  #dayKey: string;
  readonly auditLog: AuditEntry[] = [];

  constructor(policy: Policy, nowSeconds: number = Math.floor(Date.now() / 1000)) {
    this.#policy = policy;
    this.#dayKey = dayKeyOf(nowSeconds);
  }

  #rollDay(nowSeconds: number): void {
    const key = dayKeyOf(nowSeconds);
    if (key !== this.#dayKey) {
      this.#dayKey = key;
      this.#state.spentTodayMinor = 0n;
      this.#state.spentByAgentMinor.clear();
      // Nonces are kept across days: replay protection must not reset.
    }
  }

  #appendAudit(entry: Omit<AuditEntry, "seq" | "prevHash" | "hash">): void {
    const prevHash = this.auditLog.at(-1)?.hash ?? AUDIT_GENESIS_HASH;
    const base = { ...entry, seq: this.auditLog.length, prevHash };
    this.auditLog.push({ ...base, hash: auditHash(base) });
  }

  /** Recompute the whole audit chain; detects any edited/deleted entry. */
  verifyAuditLog(): AuditVerification {
    return verifyAuditLog(this.auditLog);
  }

  /** Current chain head hash; anchor it externally to detect truncation. */
  auditHead(): string {
    return this.auditLog.at(-1)?.hash ?? AUDIT_GENESIS_HASH;
  }

  authorize(
    request: PaymentRequest,
    nowSeconds: number = Math.floor(Date.now() / 1000),
  ): Decision {
    this.#rollDay(nowSeconds);
    const decision = evaluatePayment(this.#policy, request, this.#state, nowSeconds);
    if (decision.allowed && decision.amountMinor !== null) {
      this.#state.seenNonces.add(request.nonce);
      this.#state.spentTodayMinor += decision.amountMinor;
      const prev = this.#state.spentByAgentMinor.get(request.agentId) ?? 0n;
      this.#state.spentByAgentMinor.set(request.agentId, prev + decision.amountMinor);
      const stamps = this.#state.allowedAtByAgent!.get(request.agentId) ?? [];
      stamps.push(nowSeconds);
      // Bound memory: velocity only needs the last minute; keep an hour.
      this.#state.allowedAtByAgent!.set(
        request.agentId,
        stamps.filter((t) => t > nowSeconds - 3600),
      );
    }
    this.#appendAudit({
      at: nowSeconds,
      kind: "authorize",
      agentId: request.agentId,
      nonce: request.nonce,
      allowed: decision.allowed,
      reasons: decision.violations.map((v) => v.code),
    });
    return decision;
  }

  verifySettlement(
    preview: PaymentTerms,
    settlement: PaymentTerms,
    meta: { agentId: string; nonce: string },
    nowSeconds: number = Math.floor(Date.now() / 1000),
  ): DifferentialResult {
    const result = diffSettlement(preview, settlement);
    this.#appendAudit({
      at: nowSeconds,
      kind: "settlement",
      agentId: meta.agentId,
      nonce: meta.nonce,
      allowed: result.matches,
      reasons: result.mismatches.map((m) => `MISMATCH_${m.field.toUpperCase()}`),
    });
    return result;
  }

  /** Snapshot for dashboards/tests; amounts in minor units. */
  snapshot(): { day: string; spentTodayMinor: bigint; noncesSeen: number } {
    return {
      day: this.#dayKey,
      spentTodayMinor: this.#state.spentTodayMinor,
      noncesSeen: this.#state.seenNonces.size,
    };
  }
}

/** Backward compatible alias for the pre rename name. */
export const OrbitGuard = Signet402;

function dayKeyOf(nowSeconds: number): string {
  return new Date(nowSeconds * 1000).toISOString().slice(0, 10);
}
