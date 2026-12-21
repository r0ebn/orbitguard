/**
 * Preview-vs-settlement differential guard.
 *
 * Before paying, the agent records a preview: exactly who gets how much of
 * what, on which network, for which resource. After settlement (or when a
 * facilitator proposes the final transaction), the actual terms are diffed
 * against the preview. Any change of recipient, asset, network, or domain,
 * or any amount increase, is a mismatch and must block / flag the payment.
 * This is the check that catches a swapped payee or an inflated charge
 * between the 402 quote and the settled transaction.
 */
import { parseAmount, formatAmount } from "./policy.ts";

export interface PaymentTerms {
  recipient: string;
  amount: string;
  asset: string;
  network: string;
  resource: string;
}

export interface Mismatch {
  field: "recipient" | "amount" | "asset" | "network" | "resource";
  preview: string;
  settlement: string;
  message: string;
}

export interface DifferentialResult {
  /** True when settlement matches the preview (amount may only decrease). */
  matches: boolean;
  mismatches: Mismatch[];
  /** Non-blocking observations, e.g. settled for less than previewed. */
  notes: string[];
}

function hostOf(resource: string): string {
  try {
    return new URL(resource).hostname.toLowerCase();
  } catch {
    return resource.trim().toLowerCase().replace(/\/.*$/, "");
  }
}

export function diffSettlement(
  preview: PaymentTerms,
  settlement: PaymentTerms,
): DifferentialResult {
  const mismatches: Mismatch[] = [];
  const notes: string[] = [];

  if (preview.recipient !== settlement.recipient) {
    mismatches.push({
      field: "recipient",
      preview: preview.recipient,
      settlement: settlement.recipient,
      message: "settlement recipient differs from previewed recipient (possible payee swap)",
    });
  }

  const previewAmount = parseAmount(preview.amount);
  const settlementAmount = parseAmount(settlement.amount);
  if (previewAmount === null || settlementAmount === null) {
    mismatches.push({
      field: "amount",
      preview: preview.amount,
      settlement: settlement.amount,
      message: "unparsable amount in preview or settlement",
    });
  } else if (settlementAmount > previewAmount) {
    mismatches.push({
      field: "amount",
      preview: preview.amount,
      settlement: settlement.amount,
      message: `settlement amount ${formatAmount(settlementAmount)} exceeds previewed ${formatAmount(previewAmount)}`,
    });
  } else if (settlementAmount < previewAmount) {
    notes.push(
      `settled for ${formatAmount(settlementAmount)}, less than previewed ${formatAmount(previewAmount)}`,
    );
  }

  if (preview.asset.toUpperCase() !== settlement.asset.toUpperCase()) {
    mismatches.push({
      field: "asset",
      preview: preview.asset,
      settlement: settlement.asset,
      message: "settlement asset differs from previewed asset",
    });
  }

  if (preview.network !== settlement.network) {
    mismatches.push({
      field: "network",
      preview: preview.network,
      settlement: settlement.network,
      message: "settlement network differs from previewed network",
    });
  }

  if (hostOf(preview.resource) !== hostOf(settlement.resource)) {
    mismatches.push({
      field: "resource",
      preview: preview.resource,
      settlement: settlement.resource,
      message: "settlement resource domain differs from previewed domain",
    });
  }

  return { matches: mismatches.length === 0, mismatches, notes };
}
