/**
 * Signed-payload verification: decode the Soroban authorization entry the
 * agent actually signed and diff its SEP-41 transfer against the previewed
 * payment requirements, before the payload is sent to the facilitator.
 *
 * Preflight policy checks the 402 challenge (untrusted HTTP context). This
 * second check closes the gap between challenge and signature: if a buggy
 * or compromised client library signs an auth entry paying someone else,
 * another asset contract, or a larger amount than the guard authorized,
 * the payload is stopped here instead of being discovered after settle.
 *
 * Uses @stellar/stellar-sdk (already a dependency of the live demo) to
 * decode the transaction envelope XDR in the x402 `exact` scheme payload
 * (`payload.transaction`). The policy core stays dependency-free.
 */
import { xdr } from "@stellar/stellar-sdk";
import { formatAmount } from "./policy.ts";

export interface SignedTransferTerms {
  /** SEP-41 asset contract the auth entry calls (C...). */
  assetContract: string;
  /** Transfer sender (the buyer) from the signed invocation args. */
  from: string;
  /** Transfer recipient (payTo) from the signed invocation args. */
  payTo: string;
  /** Amount in base units (7 decimals on Stellar), integer string. */
  amountBaseUnits: string;
  /** Amount as a decimal string, e.g. "0.01". */
  amount: string;
  /** Account whose credentials signed the entry, when address credentials. */
  credentialAddress: string | null;
  /** Ledger after which the signature expires, when present. */
  signatureExpirationLedger: number | null;
  /** True when the entry carries a non-empty signature. */
  hasSignature: boolean;
  /** Extra authorized sub-invocations beyond the transfer itself. */
  subInvocations: number;
}

export interface SignedPreview {
  payTo: string;
  /** Expected amount in base units, integer string (as in payment requirements). */
  amountBaseUnits: string;
  assetContract?: string;
  from?: string;
}

export interface SignedPayloadMismatch {
  field: "payTo" | "amount" | "assetContract" | "from" | "structure";
  preview: string;
  signed: string;
  message: string;
}

export interface SignedPayloadVerification {
  matches: boolean;
  mismatches: SignedPayloadMismatch[];
  /** Extracted terms, or null when the payload could not be decoded. */
  terms: SignedTransferTerms | null;
}

type Rec = Record<string, unknown>;

function rec(value: unknown): Rec | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Rec)
    : null;
}

function str(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

/**
 * Extract the single SEP-41 `transfer(from, payTo, amount)` authorized by
 * the signed auth entry inside an x402 exact-scheme payload. Accepts the
 * payload object (`{ transaction: "<base64 XDR>" }`), a full payment
 * payload (`{ x402Version, payload: {...} }`), or the XDR string itself.
 * Throws with a precise message on anything that is not exactly one
 * invoke-host-function operation carrying exactly one auth entry whose
 * root invocation is a transfer call.
 */
export function extractSignedTransfer(payload: unknown): SignedTransferTerms {
  let xdrBase64: string | null = null;
  if (typeof payload === "string") {
    xdrBase64 = payload;
  } else {
    const outer = rec(payload);
    const inner = rec(outer?.payload) ?? outer;
    xdrBase64 = str(inner?.transaction);
  }
  if (!xdrBase64) {
    throw new Error("payload carries no transaction XDR (expected exact-scheme payload.transaction)");
  }

  let envelope: Rec;
  try {
    // The SDK's XDR JSON representation (snake_case unions) is the stable
    // navigation surface across the pinned stellar-sdk version.
    envelope = JSON.parse(
      JSON.stringify(xdr.TransactionEnvelope.fromXDR(xdrBase64, "base64")),
    ) as Rec;
  } catch (err) {
    throw new Error(`transaction XDR does not decode: ${(err as Error).message}`);
  }
  // v1 envelope: { tx: { tx: {...} } }; fee-bump wraps one more level.
  const feeBumpInner = rec(rec(envelope.fee_bump)?.tx);
  const txBody = rec(rec(envelope.tx)?.tx) ?? rec(feeBumpInner?.tx) ?? rec(feeBumpInner);
  const operations = txBody?.operations;
  if (!Array.isArray(operations) || operations.length !== 1) {
    throw new Error(`expected exactly 1 operation, found ${Array.isArray(operations) ? operations.length : "none"}`);
  }
  const invoke = rec(rec(rec(operations[0])?.body)?.invoke_host_function);
  if (!invoke) throw new Error("operation is not invoke_host_function");
  const auth = invoke.auth;
  if (!Array.isArray(auth) || auth.length !== 1) {
    throw new Error(`expected exactly 1 Soroban authorization entry, found ${Array.isArray(auth) ? auth.length : "none"}`);
  }
  const entry = rec(auth[0]);
  const root = rec(entry?.root_invocation);
  const contractFn = rec(rec(root?.function)?.contract_fn);
  if (!contractFn) throw new Error("auth entry root invocation is not a contract call");
  const functionName = str(contractFn.function_name);
  if (functionName !== "transfer") {
    throw new Error(`auth entry calls "${functionName}", not SEP-41 transfer`);
  }
  const assetContract = str(contractFn.contract_address);
  const args = contractFn.args;
  if (!assetContract || !Array.isArray(args) || args.length !== 3) {
    throw new Error("transfer invocation must carry asset contract and 3 args (from, payTo, amount)");
  }
  const from = str(rec(args[0])?.address);
  const payTo = str(rec(args[1])?.address);
  const amountRaw = rec(args[2])?.i128;
  const amountBaseUnits =
    typeof amountRaw === "string" && /^-?\d+$/.test(amountRaw) ? amountRaw : null;
  if (!from || !payTo || amountBaseUnits === null) {
    throw new Error("transfer args are not (address, address, i128)");
  }

  // Soroban credentials have several shapes in the SDK's JSON form:
  // address (v1), address_v2 (what the live x402 exact client produces),
  // address_with_delegates wrapping address_credentials, and the bare
  // string "source_account", where authorization comes from the envelope
  // signature of the transaction source account instead of an auth-entry
  // signature. Reading only `address` made every real V2 payload look
  // unsigned, so all shapes are handled explicitly.
  const rawCredentials = entry?.credentials;
  const credentialsRec = rec(rawCredentials);
  const credentials =
    rec(credentialsRec?.address) ??
    rec(credentialsRec?.address_v2) ??
    rec(rec(credentialsRec?.address_with_delegates)?.address_credentials);
  const isSourceAccount = rawCredentials === "source_account";
  const signature = credentials?.signature;
  const envelopeSignatures = [
    rec(envelope.tx)?.signatures,
    rec(rec(envelope.fee_bump)?.tx)?.signatures,
    rec(envelope.fee_bump)?.signatures,
  ].find((s) => Array.isArray(s) && s.length > 0) as unknown[] | undefined;
  const sourceAccount = str(txBody?.source_account);
  const subInvocations = Array.isArray(root?.sub_invocations) ? root.sub_invocations.length : 0;
  return {
    assetContract,
    from,
    payTo,
    amountBaseUnits,
    amount: formatAmount(BigInt(amountBaseUnits)),
    credentialAddress: isSourceAccount ? sourceAccount : str(credentials?.address),
    signatureExpirationLedger:
      typeof credentials?.signature_expiration_ledger === "number"
        ? credentials.signature_expiration_ledger
        : null,
    hasSignature: isSourceAccount
      ? envelopeSignatures !== undefined && sourceAccount === from
      : signature !== undefined && signature !== "void" && rec(signature)?.void === undefined,
    subInvocations,
  };
}

/**
 * Diff the signed auth entry against the previewed payment requirements.
 * Never throws: an undecodable or structurally wrong payload is a
 * mismatch, so callers can gate sending on `matches` alone.
 */
export function verifySignedPaymentPayload(
  payload: unknown,
  preview: SignedPreview,
): SignedPayloadVerification {
  let terms: SignedTransferTerms;
  try {
    terms = extractSignedTransfer(payload);
  } catch (err) {
    return {
      matches: false,
      terms: null,
      mismatches: [
        {
          field: "structure",
          preview: "one signed SEP-41 transfer auth entry",
          signed: "undecodable payload",
          message: (err as Error).message,
        },
      ],
    };
  }
  const mismatches: SignedPayloadMismatch[] = [];
  const add = (field: SignedPayloadMismatch["field"], prev: string, signed: string, message: string) =>
    mismatches.push({ field, preview: prev, signed, message });

  if (terms.payTo !== preview.payTo) {
    add("payTo", preview.payTo, terms.payTo, "signed auth entry pays a different payTo than previewed");
  }
  if (BigInt(terms.amountBaseUnits) !== BigInt(preview.amountBaseUnits)) {
    add(
      "amount",
      preview.amountBaseUnits,
      terms.amountBaseUnits,
      `signed amount ${terms.amount} differs from previewed base units ${preview.amountBaseUnits}`,
    );
  }
  if (preview.assetContract !== undefined && terms.assetContract !== preview.assetContract) {
    add("assetContract", preview.assetContract, terms.assetContract, "signed auth entry calls a different SEP-41 asset contract");
  }
  if (preview.from !== undefined && terms.from !== preview.from) {
    add("from", preview.from, terms.from, "signed transfer sender differs from the agent account");
  }
  if (terms.credentialAddress !== null && terms.credentialAddress !== terms.from) {
    add("from", terms.from, terms.credentialAddress, "auth entry credentials do not belong to the transfer sender");
  }
  if (!terms.hasSignature) {
    add("structure", "signed auth entry", "unsigned auth entry", "auth entry carries no signature");
  }
  if (terms.subInvocations > 0) {
    add(
      "structure",
      "transfer only",
      `${terms.subInvocations} sub-invocation(s)`,
      "auth entry authorizes extra contract calls beyond the transfer",
    );
  }
  return { matches: mismatches.length === 0, mismatches, terms };
}
