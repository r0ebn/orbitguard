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
import {
  Keypair,
  TransactionBuilder,
  buildAuthorizationEntryPreimage,
  hash,
  xdr,
} from "@stellar/stellar-sdk";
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

export interface SignedPayloadVerificationOptions {
  /**
   * Network passphrase the signature must be bound to. Explicit and
   * required: the passphrase enters the authorization preimage through
   * the network id, so a testnet signature must never verify as mainnet
   * (or the reverse) by silently defaulting.
   */
  networkPassphrase: string;
  /**
   * Current ledger sequence (from Horizon/RPC/facilitator), compared
   * against the entry's signatureExpirationLedger. Explicit and
   * required so expiry is checked against a ledger the caller vouches
   * for, never assumed.
   */
  currentLedger: number;
}

export interface SignedPayloadMismatch {
  field:
    | "payTo"
    | "amount"
    | "assetContract"
    | "from"
    | "structure"
    | "signature"
    | "expiration";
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

function payloadTransactionXdr(payload: unknown): string | null {
  if (typeof payload === "string") return payload;
  const outer = rec(payload);
  const inner = rec(outer?.payload) ?? outer;
  return str(inner?.transaction);
}

/** The single Soroban authorization entry object inside the payload. */
function authEntryObject(payload: unknown): unknown {
  const xdrBase64 = payloadTransactionXdr(payload);
  if (!xdrBase64) return null;
  const envelope = xdr.TransactionEnvelope.fromXDR(xdrBase64, "base64") as unknown as Rec;
  const feeBump = rec(envelope.feeBump);
  const txBody =
    rec(rec(envelope.v1)?.tx) ??
    rec(rec(rec(feeBump?.tx)?.v1)?.tx) ??
    rec(rec(envelope.tx)?.tx);
  const operations = txBody?.operations;
  if (!Array.isArray(operations) || operations.length !== 1) return null;
  const body = rec(rec(operations[0])?.body);
  const invoke = rec(body?.invokeHostFunctionOp) ?? rec(body?.invokeHostFunction);
  const auth = invoke?.auth;
  return Array.isArray(auth) && auth.length === 1 ? auth[0] : null;
}

interface SignatureMapEntry {
  publicKeyHex: string;
  signatureHex: string;
}

/**
 * Read the {public_key, signature} map entries from an address
 * credential's signature ScVal. Returns [] for void (unsigned) and
 * null for any other shape: unknown shapes are rejected, never guessed.
 */
function signatureMapEntries(signature: unknown): SignatureMapEntry[] | null {
  const json: unknown = JSON.parse(JSON.stringify(signature ?? null));
  if (!json || json === "void" || rec(json)?.void !== undefined) return [];
  const vec = rec(json)?.vec;
  if (!Array.isArray(vec)) return null;
  const out: SignatureMapEntry[] = [];
  for (const item of vec) {
    const map = rec(item)?.map;
    if (!Array.isArray(map)) return null;
    let publicKey: string | null = null;
    let sig: string | null = null;
    for (const entry of map) {
      const key = str(rec(rec(entry)?.key)?.symbol);
      const val = str(rec(rec(entry)?.val)?.bytes);
      if (key === "public_key") publicKey = val;
      if (key === "signature") sig = val;
    }
    if (publicKey === null || sig === null) return null;
    out.push({ publicKeyHex: publicKey, signatureHex: sig });
  }
  return out;
}

type AddMismatch = (
  field: SignedPayloadMismatch["field"],
  preview: string,
  signed: string,
  message: string,
) => void;

/**
 * Cryptographic gate (session 072): presence of a signature is not
 * validity. Rebuild the authorization preimage for the explicit
 * network passphrase, hash it, and verify every signature map entry
 * with the credential account's Ed25519 key; the map's public_key must
 * be that same credential address, and the expiration ledger must not
 * have passed. Fails closed with structured mismatches, never throws.
 */
function verifyCryptographicSignature(
  payload: unknown,
  terms: SignedTransferTerms,
  options: SignedPayloadVerificationOptions,
  add: AddMismatch,
): void {
  let entry: Rec | null;
  try {
    entry = rec(authEntryObject(payload));
  } catch {
    entry = null;
  }
  if (!entry) {
    add("structure", "one Soroban authorization entry", "undecodable entry", "auth entry object could not be decoded for signature verification");
    return;
  }
  const credentials = rec(entry.credentials);

  // Source-account credentials are authorized by the envelope signature
  // of the transaction source account: verify that signature over the
  // transaction hash with the sender's key instead of trusting presence.
  if (!credentials || credentials.address === undefined && credentials.addressV2 === undefined && credentials.addressWithDelegates === undefined) {
    const xdrBase64 = payloadTransactionXdr(payload);
    let verified = false;
    try {
      const parsed = TransactionBuilder.fromXDR(xdrBase64 ?? "", options.networkPassphrase) as unknown as Rec;
      const innerTx = rec(parsed.innerTransaction) ?? parsed;
      const txHash = (innerTx.hash as () => Buffer).call(innerTx);
      const signatures = Array.isArray(innerTx.signatures) ? innerTx.signatures : [];
      const senderKey = Keypair.fromPublicKey(terms.from);
      verified = signatures.some((s) => {
        const sig = rec(s)?.signature;
        const bytes = Buffer.isBuffer(sig)
          ? sig
          : rec(sig)?.value instanceof Uint8Array
            ? Buffer.from(rec(sig)?.value as Uint8Array)
            : null;
        try {
          return bytes !== null && senderKey.verify(txHash, bytes);
        } catch {
          return false;
        }
      });
    } catch {
      verified = false;
    }
    if (!verified) {
      add("signature", "envelope signature by the transfer sender", "no valid envelope signature", "source_account payload carries no envelope signature that verifies for the sender on this network");
    }
    return;
  }

  const delegates = rec(credentials.addressWithDelegates);
  if (delegates && Array.isArray(delegates.delegates) && delegates.delegates.length > 0) {
    add("structure", "address credentials without delegates", "address_with_delegates", "delegate credential signatures are not cryptographically verified; refusing to guess");
    return;
  }
  const inner =
    rec(credentials.address) ??
    rec(credentials.addressV2) ??
    rec(delegates?.addressCredentials);
  if (!inner) {
    add("structure", "address credentials", "unknown credentials", "auth entry credentials shape is not recognized");
    return;
  }

  const credentialAddress = terms.credentialAddress;
  let credentialKey: Keypair;
  try {
    credentialKey = Keypair.fromPublicKey(credentialAddress ?? "");
  } catch {
    add("signature", "Ed25519 credential account", credentialAddress ?? "none", "credential address is not an Ed25519 account; signature cannot be verified");
    return;
  }

  const expiration = terms.signatureExpirationLedger;
  if (expiration === null) {
    add("expiration", "signature expiration ledger", "missing", "auth entry carries no signature expiration ledger");
    return;
  }
  if (expiration < options.currentLedger) {
    add(
      "expiration",
      `expiration ledger >= ${options.currentLedger}`,
      `expiration ledger ${expiration}`,
      `signature expired: expiration ledger ${expiration} is before current ledger ${options.currentLedger}`,
    );
  }

  const entries = signatureMapEntries(inner.signature);
  if (entries === null) {
    add("signature", "vec of {public_key, signature} maps", "unknown signature shape", "auth entry signature is not a vec of {public_key, signature} maps");
    return;
  }
  if (entries.length === 0) return; // unsigned already reported by hasSignature check

  let preimageHash: Buffer;
  try {
    const preimage = buildAuthorizationEntryPreimage(
      entry as never,
      expiration,
      options.networkPassphrase,
    );
    preimageHash = hash(preimage.toXDR());
  } catch (err) {
    add("signature", "buildable authorization preimage", "preimage build failed", `authorization preimage could not be built: ${(err as Error).message}`);
    return;
  }

  const credentialRaw = credentialKey.rawPublicKey();
  entries.forEach((e, i) => {
    const publicKey = Buffer.from(e.publicKeyHex, "hex");
    const signature = Buffer.from(e.signatureHex, "hex");
    if (publicKey.length !== 32) {
      add("signature", "32-byte public_key", `${publicKey.length}-byte public_key`, `signature entry ${i} public_key is ${publicKey.length} bytes, not 32`);
    } else if (!publicKey.equals(credentialRaw)) {
      add("signature", credentialAddress ?? "", "different public_key", `signature entry ${i} public_key is not the credential address`);
    }
    if (signature.length !== 64) {
      add("signature", "64-byte Ed25519 signature", `${signature.length}-byte signature`, `signature entry ${i} is ${signature.length} bytes, not 64`);
      return;
    }
    let ok = false;
    try {
      ok = credentialKey.verify(preimageHash, signature);
    } catch {
      ok = false;
    }
    if (!ok) {
      add("signature", "valid Ed25519 signature over the authorization preimage", "invalid signature", `signature entry ${i} does not verify over the authorization preimage for this network`);
    }
  });
}

/**
 * Diff the signed auth entry against the previewed payment requirements
 * and cryptographically verify its signature. The network passphrase
 * and current ledger are explicit required options: without them the
 * signature cannot be bound to a network or checked for expiry, so the
 * payload fails closed. Never throws: an undecodable or structurally
 * wrong payload is a mismatch, so callers can gate sending on
 * `matches` alone.
 */
export function verifySignedPaymentPayload(
  payload: unknown,
  preview: SignedPreview,
  options: SignedPayloadVerificationOptions,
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
  if (
    !options ||
    typeof options.networkPassphrase !== "string" ||
    options.networkPassphrase.length === 0 ||
    typeof options.currentLedger !== "number" ||
    !Number.isFinite(options.currentLedger)
  ) {
    add(
      "structure",
      "explicit networkPassphrase and currentLedger",
      "missing verification options",
      "signature verification requires an explicit network passphrase and current ledger; refusing to default",
    );
  } else {
    verifyCryptographicSignature(payload, terms, options, add);
  }
  return { matches: mismatches.length === 0, mismatches, terms };
}
