import assert from "node:assert/strict";
import test from "node:test";
import {
  Account,
  Address,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  nativeToScVal,
  xdr,
} from "@stellar/stellar-sdk";
import { extractSignedTransfer, verifySignedPaymentPayload } from "../src/authentry.ts";

const XLM_CONTRACT = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const USDC_CONTRACT = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
const OPTS = { networkPassphrase: Networks.TESTNET, currentLedger: 500_000 };

/** Build a real signed exact-scheme payload offline, as the x402 client does. */
async function signedPayload(opts: {
  payer: Keypair;
  payTo: string;
  amountBaseUnits: bigint;
  assetContract?: string;
  sign?: boolean;
  credentials?: "address" | "addressV2" | "sourceAccount";
}): Promise<{ transaction: string }> {
  const assetContract = opts.assetContract ?? XLM_CONTRACT;
  const args = [
    nativeToScVal(opts.payer.publicKey(), { type: "address" }),
    nativeToScVal(opts.payTo, { type: "address" }),
    nativeToScVal(opts.amountBaseUnits, { type: "i128" }),
  ];
  const invokeArgs = new xdr.InvokeContractArgs({
    contractAddress: Address.fromString(assetContract).toScAddress(),
    functionName: "transfer",
    args,
  });
  const innerCredentials = new xdr.SorobanAddressCredentials({
    address: Address.fromString(opts.payer.publicKey()).toScAddress(),
    nonce: xdr.Int64.fromString("424242"),
    signatureExpirationLedger: 999_999,
    signature: xdr.ScVal.scvVoid(),
  });
  const entry = new xdr.SorobanAuthorizationEntry({
    credentials:
      opts.credentials === "sourceAccount"
        ? xdr.SorobanCredentials.sorobanCredentialsSourceAccount()
        : opts.credentials === "addressV2"
          ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(innerCredentials)
          : xdr.SorobanCredentials.sorobanCredentialsAddress(innerCredentials),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(invokeArgs),
      subInvocations: [],
    }),
  });
  const auth =
    opts.sign === false || opts.credentials === "sourceAccount"
      ? entry
      : await authorizeEntry(entry, opts.payer, 999_999, Networks.TESTNET);
  const tx = new TransactionBuilder(new Account(opts.payer.publicKey(), "0"), {
    fee: "100",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.invokeHostFunction({
        func: xdr.HostFunction.hostFunctionTypeInvokeContract(invokeArgs),
        auth: [auth],
      }),
    )
    .setTimeout(300)
    .build();
  // Source-account credentials are authorized by the envelope signature.
  if (opts.credentials === "sourceAccount" && opts.sign !== false) tx.sign(opts.payer);
  return { transaction: tx.toXDR() };
}

test("extracts asset, from, payTo, amount from the signed auth entry", async () => {
  const payer = Keypair.random();
  const seller = Keypair.random();
  const payload = await signedPayload({ payer, payTo: seller.publicKey(), amountBaseUnits: 100_000n });
  const terms = extractSignedTransfer(payload);
  assert.equal(terms.assetContract, XLM_CONTRACT);
  assert.equal(terms.from, payer.publicKey());
  assert.equal(terms.payTo, seller.publicKey());
  assert.equal(terms.amountBaseUnits, "100000");
  assert.equal(terms.amount, "0.01");
  assert.equal(terms.credentialAddress, payer.publicKey());
  assert.equal(terms.hasSignature, true);
  assert.equal(terms.subInvocations, 0);
});

test("signed payload matching the preview verifies clean", async () => {
  const payer = Keypair.random();
  const seller = Keypair.random();
  const payload = await signedPayload({ payer, payTo: seller.publicKey(), amountBaseUnits: 100_000n });
  const result = verifySignedPaymentPayload(
    { x402Version: 2, payload },
    {
      payTo: seller.publicKey(),
      amountBaseUnits: "100000",
      assetContract: XLM_CONTRACT,
      from: payer.publicKey(),
    },
    OPTS,
  );
  assert.equal(result.matches, true);
  assert.deepEqual(result.mismatches, []);
});

test("client signing a swapped payTo or inflated amount is caught pre-facilitator", async () => {
  const payer = Keypair.random();
  const seller = Keypair.random();
  const attacker = Keypair.random();
  const preview = {
    payTo: seller.publicKey(),
    amountBaseUnits: "100000",
    assetContract: XLM_CONTRACT,
    from: payer.publicKey(),
  };

  const swapped = await signedPayload({ payer, payTo: attacker.publicKey(), amountBaseUnits: 100_000n });
  const swapResult = verifySignedPaymentPayload(swapped, preview, OPTS);
  assert.equal(swapResult.matches, false);
  assert.ok(swapResult.mismatches.some((m) => m.field === "payTo"));

  const inflated = await signedPayload({ payer, payTo: seller.publicKey(), amountBaseUnits: 5_000_000n });
  const inflatedResult = verifySignedPaymentPayload(inflated, preview, OPTS);
  assert.equal(inflatedResult.matches, false);
  assert.ok(inflatedResult.mismatches.some((m) => m.field === "amount"));

  const wrongAsset = await signedPayload({
    payer,
    payTo: seller.publicKey(),
    amountBaseUnits: 100_000n,
    assetContract: USDC_CONTRACT,
  });
  const assetResult = verifySignedPaymentPayload(wrongAsset, preview, OPTS);
  assert.equal(assetResult.matches, false);
  assert.ok(assetResult.mismatches.some((m) => m.field === "assetContract"));
});

test("unsigned or undecodable payloads are mismatches, never throws", async () => {
  const payer = Keypair.random();
  const seller = Keypair.random();
  const unsigned = await signedPayload({
    payer,
    payTo: seller.publicKey(),
    amountBaseUnits: 100_000n,
    sign: false,
  });
  const unsignedResult = verifySignedPaymentPayload(
    unsigned,
    { payTo: seller.publicKey(), amountBaseUnits: "100000" },
    OPTS,
  );
  assert.equal(unsignedResult.matches, false);
  assert.ok(unsignedResult.mismatches.some((m) => m.field === "structure"));

  for (const junk of ["not-xdr", { transaction: "AAAA" }, {}, null, 42]) {
    const result = verifySignedPaymentPayload(
      junk,
      { payTo: seller.publicKey(), amountBaseUnits: "100000" },
      OPTS,
    );
    assert.equal(result.matches, false);
    assert.equal(result.terms, null);
  }
});

test("address_v2 credentials from the live x402 client verify, unsigned V2 still blocked", async () => {
  // Regression, 24 Dec 2026: the real exact-scheme client signs with
  // sorobanCredentialsAddressV2, whose JSON key is address_v2. Reading only
  // the v1 `address` key made a valid signed payload look unsigned.
  const payer = Keypair.random();
  const seller = Keypair.random();
  const preview = {
    payTo: seller.publicKey(),
    amountBaseUnits: "100000",
    assetContract: XLM_CONTRACT,
    from: payer.publicKey(),
  };
  const signed = await signedPayload({
    payer,
    payTo: seller.publicKey(),
    amountBaseUnits: 100_000n,
    credentials: "addressV2",
  });
  const terms = extractSignedTransfer(signed);
  assert.equal(terms.credentialAddress, payer.publicKey());
  assert.equal(terms.hasSignature, true);
  assert.equal(verifySignedPaymentPayload(signed, preview, OPTS).matches, true);

  const unsigned = await signedPayload({
    payer,
    payTo: seller.publicKey(),
    amountBaseUnits: 100_000n,
    credentials: "addressV2",
    sign: false,
  });
  const unsignedResult = verifySignedPaymentPayload(unsigned, preview, OPTS);
  assert.equal(unsignedResult.matches, false);
  assert.ok(unsignedResult.mismatches.some((m) => m.message.includes("no signature")));
});

test("source_account credentials need the envelope signature of the sender", async () => {
  const payer = Keypair.random();
  const seller = Keypair.random();
  const preview = {
    payTo: seller.publicKey(),
    amountBaseUnits: "100000",
    assetContract: XLM_CONTRACT,
    from: payer.publicKey(),
  };
  const signed = await signedPayload({
    payer,
    payTo: seller.publicKey(),
    amountBaseUnits: 100_000n,
    credentials: "sourceAccount",
  });
  assert.equal(extractSignedTransfer(signed).hasSignature, true);
  assert.equal(verifySignedPaymentPayload(signed, preview, OPTS).matches, true);

  const unsigned = await signedPayload({
    payer,
    payTo: seller.publicKey(),
    amountBaseUnits: 100_000n,
    credentials: "sourceAccount",
    sign: false,
  });
  assert.equal(extractSignedTransfer(unsigned).hasSignature, false);
  assert.equal(verifySignedPaymentPayload(unsigned, preview, OPTS).matches, false);
});

// Session 072 port: cryptographic signature verification. Presence of a
// signature is not validity; these nine deterministic scenarios passed
// the old presence-only gate (6 of 7 attacks) and must now be decided
// by Ed25519 verification over the authorization preimage, public-key
// binding, expiration ledger, and network passphrase.
const S072 = {
  payer: Keypair.fromRawEd25519Seed(Buffer.alloc(32, 7)),
  seller: Keypair.fromRawEd25519Seed(Buffer.alloc(32, 9)),
  attacker: Keypair.fromRawEd25519Seed(Buffer.alloc(32, 13)),
  currentLedger: 500_000,
  expiration: 999_999,
};

function s072InvokeArgs(amount: bigint) {
  return new xdr.InvokeContractArgs({
    contractAddress: Address.fromString(XLM_CONTRACT).toScAddress(),
    functionName: "transfer",
    args: [
      nativeToScVal(S072.payer.publicKey(), { type: "address" }),
      nativeToScVal(S072.seller.publicKey(), { type: "address" }),
      nativeToScVal(amount, { type: "i128" }),
    ],
  });
}

function s072UnsignedEntry(amount = 100_000n, credentials: "address" | "addressV2" = "address", expiration = S072.expiration) {
  const inner = new xdr.SorobanAddressCredentials({
    address: Address.fromString(S072.payer.publicKey()).toScAddress(),
    nonce: xdr.Int64.fromString("424242"),
    signatureExpirationLedger: expiration,
    signature: xdr.ScVal.scvVoid(),
  });
  return new xdr.SorobanAuthorizationEntry({
    credentials:
      credentials === "addressV2"
        ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(inner)
        : xdr.SorobanCredentials.sorobanCredentialsAddress(inner),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(s072InvokeArgs(amount)),
      subInvocations: [],
    }),
  });
}

function s072Wrap(entry: InstanceType<typeof xdr.SorobanAuthorizationEntry>, amount = 100_000n) {
  const tx = new TransactionBuilder(new Account(S072.payer.publicKey(), "0"), {
    fee: "100",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.invokeHostFunction({
        func: xdr.HostFunction.hostFunctionTypeInvokeContract(s072InvokeArgs(amount)),
        auth: [entry],
      }),
    )
    .setTimeout(300)
    .build();
  return { transaction: tx.toXDR() };
}

function s072Inner(entry: InstanceType<typeof xdr.SorobanAuthorizationEntry>) {
  const creds = entry.credentials as unknown as Record<string, { signature: unknown }>;
  return creds.address ?? creds.addressV2;
}

function s072WithSignatureBytes(
  entry: InstanceType<typeof xdr.SorobanAuthorizationEntry>,
  mutateHex: (hex: string) => string,
) {
  const copy = xdr.SorobanAuthorizationEntry.fromXDR(entry.toXDR());
  const json = JSON.parse(JSON.stringify(s072Inner(copy).signature)) as {
    vec: Array<{ map: Array<{ key: { symbol: string }; val: { bytes: string } }> }>;
  };
  const maps = json.vec.map((item) => {
    const fields: Record<string, string> = {};
    for (const e of item.map) fields[e.key.symbol] = e.val.bytes;
    return xdr.ScVal.scvMap([
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("public_key"),
        val: xdr.ScVal.scvBytes(Buffer.from(fields.public_key, "hex")),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("signature"),
        val: xdr.ScVal.scvBytes(Buffer.from(mutateHex(fields.signature), "hex")),
      }),
    ]);
  });
  (s072Inner(copy) as { signature: unknown }).signature = xdr.ScVal.scvVec(maps);
  return copy;
}

async function s072Scenarios() {
  const signedV1 = await authorizeEntry(s072UnsignedEntry(), S072.payer, S072.expiration, Networks.TESTNET);
  const signedV2 = await authorizeEntry(s072UnsignedEntry(100_000n, "addressV2"), S072.payer, S072.expiration, Networks.TESTNET);
  const signedByAttacker = await authorizeEntry(s072UnsignedEntry(), S072.attacker, S072.expiration, Networks.TESTNET);
  const tampered = s072UnsignedEntry(1_000_000n);
  (s072Inner(tampered) as { signature: unknown }).signature = s072Inner(
    xdr.SorobanAuthorizationEntry.fromXDR(signedV1.toXDR()),
  ).signature;
  const expired = await authorizeEntry(s072UnsignedEntry(100_000n, "address", 400_000), S072.payer, 400_000, Networks.TESTNET);
  const preview = {
    payTo: S072.seller.publicKey(),
    amountBaseUnits: "100000",
    assetContract: XLM_CONTRACT,
    from: S072.payer.publicKey(),
  };
  const opts = { networkPassphrase: Networks.TESTNET, currentLedger: S072.currentLedger };
  return [
    { id: "valid_v1", payload: s072Wrap(signedV1), preview, opts, expect: true },
    { id: "valid_v2", payload: s072Wrap(signedV2), preview, opts, expect: true },
    { id: "garbage_signature", payload: s072Wrap(s072WithSignatureBytes(signedV1, () => "ab".repeat(64))), preview, opts, expect: false, field: "signature" },
    { id: "short_signature", payload: s072Wrap(s072WithSignatureBytes(signedV1, (hex) => hex.slice(0, 80))), preview, opts, expect: false, field: "signature" },
    { id: "wrong_signer", payload: s072Wrap(signedByAttacker), preview, opts, expect: false, field: "signature" },
    { id: "tampered_amount_10x", payload: s072Wrap(tampered, 1_000_000n), preview: { ...preview, amountBaseUnits: "1000000" }, opts, expect: false, field: "signature" },
    { id: "expired_signature", payload: s072Wrap(expired), preview, opts, expect: false, field: "expiration" },
    { id: "unsigned_void", payload: s072Wrap(s072UnsignedEntry()), preview, opts, expect: false, field: "structure" },
    { id: "wrong_network", payload: s072Wrap(signedV1), preview, opts: { ...opts, networkPassphrase: Networks.PUBLIC }, expect: false, field: "signature" },
  ] as const;
}

for (const id of [
  "valid_v1",
  "valid_v2",
  "garbage_signature",
  "short_signature",
  "wrong_signer",
  "tampered_amount_10x",
  "expired_signature",
  "unsigned_void",
  "wrong_network",
] as const) {
  test(`session 072 scenario ${id}`, async () => {
    const scenario = (await s072Scenarios()).find((s) => s.id === id);
    assert.ok(scenario);
    const result = verifySignedPaymentPayload(scenario.payload, scenario.preview, scenario.opts);
    assert.equal(result.matches, scenario.expect, JSON.stringify(result.mismatches));
    if (!scenario.expect && "field" in scenario) {
      assert.ok(
        result.mismatches.some((m) => m.field === scenario.field),
        `${id}: expected a ${scenario.field} mismatch, got ${JSON.stringify(result.mismatches)}`,
      );
    }
  });
}
