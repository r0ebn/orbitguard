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
  const swapResult = verifySignedPaymentPayload(swapped, preview);
  assert.equal(swapResult.matches, false);
  assert.ok(swapResult.mismatches.some((m) => m.field === "payTo"));

  const inflated = await signedPayload({ payer, payTo: seller.publicKey(), amountBaseUnits: 5_000_000n });
  const inflatedResult = verifySignedPaymentPayload(inflated, preview);
  assert.equal(inflatedResult.matches, false);
  assert.ok(inflatedResult.mismatches.some((m) => m.field === "amount"));

  const wrongAsset = await signedPayload({
    payer,
    payTo: seller.publicKey(),
    amountBaseUnits: 100_000n,
    assetContract: USDC_CONTRACT,
  });
  const assetResult = verifySignedPaymentPayload(wrongAsset, preview);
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
  const unsignedResult = verifySignedPaymentPayload(unsigned, {
    payTo: seller.publicKey(),
    amountBaseUnits: "100000",
  });
  assert.equal(unsignedResult.matches, false);
  assert.ok(unsignedResult.mismatches.some((m) => m.field === "structure"));

  for (const junk of ["not-xdr", { transaction: "AAAA" }, {}, null, 42]) {
    const result = verifySignedPaymentPayload(junk, {
      payTo: seller.publicKey(),
      amountBaseUnits: "100000",
    });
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
  assert.equal(verifySignedPaymentPayload(signed, preview).matches, true);

  const unsigned = await signedPayload({
    payer,
    payTo: seller.publicKey(),
    amountBaseUnits: 100_000n,
    credentials: "addressV2",
    sign: false,
  });
  const unsignedResult = verifySignedPaymentPayload(unsigned, preview);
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
  assert.equal(verifySignedPaymentPayload(signed, preview).matches, true);

  const unsigned = await signedPayload({
    payer,
    payTo: seller.publicKey(),
    amountBaseUnits: 100_000n,
    credentials: "sourceAccount",
    sign: false,
  });
  assert.equal(extractSignedTransfer(unsigned).hasSignature, false);
  assert.equal(verifySignedPaymentPayload(unsigned, preview).matches, false);
});
