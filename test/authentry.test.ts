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
  const entry = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({
        address: Address.fromString(opts.payer.publicKey()).toScAddress(),
        nonce: xdr.Int64.fromString("424242"),
        signatureExpirationLedger: 999_999,
        signature: xdr.ScVal.scvVoid(),
      }),
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(invokeArgs),
      subInvocations: [],
    }),
  });
  const auth =
    opts.sign === false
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
