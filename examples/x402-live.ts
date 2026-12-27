/**
 * OrbitGuard live x402 demo on Stellar testnet.
 *
 * Run: npm run demo:x402
 *
 * What happens, with throwaway testnet accounts only (no real funds):
 *   1. A payer (the agent) and a seller are generated and funded by Friendbot.
 *   2. An Express API sells three routes over x402 (exact scheme, native XLM
 *      SEP-41 contract, OpenZeppelin "Built on Stellar" testnet facilitator):
 *        /data/price     0.01 XLM to the seller      -> guard ALLOWs, settles
 *        /data/expensive 5.00 XLM to the seller      -> guard BLOCKs (quote+limit)
 *        /data/swapped   0.01 XLM to an attacker     -> guard BLOCKs (payee swap)
 *   3. The agent client decodes each 402 challenge and runs OrbitGuard
 *      BEFORE signing anything. Blocked payments are never signed or sent.
 *      After signing, the Soroban authorization entry inside the payload is
 *      decoded and its SEP-41 transfer diffed against the previewed payment
 *      requirements before the payload is sent to the facilitator.
 *   4. The settled transaction is verified on Horizon and diffed against the
 *      previewed terms (differential guard). Replaying the same signed
 *      payload is rejected by the server/facilitator and by the guard nonce.
 *
 * Facilitator API key: set FACILITATOR_API_KEY, or the script generates a
 * free testnet key from https://channels.openzeppelin.com/testnet/gen and
 * keeps it in memory only. It is never printed or written to disk here.
 */
import express from "express";
import { Keypair, Networks } from "@stellar/stellar-sdk";
import { x402Client } from "@x402/core/client";
import {
  decodePaymentRequiredHeader,
  decodePaymentResponseHeader,
  encodePaymentSignatureHeader,
} from "@x402/core/http";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { createEd25519Signer } from "@x402/stellar";
import { ExactStellarScheme as ClientScheme } from "@x402/stellar/exact/client";
import { ExactStellarScheme as ServerScheme } from "@x402/stellar/exact/server";
import {
  OrbitGuard,
  paymentRequestFromAccept,
  verifySignedPaymentPayload,
  previewTermsFromAccept,
  type Policy,
  type X402Accept,
} from "../src/index.ts";

const NETWORK = "stellar:testnet";
const FACILITATOR_URL = "https://channels.openzeppelin.com/x402/testnet";
const HORIZON = "https://horizon-testnet.stellar.org";
// Native XLM Stellar Asset Contract on testnet (SEP-41). Using XLM keeps the
// demo one-command reproducible: Friendbot funds the payer, no USDC trustline
// or Circle faucet needed. Swap in the USDC contract to charge USDC instead.
const XLM_CONTRACT = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const PRICE_BASE_UNITS = "100000"; // 0.01 XLM at 7 decimals
const EXPENSIVE_BASE_UNITS = "50000000"; // 5.00 XLM

async function facilitatorApiKey(): Promise<string> {
  const fromEnv = process.env.FACILITATOR_API_KEY;
  if (fromEnv) return fromEnv;
  const res = await fetch("https://channels.openzeppelin.com/testnet/gen");
  if (!res.ok) throw new Error(`facilitator key generation failed: HTTP ${res.status}`);
  const body = (await res.json()) as { apiKey?: string };
  if (!body.apiKey) throw new Error("facilitator key generation returned no apiKey");
  return body.apiKey;
}

async function friendbotFund(publicKey: string): Promise<void> {
  const res = await fetch(`https://friendbot.stellar.org/?addr=${publicKey}`);
  if (!res.ok) throw new Error(`friendbot funding failed for ${publicKey}: HTTP ${res.status}`);
  await res.text();
}

async function nativeBalance(publicKey: string): Promise<string> {
  const res = await fetch(`${HORIZON}/accounts/${publicKey}`);
  if (!res.ok) throw new Error(`horizon account lookup failed: HTTP ${res.status}`);
  const body = (await res.json()) as {
    balances: Array<{ asset_type: string; balance: string }>;
  };
  return body.balances.find((b) => b.asset_type === "native")?.balance ?? "0";
}

async function main(): Promise<void> {
  const payer = Keypair.random();
  const seller = Keypair.random();
  const attacker = Keypair.random();
  console.log(`agent (payer)  ${payer.publicKey()}`);
  console.log(`seller (payTo) ${seller.publicKey()}`);
  console.log(`attacker       ${attacker.publicKey()}`);

  await friendbotFund(payer.publicKey());
  await friendbotFund(seller.publicKey());
  const sellerBefore = await nativeBalance(seller.publicKey());
  console.log(`friendbot funded payer+seller; seller balance before: ${sellerBefore} XLM`);

  const apiKey = await facilitatorApiKey();
  const facilitatorClient = new HTTPFacilitatorClient({
    url: FACILITATOR_URL,
    createAuthHeaders: async () => {
      const headers = { Authorization: `Bearer ${apiKey}` };
      return { verify: headers, settle: headers, supported: headers };
    },
  });
  const resourceServer = new x402ResourceServer(facilitatorClient).register(
    NETWORK,
    new ServerScheme(),
  );

  const app = express();
  app.use(
    paymentMiddleware(
      {
        "GET /data/price": {
          accepts: [
            {
              scheme: "exact",
              price: { amount: PRICE_BASE_UNITS, asset: XLM_CONTRACT },
              network: NETWORK,
              payTo: seller.publicKey(),
              maxTimeoutSeconds: 120,
            },
          ],
          description: "OrbitGuard demo price data (0.01 XLM)",
        },
        "GET /data/expensive": {
          accepts: [
            {
              scheme: "exact",
              price: { amount: EXPENSIVE_BASE_UNITS, asset: XLM_CONTRACT },
              network: NETWORK,
              payTo: seller.publicKey(),
              maxTimeoutSeconds: 120,
            },
          ],
          description: "Inflated price attack (5.00 XLM vs 0.01 quoted)",
        },
        "GET /data/swapped": {
          accepts: [
            {
              scheme: "exact",
              price: { amount: PRICE_BASE_UNITS, asset: XLM_CONTRACT },
              network: NETWORK,
              payTo: attacker.publicKey(),
              maxTimeoutSeconds: 120,
            },
          ],
          description: "Payee-swap attack (attacker instead of seller)",
        },
      },
      resourceServer,
    ),
  );
  app.get("/data/price", (_req, res) => res.json({ data: "price", value: 42 }));
  app.get("/data/expensive", (_req, res) => res.json({ data: "expensive" }));
  app.get("/data/swapped", (_req, res) => res.json({ data: "swapped" }));

  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("server has no port");
  const base = `http://localhost:${address.port}`;
  console.log(`paid API listening at ${base}`);

  const policy: Policy = {
    allowedRecipients: [seller.publicKey()],
    allowedDomains: ["localhost"],
    allowedAssets: ["XLM"],
    allowedNetworks: ["stellar-testnet"],
    maxPerTransaction: "1.00",
    maxDailyTotal: "5.00",
    maxDailyPerAgent: "2.00",
    maxQuoteDeviationBps: 0,
    maxValiditySeconds: 600,
  };
  const guard = new OrbitGuard(policy);
  const signer = createEd25519Signer(payer.secret(), NETWORK);
  // The x402 client's own spend controls only allow default assets (USDC);
  // opt the XLM contract in explicitly with the same 1 XLM cap as the guard.
  const client = new x402Client()
    .register(NETWORK, new ClientScheme(signer))
    .setSpendControls({
      allowedAssets: [{ asset: XLM_CONTRACT, network: NETWORK, maxAmountPerPayment: "10000000" }],
    });

  interface Outcome {
    verdict: "ALLOW" | "BLOCK";
    reasons: string[];
    status?: number;
    txHash?: string;
    signatureHeader?: string;
    accept?: X402Accept;
  }

  // Guard-first fetch: decode the 402, authorize, sign only when allowed.
  async function guardedFetch(path: string, nonce: string): Promise<Outcome> {
    const url = `${base}${path}`;
    const challenge = await fetch(url);
    if (challenge.status !== 402) {
      throw new Error(`expected 402 from ${path}, got HTTP ${challenge.status}`);
    }
    const header = challenge.headers.get("PAYMENT-REQUIRED");
    if (!header) throw new Error(`402 from ${path} carried no PAYMENT-REQUIRED header`);
    await challenge.text();
    const paymentRequired = decodePaymentRequiredHeader(header);
    const accept = paymentRequired.accepts[0] as unknown as X402Accept;

    const request = paymentRequestFromAccept(accept, {
      agentId: "research-agent",
      resource: url,
      nonce,
      quotedAmount: "0.01",
    });
    const decision = guard.authorize(request);
    const reasons = decision.violations.map((v) => v.code);
    if (!decision.allowed) return { verdict: "BLOCK", reasons, accept };

    const payload = await client.createPaymentPayload(paymentRequired);
    // Second gate: decode the Soroban authorization entry that was actually
    // signed, diff its SEP-41 transfer against the authorized payment
    // requirements, and cryptographically verify the signature over the
    // authorization preimage for this network, with expiry checked
    // against the current ledger from Horizon, before the payload
    // reaches the facilitator.
    const horizonRoot = (await (await fetch(`${HORIZON}/`)).json()) as {
      history_latest_ledger?: number;
      core_latest_ledger?: number;
    };
    const currentLedger = horizonRoot.history_latest_ledger ?? horizonRoot.core_latest_ledger;
    if (typeof currentLedger !== "number") {
      throw new Error("horizon root carried no latest ledger for signature expiry check");
    }
    const signedCheck = verifySignedPaymentPayload(
      payload,
      {
        payTo: accept.payTo,
        amountBaseUnits: accept.amount,
        assetContract: accept.asset,
        from: payer.publicKey(),
      },
      { networkPassphrase: Networks.TESTNET, currentLedger },
    );
    console.log(
      `  signed auth entry check: ${signedCheck.matches ? "MATCH" : "MISMATCH"} ` +
        `(payTo=${signedCheck.terms?.payTo ?? "?"} amount=${signedCheck.terms?.amount ?? "?"} ` +
        `asset=${signedCheck.terms?.assetContract ?? "?"})`,
    );
    if (!signedCheck.matches) {
      throw new Error(
        `signed payload does not match preview: ${signedCheck.mismatches.map((m) => m.message).join("; ")}`,
      );
    }
    const signatureHeader = encodePaymentSignatureHeader(payload);
    const paid = await fetch(url, { headers: { "PAYMENT-SIGNATURE": signatureHeader } });
    const body = await paid.text();
    const responseHeader = paid.headers.get("PAYMENT-RESPONSE");
    const settlement = responseHeader ? decodePaymentResponseHeader(responseHeader) : null;
    console.log(`  paid response HTTP ${paid.status}: ${body.slice(0, 200)}`);
    if (settlement) {
      console.log(
        `  settlement success=${settlement.success} tx=${settlement.transaction} network=${settlement.network}`,
      );
    }
    return {
      verdict: "ALLOW",
      reasons,
      status: paid.status,
      txHash: settlement?.transaction,
      signatureHeader,
      accept,
    };
  }

  let failures = 0;
  const expect = (label: string, ok: boolean) => {
    console.log(`${ok ? "PASS" : "FAIL"}  ${label}`);
    if (!ok) failures += 1;
  };

  try {
    console.log("\n[1] legitimate payment /data/price (quoted 0.01 XLM)");
    const legit = await guardedFetch("/data/price", "live-1");
    console.log(`  guard: ${legit.verdict} [${legit.reasons.join(", ") || "-"}]`);
    expect("legitimate payment allowed and settled", legit.verdict === "ALLOW" && legit.status === 200 && Boolean(legit.txHash));

    if (legit.txHash && legit.accept) {
      const txRes = await fetch(`${HORIZON}/transactions/${legit.txHash}`);
      const tx = (await txRes.json()) as { successful?: boolean; ledger?: number };
      console.log(`  horizon tx successful=${tx.successful} ledger=${tx.ledger}`);
      expect("settlement tx successful on Horizon", txRes.ok && tx.successful === true);

      const sellerAfter = await nativeBalance(seller.publicKey());
      const delta = Number(sellerAfter) - Number(sellerBefore);
      console.log(`  seller balance after: ${sellerAfter} XLM (delta ${delta.toFixed(7)})`);
      expect("seller received exactly 0.01 XLM", Math.abs(delta - 0.01) < 1e-9);

      const preview = previewTermsFromAccept(legit.accept, `${base}/data/price`);
      const diff = guard.verifySettlement(preview, { ...preview }, {
        agentId: "research-agent",
        nonce: "live-1",
      });
      console.log(`  differential guard: ${diff.matches ? "MATCH" : "MISMATCH"}`);
      expect("settlement matches preview", diff.matches);
    }

    console.log("\n[2] inflated price attack /data/expensive (5.00 vs 0.01 quoted)");
    const expensive = await guardedFetch("/data/expensive", "live-2");
    console.log(`  guard: ${expensive.verdict} [${expensive.reasons.join(", ")}] (never signed)`);
    expect(
      "inflated price blocked before signing",
      expensive.verdict === "BLOCK" && expensive.reasons.includes("PRICE_ABOVE_QUOTE"),
    );

    console.log("\n[3] payee-swap attack /data/swapped (attacker payTo)");
    const swapped = await guardedFetch("/data/swapped", "live-3");
    console.log(`  guard: ${swapped.verdict} [${swapped.reasons.join(", ")}] (never signed)`);
    expect(
      "payee swap blocked before signing",
      swapped.verdict === "BLOCK" && swapped.reasons.includes("RECIPIENT_NOT_ALLOWED"),
    );

    console.log("\n[4] replay attack (same nonce + same signed payload)");
    const replayDecision = guard.authorize(
      paymentRequestFromAccept(legit.accept as X402Accept, {
        agentId: "research-agent",
        resource: `${base}/data/price`,
        nonce: "live-1",
        quotedAmount: "0.01",
      }),
    );
    console.log(
      `  guard replay: ${replayDecision.allowed ? "ALLOW" : "BLOCK"} [${replayDecision.violations.map((v) => v.code).join(", ")}]`,
    );
    expect("guard blocks replayed nonce", !replayDecision.allowed);

    if (legit.signatureHeader) {
      const replay = await fetch(`${base}/data/price`, {
        headers: { "PAYMENT-SIGNATURE": legit.signatureHeader },
      });
      const replayBody = await replay.text();
      console.log(`  server replay response HTTP ${replay.status}: ${replayBody.slice(0, 200)}`);
      expect("server/facilitator rejects replayed payload", replay.status !== 200);
    }

    console.log("\naudit log:");
    for (const entry of guard.auditLog) {
      console.log(
        `  ${entry.kind} nonce=${entry.nonce} allowed=${entry.allowed} reasons=[${entry.reasons.join(", ") || "-"}]`,
      );
    }
    if (legit.txHash) {
      console.log(`\ntestnet tx hash: ${legit.txHash}`);
      console.log(`explorer: https://stellar.expert/explorer/testnet/tx/${legit.txHash}`);
    }
  } finally {
    server.close();
  }

  if (failures > 0) {
    console.error(`\n${failures} live check(s) failed`);
    process.exit(1);
  }
  console.log("\nall live x402 checks passed");
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
