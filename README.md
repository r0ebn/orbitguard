<p align="center"><img src="docs/logo.png" alt="Signet402 logo" width="180"></p>

# Signet402

**Preflight policy checks for untrusted x402 payment requirements on Stellar.**

Signet402 checks untrusted x402 payment requirements before an agent signs
the Soroban authorization entry, enforcing operator policy beyond the
built-in per-payment cap, then diffs the settled SEP-41 transfer against the
previewed terms. Agents that pay per API call are one swapped `payTo`,
inflated price, or replayed request away from draining their wallet: the
official Stellar x402 guide itself warns that Bazaar discovery listings are
seller-supplied and must be treated as untrusted data, and its built-in
protection, `spendControls`, is a per-payment maximum enforced at signing.
A listing that swaps `payTo` while staying under that cap passes
`spendControls`; Signet402 blocks it.

Signet402 complements OpenZeppelin smart account policies (context rules,
signers, policies such as `spending_limit`), which enforce limits on chain,
by validating the HTTP context those policies cannot see: the quote, the
resource domain, and the discovery listing. It does not replace them, and it
does not claim to prevent every attack; see [SECURITY.md](SECURITY.md) for
the threat model and honest limits.

Built for Stellar Hacks: Full Orbit (Dec 2026), targeting Stellar's 2026
agentic payments stack (x402 exact scheme, facilitator verify/settle, fee
sponsorship). Testnet-proven (`stellar:testnet`); no real funds required to
run. Not mainnet-ready: the mainnet path is documented below, not claimed.

## Who it is for

Developers and operators of AI agents that pay per API call over x402 on
Stellar, who need operator policy (allowlists, caps, quote checks) enforced
before the agent signs, not just a per-payment maximum at signing time.

## What it checks

Before signing (`authorize`), against the payment requirements:

- **Allowlist** — `payTo` account and resource domain (subdomains allowed,
  lookalike domains rejected)
- **Limits** — per-transaction, per-agent daily, and global daily caps,
  with optional per-agent overrides, plus an optional velocity cap
  (max payments per agent per minute) against drain-by-many-small-payments
- **Price vs quote** — charged amount may not exceed the quoted price beyond
  a configurable basis-point tolerance
- **Asset & network** — exact allowlist match (e.g. USDC on `stellar:testnet`;
  the policy label `stellar-testnet` maps to the CAIP-2 id `stellar:testnet`,
  and `stellar-pubnet` would map to `stellar:pubnet`)
- **Replay & expiry** — a nonce that already paid can never pay again;
  expired requests, stale quotes, and far-future expiries are rejected

After signing, before the payload reaches the facilitator
(`verifySignedPaymentPayload`):

- Decodes the Soroban authorization entry inside the exact-scheme payload
  and extracts the SEP-41 `transfer(from, payTo, amount)` it authorizes,
  plus the asset contract and signing credentials
- Any divergence from the previewed payment requirements (swapped `payTo`,
  inflated amount, wrong asset contract, wrong sender, unsigned entry,
  extra sub-invocations) is a mismatch: do not send the payload

After settlement (`verifySettlement`) — the differential guard:

- Recipient, asset, network, or domain different from the preview → mismatch
- Settled amount higher than previewed → mismatch (lower is only noted)
- Post-settlement mismatch is detection and audit, not a block: settled
  funds cannot be un-settled by the guard. It is recorded in the audit log
  and can halt the agent or refuse the next payment.

Every decision lands in a SHA-256 hash-chained audit log.
`guard.verifyAuditLog()` detects edited, deleted, inserted, or reordered
entries; anchor `guard.auditHead()` externally to also detect truncation
(tamper-evident, not tamper-proof — see SECURITY.md).

Amounts are decimal strings parsed to BigInt minor units at Stellar's
7-decimal precision, so floating-point rounding cannot smuggle an
over-limit payment through. Blocked attempts never burn a nonce or budget,
so a corrected retry can still succeed.

## How to run

Requires Node.js 22+ (native TypeScript support). The policy core
(`src/policy.ts`, `src/differential.ts`, `src/guard.ts`, `src/x402.ts`) has
zero dependencies; signed-payload verification (`src/authentry.ts`) uses
`@stellar/stellar-sdk`, and the live demo uses the official x402 packages.
CI (`.github/workflows/ci.yml`) runs `npm ci`, `npm test`,
`npm run demo:attack`, and `npm run fuzz` on Node 22.

```sh
npm install
npm test            # 56 tests: legitimate payments pass, attacks blocked
npm run demo        # offline: one legitimate payment + four attacks + mismatch
npm run demo:x402   # live Stellar testnet: paid API + guarded agent client
npm run demo:attack # one-command attack suite + decision dashboard (dashboard.html)
npm run dashboard   # dashboard + judge playground at http://127.0.0.1:4173
npm run fuzz        # 10,000 deterministic mutated requests, zero escapes
```

### Live testnet demo (`npm run demo:x402`)

Throwaway accounts only, no real funds, nothing to configure:

1. Generates an agent (payer) and seller account, funds both via Friendbot.
2. Serves an Express API with three x402-paid routes (`exact` scheme,
   OpenZeppelin "Built on Stellar" testnet facilitator, sponsored fees):
   `/data/price` at 0.01 XLM to the seller, `/data/expensive` at 5.00 XLM
   (inflated-price attack), `/data/swapped` paying an attacker account
   (payee-swap attack). Facilitator verify/settle runs through
   OpenZeppelin Channels with fee sponsorship for the payer (the network
   fee is sponsored; the payment itself still moves, and classic accounts
   still need base reserves). The facilitator API key comes from
   `FACILITATOR_API_KEY` or is generated free from the testnet endpoint and
   kept in memory only.
3. The agent client decodes each `402 PAYMENT-REQUIRED` challenge and runs
   Signet402 **before signing**. Blocked payments are never signed or sent.
   After signing, it decodes the Soroban authorization entry in the payload
   and diffs the signed SEP-41 transfer against the payment requirements
   before sending anything to the facilitator.
4. The legitimate payment settles on testnet; the script verifies the
   transaction on Horizon, checks the seller received exactly 0.01 XLM,
   diffs settlement against preview, and shows a replayed payload being
   rejected by both the guard nonce and the server/facilitator.

The demo charges native XLM through its SEP-41 Stellar Asset Contract
(`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`) so it stays
one-command reproducible: Friendbot funds the payer, no USDC trustline or
faucet needed. To charge USDC instead, swap in the testnet USDC contract
(`CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA`) and set
`allowedAssets: ["USDC"]`; the guard logic is identical.

Verified runs: 18 Dec 2026 legitimate payment settled in testnet tx
`5eb71a1a6e45e7fcbb26f147c028f5a373c1bde83f6451e03b750fa9b5e6b26a`
(ledger 6307032, seller +0.01 XLM exactly). Re-run 24 Dec 2026 after the
signed auth-entry gate was added: signed auth entry check MATCH, payment
settled in tx
`88392a4214684d1b345bae5f53af751023f4ccf94563c717c38039fcc2cc92c8`
(ledger 6410388, Horizon successful, seller +0.0100000 XLM exactly);
inflated price blocked with `PRICE_ABOVE_QUOTE` + limit violations, payee
swap blocked with `RECIPIENT_NOT_ALLOWED`, replay blocked with
`REPLAY_NONCE` and rejected by the facilitator. Explorer:
https://stellar.expert/explorer/testnet/tx/88392a4214684d1b345bae5f53af751023f4ccf94563c717c38039fcc2cc92c8
Re-run 27 Dec 2026 after cryptographic signature verification was added
(Ed25519 over the authorization preimage, public-key binding, expiration
ledger, explicit network passphrase): signed auth entry check MATCH,
payment settled in tx
`f9e7865242ad913536320635d260534682defe3204bb5d009473062fdbdb9910`
(ledger 6462747, Horizon successful, seller +0.0100000 XLM exactly);
inflated price, payee swap, and replay blocked as before. Explorer:
https://stellar.expert/explorer/testnet/tx/f9e7865242ad913536320635d260534682defe3204bb5d009473062fdbdb9910

## Decision dashboard, attack suite & judge playground

`npm run demo:attack` runs nine scenarios through a real guard instance —
one legitimate payment plus an untrusted Bazaar listing that swaps `payTo`
while staying under the per-payment cap, payee swap, price inflation after
quote, over-limit charge, replay, lookalike domain, expired request, and a
settlement that charges more than the preview — and writes a self-contained
`dashboard.html` (no external assets, opens from `file://`) showing every
ALLOW/BLOCK verdict with its machine-readable reasons, the active policy,
and the on-chain receipt. The receipt is the verified live testnet
settlement above; when Horizon is reachable the script re-verifies it live
and labels it as such, otherwise it labels it as recorded. The command
exits non-zero if any attack is ever allowed, so it doubles as a regression
gate.

`npm run dashboard` serves the same page at http://127.0.0.1:4173 with an
interactive judge playground: paste your own payment request JSON, edit any
field, or pick an attack preset (including the untrusted Bazaar listing,
replay, and velocity burst). Verdicts come from the real Signet402 running
server-side via `POST /api/evaluate`, never from duplicated browser logic,
and each evaluation starts from fresh guard state (replay and velocity
presets seed their history first). Adding a `settlement` object beside
`request` also runs the preview-vs-settlement differential check. The
static `dashboard.html` keeps the playground section visible but disabled
and says why, rather than faking evaluation in the browser.

![Signet402 decision dashboard: 1 allowed, 8 blocked with reasons, on-chain receipt](docs/dashboard.png)

## Fuzz evidence

Deterministic mutation fuzzing (`npm run fuzz`, seed 20261221, fixed clock):
10,000 generated requests, legitimate ones must pass, mutated attacks must
be blocked or flagged. Measured run on 21 Dec 2026: 622ms, zero escapes,
zero false blocks. The same 10,000-request run is part of `npm test`.

| Category | Total | Failures |
|---|---:|---:|
| legitimate | 2,530 | 0 wrongly blocked |
| recipient-swap | 757 | 0 escaped |
| price-inflation | 733 | 0 escaped |
| lookalike-domain | 752 | 0 escaped |
| replay | 752 | 0 escaped |
| expiry | 718 | 0 escaped |
| asset-swap | 774 | 0 escaped |
| network-swap | 738 | 0 escaped |
| over-limit | 755 | 0 escaped |
| velocity-burst | 713 | 0 escaped |
| settlement-mismatch | 778 | 0 escaped |

These are generated mutations against the policy oracle, not live traffic;
the live evidence is the testnet settlement above.

## How Signet402 sits next to the built-in controls

Based on public Stellar and OpenZeppelin documentation as of 21 Dec 2026:

| Capability | x402 client `spendControls` | OpenZeppelin smart account policy | Signet402 |
|---|---|---|---|
| Per-payment amount cap | Yes, at signing | Yes, `spending_limit` per ledger window | Yes |
| Daily / per-agent caps | No | Per-period on chain | Yes, off chain |
| `payTo` allowlist vs listing/quote | No | Context rule scopes contract calls | Yes, incl. untrusted Bazaar listing check |
| Price vs HTTP quote, resource domain | No (no HTTP context) | No (no HTTP context) | Yes |
| Replay nonce, velocity cap | No | Ledger-window limits | Yes |
| Signed auth entry vs preview diff + cryptographic signature verification | No | Enforced by authorization itself | Yes, before facilitator: Ed25519 over the authorization preimage, public-key binding, expiration and network checks |
| Settled transfer vs preview audit | No | No | Yes, detection/audit |
| Hash-chained decision log | No | On-chain events | Yes |

The layers are complementary: smart account context rules enforce limits
inside on-chain authorization; Signet402 validates the untrusted HTTP
context before signing and audits afterwards.

## Roadmap (not claimed as supported)

- **MPP**: Stellar's Machine Payments Protocol (charge and session
  intents) is not supported or tested here. A charge-intent adapter maps
  naturally onto the same policy model; session commitments need their own
  guard design. Both are roadmap, not features.
- **Context rule export**: exporting an Signet402 policy as an
  OpenZeppelin context rule specification (allowed token, spending limit
  per ledger window, validity) with the off-chain-only parts (quote,
  domain, listing) marked as such.
- **Mainnet path**: explicit RPC endpoint, USDC trustline for classic
  accounts, low-balance dedicated agent account, facilitator API key, and
  persisted guard state. Documented, not exercised; all evidence here is
  `stellar:testnet`.

## Usage

```ts
import { Signet402 } from "./src/index.ts"; // OrbitGuard remains as a backward compatible alias

const guard = new Signet402({
  allowedRecipients: ["G...seller account..."],
  allowedDomains: ["api.example.com"],
  allowedAssets: ["USDC"],
  allowedNetworks: ["stellar-testnet"],
  maxPerTransaction: "1.00",
  maxDailyTotal: "5.00",
  maxDailyPerAgent: "2.00",
  maxQuoteDeviationBps: 0,
  maxValiditySeconds: 600,
  maxPaymentsPerMinutePerAgent: 20, // optional velocity cap
});

const decision = guard.authorize({
  agentId: "research-agent",
  recipient: "G...seller account...",
  resource: "https://api.example.com/data/price",
  amount: "0.50",
  asset: "USDC",
  network: "stellar-testnet",
  nonce: "unique-payment-id",
  expiresAt: Math.floor(Date.now() / 1000) + 300,
  quotedAmount: "0.50",
});

if (!decision.allowed) {
  console.log(decision.violations); // [{ code: "PRICE_ABOVE_QUOTE", message: "..." }]
}
```

## Status

Session 1 (core): policy engine, differential guard, audit log, tests, demo.
Session 2 (live x402): paid API + guard-first agent client on Stellar
testnet with on-chain settlement evidence (tx above), attack routes blocked
before signing, replay rejected.
Session 3 (dashboard): one-command attack suite, self-contained decision
dashboard with allow/block reasons, active policy, and Horizon-re-verified
on-chain receipt, plus SVG/PNG snapshot evidence (`docs/dashboard.png`).
Session 4 (hardening, 21 Dec 2026): 10,000-request deterministic fuzzing
with zero escapes, interactive judge playground evaluated by the real
guard server-side, hash-chained tamper-evident audit log, per-agent
velocity cap, untrusted Bazaar listing scenario, signed Soroban
authorization entry verification before the facilitator, CI, and
[SECURITY.md](SECURITY.md) threat model. 56/56 tests green. Next: polish,
then submission packaging at the author's word.

## License

MIT
