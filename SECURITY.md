# OrbitGuard threat model

OrbitGuard is a client-side policy firewall for an AI agent that pays APIs
over x402 on Stellar. It decides, before the agent signs, whether a payment
request matches the owner's declarative policy, and afterwards whether the
settled terms match the previewed terms.

## Assets

- The agent wallet's funds (testnet in this submission; the guard logic is
  network-agnostic and the policy pins the allowed network).
- The owner's spend intent: who may be paid, for what, how much, how often.
- The decision audit log, used after the fact to explain every allow/block.

## Attackers and attacks in scope

A malicious or compromised API server, a man-in-the-middle on the 402
challenge, or a prompt-injected agent can try to:

| Attack | Guard response |
|---|---|
| Swap the payee account in the 402 challenge | Recipient allowlist, `RECIPIENT_NOT_ALLOWED` |
| Inflate the price after the quote | Quote deviation cap (bps), `PRICE_ABOVE_QUOTE` |
| Charge above owner limits | Per-transaction, per-agent daily, global daily caps |
| Drain by many small payments | Optional velocity cap per agent per minute, `VELOCITY_LIMIT` |
| Replay a payment that already went through | Nonce registry, `REPLAY_NONCE` (kept across days) |
| Lookalike domain (`api.example.com.evil.test`) | Exact-or-subdomain host match, `DOMAIN_NOT_ALLOWED` |
| Wrong asset or network (e.g. mainnet instead of testnet) | Exact allowlists, `ASSET_NOT_ALLOWED` / `NETWORK_NOT_ALLOWED` |
| Expired, stale-quote, or far-future-expiry requests | `EXPIRED`, `QUOTE_EXPIRED`, `EXPIRY_TOO_FAR` |
| Float-rounding smuggling at amount boundaries | Decimal strings parsed to BigInt minor units at Stellar's 7-decimal precision |
| Settle for different terms than previewed | Preview-vs-settlement differential guard (recipient, amount increase, asset, network, domain) |
| Rewrite the decision log after an incident | SHA-256 hash-chained audit entries; `verifyAuditLog()` detects edits, deletions, insertions, and reordering |

Blocked attempts never burn a nonce or budget, so a corrected retry can
still succeed; only allowed payments consume nonce, budget, and velocity.

## Out of scope / honest limits

- **Compromised agent signing key.** If the attacker holds the key, they do
  not need the agent. OrbitGuard is a policy layer, not key custody.
- **Misconfigured policy.** An allowlist that includes the attacker, or
  limits set above the owner's real intent, will faithfully allow bad
  payments. Empty allowlists deny everything (fail closed).
- **Hash chain is tamper-evident, not tamper-proof.** Anyone who can rewrite
  the whole log can recompute a consistent chain, and truncating the tail
  leaves a valid prefix. Anchor `guard.auditHead()` somewhere the attacker
  cannot rewrite (another service, a signed checkpoint, an on-chain memo)
  to detect truncation and wholesale replacement.
- **In-memory state.** Nonces, spend, and velocity live in the guard
  instance. Restarting the agent resets daily spend and velocity (nonces
  reset too), so production deployments should persist state or run one
  long-lived guard per wallet.
- **Facilitator and chain trust.** Settlement finality, facilitator honesty,
  and Stellar consensus are assumed; the differential guard checks the terms
  it is shown, so feed it the settled transaction's real terms.
- **Playground server** (`npm run dashboard`) is a localhost demo under the
  demo policy with fresh state per evaluation. It holds no keys and cannot
  move funds; do not expose it as a production authorization service
  without authentication and rate limiting.

## Secrets

No secrets in this repository. The live testnet demo generates throwaway
Friendbot accounts and a free testnet facilitator key at runtime, kept in
memory (or `FACILITATOR_API_KEY` from the environment). Testnet only; no
real funds are required or used.
