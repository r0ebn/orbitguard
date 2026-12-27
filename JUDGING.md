# Judging criteria map — Stellar Hacks: Full Orbit

Source: official DoraHacks hackathon page and Official Rules
(last updated 9 Dec 2026), re-verified 25 Dec 2026. Weights: Working
product 30, Innovation 25, Market fit 25, Code quality 20.
Tie-break: higher Working product score.
Ecosystem positioning re-checked 21 Dec 2026 against official Stellar
agentic-payments docs and OpenZeppelin smart account docs
(see ../research/STELLAR-ECOSYSTEM-2026-12-21.md).

| Criterion | Feature | Judge evidence | Status |
|---|---|---|---|
| Working product (30) | One-command demos + live x402 testnet payment + decision dashboard with on-chain receipt + interactive judge playground | `npm run demo:attack` (9 scenarios, exit-code gated), `npm run dashboard` playground evaluated server-side by the real guard (`POST /api/evaluate`), `npm run demo:x402`; testnet tx 5eb71a1a6e45e7fcbb26f147c028f5a373c1bde83f6451e03b750fa9b5e6b26a (18 Dec 2026, ledger 6307032) and re-run tx 88392a4214684d1b345bae5f53af751023f4ccf94563c717c38039fcc2cc92c8 (24 Dec 2026, ledger 6410388, signed auth entry MATCH, seller +0.0100000 XLM) and post-cryptographic-verification re-run tx f9e7865242ad913536320635d260534682defe3204bb5d009473062fdbdb9910 (27 Dec 2026, ledger 6462747, signed auth entry MATCH, seller +0.0100000 XLM); `docs/dashboard.png` | Done: live settlement, 8 attacks blocked in suite, playground ALLOW/BLOCK with reasons |
| Innovation (25) | Preflight checks on untrusted payment requirements (incl. seller-supplied Bazaar listings) + signed Soroban authorization entry diff before facilitator + preview-vs-settlement differential guard + hash-chained audit | Untrusted Bazaar listing scenario blocked under the per-payment cap (passes a spendControls-style cap alone); `verifySignedPaymentPayload` extracts SEP-41 transfer from the signed auth entry and catches swapped payTo / inflated amount / wrong asset contract in tests; differential tests; audit tamper tests (edit/delete/reorder detected) | Done |
| Market fit (25) | 5-line integration for agent developers; honest positioning next to built-in spendControls and OpenZeppelin context rules/policies; judge-readable dashboard and playground | README usage, comparison table, roadmap with MPP explicitly not claimed; guard-first example client | Done |
| Code quality (20) | Zero-dependency policy core, 56 tests incl. 10,000-request deterministic fuzz (seed 20261221, 0 escapes, 0 false blocks), CI, MIT, SECURITY.md threat model, no secrets in repo | `npm test` 56/56 green; `npm run fuzz`; `.github/workflows/ci.yml` (npm ci, test, demo:attack, fuzz); LICENSE | Done |

No weighted criterion is left without a scored feature. Claims kept honest:
testnet-proven only, no mainnet-ready claim, no MPP support claim,
post-settlement mismatch is detection/audit rather than a block, and
OrbitGuard complements rather than replaces OpenZeppelin smart account
policies. Re-check this map against the built product before submission
(target 27–28 Dec, doom's word).
