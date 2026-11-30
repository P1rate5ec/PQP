# 2026-11-30: offline bitcoin design session

AI-written; no human review. Design only: no code, no install, no spending, no push.

- Branch `pqp/btc-design` from `pqp/s0-close`, worktree in the session scratchpad.
- Read: `cairn-wallet-link` README and lib docs, root README "Parked", `cairn-registry` README, `docs/pq-claims.md`, the design report's airtime section, `capabilities.md`, `internet-slice.md`, the Stage 1 plan for the unit format.
- Checked: `which bitcoind elementsd bitcoin-cli elements-cli` found none. Nothing installed.
- Research: BIPs 125, 141, 143, 144, 174, 341, 370 (pinned commit) and 360; Bitcoin Core 28.0 release notes; Elements PSET; BC-UR BCR-2020-005 and 006; Jade RPC docs and README; LWK licence; Blockstream Satellite docs and Bitcoin Satellite releases; BTC Mesh, txTenna, Locha Mesh. Licences from the GitHub and crates.io APIs. SHA-256 of each fetched file is in the plan's section 6.
- Measured: Liquid transaction sizes from 12 blocks through the Esplora API (a 1-input, 2-blinded-output payment is about 9 kB). Airtime from a Python port of `cairn-airtime`'s formula, which reproduces the design table's reference values.
- Output: `docs/superpowers/plans/2026-11-30-offline-bitcoin.md`.
- Not done: B0-U0 review; the type 0x03 draft; any code.
