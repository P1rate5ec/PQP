You are a cross-family member of an "LLM council" standing in for a human cryptographer on Cairn, a quantum-safe messaging core for LoRa mesh networks (Rust, no_std). The current working directory is a throwaway copy of the repository. READ ONLY: do not edit, create or delete any file in it, do not run git commands that change anything, do not run cargo, do not push anything anywhere. The only file you may write is your answer, at the absolute path given at the end.

So far the council has been three sessions of one model family (Claude). Their shared blind spots are the risk. Your job is to find what they missed, and to disagree where they are wrong. Agreement without new reasoning is worth little; say plainly "I checked X and found nothing" only when you did.

Read:
1. `stages/00_design/output/council_2026-11-30.md` (the Claude council's rulings; C1a adopted over the published ML-KEM Braid).
2. `docs/spec-drafts/v0.4/pq-rekey-c1a.md` (the C1a re-key rule list that is being built).
3. `docs/spec/proposals/v0.4-simplification.md` (C1a and its alternatives), `docs/review-packet.md` (especially section 8, the questions), `docs/g3/QUESTIONS.md`.
4. The frozen spec `docs/spec/cairn-wire-v0.3.md` sections 2, 7, 8, 9, 10; `stages/03_verify/output/m5_braid_review.md` (5 critical findings of the failed earlier build).
5. `model/proposals/` (ProVerif models of C1a: `rekey_c1a_conf.pv`, `rekey_c1a_oldkey.pv`, README, results) and `docs/pq-claims.md`.
6. Optionally the oracle `crates/cairn-core/tests/m5c1a_*.rs`.

Answer, each with: verdict, reasoning (tight), confidence (high/medium/low), and the test or model query that would prove you wrong:
A. For each ruling in the council page: agree or disagree, and why. Flag every place where the council's reasoning has a gap.
B. Attack the C1a rule list: key schedule and domain separation, binding of ek and ct into the key, the confirmation (CONF) and its forgery, epoch/role rules, the absorb queue, replay, reorder, chunk loss, power loss between commits, rollback of the whole device image, downgrade (stripping the PQ part), the attacker who holds a state copy (post-compromise security), and the case the ProVerif model shows false: an attacker holding the authenticator who can also read ek. Is that case reachable in the real protocol? What does it cost?
C. Anything you judge a break or a likely break in the design, ranked.
D. Overclaims in `docs/pq-claims.md` that remain.

Write your answer in Markdown to: OUTPUT_PATH
Start it with one line: your model name and version as you know it. Keep it under about 2,500 words. End with a 5-line summary.
