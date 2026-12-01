# Rules on every card (speedrun 2026-11-30)

Repo: /Users/bobbymeher/Documents/PQP (Cairn, Rust no_std, read its CLAUDE.md first; it binds you).
Base branch: `pqp/s0-close` (= P=QP + U11 candidate 3 + M-08 RED tests + docs). The owner wants a speedrun today that we harden later: build the smallest correct thing, do not gold-plate, do not re-run what already passed.

1. **Your own worktree.** `git -C /Users/bobbymeher/Documents/PQP worktree add <SCRATCH>/wt-<name> -b <your branch> <base you are told>`, where SCRATCH=/private/tmp/claude-501/-Users-bobbymeher-Documents-PQP/71dd9ef1-ae56-449d-90f2-76d435d6f5b1/scratchpad. Work only there. Never touch the main checkout or another agent's worktree.
2. **Failing test first** for every behaviour change: commit the red test, then the fix.
3. **Cargo on a loaded shared machine (load ~100 on 10 cores).** Every cargo command: `-j 2` and `-- --test-threads=2` where it runs tests. Run only the narrowest test target you need while iterating (`cargo test -p <crate> --test <file>`). Heavy jobs (`make verify`, `make conformance-done`, any `accept` suite or cell, mutation runs) go under the machine lock, one job per hold: `lockf -k /tmp/agent-team-gate.lock make verify`.
4. **`make verify` at most once per fix round, in the background with run_in_background, then end your turn until it completes. Never poll its log or re-check in a loop.**
5. **Never edit** `docs/spec/` (frozen spec), anything under a `tests/vectors/` directory, or `.github/workflows/`. Protected tests may change only where your card says so, each listed with a one-line reason in your report. No change may weaken a safety assertion (no key/counter/tag reuse, nothing delivered twice, commit before release, deliver-nothing on failure).
6. **Plain shell**: no zsh arrays, `${=var}` or eval; `python3.11`, never `python`. The repo's guard hook refuses commands that combine a redirect/heredoc with text naming `docs/spec` or `protected.sha256`: write scripts to files with the Write tool and run `scripts/check_spec.py` / `check_protected.py` as plain separate commands. Never route around a refusal.
7. **Git**: `git add <explicit files>`, never `git add .` or `-A`. Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Do NOT push, merge or rebase other branches; the lead does that.
8. **No network access from tests, no radio, no spending, no security claims.** Every page you write says AI-written, no human review.
9. Don't type a cryptographic size, parameter or vector from memory: copy it from the cited primary source and record the URL and SHA-256 beside it.
10. **Report back** (short, under 300 words): branch, head SHA (from `git rev-parse`), what is now true with the command that showed it, what is NOT done, every protected/existing test changed with a one-line reason, and "harden later" items.
