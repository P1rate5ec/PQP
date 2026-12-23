.PHONY: verify findings claims claims-long build-esp32s3 model model-roles model-pq braid-pin push-check conformance conformance-done conformance-list accept-smoke accept demo accept-heldout accept-10k accept-scale planted-faults planted-faults-check model-contacts wear kani

# Gate for every task. Every cargo line uses --locked, so a stale Cargo.lock
# fails instead of being rewritten. The bare-metal line builds the whole
# workspace except the host-only simulator, so a new crate is covered by
# default; the pairing-frodo feature (vendored no_std + alloc FrodoKEM) and cairn-core's
# pairing feature, which enables it, have their own test, clippy and bare-metal lines. `cargo fmt --check` without --all formats the workspace members only:
# `--all` would also reach the vendored third-party crate, which is excluded from the
# workspace. Do not reformat it. Its SHAKE path was rewritten to safe Rust on
# 2026-11-20 (vendor/README.md); the AES and OpenSSL features were left as upstream.
# `cargo deny --all-features` checks the optional dependency tree too.
# conformance-pairing/ (ruling of 2026-11-26, item 2) is a host-only package
# outside the workspace, whose one test file holds the heap-scan allocator; it
# runs whole, and has its own licence and advisory line.
# conformance/tests/m2_heap_scan.rs (the session heap scan, with the M7R-4
# and M7FR-2 units) runs in the test and the release profile, as the reviews
# ran it (M7 slice review, M7S-2), and once more without incremental
# compilation, a third stack layout (finding HSR-1). The store's conformance suites (m1,
# m1_rulings, m1_rulings_reads) are in the gate too (M1-F15, ruling 7 of
# 2026-11-26); the other conformance milestone tests stay with
# `conformance-done`.
verify:
	cargo fmt --check
	cargo fmt --manifest-path conformance/Cargo.toml --check
	cargo fmt --manifest-path conformance-pairing/Cargo.toml --check
	cargo clippy --manifest-path conformance-pairing/Cargo.toml --all-targets --locked -- -D warnings
	cargo test --manifest-path conformance-pairing/Cargo.toml --locked
	cargo clippy --workspace --all-targets --locked -- -D warnings
	cargo test --workspace --locked
	cargo test -p cairn-primitives --features pairing-frodo --locked
	cargo test -p cairn-core --features pairing --locked
	cargo test -p cairn-core --features pairing,test-hooks --locked
	cargo test -p cairn-mailbox --features pairing --locked
	cargo test --manifest-path conformance/Cargo.toml --locked --test spec_reader
	cargo test --manifest-path conformance/Cargo.toml --locked --test m2_heap_scan
	cargo test --manifest-path conformance/Cargo.toml --locked --release --test m2_heap_scan
	CARGO_INCREMENTAL=0 cargo test --manifest-path conformance/Cargo.toml --locked --test m2_heap_scan
	cargo test --manifest-path conformance/Cargo.toml --locked --test m1 --test m1_rulings --test m1_rulings_reads
	cargo build --workspace --exclude cairn-sim --exclude cairn-accept --exclude cairn-relay --exclude cairn-pairing-app --target riscv32imac-unknown-none-elf --locked
	cargo build -p cairn-primitives --features pairing-frodo --target riscv32imac-unknown-none-elf --locked
	cargo build -p cairn-core --features pairing --target riscv32imac-unknown-none-elf --locked
	cargo deny --locked --all-features check licenses advisories bans sources
	cargo deny --manifest-path conformance-pairing/Cargo.toml --locked check licenses advisories bans sources
	cargo clippy -p cairn-primitives --all-targets --features pairing-frodo --locked -- -D warnings
	cargo clippy -p cairn-core --all-targets --features pairing --locked -- -D warnings
	cargo clippy -p cairn-core --all-targets --features pairing,test-hooks --locked -- -D warnings
	cargo clippy -p cairn-mailbox --all-targets --features pairing --locked -- -D warnings
	python3.11 scripts/check_baremetal_graph.py
	python3.11 scripts/check_shake_zeroize.py
	python3.11 scripts/check_entropy_sites.py
	python3.11 scripts/r7_budget.py docs/spec/cairn-wire-v0.3.md
	python3.11 scripts/run_py_tests.py
	python3.11 scripts/check_spec.py docs/spec
	python3.11 scripts/check_protected.py --require-core protected.sha256
	$(MAKE) --no-print-directory findings
	$(MAKE) --no-print-directory claims

# Every review finding mapped to the check that would catch it coming back
# (conformance/findings.toml; unit "A: every finding a test", 2026-12-11).
# Runs in about two seconds, so `verify` calls it.
findings:
	python3.11 scripts/check_findings.py

# Mutation tests on the decision paths (unit "B", 2026-12-11; AI-written, no
# human review). Not part of `verify`: a full run takes hours. The files are
# listed in .cargo/mutants.toml; each group below selects its files by name (-F) and runs
# the test targets that exercise them, two jobs at a time. A shared machine
# takes the lock per group: `flock /tmp/agent-gate.lock make mutants GROUP=rekey`.
# GROUP=all runs every group in order of risk. Results: target/mutants/<group>/.
# MUTANTS_ARGS=--iterate re-tests only the mutants not caught by the last run.
MUTANTS_GROUPS = rekey frame store chunk resync link ratchet
MUTANTS = CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only \
	cargo mutants --jobs 2 --jobserver-tasks 2 --no-shuffle $(MUTANTS_ARGS)
# Which mutants (-p, -F; the store's tests need its test-util feature) and which test targets build and run (T_: `lib` is the
# unit tests, other names are integration test files; empty means the
# package's whole suite). Targets go to cargo as -C, so the build is narrowed
# too, not only the run.
MUT_rekey = -p cairn-core -F '^crates/cairn-core/src/rekey/'
T_rekey = lib m5c1a_chunks m5c1a_ekcheck m5c1a_epochs m5c1a_kdf m5c1a_power m5c1a_queue \
	m5c1a_routing m5c1a_secrets m5_wire findings_m5_f8 mutants_rekey
MUT_frame = -p cairn-core -F '^crates/cairn-core/src/frame.rs'
T_frame = lib decode_fuzz epoch0 m2_receive m4b_review protocol_vectors review_m2 review_m2_fix m2_send_and_state mutants_frame
MUT_store = -p cairn-store --features test-util -F '^crates/cairn-store/'
T_store =
MUT_chunk = -p cairn-chunk -F '^crates/cairn-chunk/'
T_chunk =
MUT_resync = -p cairn-core -F '^crates/cairn-core/src/resync'
T_resync = lib rule_b u4_capped_driver m4b_session m4b_review m2_receive kept_derivations \
	review_m2 review_m2_fix c7_followups protocol_vectors mutants_resync
MUT_link = -p cairn-mailbox -p cairn-relay --test-package cairn-mailbox,cairn-relay -F '^crates/cairn-(mailbox|relay)/'
T_link =
MUT_ratchet = -p cairn-core -F '^crates/cairn-core/src/(ratchet|session)/'
T_ratchet = lib node_ratchet m4b_session m4b_review kept_derivations m2_send_and_state rule_b \
	s1a_gap_tests review_m2 mutants_ratchet
mut_targets = $(foreach t,$(T_$(1)),$(if $(filter lib,$(t)),-C --lib,-C --test=$(t)))

.PHONY: mutants
mutants:
	@test -n "$(GROUP)" || { echo "mutants: set GROUP to one of: $(MUTANTS_GROUPS) all"; exit 1; }
	@if [ "$(GROUP)" = all ]; then \
		for g in $(MUTANTS_GROUPS); do $(MAKE) --no-print-directory mutants GROUP=$$g || exit 1; done; \
	else \
		mkdir -p target/mutants; $(MUTANTS) $(MUT_$(GROUP)) $(call mut_targets,$(GROUP)) \
			-o target/mutants/$(GROUP) -- -- --test-threads=2; rc=$$?; \
		case $$rc in 0|2|3) ;; *) exit $$rc;; esac; \
	fi

# Every status line of the README's status section and of docs/status.md
# mapped to the command that checks it or the file that records it
# (docs/claims.toml; unit "harness: no page may say more than a passing
# command", 2026-12-11). The cheap set runs in about a second, so `verify`
# calls it; `make claims-long` also runs the expensive commands (model, cargo).
# A probe on a git ref this clone lacks prints SKIP; a skip is not a pass.
claims:
	python3.11 scripts/check_claims.py

claims-long:
	python3.11 scripts/check_claims.py --long

# Flash wear (IMPOSSIBLE.md, "Hot-record flash wear"; AI-written, no human
# review). Not part of `verify`: it fails today, on purpose. Runs the workload
# test crates/cairn-flash/tests/wear.rs on the simulated NOR part, reads the
# bytes programmed and the sectors erased per frame, and prints the years of
# life of the most erased sector at 1,000 frames a day. Exit 0 at 5 years or
# more, 1 under it, 2 when the run gave no figure. A layout option is judged
# by this command. The figure of record: stages/03_verify/output/flash_wear.md.
wear:
	python3.11 scripts/flash_wear.py

# Bounded model checking with Kani (unit of 2026-12-22, AI-written, no human
# review, not a security claim). Not part of `verify`: Kani is a development
# tool with its own pinned nightly, installed by `cargo install --locked
# kani-verifier` and `cargo kani setup` (docs/sessions/2026-12-22-finish.md,
# "Installs"); the repository's 1.99.1 is unchanged. The harnesses are the
# `kani_proofs` modules under `#[cfg(kani)]`, so the ordinary build never sees
# them and Cargo.lock gains nothing. `-Z stubbing` replaces zeroize's
# inline-assembly barrier, which Kani cannot model. Each harness, its bound
# and its result: stages/03_verify/output/2026-12-22-kani.md.
KANI_CRATES = cairn-chunk cairn-core cairn-mailbox cairn-store
kani:
	set -e; for c in $(KANI_CRATES); do (cd crates/$$c && cargo kani -Z stubbing --output-format=terse); done

# Xtensa build check (plan unit P3-FLASH, 2026-11-30). Not part of `verify`:
# it needs the Espressif toolchain (`espup install --targets esp32s3`, the
# `esp` channel, Xtensa Rust 1.97.0.0, not the pinned 1.99.1) and builds core
# and alloc from source. Release only: the debug build stops in the Xtensa
# LLVM backend ("Cannot select") on libcrux-ml-kem 0.0.11. A compile check:
# nothing is linked, flashed or run.
build-esp32s3:
	cargo +esp build --release -j 2 -p cairn-core -p cairn-flash --target xtensa-esp32s3-none-elf -Zbuild-std=core,alloc --locked --target-dir target/esp32s3

# Symbolic model (Task 3). Not part of `verify`, because ProVerif is not on
# every machine; see model/README.md for how to install it.
PROVERIF ?= proverif
MODELS = model/pairing_p1.pv model/pairing_p2a.pv model/pairing_p2b.pv model/pairing_p2c.pv \
         model/pairing_p3_optical.pv model/pairing_p3_sas.pv model/pairing_p3_roles.pv model/messages.pv model/healing.pv

model:
	@command -v "$(PROVERIF)" >/dev/null 2>&1 || { echo "model: ProVerif not found ('$(PROVERIF)'); install it as model/README.md says, or run make model PROVERIF=/path/to/proverif"; exit 1; }
	python3.11 scripts/check_model.py run --proverif "$(PROVERIF)" --log target/model/run.log --results model/results.txt model/expected.json $(MODELS)

# M5-PIN (R7-28): recompute the Braid body hash from the page saved on
# 2026-11-21 when it is present, and compare it with the pin. The saved page
# is not committed (the owner's publishing choice, plan Section 6 Q-15), so
# on a fresh clone this prints "skipped: no saved page".
braid-pin:
	@if [ -f stages/03_verify/output/experiments/private/mlkembraid_2026-11-21.html ]; then \
		python3.11 scripts/braid_text_pin.py stages/03_verify/output/experiments/private/mlkembraid_2026-11-21.html; \
	else \
		echo "skipped: no saved page"; \
	fi

# Role-mixed pairing runs: each file is its single-orientation counterpart with
# the scenario's with_reverse argument set to true and no query changed. They
# take 10 to 23 minutes each (P2b is the longest), so they are not part of `model`.
# See model/README.md ("Role-mixed runs").
ROLE_MODELS = model/pairing_p2a_roles.pv model/pairing_p2b_roles.pv \
              model/pairing_p3_optical_roles.pv model/pairing_p3_sas_roles.pv
MODEL_ROLES_TIMEOUT_S ?= 10800

model-roles:
	@command -v "$(PROVERIF)" >/dev/null 2>&1 || { echo "model-roles: ProVerif not found ('$(PROVERIF)'); see model/README.md"; exit 1; }
	python3.11 scripts/check_model.py run --proverif "$(PROVERIF)" --timeout-s $(MODEL_ROLES_TIMEOUT_S) --log target/model/roles/run.log --results model/results_roles.txt model/expected_roles.json $(ROLE_MODELS)

# Post-quantum agreement (P3 with X25519 broken) and classical-only healing. Not
# part of `model`: the pairing files take minutes each. Budget 3600 s per file.
# See model/README.md ("Post-quantum agreement and classical-only healing").
PQ_MODELS = model/pairing_p3_pq_known_any.pv model/pairing_p3_pq_known_peer.pv \
            model/pairing_p3_pq_secret.pv model/pairing_p3_pq_sas.pv \
            model/pairing_p3_pq_none.pv model/pairing_p3_pq_kci_i.pv \
            model/pairing_p3_pq_kci_r.pv model/pairing_p3_pq_kci_sas.pv \
            model/healing_classical.pv
MODEL_PQ_TIMEOUT_S ?= 3600

model-pq:
	@command -v "$(PROVERIF)" >/dev/null 2>&1 || { echo "model-pq: ProVerif not found ('$(PROVERIF)'); see model/README.md"; exit 1; }
	python3.11 scripts/check_model.py run --proverif "$(PROVERIF)" --timeout-s $(MODEL_PQ_TIMEOUT_S) --log target/model/pq/run.log --results model/results_pq.txt model/expected_pq.json $(PQ_MODELS)

# Absorb queue across two Braid epochs (Phase 1 plan Task 7). Not part of
# `model` or `verify`: a budget of 3 hours (10,800 s) per file, as model-roles.
# See model/README.md ("Absorb queue, two Braid epochs (Phase 1)").
PHASE1_MODELS = model/healing_queue.pv
MODEL_PHASE1_TIMEOUT_S ?= 10800

.PHONY: model-phase1
model-phase1:
	@command -v "$(PROVERIF)" >/dev/null 2>&1 || { echo "model-phase1: ProVerif not found ('$(PROVERIF)'); see model/README.md"; exit 1; }
	python3.11 scripts/check_model.py run --proverif "$(PROVERIF)" --timeout-s $(MODEL_PHASE1_TIMEOUT_S) --log target/model/phase1/run.log --results model/results_phase1.txt model/expected_phase1.json $(PHASE1_MODELS)

# Key registry contract (registry/, a Foundry project outside the Rust workspace;
# slice S6). Not part of `verify`, because Foundry is not on every machine, as with
# `model` and ProVerif; CI runs it in its own job with Foundry pinned. Install:
# registry/README.md. Local only: no target here reaches any network RPC.
# Order: formatting, all tests (fuzz and invariant) with the gas report, in which
# each call is metered as its own transaction (isolation, Foundry's default); then the
# real-size publish again with isolation off and a 100,000 execution-gas ceiling.
# That the shared fixture (registry/test/fixtures/entries.json) matches the Rust
# client is checked by `verify` (crates/cairn-registry/tests/fixture.rs).
FORGE ?= forge

.PHONY: registry registry-anvil
registry:
	@command -v "$(FORGE)" >/dev/null 2>&1 || { echo "registry: Foundry not found ('$(FORGE)'); install it as registry/README.md says"; exit 1; }
	$(FORGE) fmt --root registry --check
	$(FORGE) test --root registry --gas-report
	CAIRN_GAS_CEILING=100000 FOUNDRY_ISOLATE=false $(FORGE) test --root registry --match-test test_gasPerPublishRealSize -vv

# Starts a private anvil on the loopback interface, deploys there, appends the fixture
# log, prints receipt gas and checks the checkpoint. Never any other chain.
registry-anvil:
	sh registry/script/anvil_demo.sh

# Gate for every push: `make push-check && git push ...`. The scan's own exit
# status decides; never pipe it through another command (a pipe hid two
# findings on 2026-11-18 and the push went out; both were false positives).
push-check:
	gitleaks detect --no-banner

# Loop oracle targets (conformance/README.md). `make conformance` runs the whole
# package, or one milestone's tests with MILESTONE=<m>; the exit status is
# cargo's, via scripts/conformance_done.py --all. `conformance-done` runs the reader's tests and every checklist unit
# marked done, by exact name. `conformance-list MILESTONE=<m>` classifies each
# unit of a milestone. Milestone tests stay out of `verify` on purpose.
# MILESTONE reaches the recipes through the environment and is validated by the
# script before anything runs; it is never interpolated into a shell command.
export MILESTONE

conformance:
	python3.11 scripts/conformance_done.py --all --milestone "$$MILESTONE"

conformance-done:
	python3.11 scripts/conformance_done.py

conformance-list:
	python3.11 scripts/conformance_done.py --list "$$MILESTONE"

# Simulated two-device conversations (crates/cairn-accept). Not part of
# `verify`. Each target is one call of the runner, `accept --suite NAME`. It
# exits 0 only with zero violations and 1 for any violation, a message that
# reached the peer and was never read included (D-BOOT, 2026-11-30). `accept-smoke` is 200 conversations in each of four
# lossy cells with fixed seeds; `accept` is 2,000. Two more cells: `capped`
# (the send cap; 2 conversations in `accept-smoke`, 8 in `accept`, seeds from
# 1) and `internet-basic` (the mailbox carrier, plan unit S1-U1; 50
# conversations in `accept-smoke` and the plan's 200, seeds 1 to 200, in
# `accept`). Every conversation either delivers or is a violation (ruling
# R7-C7 removed the class OvertakenResync of M7-F1).
# M5-WIRE adds the cell `pq` (20 conversations in `accept-smoke`, 100 in
# `accept`, seeds from 1): 1,000-message conversations at 20% loss that must
# complete a C1a post-quantum rekey epoch; it prints the epochs completed.
ACCEPT = cargo run --release -p cairn-accept --bin accept --locked --

demo:
	cargo run --release -p cairn-accept --bin demo --locked

accept-smoke:
	$(ACCEPT) --suite smoke

accept:
	$(ACCEPT) --suite accept

# Stage 0 exit gate (plan U11; docs/RESUME.md items 4 to 6). AI-written, no
# human review. `accept-heldout`: the cells of `accept` from the six held-out
# base seeds of crates/cairn-accept/heldout_seeds.txt (drawn 2026-11-30, never
# run by an implementer), no known list, no last merged figure: exit 0 only
# when every cell is clean; any violation, a never-read case included, is 1.
accept-heldout:
	$(ACCEPT) --suite heldout

# The 10,000-per-cell run (RESUME item 5): one cell at a time, the base seeds of
# the run of 2026-11-29. The judgment: any violation of any kind fails the run,
# a never-read case included, so a cell passes only at exit 0 (a cell exits
# only 0 or 1 since D-BOOT). Every cell runs even after one fails, so the four cells' figures and
# probe waits are all printed. ACCEPT_LOCK prefixes each cell, so each takes
# the machine lock for itself:
#   make accept-10k ACCEPT_LOCK="lockf -k /tmp/agent-team-gate.lock"
ACCEPT_LOCK ?=
ACCEPT_10K_CELLS = 1000000:20:independent 2000000:20:bursty 3000000:40:independent 4000000:40:bursty

accept-10k:
	@status=0; \
	for cell in $(ACCEPT_10K_CELLS); do \
		seed=$${cell%%:*}; rest=$${cell#*:}; loss=$${rest%%:*}; model=$${rest#*:}; \
		echo "accept-10k: cell $$cell"; \
		$(ACCEPT_LOCK) $(ACCEPT) --conversations 10000 --base-seed $$seed --loss $$loss --model $$model; \
		code=$$?; \
		echo "accept-10k: cell $$cell exit $$code"; \
		if [ $$code -ne 0 ]; then status=1; fi; \
	done; \
	echo "accept-10k: exit $$status (a cell passes only at exit 0)"; \
	exit $$status

# accept-scale (AI-written, no human review): N conversations in every cell
# (loss0, loss20i, loss20b, loss40i, loss40b, internet-basic, internet-tcp,
# pq; `capped` on request), JOBS worker threads per cell, a fresh base seed
# from /dev/urandom unless SEED is given (printed either way). One table:
# delivered, every non-delivery by reason with its spec line, refused sends,
# violations, CPU seconds. Exit 0 only with no violation and nothing
# unclassified. Long runs go under the machine lock, e.g.
#   flock /tmp/agent-gate.lock make accept-scale N=20000
N ?= 1000
JOBS ?= 2
SEED ?=
CELLS ?=
accept-scale:
	@echo "accept-scale: commit $$(git rev-parse HEAD)"
	cargo run --release -p cairn-accept --bin accept_scale --locked -- --conversations $(N) --jobs $(JOBS) $(if $(SEED),--base-seed $(SEED)) $(if $(CELLS),--cells $(CELLS))

# The planted-fault run (plan U11): faults A01 to A28 of the M7 reviews, each
# applied in turn to a copy of the committed tree; the gate (accept-smoke, the
# cairn-core tests, conformance-done) must catch every one, and the clean tree
# must pass it. A missed fault, or one that no longer applies, fails the run.
# Hours of building: run it alone under the machine lock. `planted-faults-check`
# only checks that every fault still applies (seconds). See the script's header.
planted-faults:
	python3.11 scripts/planted_faults.py run

planted-faults-check:
	python3.11 scripts/planted_faults.py check

# Contacts (Phase 2 draft v0.4, plan unit P2-ORACLE): introduction and cold
# contact. Not part of `model`, because model/expected.json is protected; own
# expected-results file, as model-roles. Each file takes under a minute.
# See model/README.md ("Contacts (Phase 2, draft v0.4)").
CONTACTS_MODELS = model/contacts_intro.pv model/contacts_cold.pv
MODEL_CONTACTS_TIMEOUT_S ?= 1800

.PHONY: model-contacts
model-contacts:
	@command -v "$(PROVERIF)" >/dev/null 2>&1 || { echo "model-contacts: ProVerif not found ('$(PROVERIF)'); see model/README.md"; exit 1; }
	python3.11 scripts/check_model.py run --proverif "$(PROVERIF)" --timeout-s $(MODEL_CONTACTS_TIMEOUT_S) --log target/model/contacts/run.log --results model/results_contacts.txt model/expected_contacts.json $(CONTACTS_MODELS)

# Tamarin port of the symbolic models (model/tamarin/). Not part of `verify`
# or `model`: Tamarin and Maude are not on every machine, and some lemmas run
# for minutes. One Tamarin process per lemma, each with its own timeout
# (1200 s); a lemma whose result differs from model/tamarin/expected_tamarin.json
# fails the target. See model/tamarin/README.md.
TAMARIN ?= tamarin-prover
MODEL_TAMARIN_TIMEOUT_S ?= 1200

.PHONY: model-tamarin
model-tamarin:
	@command -v "$(TAMARIN)" >/dev/null 2>&1 || { echo "model-tamarin: tamarin-prover not found ('$(TAMARIN)'); see model/tamarin/README.md"; exit 1; }
	python3.11 scripts/check_tamarin.py run --tamarin "$(TAMARIN)" --dir model/tamarin --timeout-s $(MODEL_TAMARIN_TIMEOUT_S) --log target/model/tamarin/run.log --results model/tamarin/results.txt model/tamarin/expected_tamarin.json
