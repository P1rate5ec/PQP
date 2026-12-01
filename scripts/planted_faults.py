"""Planted-fault run of the Stage 0 exit gate (plan U11): each planted fault in turn,
and the gate must catch it. A fault the gate misses is a gate failure.

AI-written, no human review.

Usage:
  python3.11 scripts/planted_faults.py check [--root DIR]
  python3.11 scripts/planted_faults.py run [--root DIR] [--work DIR] [--only A01,A16]

The faults are A01 to A28 of the M7 reviews (`stages/03_verify/output/m7_fix_review.md`,
appendix `muts_acc.py`; `m7_slice_review.md` section 3 adapted A04 and A24 to the C7
build), each an exact text replacement in `crates/cairn-core/src`. A pattern must occur
exactly once, or the fault is NOT APPLIED and the run fails: a fault that no longer
applies has to be re-planted with the same meaning, never dropped.

`check` extracts the committed tree (`git archive HEAD`) into a temporary directory and
only tests that every fault applies; it builds nothing (seconds).

`run` extracts the committed tree into WORK/tree (default `target/planted`, the build
directory WORK/target is kept between runs), runs the gate on the clean tree (A00,
the baseline), then for each fault: apply it, run the gate's checks in order and stop at
the first that fails (CAUGHT by that check), restore the files. The checks:

  smoke        `accept --suite smoke` (release binary). It fails on any code but 0
               (D-BOOT, the owner's ruling of 2026-11-30, retired the outcome exit 3).
  core         `cargo test -p cairn-core --features pairing,test-hooks --locked`.
  conformance  `scripts/conformance_done.py` (the frozen oracles' done units).

The baseline must pass every check (smoke at 0), or the run is invalid. Exit 0 only
when the baseline is clean and every fault is CAUGHT; 1 otherwise; 2 on usage. Every
cargo command runs with CARGO_BUILD_JOBS=2 and RUST_TEST_THREADS=2 unless the caller set
them. Run it under the machine lock, one hold:
  lockf -k /tmp/agent-team-gate.lock make planted-faults
Results: WORK/results.txt and one log per fault and check in WORK/logs/.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

CORE = "crates/cairn-core/src/"

# name -> [(file under crates/cairn-core/src, old text, new text)], from the M7 reviews.
FAULTS: dict[str, list[tuple[str, str, str]]] = {
    "A01_rule_b_never": [("session/send.rs", "if !self.sync.heard && block >= 1 {", "if false && !self.sync.heard && block >= 1 {")],
    "A02_rule_g_never": [("session/window.rs", "if reported.saturating_add(behind) <= block", "if false && reported.saturating_add(behind) <= block")],
    "A03_rule_g_behind_4": [("session/window.rs", "if reported.saturating_add(behind) <= block", "if reported.saturating_add(behind + 2) <= block")],
    # Adapted to the C7 build as m7_slice_review.md section 3 did: `+ 1` on the floor in `build`.
    "A04_floor_plus_1": [("resync/receiver.rs", "        let from = window_floor(b, st);\n        let to = wide(b, p.window)", "        let from = window_floor(b, st) + 1;\n        let to = wide(b, p.window)")],
    "A05_window_8": [("resync/receiver.rs", "let to = wide(b, p.window)", "let to = wide(b, 8)")],
    "A06_no_lookahead": [("chain/recv.rs", "let ram = self.ram_index.iter().zip(self.ram.iter());", "let ram = self.ram_index.iter().zip(self.ram.iter()).take(0);")],
    "A07_lookahead_first_entry_only_missing": [("chain/recv.rs", "let ram = self.ram_index.iter().zip(self.ram.iter());", "let ram = self.ram_index.iter().zip(self.ram.iter()).skip(1);")],
    "A08_skipped_dropped": [("chain/recv.rs", "            skipped.push(epoch, counter_at(block, *index), entry.move_out());", "            let _ = (epoch, counter_at(block, *index), &skipped); drop(entry.move_out());")],
    "A09_kept_not_held": [("resync/receiver.rs", "if st.kept != 0 && kept < from && st.kept < p.max_block {", "if false && st.kept != 0 && kept < from && st.kept < p.max_block {")],
    "A10_rule_c_never": [("session/sync.rs", "        u64::from(report.ack_block) >= stale", "        false && u64::from(report.ack_block) >= stale")],
    "A11_G11_removed": [("session/window.rs", "        } else if fields.ack_epoch < sending_epoch {\n            Some(0)", "        } else if fields.ack_epoch < sending_epoch {\n            None")],
    "A12_rule_g_not_latched": [("session/send.rs", "        if self.sync.rule_g_owed > 0 {", "        if false && self.sync.rule_g_owed > 0 {")],
    "A13_no_window_ahead": [("session/sync.rs", "        for (chain, recv, rsk) in self.live_chains() {", "        for (chain, recv, rsk) in self.live_chains().take(1) {")],
    "A14_resync_no_jump": [("session/window.rs", "            hot.recv.jump_to(block, &mut hot.skipped)?;", "            let _ = block;")],
    "A15_late_skipped_frame_raises_floor": [("session/receive.rs", "        self.erase(held)?;\n        self.advance_recv_epoch(epoch)?;", "        if let Held::Skipped { .. } = held { let b = self.state.hot.recv.current_block(); let r = &mut self.state.hot.recv_resync; r.opened = r.opened.max(b.saturating_add(6)); }\n        self.erase(held)?;\n        self.advance_recv_epoch(epoch)?;")],
    "A16_lookahead_lost_if_entry0_overtaken": [
        ("session/receive.rs", "        self.erase(held)?;\n        self.advance_recv_epoch(epoch)?;", "        let oo = matches!(held, Held::Live(r) if r.ahead == 1 && r.index != 0);\n        self.erase(held)?;\n        if oo { self.state.hot.recv.test_drop_ram(); }\n        self.advance_recv_epoch(epoch)?;"),
        ("chain/recv.rs", "    pub fn current_block(&self) -> u32 {", "    pub(crate) fn test_drop_ram(&mut self) { self.ram.clear(); self.ram_index.clear(); }\n    pub fn current_block(&self) -> u32 {"),
    ],
    "A17_heard_not_cleared_at_entry": [("session/send.rs", "        self.sync.heard = false;\n        self.sync.rule_g_owed = 0;", "        self.sync.rule_g_owed = 0;")],
    "A18_rule_g_once_ever": [("session/window.rs", "(self.sync.rule_g_block != Some(sending_block) || self.at_announced())", "(self.sync.rule_g_block.is_none() || self.at_announced())")],
    "A19_boot_resync_never": [("session/compose.rs", "        if self.sync.boot_due {\n            owed |= bit(ResyncRule::Boot);\n        }\n", "")],
    "A20_resync_after_message_same_tick_dropped": [
        ("node/carrier.rs", "        if matches!(ty, FrameType::Chunk | FrameType::Ack) {", "        if ty == FrameType::Resync && self.last_msg_ms == Some(self.now_ms) { return outputs; }\n        if matches!(ty, FrameType::Data | FrameType::DataRk) { self.last_msg_ms = Some(self.now_ms); }\n        if matches!(ty, FrameType::Chunk | FrameType::Ack) {"),
        ("node.rs", "    now_ms: u64,\n    audit", "    now_ms: u64,\n    last_msg_ms: Option<u64>,\n    audit"),
        ("node.rs", "            now_ms: 0,", "            now_ms: 0,\n            last_msg_ms: None,"),
    ],
    "A21_floor_jumps_2_on_message": [("session/receive.rs", "            hot.recv_resync = resync::on_message_frame(&hot.recv_resync, block);", "            hot.recv_resync = resync::on_message_frame(&hot.recv_resync, block);\n            hot.recv_resync.opened = hot.recv_resync.opened.max(block + 1);")],
    "A22_floor_jumps_on_message_index_gt0": [("session/receive.rs", "            hot.recv_resync = resync::on_message_frame(&hot.recv_resync, block);", "            hot.recv_resync = resync::on_message_frame(&hot.recv_resync, block);\n            if counter % 32 > 0 { hot.recv_resync.opened = hot.recv_resync.opened.max(block + 1); }")],
    "A23_rule_g_answer_lost_if_behind_frame_late": [
        ("session/window.rs", "        let mut owed = 0u8;\n        if fields.capped", "        let mut owed = 0u8;\n        let late = fields.block <= hot.recv.current_block();\n        if fields.capped"),
        ("session/window.rs", "if reported.saturating_add(behind) <= block", "if !late && reported.saturating_add(behind) <= block"),
    ],
    # Adapted as m7_slice_review.md section 3 did: the same `+ 2`, now after `if older`.
    "A24_ack_epoch_bug_in_report": [("session/window.rs", "        } else if fields.ack_epoch == sending_epoch {\n            Some(u64::from(fields.ack_block))", "        } else if fields.ack_epoch == sending_epoch {\n            Some(u64::from(fields.ack_block) + 2)")],
    "A25_resync_jump_exact_b1_lost": [("resync/receiver.rs", "let jump_to = (at > wide(b, 1)).then_some(j);", "let jump_to = (at > wide(b, 2)).then_some(j);")],
    "A26_drop_proposal_once": [("ratchet/machine.rs", "let due = ctx.limit || ctx.frames_in_epoch >= CADENCE_FRAMES", "let due = ctx.limit || ctx.frames_in_epoch >= CADENCE_FRAMES * 2")],
    "A27_retained_chain_dropped": [("session/epochs.rs", "        if old.epoch() == kept {", "        if false && old.epoch() == kept {")],
    "A28_look_ahead_frame_not_advancing_when_late_frame_pending": [
        ("session/receive.rs", "        let (epoch, counter) = self.position_of(held);\n        let row", "        let (epoch, counter) = self.position_of(held);\n        if let Held::Skipped { .. } = held { self.state.hot.recv.test_drop_ram(); }\n        let row"),
        ("chain/recv.rs", "    pub fn current_block(&self) -> u32 {", "    pub(crate) fn test_drop_ram(&mut self) { self.ram.clear(); self.ram_index.clear(); }\n    pub fn current_block(&self) -> u32 {"),
    ],
}


def apply(tree: pathlib.Path, edits: list[tuple[str, str, str]]) -> tuple[dict[pathlib.Path, str] | None, str | None]:
    """Applies the edits in order. Returns (saved originals, None), or (None, reason)
    with every file already restored when a pattern does not occur exactly once."""
    saved: dict[pathlib.Path, str] = {}
    for rel, old, new in edits:
        path = tree / CORE / rel
        if not path.is_file():
            restore(saved)
            return None, f"{rel}: no such file"
        text = path.read_text()
        saved.setdefault(path, text)
        count = text.count(old)
        if count != 1:
            restore(saved)
            return None, f"{rel}: pattern found {count} times: {old.splitlines()[0].strip()!r}"
        path.write_text(text.replace(old, new))
    return saved, None


def restore(saved: dict[pathlib.Path, str]) -> None:
    for path, text in saved.items():
        path.write_text(text)


def extract(root: pathlib.Path, dest: pathlib.Path) -> None:
    """The committed tree of `root` at HEAD, written to `dest` (replaced)."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    archive = subprocess.run(["git", "-C", str(root), "archive", "--format=tar", "HEAD"], capture_output=True, check=True)
    subprocess.run(["tar", "-x", "-C", str(dest)], input=archive.stdout, check=True)


def check(root: pathlib.Path) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tree = pathlib.Path(tmp) / "tree"
        extract(root, tree)
        bad = 0
        for name, edits in FAULTS.items():
            saved, error = apply(tree, edits)
            if error:
                print(f"{name}: NOT APPLIED: {error}")
                bad += 1
            else:
                restore(saved)
                print(f"{name}: applies")
    print(f"planted faults: {len(FAULTS) - bad} of {len(FAULTS)} apply")
    return 1 if bad else 0


def run_cmd(args: list[str], cwd: pathlib.Path, env: dict[str, str], log: pathlib.Path) -> int:
    with log.open("w") as fh:
        fh.write(" ".join(args) + "\n")
        fh.flush()
        return subprocess.run(args, cwd=cwd, env=env, stdout=fh, stderr=subprocess.STDOUT).returncode


def smoke_passes(code: int) -> bool:
    """The smoke check passes only at exit 0: every suite exits 0 or 1 (D-BOOT)."""
    return code == 0


def gate(tree: pathlib.Path, env: dict[str, str], logs: pathlib.Path, tag: str) -> tuple[str | None, str]:
    """Runs the checks in order. Returns (the first check that failed, or None, detail)."""
    target = pathlib.Path(env["CARGO_TARGET_DIR"])
    build = run_cmd(["cargo", "build", "--release", "-p", "cairn-accept", "--bin", "accept", "--locked"], tree, env, logs / f"{tag}_build.log")
    if build != 0:
        return "build", f"accept build exit {build}"
    smoke = run_cmd([str(target / "release" / "accept"), "--suite", "smoke"], tree, env, logs / f"{tag}_smoke.log")
    if not smoke_passes(smoke):
        return "smoke", f"accept --suite smoke exit {smoke}"
    core = run_cmd(["cargo", "test", "-p", "cairn-core", "--features", "pairing,test-hooks", "--locked"], tree, env, logs / f"{tag}_core.log")
    if core != 0:
        return "core", f"cairn-core tests exit {core}"
    conf = run_cmd(["python3.11", "scripts/conformance_done.py", "--root", str(tree)], tree, env, logs / f"{tag}_conformance.log")
    if conf != 0:
        return "conformance", f"conformance_done exit {conf}"
    return None, f"smoke exit {smoke}, core 0, conformance 0"


def run(root: pathlib.Path, work: pathlib.Path, only: list[str]) -> int:
    unknown = [n for n in only if not any(full.startswith(n) for full in FAULTS)]
    if unknown:
        print(f"unknown fault: {', '.join(unknown)}")
        return 2
    names = [full for full in FAULTS if not only or any(full.startswith(n) for n in only)]
    tree, logs = work / "tree", work / "logs"
    extract(root, tree)
    logs.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str((work / "target").resolve())
    env.setdefault("CARGO_BUILD_JOBS", "2")
    env.setdefault("RUST_TEST_THREADS", "2")
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    results = (work / "results.txt").open("w")

    def out(line: str) -> None:
        print(line, flush=True)
        results.write(line + "\n")
        results.flush()

    out(f"planted-fault run of {head}, {time.strftime('%Y-%m-%d %H:%M')}")
    start = time.time()
    failed, detail = gate(tree, env, logs, "A00_none")
    if failed:
        out(f"A00_none: BASELINE FAILS at {failed} ({detail}); the run is invalid")
        out("planted faults: exit 1")
        return 1
    out(f"A00_none: baseline clean ({detail})")
    bad = 0
    for name in names:
        t0 = time.time()
        saved, error = apply(tree, FAULTS[name])
        if error:
            out(f"{name}: NOT APPLIED: {error}")
            bad += 1
            continue
        try:
            failed, detail = gate(tree, env, logs, name)
        finally:
            restore(saved)
        took = f"{time.time() - t0:.0f} s"
        if failed == "build":
            out(f"{name}: DOES NOT BUILD ({detail}, {took}); re-plant it")
            bad += 1
        elif failed:
            out(f"{name}: CAUGHT by {failed} ({detail}, {took})")
        else:
            out(f"{name}: MISSED, the gate passed ({detail}, {took})")
            bad += 1
    code = 1 if bad else 0
    out(f"planted faults: {len(names) - bad} of {len(names)} caught, {time.time() - start:.0f} s; exit {code}")
    return code


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("check", "run"):
        print(__doc__)
        return 2
    opts = {"--root": ".", "--work": "target/planted", "--only": ""}
    rest = argv[1:]
    while rest:
        if len(rest) < 2 or rest[0] not in opts or (argv[0] == "check" and rest[0] != "--root"):
            print(__doc__)
            return 2
        opts[rest[0]] = rest[1]
        rest = rest[2:]
    root = pathlib.Path(opts["--root"]).resolve()
    if argv[0] == "check":
        return check(root)
    only = [n for n in opts["--only"].split(",") if n]
    return run(root, pathlib.Path(opts["--work"]).resolve(), only)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
