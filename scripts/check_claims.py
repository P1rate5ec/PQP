"""Check that every status line of the public pages has a claim entry, and run the checks.

Usage:
  python3.11 scripts/check_claims.py [--root DIR] [--map FILE] [--long] [--list]
  python3.11 scripts/check_claims.py [--root DIR] [--map FILE] --renumber
  python3.11 scripts/check_claims.py [--root DIR] probe KIND ARGS...

AI-written (Claude, unit "harness: no page may say more than a passing
command", 2026-12-11), no human review.

The map is `docs/claims.toml`. It holds:

- `[coverage]`: `files`, the pages whose status lines must each be covered,
  and for each file an optional `start`/`end` (text of the first line of the
  status region, and of the first line after it). With no `start` the region
  is the whole file.
- `[[claim]]`: `id`, `file`, `line`, `quote` (verbatim text that occurs exactly
  once in the file, on line `line`), `claim` (the claim in words) and `kind`:
  - `command`: `command` is run; it must exit 0. `cost = "long"` runs only
    with `--long`. A command starting with `probe ` runs in this process
    (see `probe` below); any other runs in a shell at the repository root.
  - `record`: `record` names the file that records it (a review verdict, an
    owner decision, a session log), or `git:<sha>` for a commit message.
    `record_quote`, when given, must occur in that file or message.
  - `negative`: a "never done" claim (no human review, no radio run, no
    audit). No command can show that something was never done; the entry
    only pins that the line still says it.

A status line is a non-blank line of a covered region that is not a heading,
a table header or separator row, or a bare `>`. The check fails when
1. a status line has no entry whose quote is on it;
2. an entry is malformed (unknown kind, duplicate id, missing field), or its
   quote does not occur exactly once in its file, or not on its `line`
   (`--renumber` rewrites the `line` values after an edit);
3. a `record` file is missing, or does not contain its `record_quote`;
4. a command fails (cheap ones always; `cost = "long"` ones with `--long`).

A probe whose git ref is absent from this clone (a shallow or partial
checkout) prints SKIP and exits 77; it counts as skipped, never as a pass.
"""
from __future__ import annotations

import argparse
import hashlib
import pathlib
import re
import shlex
import subprocess
import sys
import time
import tomllib

KINDS = ("command", "record", "negative")
COSTS = ("cheap", "long")
SKIP = 77
SEPARATOR_RE = re.compile(r"^\|\s*:?-{3,}")
CMD_TIMEOUT = 60


class MapError(Exception):
    pass


# --------------------------------------------------------------------------
# Probes: small checks a claim's command can name, run in this process.
# --------------------------------------------------------------------------

def _git(root: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)


def _has_commit(root: pathlib.Path, rev: str) -> bool:
    return _git(root, "cat-file", "-e", rev + "^{commit}").returncode == 0


def _resolve_ref(root: pathlib.Path, ref: str) -> str | None:
    """A branch name: the remote-tracking ref of origin first, then the local branch."""
    if ref == "HEAD":
        return "HEAD"
    for full in (f"refs/remotes/origin/{ref}", f"refs/heads/{ref}"):
        if _git(root, "rev-parse", "--verify", "--quiet", full).returncode == 0:
            return full
    return None


def _ancestor(root: pathlib.Path, sha: str, ref: str) -> tuple[int, str]:
    target = _resolve_ref(root, ref)
    if target is None:
        return SKIP, f"SKIP: ref {ref} is not in this clone"
    if not _has_commit(root, sha):
        return 1, f"commit {sha} is not in this clone"
    code = _git(root, "merge-base", "--is-ancestor", sha, target).returncode
    return (0, f"{sha} is in {ref}") if code == 0 else (1, f"{sha} is not in {ref}")


def _rust_test_state(text: str, name: str) -> str:
    """'test', 'ignored', 'not-a-test' or 'missing' for `fn name` in Rust source."""
    match = re.search(r"^[ \t]*(?:pub[ \t]+)?(?:async[ \t]+)?fn[ \t]+" + re.escape(name) + r"\b", text, re.M)
    if not match:
        return "missing"
    attrs = []
    for line in reversed(text[: match.start()].splitlines()):
        stripped = line.strip()
        if stripped.startswith("#[") or stripped.startswith("///") or stripped.startswith("//"):
            attrs.append(stripped)
            continue
        break
    if any(a.startswith("#[ignore") for a in attrs):
        return "ignored"
    if any(re.match(r"#\[(?:[a-z_]+::)?test\b", a) for a in attrs):
        return "test"
    return "not-a-test"


def probe(root: pathlib.Path, args: list[str]) -> tuple[int, str]:
    if not args:
        return 2, "probe: no kind"
    kind, rest = args[0], args[1:]

    def path(rel: str) -> pathlib.Path:
        return root / rel

    try:
        if kind == "exists":
            missing = [p for p in rest if not path(p).exists()]
            return (1, f"missing: {', '.join(missing)}") if missing or not rest else (0, "all exist")
        if kind in ("contains", "absent"):
            rel, pattern = rest
            text = path(rel).read_text(encoding="utf-8")
            found = re.search(pattern, text, re.M) is not None
            want = kind == "contains"
            return (0, "ok") if found == want else (1, f"{rel}: pattern {pattern!r} {'not found' if want else 'found'}")
        if kind == "sha256":
            rel, want = rest
            got = hashlib.sha256(path(rel).read_bytes()).hexdigest()
            return (0, "ok") if got == want.lower() else (1, f"{rel}: sha256 {got} != {want}")
        if kind == "test":
            rel, name = rest
            state = _rust_test_state(path(rel).read_text(encoding="utf-8"), name)
            return (0, "test, not ignored") if state == "test" else (1, f"{rel}: fn {name}: {state}")
        if kind == "ancestor":
            sha = rest[0]
            return _ancestor(root, sha, rest[1] if len(rest) > 1 else "HEAD")
        if kind == "not-ancestor":
            sha, ref = rest
            code, msg = _ancestor(root, sha, ref)
            if code == SKIP:
                return code, msg
            if not _has_commit(root, sha):
                return 1, f"commit {sha} is not in this clone"
            return (0, f"{sha} is not in {ref}") if code == 1 else (1, f"{sha} is in {ref}")
        if kind == "ref-at":
            ref, sha = rest
            target = _resolve_ref(root, ref)
            if target is None:
                return SKIP, f"SKIP: ref {ref} is not in this clone"
            got = _git(root, "rev-parse", target).stdout.strip()
            return (0, "ok") if got.startswith(sha) else (1, f"{ref} is at {got[:12]}, not {sha}")
        if kind == "in-ref":
            ref, paths = rest[0], rest[1:]
            target = _resolve_ref(root, ref)
            if target is None:
                return SKIP, f"SKIP: ref {ref} is not in this clone"
            missing = [p for p in paths if _git(root, "cat-file", "-e", f"{target}:{p}").returncode != 0]
            return (1, f"not in {ref}: {', '.join(missing)}") if missing or not paths else (0, "ok")
        if kind == "not-in-ref":
            ref, paths = rest[0], rest[1:]
            target = _resolve_ref(root, ref)
            if target is None:
                return SKIP, f"SKIP: ref {ref} is not in this clone"
            present = [p for p in paths if _git(root, "cat-file", "-e", f"{target}:{p}").returncode == 0]
            return (1, f"present in {ref}: {', '.join(present)}") if present or not paths else (0, "ok")
        if kind == "commit-msg":
            sha, pattern = rest
            if not _has_commit(root, sha):
                return 1, f"commit {sha} is not in this clone"
            body = _git(root, "log", "-1", "--format=%B", sha).stdout
            return (0, "ok") if re.search(pattern, body) else (1, f"commit {sha}: pattern {pattern!r} not found")
        if kind == "make-target":
            names = rest
            text = path("Makefile").read_text(encoding="utf-8")
            missing = [n for n in names if not re.search(r"^" + re.escape(n) + r":", text, re.M)]
            return (1, f"Makefile has no target {', '.join(missing)}") if missing or not names else (0, "ok")
    except (ValueError, OSError) as error:
        return 2, f"probe {kind}: {error}"
    return 2, f"probe: unknown kind {kind!r}"


# --------------------------------------------------------------------------
# The map and the pages.
# --------------------------------------------------------------------------

def load_map(path: pathlib.Path) -> dict:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise MapError(f"cannot read {path}: {error}") from error


def status_lines(text: str, start: str | None, end: str | None) -> list[int]:
    """1-based numbers of the status lines of a page's region."""
    lines = text.splitlines()
    first, last = 0, len(lines)
    if start is not None:
        hits = [i for i, l in enumerate(lines) if start in l]
        if not hits:
            raise MapError(f"coverage start {start!r} not found")
        first = hits[0]
    if end is not None:
        hits = [i for i, l in enumerate(lines) if end in l and i > first]
        if not hits:
            raise MapError(f"coverage end {end!r} not found")
        last = hits[0]
    out = []
    for i in range(first, last):
        line = lines[i].strip()
        if not line or line == ">" or line.startswith("#"):
            continue
        if SEPARATOR_RE.match(line):
            continue
        if line.startswith("|") and i + 1 < len(lines) and SEPARATOR_RE.match(lines[i + 1].strip()):
            continue  # a table's header row
        out.append(i + 1)
    return out


def locate(text: str, quote: str) -> list[int]:
    return [i + 1 for i, l in enumerate(text.splitlines()) if quote in l]


def check(root: pathlib.Path, data: dict, long: bool, report=print) -> int:
    errors: list[str] = []
    counts = {k: 0 for k in KINDS}
    ran = passed = skipped = 0
    claims = data.get("claim", [])
    coverage = data.get("coverage", {})
    files = coverage.get("files", [])
    if not files:
        errors.append("coverage.files is empty")
    texts: dict[str, str] = {}
    for rel in {*files, *(c.get("file", "") for c in claims)}:
        if not rel:
            continue
        p = root / rel
        if p.is_file():
            texts[rel] = p.read_text(encoding="utf-8")
        elif rel in files:
            errors.append(f"covered file {rel} does not exist")

    covered: dict[str, set[int]] = {}
    seen: set[str] = set()
    for c in claims:
        cid = c.get("id", "<no id>")
        for field in ("id", "file", "line", "quote", "claim", "kind"):
            if field not in c:
                errors.append(f"{cid}: missing field {field}")
        if cid in seen:
            errors.append(f"{cid}: duplicate id")
        seen.add(cid)
        kind = c.get("kind")
        if kind not in KINDS:
            errors.append(f"{cid}: unknown kind {kind!r}")
            continue
        counts[kind] += 1
        rel, quote = c.get("file"), c.get("quote", "")
        if rel not in texts:
            errors.append(f"{cid}: file {rel} does not exist")
            continue
        if not quote:
            errors.append(f"{cid}: empty quote")
            continue
        where = locate(texts[rel], quote)
        if len(where) != 1:
            errors.append(f"{cid}: quote occurs {len(where)} times in {rel} (must be once): {quote!r}")
            continue
        if c.get("line") != where[0]:
            errors.append(f"{cid}: quote is on {rel}:{where[0]}, entry says line {c.get('line')} (run --renumber)")
        covered.setdefault(rel, set()).add(where[0])

        if kind == "command":
            cmd = c.get("command")
            cost = c.get("cost", "cheap")
            if not cmd:
                errors.append(f"{cid}: kind command without command")
                continue
            if cost not in COSTS:
                errors.append(f"{cid}: unknown cost {cost!r}")
                continue
            if cost == "long" and not long:
                continue
            ran += 1
            code, msg = run_command(root, cmd)
            if code == 0:
                passed += 1
            elif code == SKIP:
                skipped += 1
                report(f"SKIP {cid}: {msg}")
            else:
                errors.append(f"{cid}: command failed (exit {code}): {cmd}\n    {msg}")
        elif kind == "record":
            rec = c.get("record")
            if not rec:
                errors.append(f"{cid}: kind record without record")
                continue
            want = c.get("record_quote")
            if rec.startswith("git:"):
                sha = rec[4:]
                if not _has_commit(root, sha):
                    errors.append(f"{cid}: record commit {sha} is not in this clone")
                elif want and want not in _git(root, "log", "-1", "--format=%B", sha).stdout:
                    errors.append(f"{cid}: record commit {sha} does not say {want!r}")
                continue
            rp = root / rec
            if not rp.is_file():
                errors.append(f"{cid}: record file {rec} is missing")
            elif want and want not in rp.read_text(encoding="utf-8"):
                errors.append(f"{cid}: record file {rec} does not contain {want!r}")

    for rel in files:
        if rel not in texts:
            continue
        spec = coverage.get(rel, {})
        try:
            needed = status_lines(texts[rel], spec.get("start"), spec.get("end"))
        except MapError as error:
            errors.append(f"{rel}: {error}")
            continue
        for n in needed:
            if n not in covered.get(rel, set()):
                line = texts[rel].splitlines()[n - 1]
                errors.append(f"{rel}:{n}: status line has no claim entry: {line[:100]!r}")

    for e in errors:
        report(f"FAIL {e}")
    total = sum(counts.values())
    report(
        f"claims: {total} ({counts['command']} command, {counts['record']} record, "
        f"{counts['negative']} negative); commands run {ran}, passed {passed}, "
        f"skipped {skipped}{'' if long else ' (cost=long not run; use --long)'}; "
        f"errors {len(errors)}"
    )
    return 1 if errors else 0


def run_command(root: pathlib.Path, cmd: str) -> tuple[int, str]:
    """Run a claim's command. Parts joined by ` && ` run in turn; the first
    that does not exit 0 decides (a skip stops the chain as a skip)."""
    parts = cmd.split(" && ")
    if len(parts) > 1 and any(p.startswith("probe ") for p in parts):
        for part in parts:
            code, msg = run_command(root, part)
            if code != 0:
                return code, msg
        return 0, "ok"
    if cmd.startswith("probe "):
        return probe(root, shlex.split(cmd)[1:])
    try:
        done = subprocess.run(cmd, shell=True, cwd=root, capture_output=True, text=True, timeout=CMD_TIMEOUT)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {CMD_TIMEOUT} s"
    tail = (done.stdout + done.stderr).strip().splitlines()[-3:]
    return done.returncode, " | ".join(tail)


def renumber(root: pathlib.Path, map_path: pathlib.Path) -> int:
    """Rewrite each entry's `line = N` to where its quote now is."""
    data = load_map(map_path)
    raw = map_path.read_text(encoding="utf-8")
    blocks = re.split(r"(?m)^(?=\[\[claim\]\])", raw)
    by_id = {c["id"]: c for c in data.get("claim", []) if "id" in c}
    changed = 0
    for i, block in enumerate(blocks):
        m = re.search(r'(?m)^id = "([^"]+)"', block)
        if not block.startswith("[[claim]]") or not m or m.group(1) not in by_id:
            continue
        c = by_id[m.group(1)]
        p = root / c.get("file", "")
        if not p.is_file():
            continue
        where = locate(p.read_text(encoding="utf-8"), c.get("quote", ""))
        if len(where) == 1 and where[0] != c.get("line"):
            blocks[i] = re.sub(r"(?m)^line = \d+", f"line = {where[0]}", block, count=1)
            changed += 1
    map_path.write_text("".join(blocks), encoding="utf-8")
    print(f"renumbered {changed} entries")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(pathlib.Path(__file__).resolve().parent.parent))
    parser.add_argument("--map", default=None)
    parser.add_argument("--long", action="store_true", help="also run cost = \"long\" commands")
    parser.add_argument("--renumber", action="store_true")
    parser.add_argument("--list", action="store_true", help="list the entries and exit")
    parser.add_argument("rest", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    root = pathlib.Path(args.root)
    if args.rest and args.rest[0] == "probe":
        code, msg = probe(root, args.rest[1:])
        print(msg)
        return code
    if args.rest:
        parser.error(f"unexpected arguments {args.rest}")
    map_path = pathlib.Path(args.map) if args.map else root / "docs" / "claims.toml"
    if args.renumber:
        return renumber(root, map_path)
    try:
        data = load_map(map_path)
    except MapError as error:
        print(f"FAIL {error}")
        return 1
    if args.list:
        for c in data.get("claim", []):
            print(f"{c.get('id')}\t{c.get('kind')}\t{c.get('file')}:{c.get('line')}\t{c.get('claim', '')[:80]}")
        return 0
    started = time.monotonic()
    code = check(root, data, args.long)
    print(f"took {time.monotonic() - started:.1f} s")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
