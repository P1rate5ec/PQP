"""Check that every review finding ID is mapped to the check that would catch it.

Usage: python3.11 scripts/check_findings.py [--root DIR] [--map FILE] [--list]

AI-written (Claude), no human review.

The map is `conformance/findings.toml`. It holds three kinds of table:

- `[[family]]`: a pattern for one family of finding IDs (for example `M1-F\\d+`),
  the review file that defines it (`home`) and the review files it is
  scanned in (`files`, default: the home file only; `["*"]` scans every
  review file). With `position = "definition"` an ID counts only where a
  finding is defined (a heading, the first cell of a table row, or a bold
  label at the start of a line), which keeps short IDs such as `N1` from
  matching prose.
- `[[not_finding]]`: a pattern for identifiers that stand where findings are
  defined but are not findings (specification row codes, ruling numbers,
  plan units), with the reason.
- `[[finding]]`: one entry per finding: `id`, `source` (the home file),
  `severity` as recorded, `status`, `kind`, and the check that covers it.

The check fails when
1. an ID of a family found in a scanned file has no `[[finding]]` entry;
2. an ID-shaped token stands at a definition position of any review file and
   is matched neither by a family of that file nor by a `[[not_finding]]`;
3. an entry is malformed: unknown status or kind, a duplicate, an entry whose
   ID no review file contains, a ruling file that does not exist;
4. a named test does not exist: the file is missing, or it holds no
   `fn <name>` (Rust), `def <name>` (Python) or the named query text
   (ProVerif, kind = "proverif");
5. a finding with status "fixed" names no check at all.

Review files are every `*.md` under `stages/03_verify/output/` and
`docs/sessions/`.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys
import tomllib
from collections import Counter

STATUSES = ("fixed", "open", "ruled-not-a-defect", "deferred-harden-later")
KINDS = ("test", "proverif", "script", "process")
REVIEW_DIRS = ("stages/03_verify/output", "docs/sessions")
# An ID-shaped token: letters and digits, then one or more "-<letters><digits>".
ID_SHAPE = r"[A-Z][A-Za-z0-9]*(?:-[A-Za-z]*[0-9]+[a-z]?)+"
# Where a finding is defined: a heading, a table row's first cell, a bold
# label at the start of a line or of a list item.
DEFINITION_PREFIX = r"^(?:#+[ \t]+|\|[ \t]*|[-*][ \t]+|[0-9]+\.[ \t]+)?\**[ \t]*"
DEFINITION_RE = re.compile(DEFINITION_PREFIX + "(" + ID_SHAPE + r")(?![A-Za-z0-9])", re.MULTILINE)


class MapError(Exception):
    pass


def bounded(pattern: str) -> re.Pattern[str]:
    """Compile a family pattern so that it matches whole IDs only."""
    return re.compile(r"(?<![A-Za-z0-9-])(?:" + pattern + r")(?![A-Za-z0-9]|-[A-Za-z]*[0-9])")


def review_files(root: pathlib.Path) -> dict[str, str]:
    files = {}
    for rel in REVIEW_DIRS:
        base = root / rel
        if not base.is_dir():
            continue
        for path in sorted(base.glob("*.md")):
            files[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8")
    return files


def load_map(path: pathlib.Path) -> dict:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise MapError(f"cannot read {path}: {error}") from error


def file_matches(rel: str, wanted: list[str]) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return "*" in wanted or rel in wanted or name in wanted


def scan(root: pathlib.Path, data: dict, files: dict[str, str]) -> tuple[dict[tuple[str, str], set[str]], list[str]]:
    """Return {(home, id): {files it appears in}} and errors for unclassified tokens."""
    errors: list[str] = []
    families = data.get("family", [])
    expected: dict[tuple[str, str], set[str]] = {}
    compiled = []
    for fam in families:
        for key in ("pattern", "home"):
            if key not in fam:
                raise MapError(f"family {fam!r} has no {key}")
        home = fam["home"]
        wanted = fam.get("files", [home])
        if home not in wanted and "*" not in wanted:
            wanted = [home, *wanted]
        regex = bounded(fam["pattern"])
        if fam.get("position", "any") == "definition":
            finder = re.compile(DEFINITION_PREFIX + "(" + fam["pattern"] + r")(?![A-Za-z0-9-])", re.MULTILINE)
        else:
            finder = re.compile("(" + regex.pattern + ")")
        compiled.append((regex, home, wanted, finder))
        if not any(rel.endswith("/" + home) or rel == home for rel in files):
            errors.append(f"family {fam['pattern']}: home file {home} not found")
    not_findings = []
    for nf in data.get("not_finding", []):
        if "pattern" not in nf or not nf.get("reason"):
            raise MapError(f"not_finding {nf!r} needs a pattern and a reason")
        not_findings.append((bounded(nf["pattern"]), nf.get("files", ["*"])))

    for rel, text in files.items():
        for _regex, home, wanted, finder in compiled:
            if not file_matches(rel, wanted):
                continue
            for match in finder.finditer(text):
                expected.setdefault((home, match.group(1)), set()).add(rel)
        for match in DEFINITION_RE.finditer(text):
            token = match.group(1)
            covered = any(
                file_matches(rel, wanted) and regex.fullmatch(token)
                for regex, _home, wanted, _d in compiled
            ) or any(file_matches(rel, nfiles) and regex.fullmatch(token) for regex, nfiles in not_findings)
            if not covered:
                line = text.count("\n", 0, match.start()) + 1
                errors.append(f"{rel}:{line}: {token} stands where a finding is defined, but no family or not_finding covers it")
    return expected, errors


def test_exists(root: pathlib.Path, kind: str, test: dict) -> str | None:
    rel = test.get("file")
    name = test.get("fn") or test.get("query")
    if not rel or not name:
        return f"test entry {test!r} needs a file and a fn (or query)"
    path = root / rel
    if not path.is_file():
        return f"{rel}: no such file"
    text = path.read_text(encoding="utf-8", errors="replace")
    if "query" in test:
        return None if test["query"] in text else f"{rel}: query text {test['query']!r} not found"
    if rel.endswith(".py"):
        pattern = r"\bdef\s+" + re.escape(name) + r"\s*\("
    elif rel.endswith(".pv"):
        pattern = re.escape(name)
    else:
        pattern = r"\bfn\s+" + re.escape(name) + r"\b"
    match = re.search(pattern, text)
    if not match:
        return f"{rel}: no `fn {name}`"
    if rel.endswith(".rs"):
        # A test that is #[ignore]d runs in no gate: it covers nothing.
        before = text[: match.start()].split("\n")[-6:]
        attrs = [line.strip() for line in before if line.strip().startswith("#[")]
        if any(line.startswith("#[ignore") for line in attrs):
            return f"{rel}: `fn {name}` is #[ignore]d, so it runs in no gate"
    return None


def check_entries(root: pathlib.Path, data: dict, expected: dict) -> tuple[list[str], dict[str, Counter]]:
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    homes = {key[0] for key in expected}
    counts: dict[str, Counter] = {s: Counter() for s in STATUSES}
    for entry in data.get("finding", []):
        fid = entry.get("id")
        source = entry.get("source", "")
        home = source.rsplit("/", 1)[-1]
        label = f"{home}:{fid}"
        if not fid or not source:
            errors.append(f"finding {entry!r} needs an id and a source")
            continue
        if not (root / source).is_file():
            errors.append(f"{label}: source {source} does not exist")
        key = (home, fid)
        if key in seen:
            errors.append(f"{label}: duplicate entry")
        seen.add(key)
        if key not in expected:
            errors.append(f"{label}: no review file contains this ID under a family of {home}")
        status = entry.get("status")
        kind = entry.get("kind", "test")
        if status not in STATUSES:
            errors.append(f"{label}: status {status!r} is not one of {', '.join(STATUSES)}")
            continue
        if kind not in KINDS:
            errors.append(f"{label}: kind {kind!r} is not one of {', '.join(KINDS)}")
            continue
        if "severity" not in entry:
            errors.append(f"{label}: no severity (write \"unrated\" when the review gives none)")
        if status in ("ruled-not-a-defect", "deferred-harden-later"):
            ruling = entry.get("ruling", "")
            if not ruling or not (root / ruling.split("#", 1)[0]).is_file():
                errors.append(f"{label}: status {status} needs a ruling file that exists (got {ruling!r})")
        tests = entry.get("tests", [])
        bad = [msg for msg in (test_exists(root, kind, t) for t in tests) if msg]
        for msg in bad:
            errors.append(f"{label}: {msg}")
        if kind == "process":
            if not entry.get("check"):
                errors.append(f"{label}: kind process needs a `check` naming what covers it")
        elif status == "fixed" and not tests:
            errors.append(f"{label}: status fixed with kind {kind} names no test")
        counts[status]["total"] += 1
        if kind == "process":
            counts[status]["process"] += 1
        elif tests and not bad:
            counts[status]["covered"] += 1
            if entry.get("written_by") == "findings-map":
                counts[status]["new"] += 1
    missing = sorted(set(expected) - seen)
    for home, fid in missing:
        where = ", ".join(sorted(expected[(home, fid)]))
        errors.append(f"{home}:{fid}: found in {where} but has no [[finding]] entry")
    return errors, counts


def run(root: pathlib.Path, map_path: pathlib.Path, list_ids: bool = False) -> int:
    try:
        data = load_map(map_path)
        files = review_files(root)
        if not files:
            raise MapError(f"no review files under {', '.join(REVIEW_DIRS)} in {root}")
        expected, errors = scan(root, data, files)
    except MapError as error:
        print(f"findings: {error}")
        return 1
    if list_ids:
        for home, fid in sorted(expected):
            print(f"{home}\t{fid}\t{','.join(sorted(expected[(home, fid)]))}")
        return 0
    entry_errors, counts = check_entries(root, data, expected)
    errors.extend(entry_errors)
    total = sum(c["total"] for c in counts.values())
    print(f"findings: {total} entries, {len(expected)} IDs found in {len(files)} review files")
    for status in STATUSES:
        c = counts[status]
        print(
            f"  {status:22} {c['covered']:4} covered by a named check / {c['total']:4} total"
            f" ({c['process']} process-only, {c['new']} tests written for the map)"
        )
    for error in errors:
        print(f"FAIL {error}")
    if errors:
        print(f"findings: {len(errors)} errors")
        return 1
    print("findings: ok")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    here = pathlib.Path(__file__).resolve().parent.parent
    parser.add_argument("--root", type=pathlib.Path, default=here)
    parser.add_argument("--map", type=pathlib.Path, default=None)
    parser.add_argument("--list", action="store_true", help="print every expected ID and exit")
    args = parser.parse_args(argv)
    map_path = args.map or args.root / "conformance" / "findings.toml"
    return run(args.root, map_path, args.list)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
