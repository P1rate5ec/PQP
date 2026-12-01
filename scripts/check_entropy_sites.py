"""Fail unless randomness enters the node at exactly one place (threat T7).

Usage: python3.11 scripts/check_entropy_sites.py [repository_root]

Scans `crates/*/src/**/*.rs` (comments, string and char literals, including raw and
raw byte strings, and `#[cfg(test)]` items are ignored) and checks the crates the node is
built from. The host-only crates in `HOST_ONLY_CRATES` are not scanned: they are the crates
the Makefile's bare-metal `cargo build --workspace` line excludes, they never build for the
node, and the acceptance harness supplies a seeded `Entropy` to its simulated nodes (decision
of 2026-11-22 in `stages/00_design/output/decisions.md`; a test keeps the two lists equal).
It checks:

  1. exactly one non-test `impl ... Entropy for <type>`, and that type is `CheckedEntropy`.
     An impl is matched with any generics, any path prefix (`crate::Entropy`), across line
     breaks, for any self type (`&mut E`, `[u8; 32]`, tuples, generics), so a blanket
     forwarding impl is a second site;
  2. `Entropy` is never imported or re-exported under another name (`... Entropy as X`)
     anywhere under `crates/*/src`, because an alias hides an impl from check 1;
  3. no `macro_rules!` body contains `Entropy for` or expands `impl $x for` with a trait
     metavariable: an implementation of Entropy must be written out;
  4. `CheckedEntropy::new(` is called nowhere while `crates/cairn-core` does not exist, and
     exactly once, in `crates/cairn-core/src/node.rs`, once it does.

A file counts as test code only if it is reached through a `mod` declaration that carries
`#[cfg(test)]` (and then everything it declares). A file merely named `tests.rs` or kept in
a `src/tests/` directory is scanned like any other.

A `#[path = "..."]` attribute is followed only in one form: an outer attribute at the top
level of a file (not inside a block), on a `mod name;` declaration, with a plain string
whose target, taken relative to the declaring file's directory, resolves inside the same
crate's `src/` to one of the scanned files (decision of 2026-11-23 in
`stages/00_design/output/decisions.md`). The target is then scanned like any module, and
always as non-test code, even under `#[cfg(test)]`: a path can name a file that is also a
production module, so it never exempts a file. A `#[path]` target that itself declares a
file module (`mod x;`) is a finding, because its children resolve differently. Any other
`#[path]` (another form, a target outside the crate's `src/`, a missing target) is a finding.

Fails closed: a missing `crates` directory, no source files, an unreadable or non-UTF-8
file, an unbalanced `#[cfg(test)]` block or an unsupported `cfg(... test ...)` form is a
finding, not a pass. Prints one line per finding and exits 1 on any finding, 0 when clean,
2 on a usage error. Never raises on malformed input; no subprocess is started.

What a text check cannot see, and this one does not claim to:
  - procedural macros and `build.rs` output that generate an `impl Entropy for`;
  - implementations in dependencies, or in directories other than `crates/*/src`
    (examples, benches, integration tests);
  - a type that reaches the trait through a path this script cannot read (a `#[path]` is
    followed only inside the crate's `src/` and refused otherwise, but `include!` of a
    generated file is not followed);
  - `macro` (declarative macros 2.0) definitions, and any construct that is not literally
    `impl ... Entropy for ...` after comments and strings are removed.
Review a new dependency or procedural macro by hand; this gate is a tripwire, not a proof.
"""
from __future__ import annotations

import pathlib
import re
import sys

IMPL_RE = re.compile(r"\bimpl\b[^{};]*?(?<![\w$])Entropy\s+for\s+([^{]+?)\s*(?:\bwhere\b|\{)")
ALIAS_RE = re.compile(r"(?<![\w$])Entropy\s+as\s+\w+")
MACRO_START_RE = re.compile(r"\bmacro_rules\s*!\s*\w+\s*(?=[{(\[])")
MACRO_IMPL_RE = re.compile(r"(?<![\w$])Entropy\s+for\b|\bimpl\b[^{};]*?\$[A-Za-z_]\w*\s+for\b")
PATH_ATTR_RE = re.compile(r"#\s*!?\s*\[\s*path\s*=")
OUTER_PATH_RE = re.compile(r"#\s*\[\s*path\s*=")
CFG_ATTR_PATH_RE = re.compile(r"#\s*!?\s*\[\s*cfg_attr\s*\([^\]]*\bpath\s*=")
ATTR_START_RE = re.compile(r"\s*#\s*\[")
PATH_MOD_RE = re.compile(r"\s*(?:pub\s*(?:\([^()]*\))?\s*)?mod\s+([A-Za-z_]\w*)\s*;")
MOD_DECL_RE = re.compile(r"\bmod\s+([A-Za-z_]\w*)\s*;")
RAW_STRING_RE = re.compile(r'(?:br|cr|r)(#*)"')
CALL_RE = re.compile(r"\bCheckedEntropy\s*(?:::\s*<[^>]*>\s*)?::\s*new\s*\(")
CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
CFG_ALL_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*all\s*\(\s*test\b")
CFG_ANY_TEST_WORD_RE = re.compile(r"#\s*\[\s*cfg(?:_attr)?\s*\([^\]]*\btest\b")
CORE_NODE = "crates/cairn-core/src/node.rs"
# Host-only crates: exactly the crates passed to `--exclude` in the Makefile's bare-metal
# `cargo build --workspace` line (scripts/tests/test_entropy_host_only.py).
HOST_ONLY_CRATES = ("cairn-sim", "cairn-accept", "cairn-relay", "cairn-pairing-app")
REQUIRED_TYPE = "CheckedEntropy"


class ScanError(Exception):
    """The source cannot be analysed reliably."""


def blank_noise(src: str) -> str:
    """Replace comments and string and char literals by spaces, keeping newlines and braces' positions."""
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        two = src[i:i + 2]
        if two == "//":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif two == "/*":
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            if depth:
                raise ScanError("unterminated block comment")
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j]))
            i = j
        elif c in "rbc" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")) and RAW_STRING_RE.match(src, i):
            hashes = len(RAW_STRING_RE.match(src, i).group(1))
            start = src.index('"', i)
            end = src.find('"' + "#" * hashes, start + 1)
            if end < 0:
                raise ScanError("unterminated raw string")
            j = end + 1 + hashes
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j]))
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            if j >= n:
                raise ScanError("unterminated string literal")
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j + 1]))
            i = j + 1
        elif c == "'":
            m = re.match(r"'(?:\\.[^']*|[^\\'])'", src[i:i + 12])
            if m:
                out.append(" " * len(m.group(0)))
                i += len(m.group(0))
            else:  # a lifetime
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def remove_test_items(clean: str, removed: list[str] | None = None) -> str:
    """Remove every item that follows `#[cfg(test)]` (comments and strings already blanked).

    The text of each removed item is appended to `removed` when it is given.
    """
    if CFG_ANY_TEST_WORD_RE.search(CFG_TEST_RE.sub("", CFG_ALL_TEST_RE.sub("", clean))):
        raise ScanError("unsupported cfg form that mentions `test`")
    while True:
        m = CFG_TEST_RE.search(clean) or CFG_ALL_TEST_RE.search(clean)
        if not m:
            return clean
        end = clean.find("]", m.start())
        if end < 0:
            raise ScanError("unterminated cfg attribute")
        i = end + 1
        while True:  # skip further attributes on the same item
            m2 = re.compile(r"\s*#\s*\[").match(clean, i)
            if not m2:
                break
            depth, j = 0, m2.end() - 1
            while j < len(clean):
                depth += clean[j] == "["
                depth -= clean[j] == "]"
                j += 1
                if depth == 0:
                    break
            if depth:
                raise ScanError("unterminated attribute")
            i = j
        j = i
        while j < len(clean) and clean[j] not in "{;":
            j += 1
        if j >= len(clean):
            raise ScanError("a #[cfg(test)] attribute with no item after it")
        if clean[j] == ";":
            stop = j + 1
        else:
            depth = 0
            stop = j
            while stop < len(clean):
                depth += clean[stop] == "{"
                depth -= clean[stop] == "}"
                stop += 1
                if depth == 0:
                    break
            if depth:
                raise ScanError("unbalanced braces after #[cfg(test)]")
        if removed is not None:
            removed.append(clean[i:stop])
        clean = clean[:m.start()] + " " * (stop - m.start()) + clean[stop:]


def non_test_code(src: str) -> str:
    return remove_test_items(blank_noise(src))


def macro_bodies(code: str) -> list[str]:
    """The text of every `macro_rules!` definition (delimiters balanced; strings already blanked)."""
    bodies = []
    for m in MACRO_START_RE.finditer(code):
        open_ch = code[m.end()]
        close_ch = {"{": "}", "(": ")", "[": "]"}[open_ch]
        depth, j = 0, m.end()
        while j < len(code):
            depth += code[j] == open_ch
            depth -= code[j] == close_ch
            j += 1
            if depth == 0:
                break
        if depth:
            raise ScanError("unbalanced macro_rules! body")
        bodies.append(code[m.end():j])
    return bodies


def source_files(root: pathlib.Path) -> list[pathlib.Path]:
    crates = root / "crates"
    if not crates.is_dir():
        raise ScanError(f"no crates directory under {root}")
    files = sorted(
        p for p in crates.glob("*/src/**/*.rs")
        if p.is_file() and p.relative_to(crates).parts[0] not in HOST_ONLY_CRATES
    )
    if not files:
        raise ScanError("no source files found under crates/*/src")
    return files


def resolve_module(parent: pathlib.Path, name: str, known: set[pathlib.Path]) -> pathlib.Path | None:
    """The file a `mod name;` declaration in `parent` names, when it is one of the scanned files."""
    base = parent.parent if parent.name in ("lib.rs", "main.rs", "mod.rs") else parent.parent / parent.stem
    for candidate in (base / f"{name}.rs", base / name / "mod.rs"):
        if candidate in known:
            return candidate
    return None


def skip_attribute(clean: str, start: int) -> int:
    """The index just after the attribute whose `#` is at `start` (strings already blanked)."""
    depth, j = 0, clean.index("[", start)
    while j < len(clean):
        depth += clean[j] == "["
        depth -= clean[j] == "]"
        j += 1
        if depth == 0:
            return j
    raise ScanError("unterminated attribute")


def path_modules(src: str, clean: str) -> tuple[str, list[tuple[str, str]]]:
    """Find every `#[path]` attribute in one file.

    `src` is the file and `clean` the same text with comments and strings blanked (the two
    are aligned character for character). Returns `clean` with the `mod name` of each
    `#[path]` declaration blanked (its `;` kept, so a `#[cfg(test)]` before it still ends
    there), so that the declaration is never resolved by its name; and, per attribute, the
    path string, or a finding prefixed with "!" when the form is not supported.
    """
    out = list(clean)
    found: list[tuple[str, str]] = []
    for m in PATH_ATTR_RE.finditer(clean):
        start = m.start()
        outer = OUTER_PATH_RE.match(clean, start)
        if outer is None:
            found.append(("!", "an inner #![path] attribute is not supported"))
            continue
        depth = clean.count("{", 0, start) - clean.count("}", 0, start)
        if depth != 0:
            found.append(("!", "a #[path] attribute inside a block is not supported"))
            continue
        quote = outer.end()
        while quote < len(src) and src[quote].isspace():
            quote += 1
        close = src.find('"', quote + 1)
        value = src[quote + 1:close] if src[quote:quote + 1] == '"' and close > quote else None
        if value is None or "\\" in value or "\n" in value or not value:
            found.append(("!", "a #[path] value must be a plain, non-empty string"))
            continue
        end = skip_attribute(clean, start)
        if clean[close + 1:end - 1].strip():
            found.append(("!", "a #[path] attribute must hold one string and nothing else"))
            continue
        while (attr := ATTR_START_RE.match(clean, end)) is not None:
            end = skip_attribute(clean, attr.end() - 1)
        decl = PATH_MOD_RE.match(clean, end)
        if decl is None:
            found.append(("!", "a #[path] attribute is supported only on a `mod name;` declaration"))
            continue
        semicolon = decl.end() - 1
        for k in range(end, semicolon):
            if out[k] != "\n":
                out[k] = " "
        found.append((value, ""))
    if CFG_ATTR_PATH_RE.search(clean):
        found.append(("!", "a path set through #[cfg_attr] is not supported"))
    return "".join(out), found


def resolve_path_target(root: pathlib.Path, declaring: pathlib.Path, value: str,
                        known: dict[pathlib.Path, pathlib.Path]) -> tuple[pathlib.Path | None, str]:
    """The scanned file a `#[path = value]` in `declaring` names, or a reason it is refused."""
    if value.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", value):
        return None, f"a #[path] target is absolute: {value}"
    crate_src = (root / "crates" / declaring.relative_to(root / "crates").parts[0] / "src").resolve()
    try:
        target = (declaring.parent / value).resolve()
    except (OSError, RuntimeError, ValueError):
        return None, f"a #[path] target cannot be resolved: {value}"
    if not target.is_relative_to(crate_src):
        return None, f"a #[path] target is outside the crate's src/: {value}"
    if not target.is_file():
        return None, f"a #[path] target does not exist: {value}"
    if target not in known:
        return None, f"a #[path] target is not a scanned .rs file: {value}"
    return known[target], ""


def check(root: pathlib.Path) -> list[str]:
    findings: list[str] = []
    impls: list[tuple[str, str]] = []
    calls: list[str] = []
    files = source_files(root)
    known = set(files)
    by_resolved: dict[pathlib.Path, pathlib.Path] = {}
    for path in files:
        try:
            by_resolved.setdefault(path.resolve(), path)
        except (OSError, RuntimeError):
            pass
    blanked: dict[pathlib.Path, str] = {}
    path_targets: set[pathlib.Path] = set()
    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            src = path.read_text(encoding="utf-8")
            blanked[path], attrs = path_modules(src, blank_noise(src))
        except (OSError, UnicodeDecodeError, ScanError) as error:
            findings.append(f"{rel}: cannot analyse: {error}")
            continue
        for value, problem in attrs:
            if value == "!":
                findings.append(f"{rel}: cannot analyse: {problem}")
                continue
            target, problem = resolve_path_target(root, path, value, by_resolved)
            if target is None:
                findings.append(f"{rel}: cannot analyse: {problem}")
            else:
                path_targets.add(target)
    # A `#[path]` target's own `mod x;` children would resolve from its directory, not as
    # `resolve_module` assumes: refused rather than guessed.
    for target in sorted(path_targets):
        if MOD_DECL_RE.search(blanked.get(target, "")):
            findings.append(f"{target.relative_to(root).as_posix()}: cannot analyse: "
                            "a #[path] target declares a file module")
    # Which files are test code: reached through a `#[cfg(test)] mod x;`, and what those declare.
    code: dict[pathlib.Path, str] = {}
    cfg_mods: dict[pathlib.Path, list[str]] = {}
    for path, text in blanked.items():
        rel = path.relative_to(root).as_posix()
        removed: list[str] = []
        try:
            code[path] = remove_test_items(text, removed)
        except ScanError as error:
            findings.append(f"{rel}: cannot analyse: {error}")
            continue
        cfg_mods[path] = [n for seg in removed for n in MOD_DECL_RE.findall(seg)]
    test_files: set[pathlib.Path] = set()
    queue: list[pathlib.Path] = []
    for path, names in cfg_mods.items():
        for name in names:
            target = resolve_module(path, name, known)
            if target is not None and target not in test_files:
                test_files.add(target)
                queue.append(target)
    while queue:
        path = queue.pop()
        for name in MOD_DECL_RE.findall(blanked.get(path, "")):
            target = resolve_module(path, name, known)
            if target is not None and target not in test_files:
                test_files.add(target)
                queue.append(target)
    # A `#[path]` target is never test code, whatever else declares it.
    test_files -= path_targets
    for path in files:
        if path in test_files or path not in code:
            continue
        rel = path.relative_to(root).as_posix()
        text = code[path]
        impls += [(rel, " ".join(m.group(1).split())) for m in IMPL_RE.finditer(text)]
        calls += [rel for _ in CALL_RE.finditer(text)]
        if ALIAS_RE.search(text):
            findings.append(f"{rel}: `Entropy` is imported or re-exported under another name (`as`); use the name Entropy")
        try:
            for body in macro_bodies(text):
                if MACRO_IMPL_RE.search(body):
                    findings.append(f"{rel}: a macro_rules! body implements Entropy or expands `impl $x for`; "
                                    "an implementation of Entropy must be written out")
        except ScanError as error:
            findings.append(f"{rel}: cannot analyse: {error}")
    if len(impls) != 1:
        findings.append(f"expected exactly one non-test `impl ... Entropy for`, found {len(impls)}: "
                        + ", ".join(f"{f} ({t})" for f, t in impls))
    elif not re.fullmatch(REQUIRED_TYPE + r"(?:\s*<.*>)?", impls[0][1]):
        findings.append(f"the one Entropy implementation is for {impls[0][1]}, not {REQUIRED_TYPE} ({impls[0][0]})")
    if (root / "crates" / "cairn-core").is_dir():
        if calls != [CORE_NODE]:
            findings.append(f"expected exactly one non-test CheckedEntropy::new call, in {CORE_NODE}; found {len(calls)}: "
                            + ", ".join(calls))
    elif calls:
        findings.append("CheckedEntropy::new is called before cairn-core exists: " + ", ".join(calls))
    return findings


def main(argv: list[str]) -> int:
    if len(argv) > 1 or (argv and argv[0] in ("-h", "--help")):
        print(__doc__)
        return 2
    root = pathlib.Path(argv[0]) if argv else pathlib.Path(__file__).resolve().parent.parent
    try:
        findings = check(root)
    except (ScanError, OSError, ValueError) as error:
        print(f"entropy sites: {error}")
        return 1
    except Exception as error:  # noqa: BLE001 - fail closed, never a traceback
        print(f"entropy sites: unexpected {type(error).__name__}: {error}")
        return 1
    for line in findings:
        print(f"entropy sites: {line}")
    if findings:
        return 1
    print("entropy sites: one Entropy implementation (CheckedEntropy); entropy construction site as required")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
