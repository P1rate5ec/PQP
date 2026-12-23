"""Check Tamarin's results for the Cairn Tamarin port against model/tamarin/expected_tamarin.json.

Usage:
  python3.11 scripts/check_tamarin.py run [--tamarin PATH] [--dir DIR] [--log PATH]
                                          [--timeout-s N] [--results PATH] [--only FILE]
                                          [--threads N]
                                          <expected_tamarin.json>
  python3.11 scripts/check_tamarin.py check <expected_tamarin.json> <run.log>

`run` proves every lemma listed in the expected file, one Tamarin process per
lemma (`tamarin-prover --prove=<lemma> [-D=<flag>]... <dir>/<file>`), each
under its own timeout, so a lemma that does not terminate is recorded as
`timeout` without hiding the others. It writes a run log and, with
`--results PATH`, a results table (copied to PATH only when every lemma
matches). `check` re-checks a run log written earlier. The run log has one
section per lemma run:

  == RUN <file> <flags joined by ',' or '-'> <lemma>
  <Tamarin's output>
  == TIMEOUT <file> <flags> <lemma> <seconds>    if stopped at the timeout
  == ERROR <file>: <reason>                       if Tamarin failed
  == SECONDS <file> <flags> <lemma> <seconds>

The expected file is
  {"runs": [{"file": "<x>.spthy", "defines": ["FLAG", ...], "subterm_convergence_ok": "<optional>",
             "lemmas": {"<name>": {"expect": "verified"|"falsified"|"timeout",
                                    "pv": {"query": "<ProVerif file and QUERY ID>",
                                           "result": true|false},
                                    "disagreement": "<optional note>"}}}]}

Each lemma names the ProVerif query it mirrors and ProVerif's recorded result
(true: the query holds; false: it does not, for reachability checks the event
is reachable). A Tamarin result maps to the ProVerif sense as follows:
all-traces verified = true, all-traces falsified = false, exists-trace
verified = false (reachable), exists-trace falsified = true. A lemma whose
expected Tamarin result, so mapped, differs from ProVerif's (or is a timeout)
must carry a "disagreement" note, which the page
stages/03_verify/output/2026-12-22-tamarin.md explains; a note on a lemma
that agrees is a finding too, so stale notes do not survive.

Tamarin's wellformedness warnings are findings, except a lone "Subterm
Convergence Warning" for a run whose entry carries "subterm_convergence_ok":
a written argument that its equations are convergent and have the finite
variant property (Tamarin asks the user to check that by hand).

Prints one line per finding and exits 1 if there is any, 0 if every lemma
matched. Exit 2 is a usage error. Never raises on malformed Tamarin output or
a malformed expected file.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

RUN_PREFIX = "== RUN "
ERROR_PREFIX = "== ERROR "
TIMEOUT_PREFIX = "== TIMEOUT "
TIME_PREFIX = "== SECONDS "
SUMMARY_MARK = "summary of summaries:"
LEMMA_RE = re.compile(
    r"^\s*([A-Za-z0-9_]+) \((all-traces|exists-trace)\): "
    r"(verified|falsified|analysis incomplete)\b")
ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
FLAG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
WELLFORMED_RE = re.compile(r"WARNING: (\d+) wellformedness checks? failed", re.IGNORECASE)
SUBTERM_MARK = "Subterm Convergence Warning"
EXPECTS = ("verified", "falsified", "timeout")
DEFAULT_TIMEOUT_S = 1200


def summary_results(text: str) -> dict[str, tuple[str, str]]:
    """{lemma: (kind, result)} from the last summary in a Tamarin output."""
    if SUMMARY_MARK not in text:
        return {}
    tail = text[text.rindex(SUMMARY_MARK):]
    found: dict[str, tuple[str, str]] = {}
    for line in tail.splitlines():
        m = LEMMA_RE.match(line)
        if m:
            result = "incomplete" if m.group(3) == "analysis incomplete" else m.group(3)
            found[m.group(1)] = (m.group(2), result)
    return found


def pv_equivalent(kind: str, result: str) -> bool | None:
    """The ProVerif-sense result of a Tamarin lemma result, or None if it has none."""
    if result not in ("verified", "falsified"):
        return None
    holds = result == "verified"
    return holds if kind == "all-traces" else not holds


def _flags_text(defines: list[str]) -> str:
    return ",".join(defines) if defines else "-"


def _key(file_name: str, flags: str, lemma: str) -> tuple[str, str, str]:
    return (file_name.replace("\\", "/").rsplit("/", 1)[-1], flags, lemma)


def _sections(text: str):
    """Yield (key, body text, timed_out) for each == RUN section of a run log."""
    key, body, timed_out = None, [], False
    for line in text.splitlines():
        if line.startswith(RUN_PREFIX):
            if key is not None:
                yield key, "\n".join(body), timed_out
            parts = line[len(RUN_PREFIX):].split()
            key = _key(*parts) if len(parts) == 3 else ("?", "?", "?")
            body, timed_out = [], False
        elif line.startswith(TIMEOUT_PREFIX):
            timed_out = True
        elif line.startswith(TIME_PREFIX) or line.startswith(ERROR_PREFIX):
            continue
        elif key is not None:
            body.append(line)
    if key is not None:
        yield key, "\n".join(body), timed_out


def observed(text: str) -> dict[tuple[str, str, str], tuple[str, str]]:
    """{(file, flags, lemma): (kind, result)} with result verified, falsified, incomplete or timeout."""
    out: dict[tuple[str, str, str], tuple[str, str]] = {}
    for key, body, timed_out in _sections(text):
        results = summary_results(body)
        if key[2] in results and not timed_out:
            out[key] = results[key[2]]
        elif timed_out:
            out[key] = ("?", "timeout")
        else:
            out[key] = ("?", "missing")
    return out


def compare(text: str, expected: dict) -> list[str]:
    """Findings, one string each, comparing a run log with the expected file."""
    findings: list[str] = []
    for line in text.splitlines():
        if line.startswith(ERROR_PREFIX):
            findings.append(f"tamarin error: {line[len(ERROR_PREFIX):].strip()}")
    seen = observed(text)
    runs = expected.get("runs") if isinstance(expected, dict) else None
    if not isinstance(runs, list) or not runs:
        return findings + ["expected file has no runs"]
    justified = {(_key(r["file"], _flags_text(r.get("defines", [])), "")[:2])
                 for r in runs if r.get("subterm_convergence_ok")}
    for key, body, _ in _sections(text):
        m = WELLFORMED_RE.search(body)
        if m:
            only_subterm = m.group(1) == "1" and SUBTERM_MARK in body
            if not (only_subterm and key[:2] in justified):
                findings.append(f"{key[0]} [{key[1]}] {key[2]}: Tamarin reports {m.group(1)} failed "
                                "wellformedness check(s) not justified in the expected file")
        elif "wellformedness check" in body and "failed" in body and "were successful" not in body:
            findings.append(f"{key[0]} [{key[1]}] {key[2]}: Tamarin reports a failed wellformedness check")
    wanted: set[tuple[str, str, str]] = set()
    for run in runs:
        flags = _flags_text(run.get("defines", []))
        for lemma, entry in run.get("lemmas", {}).items():
            key = _key(run["file"], flags, lemma)
            wanted.add(key)
            where = f"{lemma} ({run['file']} [{flags}])"
            want = entry["expect"]
            got = seen.get(key)
            if got is None:
                findings.append(f"{where}: missing from the Tamarin run log (expected {want})")
                continue
            kind, result = got
            if result != want:
                findings.append(f"{where}: Tamarin reported {result}, expected {want}")
                continue
            equivalent = pv_equivalent(kind, result)
            agrees = equivalent is not None and equivalent == entry["pv"]["result"]
            note = entry.get("disagreement")
            if not agrees and not note:
                findings.append(f"{where}: Tamarin's {result} disagrees with ProVerif's recorded "
                                f"{entry['pv']['result']} for {entry['pv']['query']} and no "
                                "disagreement is recorded")
            elif agrees and note:
                findings.append(f"{where}: a disagreement is recorded but Tamarin agrees with ProVerif")
    for key in seen:
        if key not in wanted:
            findings.append(f"{key[2]} ({key[0]} [{key[1]}]): in the run log but not in the expected file")
    return findings


def load_expected(path: pathlib.Path) -> tuple[dict | None, str]:
    """Read and validate the expected file; (data, "") or (None, reason)."""
    try:
        data = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as error:
        return None, f"{path}: cannot read expected results: {error}"
    shape = f"{path}: must be {{\"runs\": [{{\"file\": \"x.spthy\", \"defines\": [...], \"lemmas\": {{...}}}}]}}"
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list) or not data["runs"]:
        return None, shape
    for run in data["runs"]:
        if not isinstance(run, dict) or set(run) - {"file", "defines", "lemmas", "note", "subterm_convergence_ok"}:
            return None, shape
        file_name, defines, lemmas = run.get("file"), run.get("defines"), run.get("lemmas")
        if not isinstance(file_name, str) or not file_name.endswith(".spthy") or "/" in file_name:
            return None, f"{shape}; bad file {file_name!r}"
        if not isinstance(defines, list) or not all(isinstance(d, str) and FLAG_RE.match(d) for d in defines):
            return None, f"{shape}; bad defines in {file_name}"
        if "subterm_convergence_ok" in run and (not isinstance(run["subterm_convergence_ok"], str)
                                                or not run["subterm_convergence_ok"].strip()):
            return None, f"{shape}; subterm_convergence_ok must be a non-empty justification"
        if not isinstance(lemmas, dict) or not lemmas:
            return None, f"{shape}; no lemmas for {file_name}"
        for name, entry in lemmas.items():
            bad = f"{path}: lemma {name!r} of {file_name}: needs expect (one of {EXPECTS}) and pv {{query, result}}"
            if not ID_RE.match(name) or not isinstance(entry, dict):
                return None, bad
            if set(entry) - {"expect", "pv", "disagreement"} or entry.get("expect") not in EXPECTS:
                return None, bad
            pv = entry.get("pv")
            if not isinstance(pv, dict) or set(pv) != {"query", "result"} \
                    or not isinstance(pv["query"], str) or not isinstance(pv["result"], bool):
                return None, bad
            if "disagreement" in entry and (not isinstance(entry["disagreement"], str)
                                            or not entry["disagreement"].strip()):
                return None, bad
    return data, ""


def results_table(text: str) -> str:
    """One line per lemma run: file, flags, lemma, result, seconds."""
    seconds: dict[tuple[str, str, str], str] = {}
    for line in text.splitlines():
        if line.startswith(TIME_PREFIX):
            parts = line[len(TIME_PREFIX):].split()
            if len(parts) == 4:
                seconds[_key(*parts[:3])] = parts[3]
    lines = [f"{k[0]} {k[1]} {k[2]} {kind} {result} {seconds.get(k, '-')} s"
             for k, (kind, result) in observed(text).items()]
    return "\n".join(lines) + ("\n" if lines else "")


def _find_tool(tool: str) -> str | None:
    found = shutil.which(tool)
    if found:
        return found
    candidate = pathlib.Path(tool)
    return str(candidate) if candidate.is_file() else None


def run_lemmas(tool: str, directory: pathlib.Path, expected: dict, timeout_s: int,
               only: str = "", threads: int = 2) -> str:
    """Run Tamarin once per expected lemma; return the run log.

    The model files hold UTF-8 (section signs in comments), so Tamarin runs
    under a UTF-8 locale; `threads` caps its GHC runtime threads (shared box)."""
    env = dict(os.environ, LC_ALL="C.UTF-8", LANG="C.UTF-8")
    log: list[str] = []
    for run in expected["runs"]:
        if only and run["file"] != only:
            continue
        path = directory / run["file"]
        flags = _flags_text(run["defines"])
        for lemma in run["lemmas"]:
            log.append(f"{RUN_PREFIX}{run['file']} {flags} {lemma}")
            command = [tool, f"--prove={lemma}", "--derivcheck-timeout=0",
                       *[f"-D={d}" for d in run["defines"]], str(path),
                       "+RTS", f"-N{threads}", "-RTS"]
            started = time.monotonic()
            try:
                done = subprocess.run(command, capture_output=True, text=True, errors="replace",
                                      timeout=timeout_s, check=False, env=env)
                log.append(done.stdout + done.stderr)
                if done.returncode != 0:
                    log.append(f"{ERROR_PREFIX}{run['file']}: tamarin-prover exited with status "
                               f"{done.returncode} on {lemma}")
            except subprocess.TimeoutExpired:
                log.append(f"{TIMEOUT_PREFIX}{run['file']} {flags} {lemma} {timeout_s}")
            except OSError as error:
                log.append(f"{ERROR_PREFIX}{run['file']}: cannot run tamarin-prover: {error}")
            seconds = time.monotonic() - started
            log.append(f"{TIME_PREFIX}{run['file']} {flags} {lemma} {seconds:.1f}")
            print(f"{run['file']} [{flags}] {lemma}: {seconds:.1f} s", flush=True)
    return "\n".join(log) + "\n"


def _report(findings: list[str]) -> int:
    for finding in findings:
        print(finding)
    if findings:
        return 1
    print("model-tamarin: every lemma matches the expected file")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "check":
        expected, error = load_expected(pathlib.Path(argv[1]))
        if expected is None:
            print(error)
            return 1
        try:
            text = pathlib.Path(argv[2]).read_bytes().decode("utf-8", errors="replace")
        except OSError as error:
            print(f"{argv[2]}: cannot read run log: {error.strerror}")
            return 1
        return _report(compare(text, expected))
    if argv and argv[0] == "run":
        options = {"--tamarin": "tamarin-prover", "--dir": "model/tamarin",
                   "--log": "target/model/tamarin/run.log", "--timeout-s": str(DEFAULT_TIMEOUT_S),
                   "--results": "", "--only": "", "--threads": "2"}
        rest = argv[1:]
        while len(rest) >= 2 and rest[0] in options:
            options[rest[0]] = rest[1]
            rest = rest[2:]
        if len(rest) != 1 or not options["--timeout-s"].isdigit() or not options["--threads"].isdigit():
            print(__doc__)
            return 2
        expected, error = load_expected(pathlib.Path(rest[0]))
        if expected is None:
            print(error)
            return 1
        tool = _find_tool(options["--tamarin"])
        if tool is None:
            print(f"model-tamarin: tamarin-prover not found ({options['--tamarin']}); "
                  "see model/tamarin/README.md to install it")
            return 1
        text = run_lemmas(tool, pathlib.Path(options["--dir"]), expected,
                          int(options["--timeout-s"]), options["--only"], int(options["--threads"]))
        if options["--only"]:
            expected = {"runs": [r for r in expected["runs"] if r["file"] == options["--only"]]}
        log_path = pathlib.Path(options["--log"])
        findings = compare(text, expected)
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text(text, encoding="utf-8")
            print(f"run log: {log_path}")
            if options["--results"]:
                scratch = log_path.parent / "results.txt"
                header = ("# Written by scripts/check_tamarin.py run; one line per lemma:\n"
                          "# file, -D flags, lemma, kind, result, seconds.\n"
                          f"# checker verdict: {'MATCH' if not findings else 'MISMATCH (' + str(len(findings)) + ' findings)'}\n")
                scratch.write_text(header + results_table(text), encoding="utf-8")
                if findings:
                    print(f"{options['--results']} left unchanged: the run has findings ({scratch})")
                else:
                    shutil.copyfile(scratch, options["--results"])
                    print(f"results copied to {options['--results']}")
        except OSError as error:
            findings.append(f"cannot write run log or results: {error.strerror}")
        return _report(findings)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
