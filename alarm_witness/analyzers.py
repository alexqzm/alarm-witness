"""Запуск открытых статических анализаторов с выдачей SARIF и определение функций по AST clang."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from .classes import class_of_rule
from .sarif import Warning, fingerprint, read_sarif

CLANG_CHECKERS = ",".join([
    "alpha.security.ArrayBoundV2", "alpha.security.taint.TaintPropagation", "alpha.security.MallocOverflow",
    "alpha.core.Conversion", "alpha.core.CastSize", "alpha.core.PointerArithm",
    "alpha.unix.cstring.OutOfBounds", "alpha.unix.Stream", "alpha.unix.cstring.UninitializedRead",
])


def _run(cmd: list[str], cwd: str | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def run_clang(src: Path, cflags: list[str]) -> list[Warning]:
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "clang.sarif"
        _run(["clang", "--analyze", "-Xclang", "-analyzer-output=sarif", "-o", str(out),
              "-Xclang", f"-analyzer-checker={CLANG_CHECKERS}", *cflags, str(src)])
        return read_sarif(out, tool="clang-sa") if out.exists() else []


def run_gcc(src: Path, cflags: list[str]) -> list[Warning]:
    res: list[Warning] = []
    for extra, tool in (([], "gcc-analyzer"), (["-fanalyzer-checker=taint"], "gcc-analyzer")):
        with tempfile.TemporaryDirectory() as td:
            _run(["gcc", "-fanalyzer", *extra, "-fdiagnostics-format=sarif-file", "-c", *cflags,
                  str(src), "-o", "/dev/null"], cwd=td)
            for f in Path(td).glob("*.sarif"):
                res.extend(read_sarif(f, tool=tool, base=td))
    return res


def run_cppcheck(src: Path, cflags: list[str]) -> list[Warning]:
    """Cppcheck 2.13 не выдаёт SARIF; XML v2 переводится в те же записи."""
    # С путями -I к поддержке Juliet (testcasesupport) cppcheck перестаёт находить ошибки в тестах,
    # поэтому этот путь не передаётся; остальные -I и все -D передаются.
    incs, it = [], iter(cflags)
    for f in it:
        if f == "-I":
            d = next(it)
            if not d.rstrip("/").endswith("testcasesupport"):
                incs += ["-I", d]
        elif f.startswith("-D") or (f.startswith("-I") and not f.rstrip("/").endswith("testcasesupport")):
            incs.append(f)
    p = _run(["cppcheck", "--enable=warning,portability", "--inconclusive", "--xml", "-q",
              "--suppress=missingIncludeSystem", *incs, str(src)])
    out: list[Warning] = []
    try:
        root = ET.fromstring(p.stderr)
    except ET.ParseError:
        return out
    for err in root.iter("error"):
        locs = err.findall("location")
        if not locs:
            continue
        rule, msg = err.get("id", ""), err.get("msg", "")
        last = locs[0]
        flow = [(str(Path(l.get("file")).resolve()), int(l.get("line", 0))) for l in reversed(locs)]
        out.append(Warning("cppcheck", rule, str(Path(last.get("file")).resolve()), int(last.get("line", 0)),
                           msg, class_of_rule("cppcheck", rule, msg), flow))
    return out


ANALYZERS = {"clang-sa": run_clang, "gcc-analyzer": run_gcc, "cppcheck": run_cppcheck}


def function_ranges(src: Path, cflags: list[str]) -> list[tuple[str, int, int]]:
    """Функции, определённые в файле src: (имя, первая строка, последняя строка), по AST clang."""
    p = _run(["clang", "-fsyntax-only", "-Xclang", "-ast-dump=json", *cflags, str(src)], timeout=120)
    try:
        ast = json.loads(p.stdout)
    except json.JSONDecodeError:
        return []
    target = str(src.resolve())
    state = {"file": None, "line": 0}

    # В JSON-дампе clang файл и строка печатаются только при изменении относительно
    # предыдущего напечатанного места, поэтому места обходятся строго в порядке печати.
    def bare(loc: dict) -> tuple[str | None, int]:
        if "file" in loc:
            state["file"] = loc["file"]
        if "line" in loc:
            state["line"] = loc["line"]
        return state["file"], state["line"]

    def track(loc: dict) -> tuple[str | None, int]:
        if not loc:
            return state["file"], state["line"]
        if "spellingLoc" in loc or "expansionLoc" in loc:
            r = (state["file"], state["line"])
            if "spellingLoc" in loc:
                r = bare(loc["spellingLoc"])
            if "expansionLoc" in loc:
                r = bare(loc["expansionLoc"])
            return r
        return bare(loc)

    out: list[tuple[str, int, int]] = []

    def walk(node: dict, top: bool) -> None:
        track(node.get("loc", {}))
        rng = node.get("range", {})
        bf, bl = track(rng.get("begin", {}))
        _, el = track(rng.get("end", {}))
        for child in node.get("inner", []):
            walk(child, False)
        if top and node.get("kind") == "FunctionDecl" and any(
                i.get("kind") == "CompoundStmt" for i in node.get("inner", [])):
            if bf and str(Path(bf).resolve()) == target:
                out.append((node.get("name", "?"), bl, el))

    for node in ast.get("inner", []):
        walk(node, True)
    return out


def enclosing_function(ranges: list[tuple[str, int, int]], line: int) -> str | None:
    for name, a, b in ranges:
        if a <= line <= b:
            return name
    return None


def absolute_includes(cflags: list[str]) -> list[str]:
    """Пути -I делаются абсолютными: gcc запускается во временном каталоге."""
    out, it = [], iter(cflags)
    for f in it:
        if f == "-I":
            out += ["-I", str(Path(next(it)).resolve())]
        elif f.startswith("-I"):
            out.append("-I" + str(Path(f[2:]).resolve()))
        else:
            out.append(f)
    return out


def analyze_file(src: Path, cflags: list[str], tools: list[str] | None = None) -> list[Warning]:
    src = src.resolve()
    cflags = absolute_includes(cflags)
    ranges = function_ranges(src, cflags)
    target = str(src.resolve())
    seen: set[tuple] = set()
    out: list[Warning] = []
    for name in tools or list(ANALYZERS):
        for w in ANALYZERS[name](src, cflags):
            w.file = str(Path(w.file).resolve())
            if w.file != target:
                continue
            key = (w.tool, w.rule, w.line, w.message)
            if key in seen:  # gcc запускается дважды (общие проверки и taint)
                continue
            seen.add(key)
            w.function = enclosing_function(ranges, w.line)
            w.fingerprint = fingerprint(w)
            out.append(w)
    return out


CODEQL = shutil.which("codeql") or "/opt/aw/codeql/codeql"
CODEQL_SUITE = str(Path(__file__).parent / "data" / "codeql-aw.qls")


def run_codeql_batch(srcs: list[Path], cflags: list[str], workdir: Path, threads: int = 0) -> list[Warning]:
    """CodeQL: одна база на набор файлов (компиляция каждого с -c), затем набор запросов data/codeql-aw.qls.

    Модель угроз local: источником недоверенных данных считается и stdin (fgets, fscanf).
    """
    workdir = workdir.resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    cflags = absolute_includes(cflags)
    script = workdir / "build.sh"
    lines = ["#!/bin/sh", "set -e"]
    for s in srcs:
        lines.append(f"clang -c -w {' '.join(cflags)} '{s.resolve()}' -o /dev/null")
    script.write_text("\n".join(lines) + "\n")
    script.chmod(0o755)
    db = workdir / "db"
    sarif = workdir / "codeql.sarif"
    root = os.path.commonpath([str(x.resolve().parent) for x in srcs])
    if sarif.exists() and db.exists():  # повторный запуск: база и результат уже есть
        return read_sarif(sarif, tool="codeql", base=root)
    p = _run([CODEQL, "database", "create", str(db), "--language=cpp", "--overwrite", f"--threads={threads}",
              f"--source-root={root}",
              f"--command={script}"], timeout=7200)
    if p.returncode != 0:
        raise RuntimeError("codeql database create: " + p.stderr[-2000:])
    p = _run([CODEQL, "database", "analyze", str(db), CODEQL_SUITE, "--format=sarif-latest",
              f"--output={sarif}", f"--threads={threads}", "--threat-model=local"], timeout=7200)
    if p.returncode != 0:
        raise RuntimeError("codeql database analyze: " + p.stderr[-2000:])
    return read_sarif(sarif, tool="codeql", base=root)
