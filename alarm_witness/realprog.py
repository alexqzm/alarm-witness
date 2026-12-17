"""Настоящая программа: libpng из Magma (внесённые ошибки PNG001-PNG007 с канарейками).

В отличие от Juliet, здесь одна точка входа (обвязка OSS-Fuzz libpng_read_fuzzer) на все
предупреждения библиотеки, путь к месту предупреждения нетривиален, а правильная метка
известна только для мест внесённых ошибок. Поэтому предупреждения делятся так:
  near_bug  - в той же функции, что и канарейка Magma, не дальше BUG_WINDOW строк от неё;
  unlabeled - остальные (истинность неизвестна).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from . import build as B
from . import fuzz as F
from . import oracle as O
from .analyzers import analyze_file, enclosing_function, function_ranges, run_codeql_batch
from .evidence import granularity_of, level, reached
from .sarif import Warning, fingerprint

LIB_SOURCES = ["png.c", "pngerror.c", "pngget.c", "pngmem.c", "pngpread.c", "pngread.c", "pngrio.c",
               "pngrtran.c", "pngrutil.c", "pngset.c", "pngtrans.c", "pngwio.c", "pngwrite.c",
               "pngwtran.c", "pngwutil.c"]
HARNESS = "contrib/oss-fuzz/libpng_read_fuzzer.cc"
DATA = Path(__file__).parent / "data"
BUG_WINDOW = 25
CANARY_RE = re.compile(r'MAGMA_LOG\("(\w+)"')


def cflags(repo: Path) -> list[str]:
    return ["-I", str(repo.resolve()), "-include", str(DATA / "aw_canary.h"),
            "-DMAGMA_ENABLE_CANARIES", "-DHAVE_CONFIG_H"]


def canaries(repo: Path) -> list[tuple[str, str, int]]:
    """(ошибка, файл, строка) для каждой канарейки Magma в исходниках."""
    out = []
    for name in LIB_SOURCES:
        for i, line in enumerate((repo / name).read_text(errors="replace").splitlines(), 1):
            m = CANARY_RE.search(line)
            if m:
                out.append((m.group(1), str((repo / name).resolve()), i))
    return out


def _zlib_vernum() -> str:
    m = re.search(r"define ZLIB_VERNUM (0x[0-9a-fA-F]+)", Path("/usr/include/zlib.h").read_text())
    return m.group(1) if m else "0"


def _an(args: tuple[str, list[str]]) -> list[dict]:
    src, fl = args
    # Cppcheck не видит системный zlib.h, и проверка версии в pngpriv.h даёт #error; версия задаётся явно.
    fl = fl + [f"-DZLIB_VERNUM={_zlib_vernum()}"]
    return [w.to_dict() for w in analyze_file(Path(src), fl, ["clang-sa", "gcc-analyzer", "cppcheck"])]


def analyze(repo: Path, out: Path, jobs: int = 4) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    fl = cflags(repo)
    srcs = [repo / s for s in LIB_SOURCES]
    ws: list[Warning] = []
    with ProcessPoolExecutor(jobs) as ex:
        for batch in ex.map(_an, [(str(s), fl) for s in srcs]):
            ws.extend(Warning.from_dict(d) for d in batch)
    cq = run_codeql_batch(srcs, fl, out / "codeql", threads=jobs)
    ranges = {str(s.resolve()): function_ranges(s, fl) for s in srcs}
    for w in cq:
        w.file = str(Path(w.file).resolve())
        if w.file in ranges:
            w.function = enclosing_function(ranges[w.file], w.line)
            w.fingerprint = fingerprint(w)
            ws.append(w)
    path = out / "warnings.jsonl"
    path.write_text("".join(json.dumps(w.to_dict(), ensure_ascii=False) + "\n" for w in ws))
    return path


def label(w: Warning, cans: list[tuple[str, str, int]], ranges: dict) -> str | None:
    """Идентификатор ошибки Magma, рядом с которой стоит предупреждение, или None."""
    for bug, f, line in cans:
        if f != w.file or abs(w.line - line) > BUG_WINDOW:
            continue
        if w.function and w.function == enclosing_function(ranges.get(f, []), line):
            return bug
    return None


# ------------------------------------------------------------------ сборка

def build(repo: Path, variant: str, out_dir: Path) -> Path:
    """Собрать обвязку с библиотекой в одном варианте (см. build.VARIANTS)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    exe = out_dir / f"libpng_read_fuzzer.{variant}"
    if exe.exists():
        return exe
    v = B.VARIANTS[variant]
    cc = v["cc"]
    cxx = "afl-clang-fast++" if cc.startswith("afl") else "clang++"
    env = dict(os.environ, **v.get("env", {}))
    objs = out_dir / f"obj.{variant}"
    objs.mkdir(exist_ok=True)
    flags = [*B.COMMON, *v["flags"], *cflags(repo)]
    files = []
    for s in LIB_SOURCES + [str(DATA / "aw_canary.c")]:
        o = objs / (Path(s).stem + ".o")
        subprocess.run([cc, *flags, "-c", str(repo / s), "-o", str(o)], env=env, check=True,
                       capture_output=True)
        files.append(str(o))
    if variant.startswith("afl"):
        files.append("/usr/lib/afl/libAFLDriver.a")
    else:
        o = objs / "stdin_driver.o"
        subprocess.run([cc, *flags, "-c", str(DATA / "stdin_driver.c"), "-o", str(o)], env=env, check=True)
        files.append(str(o))
        if variant == "cov":
            o = objs / "cov_flush.o"
            subprocess.run([cc, *flags, "-c", str(B.COV_FLUSH), "-o", str(o)], env=env, check=True)
            files.append(str(o))
    subprocess.run([cxx, *B.COMMON, *v["flags"], "-std=c++11", "-I", str(repo), str(repo / HARNESS), *files,
                    "-lz", "-lm", "-o", str(exe)], env=env, check=True, capture_output=True)
    return exe


# ------------------------------------------------------------------ свидетельства

def coverage_all(exe: Path, inputs: list[Path], srcs: list[Path], work: Path) -> dict[str, dict[int, int]]:
    work.mkdir(parents=True, exist_ok=True)
    for f in work.glob("*.profraw"):
        f.unlink()
    for i, inp in enumerate(inputs):
        env = dict(os.environ, LLVM_PROFILE_FILE=str(work / f"{i % 64}-{i}.profraw"))
        try:
            subprocess.run([str(exe)], input=inp.read_bytes(), env=env, capture_output=True, timeout=10)
        except subprocess.TimeoutExpired:
            pass
    prof = work / "merged.profdata"
    subprocess.run(["llvm-profdata", "merge", "-sparse", *map(str, work.glob("*.profraw")), "-o", str(prof)],
                   check=True, capture_output=True)
    p = subprocess.run(["llvm-cov", "export", "-format=lcov", f"-instr-profile={prof}", str(exe),
                        *map(str, srcs)], capture_output=True, text=True)
    res: dict[str, dict[int, int]] = {}
    cur = None
    for line in p.stdout.splitlines():
        if line.startswith("SF:"):
            cur = res.setdefault(str(Path(line[3:]).resolve()), {})
        elif cur is not None:
            m = F.LCOV_DA.match(line)
            if m:
                cur[int(m.group(1))] = int(m.group(2))
    return res


def _run_input(args: tuple[str, str, str]) -> tuple[str, str, list[dict], list[str]]:
    exe, variant, inp = args
    data = Path(inp).read_bytes()
    env = dict(B.RUN_ENV[variant])
    r = O.run(Path(exe), data, env, timeout=10)
    # канарейки Magma видны только по stderr; повторный запуск дешевле, чем менять oracle.run
    p = subprocess.run([exe], input=data, capture_output=True, env=dict(os.environ, **env), timeout=10)
    bugs = re.findall(r"AW-MAGMA (\w+)", p.stderr.decode(errors="replace"))
    return Path(inp).name, variant, [e.to_dict() for e in r.events], bugs


def evidence(repo: Path, out: Path, run: str, fuzzer: str, seconds: int, jobs: int = 4) -> Path:
    work = (out / run).resolve()
    bins = (out / "bin").resolve()
    seeds = work / "seeds"
    seeds.mkdir(parents=True, exist_ok=True)
    for f in sorted((repo.parent / "magma/targets/libpng/corpus/libpng_read_fuzzer").glob("*")):
        (seeds / f.name).write_bytes(f.read_bytes())
    afl_exe = build(repo, "afl_cond" if fuzzer.startswith("cond") else "afl", bins)
    cmplog = build(repo, "afl_cmplog", bins) if "cmplog" in fuzzer else None
    inputs = F.afl(afl_exe, seeds, work / "afl", seconds, cmplog) if seconds > 0 else sorted(seeds.iterdir())
    store = work / "inputs"
    store.mkdir(exist_ok=True)
    import hashlib
    uniq = {}
    for p in inputs:
        d = p.read_bytes()
        uniq.setdefault(hashlib.sha256(d).hexdigest()[:16], d)
    for h, d in uniq.items():
        (store / h).write_bytes(d)
    paths = [store / h for h in uniq]
    srcs = [repo / s for s in LIB_SOURCES]
    hits = coverage_all(build(repo, "cov", bins), paths, srcs, work / "cov")
    # MSan не используется: системная zlib не инструментирована, и MSan дал бы ложные сообщения
    # о неинициализированных данных после inflate. Класс UNINIT на libpng остаётся без оракула.
    exes = {v: build(repo, v, bins) for v in ("crash", "cond")}
    events = {"crash": [], "cond": []}
    triggered: dict[str, str] = {}
    tasks = [(str(exes[v]), v, str(p)) for p in paths for v in ("crash", "cond")]
    with ProcessPoolExecutor(jobs) as ex:
        for name, v, evs, bugs in ex.map(_run_input, tasks, chunksize=16):
            o = "crash" if v == "crash" else "cond"
            events[o].extend((name, O.Event(e["sanitizer"], e["kind"], e["fatal"],
                                            [tuple(f) for f in e["frames"]])) for e in evs)
            for b in bugs:
                triggered.setdefault(b, name)
    fl = cflags(repo)
    ranges = {str(s.resolve()): function_ranges(s, fl) for s in srcs}
    cans = canaries(repo)
    recs = []
    for line in (out / "warnings.jsonl").read_text().splitlines():
        w = Warning.from_dict(json.loads(line))
        from .classes import class_of_rule
        w.gost_class = class_of_rule(w.tool, w.rule, w.message)
        if not w.gost_class or w.file not in hits:
            continue
        fr = next(((a, b) for n, a, b in ranges[w.file] if n == w.function), None)
        g = granularity_of(w)
        is_reached = reached(w, hits[w.file], fr, g)
        rec = {"fingerprint": w.fingerprint, "tool": w.tool, "rule": w.rule, "gost_class": w.gost_class,
               "file": Path(w.file).name, "line": w.line, "function": w.function,
               "near_bug": label(w, cans, ranges), "reached": is_reached,
               "line_hits": hits[w.file].get(w.line, 0), "fuzzer": fuzzer, "fuzz_seconds": seconds,
               "n_inputs": len(uniq), "levels": {}, "levels_function": {}, "witness": {}}
        for o in ("crash", "cond"):
            evs = [e for _, e in events[o]]
            lv, ev = level(w, evs, is_reached, True, o)
            rec["levels"][o] = lv
            rec["levels_function"][o] = level(w, evs, is_reached, True, o, "function")[0]
            if ev is not None:
                inp = next(n for n, e in events[o] if e is ev)
                rec["witness"][o] = {"input": inp, "event": ev.to_dict()}
        recs.append(rec)
    path = work / "evidence.jsonl"
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs))
    (work / "magma.json").write_text(json.dumps({
        "canaries": [{"bug": b, "file": Path(f).name, "line": ln} for b, f, ln in cans],
        "triggered": triggered, "inputs": len(uniq),
        "covered_canaries": [b for b, f, ln in cans if hits.get(f, {}).get(ln, 0) > 0]}, indent=1))
    return path
