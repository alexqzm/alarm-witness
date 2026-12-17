"""Конвейер этапа 1 на Juliet: анализ, сборка, фаззинг, оракулы, уровни свидетельств."""

from __future__ import annotations

import json
import os
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from . import juliet
from .analyzers import analyze_file, run_codeql_batch
from .classes import class_of_rule
from .sarif import Warning, fingerprint


def _analyze_one(args: tuple[str, list[str]]) -> list[dict]:
    path, flags = args
    return [w.to_dict() for w in analyze_file(Path(path), flags, ["clang-sa", "gcc-analyzer", "cppcheck"])]


def analyze(root: Path, out: Path, jobs: int = 4, cwes: list[int] | None = None, codeql: bool = True,
            flows: tuple[str, ...] = ("01",)) -> Path:
    """Запустить анализаторы на отобранных тестах и сохранить все предупреждения (warnings.jsonl)."""
    out.mkdir(parents=True, exist_ok=True)
    tcs = juliet.select(root, cwes, flows)
    flags = juliet.cflags(root)
    warnings: list[Warning] = []
    partial = out / "warnings.local.jsonl"
    if partial.exists():
        warnings = [Warning.from_dict(json.loads(x)) for x in partial.read_text().splitlines()]
    else:
        with ProcessPoolExecutor(jobs) as ex:
            for batch in ex.map(_analyze_one, [(str(t.path), flags) for t in tcs]):
                warnings.extend(Warning.from_dict(d) for d in batch)
        partial.write_text("".join(json.dumps(w.to_dict(), ensure_ascii=False) + "\n" for w in warnings))
    if codeql:
        from .analyzers import enclosing_function, function_ranges
        cq = run_codeql_batch([t.path for t in tcs], flags, out / "codeql", threads=jobs)
        targets = {str(t.path.resolve()): t for t in tcs}
        ranges_cache: dict[str, list] = {}
        for w in cq:
            w.file = str(Path(w.file).resolve())
            if w.file not in targets:
                continue
            if w.file not in ranges_cache:
                ranges_cache[w.file] = function_ranges(Path(w.file), flags)
            w.function = enclosing_function(ranges_cache[w.file], w.line)
            w.fingerprint = fingerprint(w)
            warnings.append(w)
    path = out / "warnings.jsonl"
    with path.open("w") as f:
        for w in warnings:
            f.write(json.dumps(w.to_dict(), ensure_ascii=False) + "\n")
    (out / "testcases.json").write_text(json.dumps(
        [{"path": str(t.path), "cwe": t.cwe, "variant": t.variant, "flow": t.flow} for t in tcs], indent=1))
    return path


def load_warnings(path: Path) -> list[Warning]:
    """Загрузить предупреждения; класс ГОСТ пересчитывается по текущей таблице правил."""
    out = []
    for line in path.read_text().splitlines():
        w = Warning.from_dict(json.loads(line))
        w.gost_class = class_of_rule(w.tool, w.rule, w.message)
        out.append(w)
    return out


def load_testcases(out: Path) -> dict[str, juliet.TestCase]:
    data = json.loads((out / "testcases.json").read_text())
    return {str(Path(d["path"]).resolve()): juliet.TestCase(Path(d["path"]), d["cwe"], d["variant"], d["flow"])
            for d in data}


def labeled(out: Path) -> list[tuple[juliet.TestCase, Warning, str]]:
    """Предупреждения эталона с меткой 'true' или 'false'."""
    tcs = load_testcases(out)
    res = []
    for w in load_warnings(out / "warnings.jsonl"):
        tc = tcs.get(w.file)
        if tc is None:
            continue
        lab = juliet.label(tc, w)
        if lab:
            res.append((tc, w, lab))
    return res


def cpu_jobs() -> int:
    return max(1, (os.cpu_count() or 2))


# ---------------------------------------------------------------- свидетельства

def _sha(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()[:16]


def _target_job(args: dict) -> list[dict]:
    """Собрать, профаззить и прогнать один исполняемый файл; вернуть записи свидетельств."""
    from . import build as B
    from . import fuzz as F
    from . import oracle as O
    from .analyzers import function_ranges
    from .evidence import granularity_of, level, reached

    src = Path(args["src"])
    root = Path(args["root"])
    half = args["half"]
    work = Path(args["work"]) / f"{src.stem}.{half}"
    bins = Path(args.get("bins") or Path(args["work"]) / "bin")
    fuzzer = args.get("fuzzer", "plain")
    support = juliet.support_dir(root).resolve()
    exes = {v: B.build(src, support, half, v, bins) for v in ("cov", "crash", "cond", "msan")}
    seeds = F.write_seeds(work / "seeds", args["seed_set"])
    if args["reads_stdin"] and args["seconds"] > 0:
        afl_exe = B.build(src, support, half, "afl_cond" if fuzzer.startswith("cond") else "afl", bins)
        cmplog = B.build(src, support, half, "afl_cmplog", bins) if "cmplog" in fuzzer else None
        dct = F.write_dict(work / "class.dict", {w["warning"]["gost_class"] for w in args["warnings"]}) \
            if "dict" in fuzzer else None
        inputs = F.afl(afl_exe, seeds, work / "afl", args["seconds"], cmplog, dct) if afl_exe \
            else sorted(seeds.iterdir())
    else:
        inputs = sorted(seeds.iterdir())
    # Входы без повторов; сохраняются по хешу, чтобы пакет свидетельства можно было воспроизвести.
    store = Path(args["work"]) / "inputs"
    store.mkdir(parents=True, exist_ok=True)
    uniq: dict[str, bytes] = {}
    for p in inputs:
        data = p.read_bytes()
        uniq.setdefault(_sha(data), data)
    for h, data in uniq.items():
        (store / h).write_bytes(data)

    hits = F.line_coverage(exes["cov"], [store / h for h in uniq], src, work / "cov") if exes["cov"] else {}
    events: dict[str, list[tuple[str, "O.Event"]]] = {"crash": [], "cond": []}
    for h, data in uniq.items():
        if exes["crash"]:
            for e in O.run(exes["crash"], data, B.RUN_ENV["crash"], cwd=work).events:
                events["crash"].append((h, e))
        for v in ("cond", "msan"):
            if exes[v]:
                for e in O.run(exes[v], data, B.RUN_ENV[v], cwd=work).events:
                    events["cond"].append((h, e))
    ranges = {name: (a, b) for name, a, b in function_ranges(src, juliet.cflags(root))}

    out = []
    for wd in args["warnings"]:
        w = Warning.from_dict(wd["warning"])
        g = granularity_of(w)
        is_reached = reached(w, hits, ranges.get(w.function or ""), g)
        rec = {"fingerprint": w.fingerprint, "tool": w.tool, "rule": w.rule, "gost_class": w.gost_class,
               "label": wd["label"], "testcase": src.stem, "cwe": args["cwe"], "half": half,
               "function": w.function, "line": w.line, "reads_stdin": args["reads_stdin"],
               "reached": is_reached, "line_hits": hits.get(w.line, 0), "n_inputs": len(uniq),
               "seed_set": args["seed_set"], "fuzzer": fuzzer, "fuzz_seconds": args["seconds"] if args["reads_stdin"] else 0,
               "levels": {}, "levels_line": {}, "levels_function": {}, "witness": {}}
        for oracle in ("crash", "cond"):
            evs = [e for _, e in events[oracle]]
            built = bool(exes["crash" if oracle == "crash" else "cond"])
            lv, ev = level(w, evs, is_reached, built, oracle)
            rec["levels"][oracle] = lv
            rec["levels_line"][oracle] = level(w, evs, is_reached, built, oracle, "line")[0]
            rec["levels_function"][oracle] = level(w, evs, is_reached or reached(
                w, hits, ranges.get(w.function or ""), "function"), built, oracle, "function")[0]
            if ev is not None:
                inp = next(h for h, e in events[oracle] if e is ev)
                rec["witness"][oracle] = {"input": inp, "event": ev.to_dict(),
                                          "build": "crash" if oracle == "crash" else
                                          ("msan" if ev.sanitizer == "msan" else "cond")}
        out.append(rec)
    return out


def evidence(root: Path, out: Path, seed_set: str = "S0", seconds: int = 60, jobs: int = 4,
             limit: int | None = None, fuzzer: str = "plain", run: str | None = None,
             halves: tuple[str, ...] = ("bad", "good"), stdin_only: bool = False) -> Path:
    """Свидетельства для размеченных предупреждений; результат в <out>/<run>/evidence.jsonl.

    fuzzer: plain (этап 1: AFL++ с ASan), cond (условие предупреждения как цель),
    cmplog и cond_cmplog (то же с подстановкой значений из сравнений).
    run по умолчанию равен seed_set (так названы прогоны этапа 1).
    """
    run = run or seed_set
    items = labeled(out)
    groups: dict[tuple[str, str], dict] = {}
    for tc, w, lab in items:
        half = "bad" if lab == "true" else "good"
        if half not in halves or (stdin_only and not tc.reads_stdin):
            continue
        key = (str(tc.path), half)
        g = groups.setdefault(key, {"src": str(tc.path), "root": str(root), "half": half, "cwe": tc.cwe,
                                    "reads_stdin": tc.reads_stdin, "seed_set": seed_set, "seconds": seconds,
                                    "fuzzer": fuzzer, "work": str((out / run).resolve()),
                                    "bins": str((out / "bin").resolve()), "warnings": []})
        g["warnings"].append({"warning": w.to_dict(), "label": lab})
    jobs_list = list(groups.values())[:limit] if limit else list(groups.values())
    # Сначала долгие (с фаззингом), чтобы загрузка ядер была ровнее.
    jobs_list.sort(key=lambda g: not g["reads_stdin"])
    res: list[dict] = []
    with ProcessPoolExecutor(jobs) as ex:
        for recs in ex.map(_target_job, jobs_list):
            res.extend(recs)
    path = out / run / "evidence.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(relativize(json.dumps(r, ensure_ascii=False), root) + "\n" for r in res))
    return path


def relativize(text: str, root: Path) -> str:
    """Заменить абсолютные пути к Juliet на 'juliet/', чтобы сохранённые свидетельства не зависели от машины."""
    for prefix in sorted({str(root.resolve()), str(root.absolute()), str(root)}, key=len, reverse=True):
        text = text.replace(prefix.rstrip("/") + "/", "juliet/")
    return text
