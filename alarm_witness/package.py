"""Пакет свидетельства: запись в SARIF и воспроизведение одной командой."""

from __future__ import annotations

import json
from pathlib import Path

from . import build as B
from . import oracle as O
from .evidence import compatible
from .pipeline import load_warnings
from .sarif import Warning, write_sarif

PACKAGE_VERSION = 1


def make_package(rec: dict, work: Path) -> dict:
    """Пакет свидетельства для одного предупреждения (кладётся в properties.alarmWitness)."""
    pkg = {
        "version": PACKAGE_VERSION,
        "level": rec["levels"]["cond"],
        "levelCrashOnly": rec["levels"]["crash"],
        "reached": rec["reached"],
        "inputs": rec["n_inputs"],
        "seedSet": rec["seed_set"],
        "fuzzSeconds": rec["fuzz_seconds"],
        "entryPoint": "main (stdin)",
        "target": f"{rec['testcase']}.{rec['half']}",
        "note": "Свидетельство, а не метка: решение о разметке принимает эксперт (ГОСТ Р 71207-2024, 5.5).",
    }
    w = rec["witness"].get("cond") or rec["witness"].get("crash")
    if w:
        pkg["witness"] = {
            "input": w["input"],
            "inputPath": str(work / "inputs" / w["input"]),
            "build": w["build"],
            "event": w["event"],
            "replay": f"alarm-witness replay {rec['fingerprint']} --out {work.parent} --seeds {rec['seed_set']}",
        }
    return pkg


def export_sarif(out: Path, seed_set: str, output: Path | None = None) -> Path:
    work = (out / seed_set).resolve()
    recs = [json.loads(x) for x in (work / "evidence.jsonl").read_text().splitlines() if x.strip()]
    by_fp = {r["fingerprint"]: r for r in recs}
    warnings: list[Warning] = [w for w in load_warnings(out / "warnings.jsonl") if w.fingerprint in by_fp]
    evidence = {fp: make_package(r, work) for fp, r in by_fp.items()}
    path = output or work / "alarm-witness.sarif"
    write_sarif(path, warnings, evidence)
    return path


def replay(out: Path, seed_set: str, fingerprint: str, oracle: str = "cond") -> bool:
    """Повторить свидетельство: пересобрать нужный вариант, подать сохранённый вход, сверить событие."""
    work = (out / seed_set).resolve()
    recs = [json.loads(x) for x in (work / "evidence.jsonl").read_text().splitlines() if x.strip()]
    rec = next((r for r in recs if r["fingerprint"] == fingerprint), None)
    if rec is None:
        print(f"нет записи для {fingerprint}")
        return False
    wit = rec["witness"].get(oracle)
    if not wit:
        print(f"уровень {rec['levels'][oracle]}: положительного свидетельства нет, воспроизводить нечего")
        return rec["levels"][oracle] not in ("P4", "P3")
    src = next(Path(w.file) for w in load_warnings(out / "warnings.jsonl") if w.fingerprint == fingerprint)
    support = src.parents[2] / "testcasesupport" if (src.parents[2] / "testcasesupport").exists() \
        else src.parents[3] / "testcasesupport"
    exe = B.build(src, support, rec["half"], wit["build"], work / "bin")
    data = (work / "inputs" / wit["input"]).read_bytes()
    res = O.run(exe, data, B.RUN_ENV[wit["build"]], cwd=work)
    want = wit["event"]
    def top(frames: list) -> tuple:  # имя файла и строка первого кадра: пути зависят от машины
        return (Path(frames[0][1]).name, frames[0][2]) if frames else ()

    ok = any(e.kind == want["kind"] and e.sanitizer == want["sanitizer"]
             and top([list(f) for f in e.frames]) == top(want["frames"]) for e in res.events)
    print(json.dumps({"fingerprint": fingerprint, "level": rec["levels"][oracle], "input": wit["input"],
                      "expected": want, "reproduced": ok,
                      "events": [e.to_dict() for e in res.events if compatible(rec["gost_class"], e)]},
                     ensure_ascii=False, indent=1))
    return ok
