"""Таблицы этапа 2: вид фаззера и бюджет на Juliet, пилот на libpng."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from .evidence import NEGATIVE, POSITIVE
from .report import n1_cause

FUZZER_NAMES = {
    "plain": "AFL++ с ASan (этап 1)",
    "cmplog": "AFL++ с ASan + CmpLog",
    "cond": "условие как цель",
    "cond_cmplog": "условие как цель + CmpLog",
    "cond_cmplog_dict": "условие как цель + CmpLog + словарь класса",
}


def _load(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()]


def juliet_runs(out: Path) -> list[dict]:
    """Все прогоны на подмножестве «истинные предупреждения в bad-половинах, читающих stdin»."""
    rows = []
    for d in sorted(out.iterdir()):
        f = d / "evidence.jsonl"
        if not f.exists():
            continue
        m = re.fullmatch(r"F_(\w+)_(\d+)_(S\d)(?:_r(\d+))?", d.name)
        if m:
            fuzzer, secs, seeds = m.group(1), int(m.group(2)), m.group(3)
            rep = int(m.group(4) or 1)
        elif re.fullmatch(r"S\d", d.name):  # прогоны этапа 1
            fuzzer, secs, seeds = "plain", 60, d.name
            rep = 1
        else:
            continue
        recs = [r for r in _load(f) if r["label"] == "true" and r["reads_stdin"] and r["half"] == "bad"]
        rows.append({"run": d.name, "fuzzer": fuzzer, "seconds": secs, "seeds": seeds, "rep": rep, "recs": recs})
    return rows


def _span(xs: list[int]) -> str:
    if len(xs) == 1:
        return str(xs[0])
    return f"{min(xs)}–{max(xs)} (медиана {sorted(xs)[len(xs) // 2]})"


def juliet_table(out: Path) -> str:
    """Прогоны с одинаковыми фаззером, бюджетом и входами объединяются; для повторов дан размах."""
    groups: dict[tuple, list[dict]] = {}
    for r in juliet_runs(out):
        groups.setdefault((r["seeds"], r["fuzzer"], r["seconds"]), []).append(r)
    lines = ["| Начальные входы | Фаззер | Бюджет, с | Повторов | Истинных | Подтверждено (P) | Опасных (N1), только падение | Опасных (N1), условие |",
             "|---|---|---|---|---|---|---|---|"]
    for (seeds, fz, secs), rs in sorted(groups.items(), key=lambda kv: (kv[0][0], list(FUZZER_NAMES).index(kv[0][1]), kv[0][2])):
        pos = [sum(1 for x in r["recs"] if x["levels"]["cond"] in POSITIVE) for r in rs]
        dc = [sum(1 for x in r["recs"] if x["levels"]["crash"] in NEGATIVE) for r in rs]
        dn = [sum(1 for x in r["recs"] if x["levels"]["cond"] in NEGATIVE) for r in rs]
        lines.append(f"| {seeds} | {FUZZER_NAMES[fz]} | {secs} | {len(rs)} | {len(rs[0]['recs'])} | {_span(pos)} | "
                     f"{_span(dc)} | {_span(dn)} |")
    return "\n".join(lines)


def juliet_causes(out: Path, run: str) -> str:
    recs = [r for r in _load(out / run / "evidence.jsonl")
            if r["label"] == "true" and r["levels"]["cond"] in NEGATIVE]
    c = Counter(n1_cause(r) for r in recs)
    lines = ["| Причина | Число |", "|---|---|"] + [f"| {k} | {v} |" for k, v in c.most_common()]
    return "\n".join(lines)


def libpng_table(out: Path) -> str:
    lines = []
    for d in sorted(out.iterdir()):
        f = d / "evidence.jsonl"
        if not f.exists():
            continue
        recs = _load(f)
        meta = json.loads((d / "magma.json").read_text())
        lines.append(f"### {d.name}: {FUZZER_NAMES.get(recs[0]['fuzzer'], recs[0]['fuzzer']) if recs else ''}, "
                     f"{recs[0]['fuzz_seconds'] if recs else 0} с, входов {meta['inputs']}")
        lines.append("")
        lines.append(f"Сработали канарейки Magma: {', '.join(sorted(meta['triggered'])) or 'нет'}; "
                     f"достигнуты места канареек: {', '.join(sorted(meta['covered_canaries'])) or 'нет'}.")
        lines.append("")
        lines.append("| Анализатор | Правило | Место | Класс | Рядом с ошибкой Magma | Достигнуто | Только падение | Условие |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for r in sorted(recs, key=lambda r: (r["file"], r["line"])):
            lines.append(f"| {r['tool']} | `{r['rule']}` | {r['file']}:{r['line']} | {r['gost_class']} | "
                         f"{r['near_bug'] or '–'} | {'да' if r['reached'] else 'нет'} | "
                         f"{r['levels']['crash']} | {r['levels']['cond']} |")
        lines.append("")
    return "\n".join(lines)
