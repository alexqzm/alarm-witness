"""Сводные таблицы этапа 1 по evidence.jsonl."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from .classes import CLASSES
from .evidence import NEGATIVE, POSITIVE

ORACLES = ("crash", "cond")
LEVEL_ORDER = ("P4", "P3", "N1", "U")


def load(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]


def _pct(a: int, b: int) -> str:
    return f"{100 * a / b:.1f} %" if b else "–"


def summarize(recs: list[dict], key: str = "levels") -> dict:
    """Основные показатели для каждого оракула.

    dangerous - доля истинных предупреждений с отрицательным свидетельством (N*):
                именно они рискуют получить метку «ложное» и исчезнуть из отчётов;
    confirmed - доля истинных с положительным свидетельством (P*);
    false_confirmed - доля ложных с положительным свидетельством (ложные подтверждения).
    """
    out: dict = {}
    true = [r for r in recs if r["label"] == "true"]
    false = [r for r in recs if r["label"] == "false"]
    for o in ORACLES:
        lv_t = Counter(r[key][o] for r in true)
        lv_f = Counter(r[key][o] for r in false)
        out[o] = {
            "true": len(true), "false": len(false),
            "true_levels": dict(lv_t), "false_levels": dict(lv_f),
            "dangerous": sum(lv_t[x] for x in NEGATIVE),
            "confirmed": sum(lv_t[x] for x in POSITIVE),
            "false_confirmed": sum(lv_f[x] for x in POSITIVE),
            "false_negative_evidence": sum(lv_f[x] for x in NEGATIVE),
        }
    return out


def by(recs: list[dict], field: str) -> dict[str, list[dict]]:
    g: dict[str, list[dict]] = defaultdict(list)
    for r in recs:
        g[str(r[field])].append(r)
    return dict(sorted(g.items()))


NO_ORACLE = {"FMT", "TAINT", "API", "MT"}


def n1_cause(r: dict) -> str:
    """Почему истинное предупреждение получило N1 (оракул условия, сопоставление по трассе)."""
    if r["levels_function"]["cond"] in POSITIVE:
        return "место: событие есть в той же функции, но не на строке и не на шагах трассы"
    if r["gost_class"] in NO_ORACLE:
        return "нет оракула для класса на этапе 1"
    if r["reads_stdin"]:
        return "поиск: вход, выполняющий условие, не найден за бюджет"
    return "исполнение: вход не влияет, условие на этом пути не выполняется"


def markdown(recs: list[dict], title: str) -> str:
    lines = [f"# {title}", ""]
    true = [r for r in recs if r["label"] == "true"]
    lines.append(f"Предупреждений в эталоне: {len(recs)} (истинных {len(true)}, ложных {len(recs) - len(true)}).")
    lines.append("")
    lines.append("## Уровни свидетельств истинных предупреждений по классам (сопоставление по трассе)")
    lines.append("")
    lines.append("| Класс | Истинных | Оракул | P4 | P3 | N1 | U | Опасных (N) |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for cls, rs in by(true, "gost_class").items():
        title_cls = f"{cls} ({CLASSES[cls].title})" if cls in CLASSES else cls
        for o in ORACLES:
            c = Counter(r["levels"][o] for r in rs)
            name = "только падение" if o == "crash" else "условие"
            lines.append(f"| {title_cls if o == 'crash' else ''} | {len(rs) if o == 'crash' else ''} | {name} | "
                         + " | ".join(str(c[x]) for x in LEVEL_ORDER)
                         + f" | {c['N1']} ({_pct(c['N1'], len(rs))}) |")
    lines.append("")
    lines.append("## Итог по оракулам и способам сопоставления")
    lines.append("")
    lines.append("| Сопоставление | Оракул | Подтверждено истинных | Опасных (истинные с N) | Не достигнуто (U) | Ложные с P |")
    lines.append("|---|---|---|---|---|---|")
    for key, name in (("levels_line", "строка"), ("levels", "трасса"), ("levels_function", "функция")):
        s = summarize(recs, key)
        for o in ORACLES:
            d = s[o]
            u = d["true_levels"].get("U", 0)
            lines.append(f"| {name} | {'только падение' if o == 'crash' else 'условие'} | "
                         f"{d['confirmed']} ({_pct(d['confirmed'], d['true'])}) | "
                         f"{d['dangerous']} ({_pct(d['dangerous'], d['true'])}) | "
                         f"{u} ({_pct(u, d['true'])}) | {d['false_confirmed']} из {d['false']} |")
    lines.append("")
    lines.append("## Причины отрицательных свидетельств у истинных предупреждений (трасса, оракул условия)")
    lines.append("")
    lines.append("| Причина | Число |")
    lines.append("|---|---|")
    causes = Counter(n1_cause(r) for r in true if r["levels"]["cond"] in NEGATIVE)
    for cause, n in causes.most_common():
        lines.append(f"| {cause} | {n} |")
    lines.append("")
    lines.append("## По анализаторам (трасса, оракул условия)")
    lines.append("")
    lines.append("| Анализатор | Истинных | P4 | P3 | N1 | U | Ложных | Ложные с P |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for tool, rs in by(recs, "tool").items():
        t = [r for r in rs if r["label"] == "true"]
        f = [r for r in rs if r["label"] == "false"]
        c = Counter(r["levels"]["cond"] for r in t)
        fp = sum(1 for r in f if r["levels"]["cond"] in POSITIVE)
        lines.append(f"| {tool} | {len(t)} | " + " | ".join(str(c[x]) for x in LEVEL_ORDER) + f" | {len(f)} | {fp} |")
    lines.append("")
    return "\n".join(lines)
