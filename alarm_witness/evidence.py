"""Уровни свидетельств и сопоставление событий оракула с предупреждением.

Уровни этапа 1 (README, раздел 5.1):
  P4 - фатальное событие подходящего вида в месте предупреждения;
  P3 - нефатальное событие (условие предупреждения выполнилось без падения);
  N1 - место предупреждения достигнуто, подходящих событий нет;
  U  - место не достигнуто или исполняемый файл не собрался.
P2 и N2-N3 требуют фрагментов и проверки моделей и появятся на этапах 2-3.
"""

from __future__ import annotations

from pathlib import Path

from .classes import CLASSES
from .oracle import Event
from .sarif import Warning

LEVELS = ["P4", "P3", "N1", "U"]
POSITIVE = {"P4", "P3", "P2"}
NEGATIVE = {"N1", "N2", "N3"}


def compatible(gost_class: str | None, ev: Event) -> bool:
    """Подходит ли вид события к классу предупреждения."""
    k = ev.kind.lower()
    if gost_class == "BUF":
        return (ev.sanitizer == "asan" and ("overflow" in k or "underflow" in k or k == "segv"
                                            or "out-of-bounds" in k or "param-overlap" in k)) \
            or (ev.sanitizer == "ubsan" and k == "out-of-bounds")
    if gost_class == "INT":
        # Следствия переполнения или смены знака в размере: огромный размер выделения, отрицательный размер.
        return (ev.sanitizer == "ubsan" and k in {"signed-integer-overflow", "unsigned-integer-overflow",
                                                  "implicit-conversion", "shift"}) \
            or (ev.sanitizer == "asan" and k in {"allocation-size-too-big", "negative-size-param"})
    if gost_class == "DIV0":
        return (ev.sanitizer == "ubsan" and k == "division-by-zero") or k in {"fpe", "sigfpe"}
    if gost_class == "NULL":
        return k == "segv" or (ev.sanitizer == "ubsan" and k == "null-pointer")
    if gost_class == "UNINIT":
        return ev.sanitizer == "msan"
    if gost_class == "LEAK":
        return ev.sanitizer == "lsan"
    if gost_class == "MEM":
        return ev.sanitizer == "asan" and any(x in k for x in ("use-after-free", "double-free", "bad-free",
                                                                "free-not-malloced", "invalid-free"))
    return ev.fatal  # FMT, TAINT, API, MT: на этапе 1 только падение


def at_warning(w: Warning, ev: Event, granularity: str) -> bool:
    name = Path(w.file).name
    frames = [f for f in ev.frames if Path(f[1]).name == name]
    if granularity == "line":
        return any(Path(f).name == name and line == w.line for _, f, line in ev.frames[:4])
    if granularity == "trace":
        lines = {w.line} | {ln for f, ln in w.flow if Path(f).name == name}
        return any(Path(f).name == name and line in lines for _, f, line in ev.frames[:4])
    return w.function is not None and any(fn == w.function for fn, _, _ in frames[:8])


def granularity_of(w: Warning) -> str:
    c = CLASSES.get(w.gost_class or "")
    return "function" if c and c.match == "function" else "trace"


def reached(w: Warning, hits: dict[int, int], fn_range: tuple[int, int] | None, granularity: str) -> bool:
    """Достигнуто ли место предупреждения. Если для строки нет записи покрытия
    (объявление, продолжение выражения), используется покрытие функции."""
    if (granularity == "function" or w.line not in hits) and fn_range:
        a, b = fn_range
        return any(hits.get(i, 0) > 0 for i in range(a, b + 1))
    return hits.get(w.line, 0) > 0


def level(w: Warning, events: list[Event], is_reached: bool, built: bool, oracle: str,
          granularity: str | None = None) -> tuple[str, Event | None]:
    """Уровень свидетельства для оракула 'crash' (только падение) или 'cond' (условие)."""
    if not built:
        return "U", None
    g = granularity or granularity_of(w)
    matching = [e for e in events if compatible(w.gost_class, e) and at_warning(w, e, g)]
    if oracle == "crash":
        matching = [e for e in matching if e.fatal]
    fatal = [e for e in matching if e.fatal]
    if fatal:
        return "P4", fatal[0]
    if matching:
        return "P3", matching[0]
    if is_reached:
        return "N1", None
    return "U", None
