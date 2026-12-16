"""Классы критических ошибок ГОСТ Р 71207-2024 (6.3–6.5) и сопоставление им правил анализаторов."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib import resources


@dataclass(frozen=True)
class GostClass:
    code: str
    clause: str
    title: str
    # Гранулярность сопоставления наблюдений оракула с предупреждением:
    # "line" - событие в строке предупреждения или на шагах его трассы; "function" - в той же функции
    # (для утечек санитайзер указывает место выделения, а не место потери).
    match: str = "line"


CLASSES: dict[str, GostClass] = {
    c.code: c
    for c in [
        GostClass("TAINT", "6.3 а)", "непроверенное использование чувствительных данных"),
        GostClass("INT", "6.3 б)", "переполнение целых, смешение знаковых и беззнаковых"),
        GostClass("BUF", "6.3 в)", "переполнение буфера"),
        GostClass("API", "6.3 г)", "неправильное использование системных интерфейсов"),
        GostClass("MT", "6.3 д)", "примитивы многопоточности"),
        GostClass("NULL", "6.5", "разыменование нулевого указателя"),
        GostClass("DIV0", "6.5", "деление на ноль"),
        GostClass("MEM", "6.5", "ошибки управления динамической памятью"),
        GostClass("FMT", "6.5", "форматные строки"),
        GostClass("UNINIT", "6.5", "неинициализированные переменные"),
        GostClass("LEAK", "6.5", "утечки памяти и дескрипторов", match="function"),
    ]
}

# Классы CWE тестов Juliet, которые используются в эталоне.
JULIET_CWE_CLASS: dict[int, str] = {
    121: "BUF", 122: "BUF", 124: "BUF", 126: "BUF", 127: "BUF",
    190: "INT", 191: "INT", 194: "INT", 195: "INT", 197: "INT",
    369: "DIV0",
    476: "NULL",
    457: "UNINIT",
    401: "LEAK",
    415: "MEM", 416: "MEM",
    134: "FMT",
}


def _load_rules() -> dict[str, dict[str, str]]:
    text = resources.files("alarm_witness").joinpath("data/rules.json").read_text(encoding="utf-8")
    data = json.loads(text)
    return {tool: rules for tool, rules in data.items() if not tool.startswith("_")}


_RULES: dict[str, dict[str, str]] | None = None


def class_of_rule(tool: str, rule: str, message: str = "") -> str | None:
    """Класс ГОСТ Р 71207 для правила анализатора или None, если правило не о критической ошибке.

    Ключ в rules.json может быть точным именем правила или регулярным выражением в виде "re:...".
    Для правил с разными смыслами (например, clang core.CallAndMessage) допускается уточнение
    по тексту сообщения: ключ "rule|re:текст".
    """
    global _RULES
    if _RULES is None:
        _RULES = _load_rules()
    table = _RULES.get(tool, {})
    for key, cls in table.items():
        rule_key, _, msg_key = key.partition("|")
        if rule_key.startswith("re:"):
            if not re.fullmatch(rule_key[3:], rule):
                continue
        elif rule_key != rule:
            continue
        if msg_key:
            pattern = msg_key[3:] if msg_key.startswith("re:") else re.escape(msg_key)
            if not re.search(pattern, message):
                continue
        return cls or None
    return None
