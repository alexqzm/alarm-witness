"""Эталон на Juliet C/C++ 1.3: отбор тестов и разметка предупреждений по построению.

Каждый тест Juliet содержит функцию bad с одной ошибкой известного CWE и функции good*
без неё. Предупреждение нужного класса в bad-функции считается истинным, в good-функции
ложным. Предупреждения других классов и вне этих функций в эталон не входят.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .classes import JULIET_CWE_CLASS
from .sarif import Warning

# Источники данных, которые нельзя подать через stdin или которые недетерминированы.
EXCLUDED_SOURCES = {"listen", "connect", "rand", "environment", "file", "w32", "wchar"}
NAME_RE = re.compile(r"^CWE(\d+)_[A-Za-z0-9_]*?__(.+)_(\d\d)([a-z]?)\.c$")


@dataclass(frozen=True)
class TestCase:
    path: Path
    cwe: int
    variant: str
    flow: str

    @property
    def name(self) -> str:
        return self.path.stem

    @property
    def gost_class(self) -> str:
        return JULIET_CWE_CLASS[self.cwe]

    @property
    def reads_stdin(self) -> bool:
        return any(t in self.variant.split("_") for t in ("fgets", "fscanf", "console"))


def support_dir(root: Path) -> Path:
    return root / "testcasesupport"


def cflags(root: Path) -> list[str]:
    return ["-I", str(support_dir(root).resolve()), "-DINCLUDEMAIN"]


def select(root: Path, cwes: list[int] | None = None, flows: tuple[str, ...] = ("01",)) -> list[TestCase]:
    """Однофайловые тесты на C с заданными вариантами потока управления."""
    out: list[TestCase] = []
    for d in sorted((root / "testcases").iterdir()):
        m = re.match(r"CWE(\d+)_", d.name)
        if not m or int(m.group(1)) not in JULIET_CWE_CLASS:
            continue
        if cwes and int(m.group(1)) not in cwes:
            continue
        for f in sorted(d.rglob("*.c")):
            nm = NAME_RE.match(f.name)
            if not nm or nm.group(4) or nm.group(3) not in flows:
                continue
            variant = nm.group(2)
            tokens = set(variant.lower().split("_"))
            if tokens & EXCLUDED_SOURCES:
                continue
            out.append(TestCase(f, int(nm.group(1)), variant, nm.group(3)))
    return out


def role(function: str | None) -> str:
    """bad, good или other по имени функции Juliet."""
    if not function:
        return "other"
    low = function.lower()
    tail = low.rsplit("__", 1)[-1]
    if re.search(r"(^|_)good", tail) or low.startswith("good"):
        return "good"
    if re.search(r"(^|_)bad", tail) or low.startswith("bad"):
        return "bad"
    return "other"


def label(tc: TestCase, w: Warning) -> str | None:
    """'true', 'false' или None (не входит в эталон)."""
    if w.gost_class != tc.gost_class:
        return None
    r = role(w.function)
    if r == "bad":
        return "true"
    if r == "good":
        return "false"
    return None
