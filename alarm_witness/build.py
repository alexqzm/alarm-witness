"""Сборка тестов в нескольких вариантах: для фаззинга, покрытия и двух оракулов.

Оракул «только падение» (crash) соответствует обычной практике проверки предупреждений:
ASan останавливает программу на ошибке памяти, сигналы ловятся, остальное не видно.
Оракул условия предупреждения (cond) добавляет проверки, которые записывают нарушение
и не останавливают программу: UBSan с восстановлением (переполнение целых, неявные
преобразования, деление на ноль, сдвиги, нулевой указатель), LSan для утечек
и отдельную сборку с MSan для неинициализированной памяти.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

COV_FLUSH = Path(__file__).parent / "data" / "cov_flush.c"
COMMON = ["-g", "-O0", "-fno-omit-frame-pointer", "-w"]
UBSAN_COND = "undefined,integer,implicit-conversion"

VARIANTS: dict[str, dict] = {
    "afl": {"cc": "afl-clang-fast", "flags": ["-fsanitize=address"], "env": {"AFL_QUIET": "1"}},
    # Этап 2: условие предупреждения как цель фаззера. Нарушение условия (UBSan) останавливает
    # программу, поэтому AFL++ сохраняет такой вход как падение, даже если он не дал нового покрытия.
    "afl_cond": {"cc": "afl-clang-fast", "flags": [f"-fsanitize=address,{UBSAN_COND}", "-fno-sanitize-recover=all"],
                 "env": {"AFL_QUIET": "1"}},
    # Сборки для CmpLog (подстановка значений из сравнений во вход): решают «магические» значения.
    "afl_cmplog": {"cc": "afl-clang-fast", "flags": [], "env": {"AFL_QUIET": "1", "AFL_LLVM_CMPLOG": "1"}},
    "cov": {"cc": "clang", "flags": ["-fprofile-instr-generate", "-fcoverage-mapping"]},
    "crash": {"cc": "clang", "flags": ["-fsanitize=address"]},
    "cond": {"cc": "clang", "flags": [f"-fsanitize=address,{UBSAN_COND}", f"-fsanitize-recover={UBSAN_COND}"]},
    "msan": {"cc": "clang", "flags": ["-fsanitize=memory", "-fsanitize-memory-track-origins",
                                      "-fsanitize-recover=memory"]},
}

# Переменные окружения запуска для каждого варианта.
RUN_ENV: dict[str, dict[str, str]] = {
    "crash": {"ASAN_OPTIONS": "detect_leaks=0:abort_on_error=0:symbolize=1:handle_abort=1"},
    # LSan по умолчанию консервативно просматривает стек и регистры; на -O0 указатель на
    # потерянный блок часто остаётся в «мёртвой» части стека, и утечка не видна.
    # Для оракула условия просмотр стека и регистров отключается (проверено на CWE401).
    "cond": {"ASAN_OPTIONS": "detect_leaks=1:abort_on_error=0:symbolize=1:handle_abort=1",
             "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=0:report_error_type=1",
             "LSAN_OPTIONS": "report_objects=0:use_stacks=0:use_registers=0"},
    "msan": {"MSAN_OPTIONS": "halt_on_error=0:symbolize=1:print_stats=0"},
    "cov": {},
}


@dataclass(frozen=True)
class Target:
    """Один исполняемый файл: тест и его половина (bad или good)."""
    name: str
    half: str  # "bad" | "good"

    @property
    def key(self) -> str:
        return f"{self.name}.{self.half}"


def build(src: Path, support: Path, half: str, variant: str, out_dir: Path) -> Path | None:
    v = VARIANTS[variant]
    out_dir.mkdir(parents=True, exist_ok=True)
    exe = out_dir / f"{src.stem}.{half}.{variant}"
    if exe.exists() and exe.stat().st_mtime >= src.stat().st_mtime:
        return exe
    omit = "-DOMITGOOD" if half == "bad" else "-DOMITBAD"
    extra = [str(COV_FLUSH)] if variant == "cov" else []
    cmd = [v["cc"], *COMMON, *v["flags"], "-I", str(support), "-DINCLUDEMAIN", omit,
           str(src), str(support / "io.c"), str(support / "std_thread.c"), *extra, "-o", str(exe),
           "-lpthread", "-lm"]
    env = dict(os.environ, **v.get("env", {}))
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=300)
    if p.returncode != 0:
        (out_dir / f"{exe.name}.err").write_text(p.stderr[-4000:])
        return None
    return exe
