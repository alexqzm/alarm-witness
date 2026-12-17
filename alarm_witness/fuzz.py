"""Фаззинг AFL++ через stdin и прогон набранных входов на сборке с покрытием."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

# Начальные входы. S0 - минимальные (как без знаний о программе), S1 - граничные значения
# (обычная тестовая коллекция по ГОСТ Р 56939-2024, 5.11.2.8).
SEEDS = {
    "S0": [b"1\n", b"a\n"],
    "S1": [b"0\n", b"1\n", b"-1\n", b"127\n", b"255\n", b"32767\n", b"65535\n", b"2147483647\n",
           b"-2147483648\n", b"4294967295\n", b"9223372036854775807\n", b"a\n", b"1\n1\n1\n"],
}


# Словарь граничных значений по классу предупреждения: границы целых типов в десятичной записи.
# Не зависит от конкретной программы: строится только из класса INT/BUF/DIV0 (ГОСТ Р 71207).
CLASS_DICT = {
    "INT": ["127", "128", "-128", "-129", "255", "256", "32767", "32768", "-32768", "-32769", "65535", "65536",
            "2147483647", "2147483648", "-2147483648", "-2147483649", "4294967295", "4294967296",
            "9223372036854775807", "-9223372036854775808", "18446744073709551615", "-1", "0"],
    "BUF": ["-1", "0", "9", "10", "11", "99", "100", "101", "255", "256", "65535", "2147483647"],
    "DIV0": ["0", "-0", "00"],
}


def write_dict(path: Path, classes: set[str]) -> Path | None:
    tokens = sorted({t for c in classes for t in CLASS_DICT.get(c, [])})
    if not tokens:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f'"{t}"\n' for t in tokens))
    return path


def write_seeds(d: Path, seed_set: str) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    for i, s in enumerate(SEEDS[seed_set]):
        (d / f"seed{i:02d}").write_bytes(s)
    return d


def afl(exe: Path, seeds: Path, out: Path, seconds: int, cmplog: Path | None = None,
        dictionary: Path | None = None) -> list[Path]:
    """Запустить afl-fuzz на заданное время и вернуть все входы: начальные, очередь, падения.

    cmplog - отдельная сборка с AFL_LLVM_CMPLOG для подстановки значений из сравнений (-c).
    """
    env = dict(os.environ, AFL_NO_UI="1", AFL_SKIP_CPUFREQ="1", AFL_QUIET="1",
               AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1", AFL_NO_AFFINITY="1",
               AFL_SKIP_CRASHES="1", AFL_FAST_CAL="1", AFL_NO_STARTUP_CALIBRATION="1",
               ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:symbolize=0",
               UBSAN_OPTIONS="halt_on_error=1:abort_on_error=1:symbolize=0")
    if not (out / "default" / "queue").exists():
        extra = (["-c", str(cmplog)] if cmplog else []) + (["-x", str(dictionary)] if dictionary else [])
        subprocess.run(["afl-fuzz", "-i", str(seeds), "-o", str(out), "-V", str(seconds), "-t", "1000",
                        "-m", "none", *extra, "--", str(exe)], env=env, capture_output=True, timeout=seconds + 120)
    inputs = sorted(seeds.iterdir())
    for sub in ("queue", "crashes", "hangs"):
        d = out / "default" / sub
        if d.exists():
            inputs += sorted(p for p in d.iterdir() if p.is_file() and p.name.startswith("id:"))
    return inputs


LCOV_DA = re.compile(r"^DA:(\d+),(\d+)")


def line_coverage(exe: Path, inputs: list[Path], src: Path, work: Path, timeout: float = 5.0) -> dict[int, int]:
    """Сколько раз исполнялась каждая строка src на всех входах (сборка cov)."""
    work.mkdir(parents=True, exist_ok=True)
    for f in work.glob("*.profraw"):
        f.unlink()
    for i, inp in enumerate(inputs):
        env = dict(os.environ, LLVM_PROFILE_FILE=str(work / f"{i}.profraw"))
        try:
            subprocess.run([str(exe)], input=inp.read_bytes(), env=env, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
    raws = [str(p) for p in work.glob("*.profraw")]
    if not raws:
        return {}
    prof = work / "merged.profdata"
    subprocess.run(["llvm-profdata", "merge", "-sparse", *raws, "-o", str(prof)], capture_output=True, check=True)
    p = subprocess.run(["llvm-cov", "export", "-format=lcov", f"-instr-profile={prof}", str(exe), str(src)],
                       capture_output=True, text=True)
    hits: dict[int, int] = {}
    in_src = False
    for line in p.stdout.splitlines():
        if line.startswith("SF:"):
            in_src = Path(line[3:]).resolve() == src.resolve()
        elif in_src:
            m = LCOV_DA.match(line)
            if m:
                hits[int(m.group(1))] = int(m.group(2))
    return hits
