"""Сквозная проверка оракулов на собственной маленькой программе (нужен clang с санитайзерами)."""

import shutil
import subprocess
from pathlib import Path

import pytest

from alarm_witness import build as B
from alarm_witness import oracle as O
from alarm_witness.evidence import level
from alarm_witness.sarif import Warning

SRC = Path(__file__).parent / "data" / "mini.c"
pytestmark = pytest.mark.skipif(shutil.which("clang") is None, reason="нужен clang")


def _build(tmp: Path, variant: str) -> Path:
    v = B.VARIANTS[variant]
    exe = tmp / f"mini.{variant}"
    subprocess.run(["clang", *B.COMMON, *v["flags"], str(SRC), "-o", str(exe)], check=True)
    return exe


def test_condition_oracle_sees_overflow_without_crash(tmp_path):
    crash, cond = _build(tmp_path, "crash"), _build(tmp_path, "cond")
    w = Warning("t", "r", str(SRC.resolve()), 8, "overflow", "INT", function="add_one")
    r_crash = O.run(crash, b"2147483647\n", B.RUN_ENV["crash"])
    r_cond = O.run(cond, b"2147483647\n", B.RUN_ENV["cond"])
    assert r_crash.returncode == 0
    assert level(w, r_crash.events, True, True, "crash")[0] == "N1"
    assert level(w, r_cond.events, True, True, "cond")[0] == "P3"


def test_crash_oracle_confirms_buffer_overflow(tmp_path):
    crash = _build(tmp_path, "crash")
    w = Warning("t", "r", str(SRC.resolve()), 14, "oob", "BUF", function="pick")
    r = O.run(crash, b"12\n", B.RUN_ENV["crash"])
    assert level(w, r.events, True, True, "crash")[0] == "P4"
    r_ok = O.run(crash, b"5\n", B.RUN_ENV["crash"])
    assert level(w, r_ok.events, True, True, "crash")[0] == "N1"
