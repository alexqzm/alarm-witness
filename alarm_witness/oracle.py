"""Запуск входов и разбор отчётов санитайзеров в события оракула."""

from __future__ import annotations

import os
import re
import signal
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

FRAME_RE = re.compile(r"^\s*#\d+ 0x[0-9a-f]+ in (\S+)\s*(.*)$")
LOC_RE = re.compile(r"^(\S+?):(\d+)(?::\d+)?$")
UBSAN_RE = re.compile(r"^(\S+?):(\d+):\d+: runtime error: (.*)$")
ASAN_RE = re.compile(r"ERROR: AddressSanitizer: ([\w-]+)")
LSAN_RE = re.compile(r"^(Direct|Indirect) leak of")
MSAN_RE = re.compile(r"WARNING: MemorySanitizer: ([\w-]+)")


@dataclass
class Event:
    sanitizer: str  # asan, ubsan, lsan, msan, signal
    kind: str
    fatal: bool
    frames: list[tuple[str, str, int]] = field(default_factory=list)  # (функция, файл, строка)

    def to_dict(self) -> dict:
        return {"sanitizer": self.sanitizer, "kind": self.kind, "fatal": self.fatal,
                "frames": [list(f) for f in self.frames[:8]]}


def ubsan_kind(msg: str) -> str:
    m = msg.lower()
    for key, kind in (("signed integer overflow", "signed-integer-overflow"),
                      ("unsigned integer overflow", "unsigned-integer-overflow"),
                      ("implicit conversion", "implicit-conversion"),
                      ("division by zero", "division-by-zero"),
                      ("shift", "shift"),
                      ("null pointer", "null-pointer"),
                      ("negation of", "signed-integer-overflow"),
                      ("out of bounds", "out-of-bounds"),
                      ("misaligned", "misaligned")):
        if key in m:
            return kind
    return "ubsan-other"


def _frames(lines: list[str], start: int) -> tuple[list[tuple[str, str, int]], int]:
    frames = []
    i = start
    while i < len(lines) and not FRAME_RE.match(lines[i]):
        if i - start > 6:
            return frames, start
        i += 1
    while i < len(lines):
        m = FRAME_RE.match(lines[i])
        if not m:
            break
        loc = LOC_RE.match(m.group(2).strip())
        frames.append((m.group(1), loc.group(1), int(loc.group(2))) if loc else (m.group(1), "", 0))
        i += 1
    return frames, i


def parse(stderr: str, returncode: int) -> list[Event]:
    lines = stderr.splitlines()
    events: list[Event] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = UBSAN_RE.match(line)
        if m:
            fr, j = _frames(lines, i + 1)
            frames = [("?", m.group(1), int(m.group(2)))] + fr
            events.append(Event("ubsan", ubsan_kind(m.group(3)), False, frames))
            i = max(j, i + 1)
            continue
        m = ASAN_RE.search(line)
        if m:
            kind = m.group(1)
            if kind == "attempting":  # "attempting double-free", "attempting free on address which was not malloc()-ed"
                kind = "double-free" if "double-free" in line else "bad-free"
            if kind == "requested" and "allocation size" in line:
                kind = "allocation-size-too-big"
            if kind == "SEGV" or "on unknown address" in line:
                kind = "SEGV"
            if "FPE" in line:
                kind = "FPE"
            fr, j = _frames(lines, i + 1)
            events.append(Event("asan", kind, True, fr))
            i = max(j, i + 1)
            continue
        if LSAN_RE.match(line):
            fr, j = _frames(lines, i + 1)
            events.append(Event("lsan", "memory-leak", False, fr))
            i = max(j, i + 1)
            continue
        m = MSAN_RE.search(line)
        if m:
            fr, j = _frames(lines, i + 1)
            events.append(Event("msan", m.group(1), False, fr))
            i = max(j, i + 1)
            continue
        i += 1
    if returncode < 0 and not any(e.fatal for e in events):
        sig = -returncode
        name = signal.Signals(sig).name if sig in signal.Signals._value2member_map_ else str(sig)
        events.append(Event("signal", name, True, []))
    return events


@dataclass
class RunResult:
    returncode: int
    timeout: bool
    events: list[Event]


def run(exe: Path, data: bytes, env_extra: dict[str, str], timeout: float = 5.0,
        cwd: Path | None = None) -> RunResult:
    env = dict(os.environ, **env_extra)
    try:
        p = subprocess.run([str(exe)], input=data, capture_output=True, env=env, timeout=timeout, cwd=cwd)
    except subprocess.TimeoutExpired:
        return RunResult(-9, True, [])
    err = p.stderr.decode(errors="replace")
    return RunResult(p.returncode, False, parse(err, p.returncode))
