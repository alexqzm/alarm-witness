"""Командная строка alarm-witness."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _cmd_analyze(a: argparse.Namespace) -> None:
    from .pipeline import analyze
    print(analyze(Path(a.juliet), Path(a.out), jobs=a.jobs, codeql=not a.no_codeql))


def _cmd_evidence(a: argparse.Namespace) -> None:
    from .pipeline import evidence
    print(evidence(Path(a.juliet), Path(a.out), a.seeds, seconds=a.seconds, jobs=a.jobs, limit=a.limit))


def _cmd_report(a: argparse.Namespace) -> None:
    from .report import load, markdown, summarize
    recs = load(Path(a.evidence))
    if a.json:
        print(json.dumps({k: summarize(recs, k) for k in ("levels_line", "levels", "levels_function")},
                         ensure_ascii=False, indent=1))
    else:
        print(markdown(recs, a.title))


def _cmd_sarif(a: argparse.Namespace) -> None:
    from .package import export_sarif
    print(export_sarif(Path(a.out), a.seeds, Path(a.output) if a.output else None))


def _cmd_replay(a: argparse.Namespace) -> None:
    from .package import replay
    sys.exit(0 if replay(Path(a.out), a.seeds, a.fingerprint, a.oracle) else 1)


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="alarm-witness", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("analyze", help="запустить анализаторы на тестах Juliet")
    s.add_argument("--juliet", default="third_party/juliet")
    s.add_argument("--out", default="results/juliet")
    s.add_argument("--jobs", type=int, default=4)
    s.add_argument("--no-codeql", action="store_true")
    s.set_defaults(fn=_cmd_analyze)

    s = sub.add_parser("evidence", help="фаззинг, оракулы и уровни свидетельств")
    s.add_argument("--juliet", default="third_party/juliet")
    s.add_argument("--out", default="results/juliet")
    s.add_argument("--seeds", default="S0", choices=["S0", "S1"])
    s.add_argument("--seconds", type=int, default=60)
    s.add_argument("--jobs", type=int, default=4)
    s.add_argument("--limit", type=int)
    s.set_defaults(fn=_cmd_evidence)

    s = sub.add_parser("report", help="сводные таблицы")
    s.add_argument("evidence")
    s.add_argument("--title", default="Свидетельства для разметки")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=_cmd_report)

    s = sub.add_parser("sarif", help="SARIF с пакетами свидетельств")
    s.add_argument("--out", default="results/juliet")
    s.add_argument("--seeds", default="S0")
    s.add_argument("--output")
    s.set_defaults(fn=_cmd_sarif)

    s = sub.add_parser("replay", help="воспроизвести свидетельство одного предупреждения")
    s.add_argument("fingerprint")
    s.add_argument("--out", default="results/juliet")
    s.add_argument("--seeds", default="S0")
    s.add_argument("--oracle", default="cond", choices=["crash", "cond"])
    s.set_defaults(fn=_cmd_replay)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
