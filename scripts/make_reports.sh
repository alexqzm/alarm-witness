#!/usr/bin/env bash
# Пересчитать таблицы отчёта из сохранённых results/juliet/S*/evidence.jsonl (без запуска фаззинга).
set -euo pipefail
cd "$(dirname "$0")/.."
for S in S0 S1; do
  f="results/juliet/$S/evidence.jsonl"
  [ -f "$f" ] || continue
  python -m alarm_witness.cli report "$f" --title "Juliet, начальные входы $S" > "results/juliet/report_$S.md"
  python -m alarm_witness.cli report "$f" --json > "results/juliet/summary_$S.json"
done
