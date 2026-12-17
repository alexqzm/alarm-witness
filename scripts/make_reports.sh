#!/usr/bin/env bash
# Пересчитать таблицы отчётов из сохранённых evidence.jsonl (без запуска анализаторов и фаззинга).
set -euo pipefail
cd "$(dirname "$0")/.."
for S in S0 S1; do
  f="results/juliet/$S/evidence.jsonl"
  [ -f "$f" ] || continue
  python -m alarm_witness.cli report "$f" --title "Juliet, начальные входы $S" > "results/juliet/report_$S.md"
  python -m alarm_witness.cli report "$f" --json > "results/juliet/summary_$S.json"
done
f="results/juliet-flows/F_cond_cmplog_dict_10_S0/evidence.jsonl"
if [ -f "$f" ]; then
  python -m alarm_witness.cli report "$f" --title "Juliet, варианты потока 02 и 21, условие как цель + CmpLog + словарь, 10 с" > results/juliet-flows/report.md
  python -m alarm_witness.cli report "$f" --json > results/juliet-flows/summary.json
fi
mkdir -p results/stage2
python -m alarm_witness.cli stage2 > results/stage2/tables.md
