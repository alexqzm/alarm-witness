#!/usr/bin/env bash
# Этап 2 на Juliet (вариант потока 01): виды фаззера, бюджет и повторы.
# Только bad-половины, читающие stdin: остальные цели не фаззятся, и их уровни от бюджета не зависят.
# Прогоны с бюджетом 120 с были начаты и остановлены: 10 и 60 с уже дали одинаковый результат.
set -euo pipefail
cd "$(dirname "$0")/.."
run() {  # fuzzer seconds seeds [повтор]
  name="F_${1}_${2}_${3}${4:+_r$4}"
  [ -f "results/juliet/$name/evidence.jsonl" ] && return 0
  python -c "
from pathlib import Path
from alarm_witness.pipeline import evidence
print(evidence(Path('third_party/juliet'), Path('results/juliet'), '$3', seconds=$2, jobs=${JOBS:-4},
               fuzzer='$1', run='$name', halves=('bad',), stdin_only=True), flush=True)"
}
run cond_cmplog 60 S0
run cond 60 S0
run plain 10 S0
run cond_cmplog 10 S0
run plain 0 S0
run cond 10 S0
run cond_cmplog_dict 60 S0
run cond_cmplog_dict 10 S0
for r in 2 3; do
  run plain 10 S0 $r
  run cond 10 S0 $r
  run cond_cmplog_dict 10 S0 $r
done
