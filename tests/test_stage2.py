import json
from pathlib import Path

from alarm_witness import fuzz as F
from alarm_witness import realprog as RP
from alarm_witness.report2 import juliet_runs
from alarm_witness.sarif import Warning


def test_class_dict(tmp_path):
    p = F.write_dict(tmp_path / "d.dict", {"INT", "LEAK"})
    text = p.read_text()
    assert '"2147483647"' in text and '"-32769"' in text
    assert F.write_dict(tmp_path / "e.dict", {"LEAK"}) is None


def test_canaries_and_labels(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name in RP.LIB_SOURCES:
        (repo / name).write_text("")
    (repo / "pngrutil.c").write_text("int f(void) {\n  int x = 1;\n  MAGMA_LOG(\"PNG001\", x == 0);\n  return 1 / x;\n}\n")
    cans = RP.canaries(repo)
    f = str((repo / "pngrutil.c").resolve())
    assert cans == [("PNG001", f, 3)]
    ranges = {f: [("f", 1, 5)]}
    near = Warning("clang-sa", "core.DivideZero", f, 4, "m", "DIV0", function="f")
    other = Warning("clang-sa", "core.DivideZero", f, 4, "m", "DIV0", function="g")
    far = Warning("clang-sa", "core.DivideZero", f, 4 + RP.BUG_WINDOW + 1, "m", "DIV0", function="f")
    assert RP.label(near, cans, ranges) == "PNG001"
    assert RP.label(other, cans, ranges) is None
    assert RP.label(far, cans, ranges) is None


def test_juliet_runs_names(tmp_path):
    rec = {"label": "true", "reads_stdin": True, "half": "bad", "levels": {"crash": "N1", "cond": "P3"}}
    for name in ("S0", "F_cond_cmplog_dict_60_S0", "F_plain_0_S0", "other"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "evidence.jsonl").write_text(json.dumps(rec) + "\n")
    rows = {r["run"]: r for r in juliet_runs(tmp_path)}
    assert set(rows) == {"S0", "F_cond_cmplog_dict_60_S0", "F_plain_0_S0"}
    assert rows["F_cond_cmplog_dict_60_S0"]["fuzzer"] == "cond_cmplog_dict"
    assert rows["F_plain_0_S0"]["seconds"] == 0
    assert rows["S0"]["fuzzer"] == "plain" and rows["S0"]["seconds"] == 60


def test_juliet_runs_repeats(tmp_path):
    rec = {"label": "true", "reads_stdin": True, "half": "bad", "levels": {"crash": "N1", "cond": "P3"}}
    for name in ("F_cond_10_S0", "F_cond_10_S0_r2"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "evidence.jsonl").write_text(json.dumps(rec) + "\n")
    rows = juliet_runs(tmp_path)
    assert sorted(r["rep"] for r in rows) == [1, 2] and {r["fuzzer"] for r in rows} == {"cond"}
