from pathlib import Path

from alarm_witness import juliet
from alarm_witness.classes import class_of_rule
from alarm_witness.evidence import compatible, level
from alarm_witness.oracle import Event, parse
from alarm_witness.sarif import Warning, fingerprint, read_sarif

DATA = Path(__file__).parent / "data"


def test_read_sarif_flow_and_class():
    ws = read_sarif(DATA / "clang_sample.sarif", tool="clang-sa", base="/src")
    assert [w.rule for w in ws] == ["core.DivideZero", "unix.Malloc", "deadcode.DeadStores"]
    div = ws[0]
    assert div.file == "/src/a.c" and div.line == 43
    assert div.flow == [("/src/a.c", 30), ("/src/a.c", 43)]
    assert div.gost_class == "DIV0"
    assert ws[1].file == "/src/a.c" and ws[1].gost_class == "LEAK"
    assert ws[2].gost_class is None


def test_class_by_message():
    assert class_of_rule("clang-sa", "unix.Malloc", "Use of memory after it is freed") == "MEM"
    assert class_of_rule("clang-sa", "core.CallAndMessage", "1st function call argument is an uninitialized value") == "UNINIT"
    assert class_of_rule("clang-sa", "core.uninitialized.Assign", "x") == "UNINIT"
    assert class_of_rule("codeql", "cpp/integer-overflow-tainted") == "INT"
    assert class_of_rule("codeql", "cpp/unused-local-variable") is None
    assert class_of_rule("unknown-tool", "x") is None


def test_fingerprint_ignores_line_shift():
    w1 = Warning("t", "r", "/x/a.c", 10, "m", "INT", function="f")
    w2 = Warning("t", "r", "/x/a.c", 25, "m", "INT", function="f")
    assert fingerprint(w1, "  y = x + 1;") == fingerprint(w2, "y = x  + 1;")
    assert fingerprint(w1, "y = x + 1;") != fingerprint(w1, "y = x + 2;")


ASAN = """==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd at pc 0x1 bp 0x2 sp 0x3
READ of size 4 at 0x7ffd thread T0
    #0 0x55d in pick /src/mini.c:14:12
    #1 0x55e in main /src/mini.c:22:42
"""
UBSAN = """/src/mini.c:8:15: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
    #0 0x1 in add_one /src/mini.c:8:15
    #1 0x2 in main /src/mini.c:21:20
"""
LSAN = """==2==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 100 byte(s) in 1 object(s) allocated from:
    #0 0x1 in malloc
    #1 0x2 in bad /src/a.c:30:20
    #2 0x3 in main /src/a.c:90:5
"""
MSAN = """==3==WARNING: MemorySanitizer: use-of-uninitialized-value
    #0 0x1 in bad /src/a.c:31:5
"""


def test_parse_sanitizers():
    (a,) = parse(ASAN, 1)
    assert (a.sanitizer, a.kind, a.fatal) == ("asan", "stack-buffer-overflow", True)
    assert a.frames[0] == ("pick", "/src/mini.c", 14)
    (u,) = parse(UBSAN, 0)
    assert (u.sanitizer, u.kind, u.fatal) == ("ubsan", "signed-integer-overflow", False)
    assert u.frames[0][1:] == ("/src/mini.c", 8)
    evs = parse(LSAN, 23)
    assert [e.sanitizer for e in evs] == ["lsan"]
    assert evs[0].frames[1][0] == "bad"
    (m,) = parse(MSAN, 0)
    assert m.sanitizer == "msan"
    (s,) = parse("", -8)
    assert s.sanitizer == "signal" and s.fatal


def test_levels_crash_vs_condition():
    w = Warning("t", "r", "/src/mini.c", 8, "m", "INT", function="add_one")
    ev = parse(UBSAN, 0)
    assert level(w, ev, True, True, "crash")[0] == "N1"   # без падения оракул «только падение» молчит
    assert level(w, ev, True, True, "cond")[0] == "P3"
    assert level(w, [], False, True, "cond")[0] == "U"
    assert level(w, ev, True, False, "cond")[0] == "U"
    b = Warning("t", "r", "/src/mini.c", 14, "m", "BUF", function="pick")
    assert level(b, parse(ASAN, 1), True, True, "crash")[0] == "P4"
    leak = Warning("t", "r", "/src/a.c", 40, "m", "LEAK", function="bad")
    assert level(leak, parse(LSAN, 23), True, True, "cond")[0] == "P3"
    assert level(leak, [], True, True, "crash")[0] == "N1"


def test_trace_matching_uses_flow():
    w = Warning("t", "r", "/src/mini.c", 21, "m", "BUF", flow=[("/src/mini.c", 14)], function="main")
    assert level(w, parse(ASAN, 1), True, True, "crash")[0] == "P4"
    assert level(w, parse(ASAN, 1), True, True, "crash", "line")[0] == "N1"


def test_compatible_kinds():
    assert not compatible("INT", Event("asan", "SEGV", True))
    assert compatible("NULL", Event("asan", "SEGV", True))
    assert compatible("DIV0", Event("asan", "FPE", True))
    assert not compatible("UNINIT", Event("ubsan", "implicit-conversion", False))


def test_juliet_roles_and_labels():
    assert juliet.role("CWE190_Integer_Overflow__int_fgets_add_01_bad") == "bad"
    assert juliet.role("goodG2B") == "good"
    assert juliet.role("CWE190_Integer_Overflow__int_fgets_add_01_good") == "good"
    assert juliet.role("badSink") == "bad"
    assert juliet.role("main") == "other"
    m = juliet.NAME_RE.match("CWE190_Integer_Overflow__int_fgets_add_01.c")
    assert m and m.group(1) == "190" and m.group(2) == "int_fgets_add" and m.group(3) == "01"
    tc = juliet.TestCase(Path("CWE190_Integer_Overflow__int_fgets_add_01.c"), 190, "int_fgets_add", "01")
    assert tc.reads_stdin and tc.gost_class == "INT"
    w_bad = Warning("t", "r", "f", 1, "m", "INT", function="CWE190_Integer_Overflow__int_fgets_add_01_bad")
    w_good = Warning("t", "r", "f", 1, "m", "INT", function="goodB2G")
    w_other = Warning("t", "r", "f", 1, "m", "BUF", function="goodB2G")
    assert juliet.label(tc, w_bad) == "true"
    assert juliet.label(tc, w_good) == "false"
    assert juliet.label(tc, w_other) is None


def test_parse_asan_double_free():
    out = """==1==ERROR: AddressSanitizer: attempting double-free on 0x50b0000000f0 in thread T0:
    #0 0x55 in free (/bin/x+0xc6faa) (BuildId: e6)
    #1 0x56 in bad /src/a.c:34:5
"""
    (e,) = parse(out, 1)
    assert e.kind == "double-free" and e.frames[0] == ("free", "", 0) and e.frames[1] == ("bad", "/src/a.c", 34)
    w = Warning("t", "r", "/src/a.c", 34, "m", "MEM", function="bad")
    assert level(w, [e], False, True, "crash")[0] == "P4"
