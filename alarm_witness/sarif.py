"""Чтение и запись SARIF 2.1.0: нормализация предупреждений, отпечатки, пакеты свидетельств."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlparse

from .classes import class_of_rule

FINGERPRINT_KEY = "alarmWitness/v1"


@dataclass
class Warning:
    tool: str
    rule: str
    file: str  # абсолютный путь
    line: int
    message: str
    gost_class: str | None
    flow: list[tuple[str, int]] = field(default_factory=list)  # шаги трассы (файл, строка)
    function: str | None = None
    fingerprint: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["flow"] = [list(x) for x in self.flow]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Warning":
        d = dict(d)
        d["flow"] = [tuple(x) for x in d.get("flow", [])]
        return cls(**d)


def uri_to_path(uri: str, base: str | None = None) -> str:
    if uri.startswith("file://"):
        return unquote(urlparse(uri).path)
    p = Path(unquote(uri))
    if not p.is_absolute() and base:
        p = Path(base) / p
    return str(p)


def _loc(loc: dict, base: str | None) -> tuple[str, int] | None:
    phys = loc.get("physicalLocation")
    if not phys or "artifactLocation" not in phys:
        return None
    region = phys.get("region", {})
    return uri_to_path(phys["artifactLocation"].get("uri", ""), base), int(region.get("startLine", 0))


def _norm_line(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def fingerprint(w: Warning, source_line: str | None = None) -> str:
    """Отпечаток, устойчивый к сдвигу строк: инструмент, правило, файл, функция и текст строки.

    Номер строки в отпечаток не входит, поэтому вставка кода выше предупреждения
    не меняет отпечаток (нужно для перепроверки разметки на новом коммите, этап 4).
    """
    if source_line is None:
        try:
            lines = Path(w.file).read_text(errors="replace").splitlines()
            source_line = lines[w.line - 1] if 0 < w.line <= len(lines) else ""
        except OSError:
            source_line = ""
    key = "\x1f".join([w.tool, w.rule, Path(w.file).name, w.function or "", _norm_line(source_line)])
    return hashlib.sha256(key.encode()).hexdigest()[:20]


def read_sarif(path: str | Path, tool: str | None = None, base: str | None = None) -> list[Warning]:
    data = json.loads(Path(path).read_text())
    out: list[Warning] = []
    for run in data.get("runs", []):
        tname = tool or run.get("tool", {}).get("driver", {}).get("name", "unknown")
        for res in run.get("results", []):
            locs = [x for x in (_loc(l, base) for l in res.get("locations", [])) if x]
            if not locs:
                continue
            file, line = locs[0]
            flow: list[tuple[str, int]] = []
            for cf in res.get("codeFlows", []):
                for tf in cf.get("threadFlows", []):
                    for step in tf.get("locations", []):
                        x = _loc(step.get("location", {}), base)
                        if x:
                            flow.append(x)
            msg = res.get("message", {}).get("text", "")
            rule = res.get("ruleId", "")
            out.append(Warning(tname, rule, file, line, msg, class_of_rule(tname, rule, msg), flow))
    return out


def write_sarif(path: str | Path, warnings: list[Warning], evidence: dict[str, dict] | None = None) -> None:
    """Записать предупреждения одним SARIF-файлом; свидетельства кладутся в properties результата."""
    runs: dict[str, dict] = {}
    for w in warnings:
        run = runs.setdefault(w.tool, {"tool": {"driver": {"name": w.tool, "rules": []}}, "results": []})
        res = {
            "ruleId": w.rule,
            "message": {"text": w.message},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": Path(w.file).as_uri()},
                                                "region": {"startLine": w.line}}}],
            "partialFingerprints": {FINGERPRINT_KEY: w.fingerprint},
            "properties": {"gostClass": w.gost_class, "function": w.function},
        }
        if evidence and w.fingerprint in evidence:
            res["properties"]["alarmWitness"] = evidence[w.fingerprint]
        run["results"].append(res)
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": list(runs.values())}
    Path(path).write_text(json.dumps(doc, ensure_ascii=False, indent=1))
