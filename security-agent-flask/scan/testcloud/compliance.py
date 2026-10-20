"""Relatório de compliance: cruza o resultado do scan com um framework.

Os frameworks ficam em `catalog/compliance/<nome>.json`, no formato de compliance
do Prowler (Apache 2.0). O vínculo requisito → check vem do campo
`well_architected` das regras do catálogo; a lista `Checks` do Prowler é ignorada,
porque aponta para checks do Prowler, não para os nossos.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Iterable, List

from .models import ScanResult
from .registry import Check

_DIR = os.path.join(os.path.dirname(__file__), "catalog", "compliance")

# Ordem de exibição e de "gravidade" do status.
STATUSES = ("FAIL", "ERROR", "PASS", "NOT_RUN", "MANUAL")


def available() -> List[str]:
    return sorted(f[:-5] for f in os.listdir(_DIR) if f.endswith(".json"))


def load(name: str) -> Dict[str, Any]:
    with open(os.path.join(_DIR, f"{name}.json"), "r", encoding="utf-8") as fh:
        return json.load(fh)


def evaluate(result: ScanResult, checks: Iterable[Check], name: str) -> Dict[str, Any]:
    """Status por requisito:

    FAIL     algum check mapeado gerou achado
    ERROR    sem achado, mas algum check mapeado não concluiu
    PASS     todos os checks mapeados rodaram, sem achado
    NOT_RUN  existem checks mapeados, mas os filtros do scan os excluíram
    MANUAL   nenhum check do catálogo cobre o requisito
    """
    framework = load(name)
    by_bp: Dict[str, List[str]] = {}
    for c in checks:
        if c.well_architected:
            by_bp.setdefault(c.well_architected, []).append(c.id)

    ran = set(result.checks_run)
    errored = {e.check_id for e in result.errors}
    findings_by_check: Dict[str, int] = {}
    for f in result.findings:
        findings_by_check[f.check_id] = findings_by_check.get(f.check_id, 0) + 1

    requirements = []
    for req in framework["Requirements"]:
        attr = (req.get("Attributes") or [{}])[0]
        mapped = sorted(by_bp.get(req["Id"], []))
        executed = [c for c in mapped if c in ran]
        failed = {c: findings_by_check[c] for c in executed if c in findings_by_check}
        if not mapped:
            status = "MANUAL"
        elif failed:
            status = "FAIL"
        elif not executed:
            status = "NOT_RUN"
        elif any(c in errored for c in executed):
            status = "ERROR"
        else:
            status = "PASS"
        requirements.append({
            "id": req["Id"],
            "name": attr.get("Name", req["Id"]),
            "section": attr.get("Section", ""),
            "level_of_risk": attr.get("LevelOfRisk", ""),
            "url": attr.get("ImplementationGuidanceUrl", ""),
            "status": status,
            "checks": mapped,
            "failed_checks": failed,
            "findings": sum(failed.values()),
        })

    summary = {s: 0 for s in STATUSES}
    for r in requirements:
        summary[r["status"]] += 1
    return {
        "framework": name,
        "title": framework.get("Name", name),
        "summary": summary,
        "requirements": requirements,
    }
