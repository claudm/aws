"""Detecta se o Well-Architected mudou desde a versão em que o catálogo foi revisado.

A lens oficial não pode ser exportada (ExportLens só serve para lens própria), mas a
WA Tool informa a versão atual (GetLens) e o que mudou entre duas versões
(GetLensVersionDifference), no nível de pergunta. O catálogo guarda em `LensVersion`
a última versão aceita; as perguntas alteradas desde ela são ligadas aos BPs do
catálogo (`WellArchitectedQuestionId`) e daí às regras que apontam para esses BPs.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Iterable, List

from . import compliance
from .registry import Check

LENS = "wellarchitected"


def latest_version(wa) -> str:
    return wa.get_lens(LensAlias=LENS)["Lens"]["LensVersion"]


def check(wa, name: str, checks: Iterable[Check]) -> Dict[str, Any]:
    """Compara a versão aceita no catálogo com a atual e lista o que revisar.

    Sem `LensVersion` no catálogo não há base para comparar: `changes` vem vazio e
    `base` None, e cabe ao usuário revisar e aceitar a versão atual.
    """
    framework = compliance.load(name)
    base = framework.get("LensVersion")
    latest = latest_version(wa)
    report: Dict[str, Any] = {"framework": name, "base": base, "latest": latest, "changes": []}
    if not base or base == latest:
        return report

    diff = wa.get_lens_version_difference(LensAlias=LENS, BaseLensVersion=base, TargetLensVersion=latest)

    bps_by_question: Dict[str, List[str]] = {}
    for req in framework["Requirements"]:
        q = (req.get("Attributes") or [{}])[0].get("WellArchitectedQuestionId")
        if q:
            bps_by_question.setdefault(q, []).append(req["Id"])
    checks_by_bp: Dict[str, List[str]] = {}
    for c in checks:
        if c.well_architected:
            checks_by_bp.setdefault(c.well_architected, []).append(c.id)

    for pillar in diff.get("VersionDifferences", {}).get("PillarDifferences", []):
        for q in pillar.get("QuestionDifferences", []):
            bps = bps_by_question.get(q["QuestionId"], [])
            report["changes"].append({
                "pillar": pillar.get("PillarId", ""),
                "question_id": q["QuestionId"],
                "question": q.get("QuestionTitle", ""),
                "status": q["DifferenceStatus"],
                "bps": bps,
                "checks": sorted(c for bp in bps for c in checks_by_bp.get(bp, [])),
            })
    return report


def accept(name: str, version: str) -> None:
    """Grava `version` como a versão revisada do catálogo."""
    path = os.path.join(compliance._DIR, f"{name}.json")
    framework = compliance.load(name)
    framework["LensVersion"] = version
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(framework, fh, indent=2, ensure_ascii=False)


def render(report: Dict[str, Any]) -> str:
    base, latest = report["base"], report["latest"]
    if not base:
        return (f"O catálogo {report['framework']} não tem LensVersion.\n"
                f"Versão atual do Well-Architected: {latest}. Revise o catálogo e rode com --accept.")
    if base == latest:
        return f"Catálogo em dia com o Well-Architected ({latest})."
    lines = [f"O Well-Architected mudou: catálogo revisado em {base}, versão atual {latest}.", ""]
    if not report["changes"]:
        lines.append("A AWS não informou diferenças por pergunta.")
    for ch in report["changes"]:
        lines.append(f"[{ch['status']}] {ch['pillar']} / {ch['question_id']}: {ch['question']}")
        if ch["bps"]:
            lines.append(f"    BPs do catálogo: {', '.join(ch['bps'])}")
            lines.append(f"    regras a revisar: {', '.join(ch['checks']) or '(nenhuma)'}")
        else:
            lines.append("    sem BP correspondente no catálogo")
    lines += ["", "Depois de revisar as regras, rode com --accept para registrar a nova versão."]
    return "\n".join(lines)
