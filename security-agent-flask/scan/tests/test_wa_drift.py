"""Detecção de mudança no Well-Architected (WA Tool stubada com o modelo real da API)."""

from __future__ import annotations

import shutil

import boto3
import pytest
from botocore.stub import Stubber

from testcloud import compliance, wa_drift
from testcloud.models import Pillar
from testcloud.registry import Check

WA_SEC = "aws_well_architected_framework_security_pillar"


@pytest.fixture
def catalog(tmp_path, monkeypatch):
    """Cópia do catálogo num diretório temporário, para o --accept não tocar o real."""
    shutil.copy(f"{compliance._DIR}/{WA_SEC}.json", tmp_path)
    monkeypatch.setattr(compliance, "_DIR", str(tmp_path))
    return tmp_path


def wa_client():
    return boto3.client("wellarchitected", region_name="us-east-1",
                        aws_access_key_id="x", aws_secret_access_key="x")


def stub_latest(stub, version):
    stub.add_response("get_lens", {"Lens": {"LensVersion": version}}, {"LensAlias": "wellarchitected"})


def fake_check(check_id, bp):
    return Check(id=check_id, title="", pillar=Pillar.SECURITY, service="x", func=lambda ctx: [],
                 well_architected=bp)


def test_without_lens_version_asks_for_review(catalog):
    wa = wa_client()
    with Stubber(wa) as stub:
        stub_latest(stub, "2025-02-25")
        report = wa_drift.check(wa, WA_SEC, [])
    assert report["base"] is None and report["latest"] == "2025-02-25"
    assert report["changes"] == []
    assert "--accept" in wa_drift.render(report)


def test_accept_then_up_to_date(catalog):
    wa_drift.accept(WA_SEC, "2025-02-25")
    assert compliance.load(WA_SEC)["LensVersion"] == "2025-02-25"
    wa = wa_client()
    with Stubber(wa) as stub:
        stub_latest(stub, "2025-02-25")
        report = wa_drift.check(wa, WA_SEC, [])
    assert report["changes"] == []
    assert "em dia" in wa_drift.render(report)


def test_changed_question_points_to_rules(catalog):
    wa_drift.accept(WA_SEC, "2024-06-27")
    wa = wa_client()
    with Stubber(wa) as stub:
        stub_latest(stub, "2025-02-25")
        stub.add_response(
            "get_lens_version_difference",
            {"VersionDifferences": {"PillarDifferences": [{
                "PillarId": "security", "DifferenceStatus": "UPDATED",
                "QuestionDifferences": [
                    {"QuestionId": "securely-operate", "QuestionTitle": "How do you securely operate your workload?",
                     "DifferenceStatus": "UPDATED"},
                    {"QuestionId": "brand-new", "QuestionTitle": "New question", "DifferenceStatus": "NEW"},
                ],
            }]}},
            {"LensAlias": "wellarchitected", "BaseLensVersion": "2024-06-27", "TargetLensVersion": "2025-02-25"},
        )
        report = wa_drift.check(wa, WA_SEC, [fake_check("S3.X", "SEC01-BP02"), fake_check("RDS.Y", "SEC08-BP02")])

    ch = {c["question_id"]: c for c in report["changes"]}
    assert "SEC01-BP02" in ch["securely-operate"]["bps"]
    assert ch["securely-operate"]["checks"] == ["S3.X"]
    assert ch["brand-new"]["bps"] == [] and ch["brand-new"]["status"] == "NEW"
    text = wa_drift.render(report)
    assert "S3.X" in text and "sem BP correspondente" in text and "RDS.Y" not in text


def test_accept_keeps_catalog_intact(catalog):
    before = compliance.load(WA_SEC)
    wa_drift.accept(WA_SEC, "2025-02-25")
    after = compliance.load(WA_SEC)
    after.pop("LensVersion")
    assert after == before
