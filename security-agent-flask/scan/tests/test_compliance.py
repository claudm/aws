"""Relatório de compliance contra o pilar de segurança do Well-Architected."""

from __future__ import annotations

import testcloud.checks  # noqa: F401  (popula o registry)
from testcloud import compliance
from testcloud.models import CheckError, Finding, Pillar, ScanResult, Severity
from testcloud.registry import Check, all_checks
from testcloud.report import render_console, render_html

WA_SEC = "aws_well_architected_framework_security_pillar"


def fake_check(check_id, bp):
    return Check(id=check_id, title="", pillar=Pillar.SECURITY, service="x", func=lambda ctx: [],
                 well_architected=bp)


def finding(check_id):
    return Finding(check_id=check_id, title="t", pillar=Pillar.SECURITY, severity=Severity.HIGH,
                   resource_id="r", region="us-east-1", description="d", remediation="m")


def result(**kw):
    base = dict(account_id="123456789012", account_alias="", partition="aws", regions=["us-east-1"],
                started_at="2026-01-01T00:00:00", finished_at="2026-01-01T00:00:01",
                duration_seconds=1.0, checks_executed=0, resources_evaluated=0)
    base.update(kw)
    return ScanResult(**base)


def by_id(report):
    return {r["id"]: r for r in report["requirements"]}


def test_framework_is_available_and_complete():
    assert WA_SEC in compliance.available()
    ids = [r["Id"] for r in compliance.load(WA_SEC)["Requirements"]]
    assert len(ids) == len(set(ids)) == 57


def test_status_per_requirement():
    checks = [
        fake_check("A.FAIL", "SEC01-BP02"),
        fake_check("A.OK", "SEC01-BP02"),
        fake_check("B.OK", "SEC02-BP01"),
        fake_check("C.ERR", "SEC03-BP02"),
        fake_check("D.FILTERED", "SEC04-BP01"),
    ]
    res = result(
        checks_run=["A.FAIL", "A.OK", "B.OK", "C.ERR"],
        findings=[finding("A.FAIL"), finding("A.FAIL")],
        errors=[CheckError("C.ERR", "us-east-1", "AccessDenied", "")],
    )
    report = compliance.evaluate(res, checks, WA_SEC)
    reqs = by_id(report)

    assert reqs["SEC01-BP02"]["status"] == "FAIL"
    assert reqs["SEC01-BP02"]["failed_checks"] == {"A.FAIL": 2}
    assert reqs["SEC01-BP02"]["findings"] == 2
    assert reqs["SEC02-BP01"]["status"] == "PASS"
    assert reqs["SEC03-BP02"]["status"] == "ERROR"
    assert reqs["SEC04-BP01"]["status"] == "NOT_RUN"
    assert reqs["SEC10-BP01"]["status"] == "MANUAL"
    assert sum(report["summary"].values()) == 57
    assert report["summary"]["MANUAL"] == 53


def test_real_catalog_mappings_point_to_existing_requirements():
    """Um well_architected SEC* digitado errado sumiria do relatório em silêncio."""
    ids = {r["Id"] for r in compliance.load(WA_SEC)["Requirements"]}
    bad = {c.id: c.well_architected for c in all_checks()
           if c.well_architected.startswith("SEC") and c.well_architected not in ids}
    assert not bad


def test_reports_render_compliance():
    res = result(checks_run=["A.FAIL"], findings=[finding("A.FAIL")])
    res.compliance = compliance.evaluate(res, [fake_check("A.FAIL", "SEC01-BP02")], WA_SEC)

    assert "SEC01-BP02" in render_console(res)
    html = render_html(res)
    assert 'class="st FAIL"' in html and "A.FAIL</code> (1)" in html
    assert res.to_dict()["compliance"]["framework"] == WA_SEC
    assert "compliance" not in result().to_dict()
