"""Unit tests for the scanner aggregator and policy gate."""

import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import aggregate  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"


def load():
    findings, notes = aggregate.load_findings(FIXTURES)
    return findings, notes


def test_all_scanners_parsed():
    findings, notes = load()
    assert notes == []
    assert {f.tool for f in findings} == {"semgrep", "trivy", "gitleaks", "checkov", "zap"}
    assert {f.category for f in findings} == {"SAST", "SCA", "Container", "Secrets", "IaC", "DAST"}


def test_severity_normalization():
    assert aggregate.norm_severity("ERROR") == "high"
    assert aggregate.norm_severity("WARNING") == "medium"
    assert aggregate.norm_severity("CRITICAL") == "critical"
    assert aggregate.norm_severity(None) == "medium"
    assert aggregate.norm_severity("UNKNOWN") == "info"
    assert aggregate.norm_severity("garbage", default="low") == "low"


def test_secrets_are_always_critical():
    findings, _ = load()
    secrets = [f for f in findings if f.tool == "gitleaks"]
    assert secrets and all(f.severity == "critical" for f in secrets)


def test_container_findings_map_to_dockerfile():
    findings, _ = load()
    container = [f for f in findings if f.category == "Container"]
    assert container and all(f.file == "Dockerfile" for f in container)


def test_checkov_strips_leading_slash_and_handles_list_output():
    findings, _ = load()
    iac = [f for f in findings if f.tool == "checkov"]
    assert {f.file for f in iac} == {"infra/main.tf", "Dockerfile"}


def test_zap_risk_codes():
    findings, _ = load()
    zap = {f.rule_id: f.severity for f in findings if f.tool == "zap"}
    assert zap == {"ZAP-10038": "medium", "ZAP-10021": "low"}


def test_dedupe():
    f = aggregate.Finding("t", "SAST", "r1", "x", "high", file="a.py", line=1)
    g = aggregate.Finding("t", "SAST", "r1", "x", "high", file="a.py", line=1)
    assert len(aggregate.dedupe([f, g])) == 1


def test_accepted_risk_is_suppressed():
    findings, _ = load()
    policy = {"ignore": [{"rule_id": "CKV_AWS_144", "reason": "ok", "expires": "2099-01-01"}]}
    warnings = aggregate.apply_policy(findings, policy, today=date(2026, 12, 1))
    assert warnings == []
    hit = [f for f in findings if f.rule_id == "CKV_AWS_144"]
    assert hit and all(f.suppressed for f in hit)


def test_expired_risk_acceptance_is_reactivated():
    findings, _ = load()
    policy = {"ignore": [{"rule_id": "CKV_AWS_144", "reason": "ok", "expires": "2026-01-01"}]}
    warnings = aggregate.apply_policy(findings, policy, today=date(2026, 12, 1))
    assert len(warnings) == 1 and "expired" in warnings[0]
    assert not any(f.suppressed for f in findings)


def test_gate_fails_on_critical_and_passes_when_limits_allow():
    findings, _ = load()
    passed, counts, reasons = aggregate.evaluate_gate(findings, {"fail_on": {"critical": 0}})
    assert not passed and counts["critical"] >= 2 and reasons
    passed, _, _ = aggregate.evaluate_gate(findings, {"fail_on": {"critical": 100, "high": 100}})
    assert passed


def test_sarif_is_valid_shape_and_skips_url_only_findings():
    findings, _ = load()
    sarif = aggregate.to_sarif(findings)
    assert sarif["version"] == "2.1.0"
    for run in sarif["runs"]:
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        for result in run["results"]:
            assert result["ruleId"] in rule_ids
            assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    zap_run = next(r for r in sarif["runs"] if r["tool"]["driver"]["name"] == "zap")
    assert zap_run["results"] == []


def test_cli_end_to_end(tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"fail_on": {"critical": 0, "high": 0}}))
    md, sarif, out = tmp_path / "r.md", tmp_path / "r.sarif", tmp_path / "f.json"
    code = aggregate.main(
        ["--reports-dir", str(FIXTURES), "--policy", str(policy),
         "--markdown", str(md), "--sarif", str(sarif), "--json", str(out)]
    )
    assert code == 1
    assert "Gate: FAILED" in md.read_text()
    assert json.loads(out.read_text())["gate_passed"] is False
    json.loads(sarif.read_text())


def test_missing_reports_are_noted_not_fatal(tmp_path):
    findings, notes = aggregate.load_findings(tmp_path)
    assert findings == [] and len(notes) == len(aggregate.PARSERS)
