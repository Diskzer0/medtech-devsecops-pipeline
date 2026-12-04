#!/usr/bin/env python3
"""Normalize security scanner output, enforce a policy gate, and publish reports.

Reads the raw JSON from six scanners, converts every finding into one common
schema, applies risk-acceptance rules (with expiry dates), and then:

  * writes a Markdown report (shown in the GitHub Actions job summary)
  * writes a SARIF 2.1.0 file (uploaded to the GitHub Security tab)
  * writes normalized JSON (for dashboards / trend tracking)
  * exits 1 if the policy gate fails, so the pipeline blocks the merge

Standard library only, so it runs anywhere with Python 3.9+.

Exit codes: 0 = gate passed, 1 = gate failed, 2 = usage/input error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path
from typing import Callable, Iterable

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# GitHub code scanning reads "security-severity" (0-10) to label alerts.
SECURITY_SEVERITY_SCORE = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "info": "0.0",
}
SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


@dataclass
class Finding:
    tool: str
    category: str  # SAST, SCA, Container, Secrets, IaC, DAST
    rule_id: str
    title: str
    severity: str
    file: str | None = None
    line: int | None = None
    url: str | None = None
    fix: str | None = None
    suppressed: bool = False
    suppression_reason: str | None = None
    extra: dict = field(default_factory=dict)

    @property
    def location(self) -> str:
        if self.file:
            return f"{self.file}:{self.line}" if self.line else self.file
        return self.url or "-"

    def key(self) -> tuple:
        return (self.tool, self.rule_id, self.location)


def norm_severity(value: str | None, default: str = "medium") -> str:
    if not value:
        return default
    v = str(value).strip().lower()
    aliases = {
        "error": "high",
        "warning": "medium",
        "warn": "medium",
        "moderate": "medium",
        "informational": "info",
        "unknown": "info",
        "none": "info",
    }
    v = aliases.get(v, v)
    return v if v in SEVERITY_RANK else default


# --------------------------------------------------------------------------- #
# Parsers: one per scanner. Each takes the loaded JSON and yields Findings.
# --------------------------------------------------------------------------- #


def parse_semgrep(data: dict) -> Iterable[Finding]:
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe")
        yield Finding(
            tool="semgrep",
            category="SAST",
            rule_id=r.get("check_id", "unknown"),
            title=(extra.get("message") or "").strip().splitlines()[0][:200]
            or r.get("check_id", "unknown"),
            severity=norm_severity(extra.get("severity")),
            file=r.get("path"),
            line=(r.get("start") or {}).get("line"),
            extra={"cwe": cwe} if cwe else {},
        )


def _parse_trivy(data: dict, category: str, default_file: str | None) -> Iterable[Finding]:
    for result in data.get("Results", []) or []:
        target = result.get("Target", "")
        # Container findings have an image name as target, not a repo file.
        file = default_file or target
        for v in result.get("Vulnerabilities", []) or []:
            fixed = v.get("FixedVersion")
            yield Finding(
                tool="trivy",
                category=category,
                rule_id=v.get("VulnerabilityID", "unknown"),
                title=f"{v.get('PkgName')} {v.get('InstalledVersion')}: "
                f"{v.get('Title') or v.get('VulnerabilityID')}"[:200],
                severity=norm_severity(v.get("Severity"), default="info"),
                file=file,
                fix=f"Upgrade {v.get('PkgName')} to {fixed}" if fixed else None,
                extra={"package": v.get("PkgName"), "target": target},
            )
        for m in result.get("Misconfigurations", []) or []:
            yield Finding(
                tool="trivy",
                category=category,
                rule_id=m.get("ID", "unknown"),
                title=m.get("Title", "Misconfiguration"),
                severity=norm_severity(m.get("Severity")),
                file=file,
                fix=m.get("Resolution"),
            )
        for s in result.get("Secrets", []) or []:
            yield Finding(
                tool="trivy",
                category="Secrets",
                rule_id=s.get("RuleID", "unknown"),
                title=s.get("Title", "Secret"),
                severity=norm_severity(s.get("Severity"), default="critical"),
                file=file,
                line=s.get("StartLine"),
            )


def parse_trivy_fs(data: dict) -> Iterable[Finding]:
    return _parse_trivy(data, "SCA", default_file=None)


def parse_trivy_image(data: dict) -> Iterable[Finding]:
    # Map image findings to the Dockerfile so they land on a real repo file.
    return _parse_trivy(data, "Container", default_file="Dockerfile")


def parse_gitleaks(data: list) -> Iterable[Finding]:
    for leak in data or []:
        yield Finding(
            tool="gitleaks",
            category="Secrets",
            rule_id=leak.get("RuleID", "unknown"),
            title=leak.get("Description", "Hardcoded secret"),
            severity="critical",  # any committed secret is treated as critical
            file=leak.get("File"),
            line=leak.get("StartLine"),
            fix="Rotate the credential, remove it from code, load it from a secrets manager.",
        )


def parse_checkov(data) -> Iterable[Finding]:
    # Checkov returns one object for a single framework, a list for several.
    reports = data if isinstance(data, list) else [data]
    for report in reports:
        if not isinstance(report, dict):
            continue
        for c in (report.get("results") or {}).get("failed_checks", []) or []:
            line_range = c.get("file_line_range") or [None]
            yield Finding(
                tool="checkov",
                category="IaC",
                rule_id=c.get("check_id", "unknown"),
                title=f"{c.get('check_name', '')} ({c.get('resource', '')})"[:200],
                severity=norm_severity(c.get("severity"), default="medium"),
                file=(c.get("file_path") or "").lstrip("/") or None,
                line=line_range[0],
                fix=c.get("guideline"),
            )


ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}


def parse_zap(data: dict) -> Iterable[Finding]:
    for site in data.get("site", []) or []:
        for alert in site.get("alerts", []) or []:
            instances = alert.get("instances") or [{}]
            yield Finding(
                tool="zap",
                category="DAST",
                rule_id=f"ZAP-{alert.get('pluginid', 'unknown')}",
                title=alert.get("name") or alert.get("alert", "ZAP alert"),
                severity=ZAP_RISK.get(str(alert.get("riskcode")), "info"),
                url=instances[0].get("uri") or site.get("@name"),
                fix=_strip_html(alert.get("solution")),
                extra={"instances": len(instances)},
            )


def _strip_html(text: str | None) -> str | None:
    if not text:
        return None
    for tag in ("<p>", "</p>"):
        text = text.replace(tag, " ")
    return " ".join(text.split())[:300]


# File name in the reports directory -> parser.
PARSERS: dict[str, Callable] = {
    "semgrep.json": parse_semgrep,
    "trivy-fs.json": parse_trivy_fs,
    "trivy-image.json": parse_trivy_image,
    "gitleaks.json": parse_gitleaks,
    "checkov.json": parse_checkov,
    "zap.json": parse_zap,
}


def load_findings(reports_dir: Path) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    notes: list[str] = []
    for name, parser in PARSERS.items():
        path = reports_dir / name
        if not path.exists():
            notes.append(f"{name} not found -- that scan did not run or produced no output.")
            continue
        try:
            text = path.read_text(encoding="utf-8").strip()
            data = json.loads(text) if text else {}
        except json.JSONDecodeError as exc:
            notes.append(f"{name} is not valid JSON ({exc}); skipped.")
            continue
        findings.extend(parser(data))
    return dedupe(findings), notes


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple, Finding] = {}
    for f in findings:
        seen.setdefault(f.key(), f)
    return list(seen.values())


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #


def apply_policy(findings: list[Finding], policy: dict, today: date | None = None) -> list[str]:
    """Mark accepted risks as suppressed. Returns warnings (e.g. expired exceptions)."""
    today = today or date.today()
    warnings: list[str] = []
    for rule in policy.get("ignore", []):
        rule_id = rule.get("rule_id")
        expires = rule.get("expires")
        if expires and date.fromisoformat(expires) < today:
            warnings.append(
                f"Risk acceptance for {rule_id} expired on {expires}; findings are active again."
            )
            continue
        for f in findings:
            if f.rule_id == rule_id and (not rule.get("path") or (f.file or "").startswith(rule["path"])):
                f.suppressed = True
                f.suppression_reason = rule.get("reason", "accepted risk")
    return warnings


def evaluate_gate(findings: list[Finding], policy: dict) -> tuple[bool, dict[str, int], list[str]]:
    active = Counter(f.severity for f in findings if not f.suppressed)
    counts = {s: active.get(s, 0) for s in SEVERITIES}
    reasons = []
    for severity, limit in policy.get("fail_on", {}).items():
        if counts.get(severity, 0) > limit:
            reasons.append(f"{counts[severity]} {severity} finding(s), limit is {limit}")
    return not reasons, counts, reasons


# --------------------------------------------------------------------------- #
# Outputs
# --------------------------------------------------------------------------- #


def to_markdown(findings, counts, passed, reasons, notes, warnings, max_rows=60) -> str:
    out = ["# Security Scan Report", ""]
    out.append("**Gate: PASSED** ✅" if passed else "**Gate: FAILED** ❌")
    for r in reasons:
        out.append(f"- {r}")
    out.append("")

    categories = sorted({f.category for f in findings})
    out.append("| Category | " + " | ".join(s.title() for s in SEVERITIES) + " |")
    out.append("|---|" + "---|" * len(SEVERITIES))
    for cat in categories:
        c = Counter(f.severity for f in findings if f.category == cat and not f.suppressed)
        out.append(f"| {cat} | " + " | ".join(str(c.get(s, 0)) for s in SEVERITIES) + " |")
    out.append("| **Total** | " + " | ".join(f"**{counts[s]}**" for s in SEVERITIES) + " |")
    out.append("")

    active = sorted(
        (f for f in findings if not f.suppressed),
        key=lambda f: (SEVERITY_RANK[f.severity], f.category, f.rule_id),
    )
    if active:
        out.append("## Findings")
        out.append("")
        out.append("| Severity | Category | Rule | Finding | Location |")
        out.append("|---|---|---|---|---|")
        for f in active[:max_rows]:
            title = f.title.replace("|", "\\|")
            out.append(f"| {f.severity} | {f.category} | `{f.rule_id}` | {title} | `{f.location}` |")
        if len(active) > max_rows:
            out.append(f"\n_{len(active) - max_rows} more in findings.json._")
        out.append("")

    suppressed = [f for f in findings if f.suppressed]
    if suppressed:
        out.append("## Accepted risks")
        out.append("")
        for f in suppressed:
            out.append(f"- `{f.rule_id}` at `{f.location}`: {f.suppression_reason}")
        out.append("")

    if warnings or notes:
        out.append("## Notes")
        out.append("")
        out.extend(f"- {w}" for w in warnings + notes)
        out.append("")
    return "\n".join(out)


def to_sarif(findings: list[Finding]) -> dict:
    """One SARIF run per scanner so the Security tab shows the source tool.

    Findings without a repo file (DAST URLs) are left out: code scanning
    requires a file location. They still appear in the Markdown and JSON.
    """
    runs = []
    for tool in sorted({f.tool for f in findings}):
        tool_findings = [f for f in findings if f.tool == tool and f.file and not f.suppressed]
        rules: dict[str, dict] = {}
        results = []
        for f in tool_findings:
            if f.rule_id not in rules:
                rules[f.rule_id] = {
                    "id": f.rule_id,
                    "shortDescription": {"text": f.title[:120]},
                    "properties": {
                        "security-severity": SECURITY_SEVERITY_SCORE[f.severity],
                        "tags": ["security", f.category.lower()],
                    },
                }
            location = {"artifactLocation": {"uri": f.file}}
            if f.line:
                location["region"] = {"startLine": int(f.line)}
            message = f.title + (f" Fix: {f.fix}" if f.fix else "")
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVEL[f.severity],
                    "message": {"text": message},
                    "locations": [{"physicalLocation": location}],
                }
            )
        runs.append(
            {
                "tool": {"driver": {"name": tool, "rules": list(rules.values())}},
                "results": results,
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--reports-dir", type=Path, required=True, help="Folder with raw scanner JSON")
    p.add_argument("--policy", type=Path, required=True, help="Policy JSON (limits + accepted risks)")
    p.add_argument("--markdown", type=Path, help="Write Markdown report here")
    p.add_argument("--sarif", type=Path, help="Write SARIF 2.1.0 here")
    p.add_argument("--json", type=Path, help="Write normalized findings JSON here")
    args = p.parse_args(argv)

    if not args.reports_dir.is_dir():
        print(f"error: {args.reports_dir} is not a directory", file=sys.stderr)
        return 2
    try:
        policy = json.loads(args.policy.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read policy: {exc}", file=sys.stderr)
        return 2

    findings, notes = load_findings(args.reports_dir)
    warnings = apply_policy(findings, policy)
    passed, counts, reasons = evaluate_gate(findings, policy)

    if args.markdown:
        args.markdown.write_text(to_markdown(findings, counts, passed, reasons, notes, warnings), encoding="utf-8")
    if args.sarif:
        args.sarif.write_text(json.dumps(to_sarif(findings), indent=2), encoding="utf-8")
    if args.json:
        payload = {
            "gate_passed": passed,
            "counts": counts,
            "findings": [asdict(f) | {"location": f.location} for f in findings],
        }
        args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    summary = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES)
    print(f"{len(findings)} findings ({summary}); gate {'PASSED' if passed else 'FAILED'}")
    for r in reasons:
        print(f"  - {r}")
    for w in warnings:
        print(f"  ! {w}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
