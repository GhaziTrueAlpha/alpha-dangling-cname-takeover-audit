import json
from typing import Any


def render_markdown(data: dict[str, Any]) -> str:
    summary = data["summary"]
    lines = [
        "# Dangling CNAME Takeover Audit",
        "",
        f"- DNS records reviewed: {summary['dns_records']}",
        f"- HTTP fixtures available: {summary['http_fixtures']}",
        f"- Fingerprint findings: {summary['findings']}",
        "",
    ]
    if not data["findings"]:
        lines.append("No provider takeover fingerprints matched the supplied fixtures.")
        return "\n".join(lines) + "\n"
    for finding in data["findings"]:
        lines += [
            f"## {finding['host']} -> {finding['cname']}",
            f"- Provider: **{finding['provider']}**",
            f"- Score: **{finding['score']}/100** ({finding['confidence']} confidence)",
            f"- DNS status: {finding['status']}",
            "- Evidence:",
        ]
        lines += [f"  - {item}" for item in finding["evidence"]]
        lines += [f"- Remediation: {item}" for item in finding["remediations"]]
        lines += [f"- Why: {reason}" for reason in finding["reasons"]]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_report(data: dict[str, Any], fmt: str = "md") -> str:
    if fmt == "json":
        return json.dumps(data, indent=2, sort_keys=True) + "\n"
    return render_markdown(data)
