#!/usr/bin/env python3
"""Offline dangling-CNAME takeover auditor for saved recon fixtures."""
import argparse
import json
import sys
from pathlib import Path

from recon.model import load_dns, load_http
from recon.fingerprint import match_fingerprint
from recon.scoring import build_findings
from recon.report import render_report

CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read fixture {path}: {exc}") from exc


def run(dns_path, http_path, min_score=0):
    records = load_dns(load_json(dns_path))
    responses = load_http(load_json(http_path))
    matches = []
    for record in records:
        response = responses.get(record.cname) or responses.get(record.host)
        fp, hits = match_fingerprint(record.cname, response)
        if fp:
            matches.append((record, response, fp, hits))
    results = build_findings(matches, min_score=min_score)
    summary = {"dns_records": len(records), "http_fixtures": len(responses), "findings": len(results)}
    return {"summary": summary, "findings": results}


def should_fail(findings, fail_on):
    if fail_on == "never":
        return False
    threshold = CONFIDENCE_RANK[fail_on]
    return any(CONFIDENCE_RANK[finding["confidence"]] >= threshold for finding in findings)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dns", required=True, help="saved DNS answer fixture JSON")
    parser.add_argument("--http", required=True, help="saved HTTP response fixture JSON")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--min-score", type=int, default=0)
    parser.add_argument("--fail-on", choices=("never", "medium", "high"), default="high", help="exit 2 when a finding reaches this confidence")
    parser.add_argument("--output", help="write report to a file")
    args = parser.parse_args(argv)
    try:
        data = run(args.dns, args.http, max(0, args.min_score))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = render_report(data, args.format)
    if args.output:
        try:
            Path(args.output).write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write report {args.output}: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(text)
    return 2 if should_fail(data["findings"], args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
