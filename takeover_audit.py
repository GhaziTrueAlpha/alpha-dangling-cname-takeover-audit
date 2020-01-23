#!/usr/bin/env python3
"""Offline dangling-CNAME takeover auditor for saved recon fixtures."""
import argparse
import json
from pathlib import Path


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"error: cannot read fixture {path}: {exc}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dns", required=True)
    parser.add_argument("--http", required=True)
    args = parser.parse_args(argv)
    dns = load_json(args.dns)
    http = load_json(args.http)
    records = dns.get("records", []) if isinstance(dns, dict) else dns
    responses = http.get("responses", []) if isinstance(http, dict) else http
    print(f"loaded {len(records)} DNS records and {len(responses)} HTTP responses")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
