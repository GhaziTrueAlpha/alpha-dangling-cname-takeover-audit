#!/usr/bin/env python3
"""Offline dangling-CNAME takeover auditor for saved recon fixtures."""
import argparse
import json
from pathlib import Path

from recon.model import load_dns, load_http
from recon.fingerprint import match_fingerprint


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
    records = load_dns(load_json(args.dns))
    responses = load_http(load_json(args.http))
    for record in records:
        response = responses.get(record.cname) or responses.get(record.host)
        fp, hits = match_fingerprint(record.cname, response)
        if fp:
            print(f"{record.host} -> {fp.provider} ({len(hits)} marker(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
