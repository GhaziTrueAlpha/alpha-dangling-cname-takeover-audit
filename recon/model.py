from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DnsRecord:
    host: str
    cname: str
    status: str = "NOERROR"


def _clean(value: Any) -> str:
    return str(value or "").strip().lower().rstrip(".")


def _rows(payload: Any, key: str, label: str) -> list:
    if isinstance(payload, dict) and key in payload:
        payload = payload[key]
    if not isinstance(payload, list):
        raise ValueError(f"{label} fixture must be a list or {{'{key}': [...]}}")
    return payload


def load_dns(payload: Any) -> list[DnsRecord]:
    records, seen = [], set()
    for row in _rows(payload, "records", "DNS"):
        if not isinstance(row, dict):
            raise ValueError(f"DNS row must be an object: {row!r}")
        host = _clean(row.get("host"))
        cname = _clean(row.get("cname"))
        if not host or not cname:
            raise ValueError(f"DNS row missing host/cname: {row!r}")
        if (host, cname) in seen:
            continue
        seen.add((host, cname))
        records.append(DnsRecord(host, cname, str(row.get("status", "NOERROR")).strip().upper() or "NOERROR"))
    return records


def load_http(payload: Any) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for row in _rows(payload, "responses", "HTTP"):
        if not isinstance(row, dict):
            raise ValueError(f"HTTP row must be an object: {row!r}")
        host = _clean(row.get("host"))
        if not host:
            continue
        raw_headers = row.get("headers") or {}
        if not isinstance(raw_headers, dict):
            raise ValueError(f"HTTP headers must be an object for {host}")
        headers = {str(k).lower(): str(v) for k, v in raw_headers.items()}
        try:
            status = int(row.get("status", 0))
        except (TypeError, ValueError):
            status = 0
        out[host] = {"status": status, "body": str(row.get("body", ""))[:200000], "headers": headers}
    return out
