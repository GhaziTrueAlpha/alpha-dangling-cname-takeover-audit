from typing import Any


def _clamp(value: int) -> int:
    return max(0, min(100, value))


def build_findings(matches: list[tuple[Any, dict[str, Any] | None, Any, list[str]]], min_score: int = 0) -> list[dict[str, Any]]:
    results = []
    for record, response, fp, hits in matches:
        base = 40
        status_points = 0
        hit_points = min(25, 10 * len(hits))
        content_points = 0
        dns_penalty = 0
        reasons = ["CNAME points at a takeover-prone provider suffix"]
        if response:
            status = int(response.get("status", 0))
            if status in fp.status_codes:
                status_points = 20
                reasons.append(f"HTTP {status} matches unclaimed-service signature")
            else:
                status_points = 5
                reasons.append(f"HTTP {status} is outside expected claim page status")
            if hits:
                reasons.append(f"Response body matched {len(hits)} provider marker(s)")
            content_type = str(response.get("headers", {}).get("content-type", "")).lower()
            if "text/html" in content_type:
                content_points = 5
                reasons.append("Claim page is served as HTML")
        if record.status != "NOERROR":
            dns_penalty = -15
            reasons.append(f"DNS status {record.status} lowers confidence")
        score = _clamp(base + status_points + hit_points + content_points + dns_penalty)
        confidence = "high" if score >= 80 else "medium" if score >= 60 else "low"
        evidence = [f"HTTP body marker: {hit[:120]}" for hit in hits[:4]]
        if response:
            evidence.append(f"HTTP status: {response.get('status', 0)}")
        if score < min_score:
            continue
        results.append({
            "host": record.host,
            "cname": record.cname,
            "provider": fp.provider,
            "score": score,
            "confidence": confidence,
            "status": record.status,
            "score_breakdown": {"base": base, "http_status": status_points, "fingerprint_hits": hit_points, "content_type": content_points, "dns_penalty": dns_penalty},
            "evidence": evidence,
            "remediations": [fp.remediation],
            "reasons": reasons,
        })
    results.sort(key=lambda item: (-item["score"], item["host"], item["cname"]))
    return results
