from typing import Any


def build_findings(matches: list[tuple[Any, dict[str, Any] | None, Any, list[str]]], min_score: int = 0) -> list[dict[str, Any]]:
    results = []
    for record, response, fp, hits in matches:
        score = 40
        reasons = ["CNAME points at a takeover-prone provider suffix"]
        if response:
            status = int(response.get("status", 0))
            if status in fp.status_codes:
                score += 20
                reasons.append(f"HTTP {status} matches unclaimed-service signature")
            else:
                score += 5
                reasons.append(f"HTTP {status} is outside expected claim page status")
            score += min(25, 10 * len(hits))
            if "text/html" in response.get("headers", {}).get("content-type", "").lower():
                score += 5
                reasons.append("Claim page is served as HTML")
        if record.status != "NOERROR":
            score -= 15
            reasons.append(f"DNS status {record.status} lowers confidence")
        score = max(0, min(100, score))
        confidence = "high" if score >= 80 else "medium" if score >= 60 else "low"
        evidence = [f"HTTP body contains: {hit}" for hit in hits[:4]]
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
            "evidence": evidence,
            "remediations": [fp.remediation],
            "reasons": reasons,
        })
    results.sort(key=lambda item: (-item["score"], item["host"]))
    return results
