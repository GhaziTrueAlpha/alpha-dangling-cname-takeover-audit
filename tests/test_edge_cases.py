import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from recon.model import DnsRecord, load_dns, load_http
from recon.fingerprint import match_fingerprint
from recon.scoring import build_findings


class EdgeCaseTests(unittest.TestCase):
    def test_non_object_rows_raise_clear_value_errors(self):
        with self.assertRaises(ValueError):
            load_dns(["not-a-row"])
        with self.assertRaises(ValueError):
            load_http({"responses": [None]})
        with self.assertRaises(ValueError):
            load_http([{"host": "x.test", "headers": ["bad"]}])

    def test_score_breakdown_reconciles_with_total_score(self):
        rec = DnsRecord("cdn.example.test", "cdn.example.test.s3-website-us-east-1.amazonaws.com")
        resp = {"status": 404, "body": "NoSuchBucket and the specified bucket does not exist", "headers": {"content-type": "text/html"}}
        fp, hits = match_fingerprint(rec.cname, resp)
        finding = build_findings([(rec, resp, fp, hits)])[0]
        self.assertEqual(finding["score"], min(100, sum(finding["score_breakdown"].values())))
        self.assertEqual(finding["confidence"], "high")

    def test_long_body_is_bounded_and_markers_are_truncated(self):
        data = load_http([{"host": "Example.COM.", "status": "404", "body": "x" * 300000, "headers": {"Content-Type": "text/html"}}])
        self.assertEqual(len(data["example.com"]["body"]), 200000)
        rec = DnsRecord("cdn.example.test", "cdn.example.test.s3-website-us-east-1.amazonaws.com")
        finding = build_findings([(rec, {"status": 404, "body": "x", "headers": {}}, type("FP", (), {"provider": "P", "status_codes": (404,), "remediation": "fix", "body_markers": ()})(), ["m" * 300])])[0]
        self.assertLessEqual(len(finding["evidence"][0]), len("HTTP body marker: ") + 120)


if __name__ == "__main__":
    unittest.main()
