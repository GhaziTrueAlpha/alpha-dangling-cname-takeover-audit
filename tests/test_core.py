import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from recon.model import DnsRecord, load_dns, load_http
from recon.fingerprint import match_fingerprint
from recon.scoring import build_findings


class CoreTests(unittest.TestCase):
    def test_loaders_normalize_and_dedupe(self):
        records = load_dns({"records": [
            {"host": "Shop.Example.TEST.", "cname": "shop.example.test.myshopify.com.", "status": "noerror"},
            {"host": "shop.example.test", "cname": "shop.example.test.myshopify.com"},
        ]})
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].cname, "shop.example.test.myshopify.com")
        responses = load_http([{"host": "Docs.Example.TEST.", "status": "404", "body": "x", "headers": {"Content-Type": "text/html"}}])
        self.assertEqual(responses["docs.example.test"]["status"], 404)
        self.assertEqual(responses["docs.example.test"]["headers"]["content-type"], "text/html")

    def test_fingerprint_requires_matching_provider_suffix(self):
        fp, hits = match_fingerprint("cdn.example.test", {"status": 404, "body": "NoSuchBucket", "headers": {}})
        self.assertIsNone(fp)
        self.assertEqual(hits, [])

    def test_s3_two_markers_score_high_and_github_single_marker_medium(self):
        s3 = DnsRecord("cdn.example.test", "cdn.example.test.s3-website-us-east-1.amazonaws.com")
        s3_resp = {"status": 404, "body": "NoSuchBucket: The specified bucket does not exist", "headers": {"content-type": "text/html"}}
        fp, hits = match_fingerprint(s3.cname, s3_resp)
        self.assertEqual(fp.provider, "AWS S3 website")
        self.assertEqual(build_findings([(s3, s3_resp, fp, hits)])[0]["confidence"], "high")
        gh = DnsRecord("docs.example.test", "docs.example.test.github.io")
        gh_resp = {"status": 404, "body": "There isn't a GitHub Pages site here.", "headers": {"content-type": "text/html"}}
        fp2, hits2 = match_fingerprint(gh.cname, gh_resp)
        self.assertEqual(build_findings([(gh, gh_resp, fp2, hits2)])[0]["confidence"], "medium")

    def test_min_score_filters_and_nxdomain_lowers_confidence(self):
        rec = DnsRecord("status.example.test", "status.example.test.herokuapp.com", "NXDOMAIN")
        resp = {"status": 404, "body": "Heroku | No such app", "headers": {"content-type": "text/plain"}}
        fp, hits = match_fingerprint(rec.cname, resp)
        findings = build_findings([(rec, resp, fp, hits)])
        self.assertEqual(findings[0]["score"], 65)
        self.assertEqual(build_findings([(rec, resp, fp, hits)], min_score=66), [])


if __name__ == "__main__":
    unittest.main()
