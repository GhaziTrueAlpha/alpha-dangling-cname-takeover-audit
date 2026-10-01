import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def write_fixtures(directory, body, status=404, content_type="text/html"):
    dns = Path(directory) / "dns.json"
    http = Path(directory) / "http.json"
    dns.write_text(json.dumps({"records": [{"host": "cdn.example.test", "cname": "cdn.example.test.s3-website-us-east-1.amazonaws.com"}]}), encoding="utf-8")
    http.write_text(json.dumps({"responses": [{"host": "cdn.example.test.s3-website-us-east-1.amazonaws.com", "status": status, "body": body, "headers": {"content-type": content_type}}]}), encoding="utf-8")
    return dns, http


class CliTests(unittest.TestCase):
    def test_bundled_fixtures_json_report_returns_high_risk_exit_code(self):
        proc = subprocess.run([sys.executable, str(ROOT / "takeover_audit.py"), "--dns", str(ROOT / "fixtures/dns_answers.json"), "--http", str(ROOT / "fixtures/http_responses.json"), "--format", "json"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["findings"], 3)
        self.assertEqual(payload["findings"][0]["provider"], "AWS S3 website")

    def test_min_score_filters_medium_github_finding_and_returns_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            dns = Path(tmp) / "dns.json"
            http = Path(tmp) / "http.json"
            dns.write_text(json.dumps({"records": [{"host": "docs.example.test", "cname": "docs.example.test.github.io"}]}), encoding="utf-8")
            http.write_text(json.dumps({"responses": [{"host": "docs.example.test.github.io", "status": 404, "body": "There isn't a GitHub Pages site here.", "headers": {"content-type": "text/html"}}]}), encoding="utf-8")
            proc = subprocess.run([sys.executable, str(ROOT / "takeover_audit.py"), "--dns", str(dns), "--http", str(http), "--format", "json", "--min-score", "80"], capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["findings"], [])

    def test_missing_fixture_returns_configuration_error(self):
        proc = subprocess.run([sys.executable, str(ROOT / "takeover_audit.py"), "--dns", "missing.json", "--http", "missing.json"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot read fixture", proc.stderr)


if __name__ == "__main__":
    unittest.main()
