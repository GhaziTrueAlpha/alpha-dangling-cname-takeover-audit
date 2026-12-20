import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class FailOnTests(unittest.TestCase):
    def test_medium_finding_respects_fail_on_thresholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            dns = Path(tmp) / "dns.json"
            http = Path(tmp) / "http.json"
            dns.write_text(json.dumps({"records": [{"host": "docs.example.test", "cname": "docs.example.test.github.io"}]}), encoding="utf-8")
            http.write_text(json.dumps({"responses": [{"host": "docs.example.test.github.io", "status": 404, "body": "There isn't a GitHub Pages site here.", "headers": {"content-type": "text/html"}}]}), encoding="utf-8")
            base = [sys.executable, str(ROOT / "takeover_audit.py"), "--dns", str(dns), "--http", str(http), "--format", "json"]
            self.assertEqual(subprocess.run(base, capture_output=True, text=True, cwd=ROOT).returncode, 0)
            self.assertEqual(subprocess.run(base + ["--fail-on", "high"], capture_output=True, text=True, cwd=ROOT).returncode, 0)
            self.assertEqual(subprocess.run(base + ["--fail-on", "medium"], capture_output=True, text=True, cwd=ROOT).returncode, 2)
            self.assertEqual(subprocess.run(base + ["--fail-on", "never"], capture_output=True, text=True, cwd=ROOT).returncode, 0)


if __name__ == "__main__":
    unittest.main()
