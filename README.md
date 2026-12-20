# Dangling CNAME Takeover Fixture Auditor

Security teams save DNS answers and HTTP responses during authorized recon but still compare dangling CNAMEs to provider signatures by hand. This offline auditor joins both fixture sets, detects unclaimed-service fingerprints, and ranks likely takeovers with transparent scoring and remediation evidence. It never sends network traffic.

**Stack:** Cyber Security - Hacking / Recon  
**Edition:** Public  
**Maintainer:** Alpha Insiders

## Features
- Joins saved DNS CNAME fixtures with saved HTTP status, header, and body fixtures by host or target
- Provider fingerprint catalog covering S3 websites, GitHub Pages, Heroku, Azure App Service, Shopify, and Netlify
- Explainable 0-100 risk scoring with confidence bands, score breakdown, evidence snippets, and remediation hints
- Markdown or JSON reports plus CI-friendly --fail-on confidence thresholds and unittest fixture coverage

## Quick start
```bash
Run python takeover_audit.py --dns fixtures/dns_answers.json --http fixtures/http_responses.json --format md to audit the bundled fixtures. Add --fail-on medium to gate CI, or --format json --output report.json for machine output. Run python -m unittest discover -s tests to execute the test suite.
```

## Project layout
- `CHANGELOG.md`
- `LICENSE`
- `README.md`
- `VERSION`
- `docs/DEVLOG.md`
- `fixtures/dns_answers.json`
- `fixtures/http_responses.json`
- `recon/__init__.py`
- `recon/fingerprint.py`
- `recon/model.py`
- `recon/report.py`
- `recon/scoring.py`
- `takeover_audit.py`
- `tests/test_cli.py`
- `tests/test_core.py`
- `tests/test_edge_cases.py`
- `tests/test_fail_on.py`

## Versioning
This repository follows a versioned commit timeline: each commit in the history records a concrete milestone, starting from 0.1.0 up to v1.0.0. See `CHANGELOG.md` for the full release timeline.

## License
MIT © 2026 Alpha Insiders
