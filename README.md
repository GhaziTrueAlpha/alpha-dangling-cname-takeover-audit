# Dangling CNAME Takeover Fixture Auditor

> Security teams save DNS answers and HTTP responses during authorized recon but still compare dangling CNAMEs to provider signatures by hand. This offline auditor joins both fixture sets, detects unclaimed-service fingerprints, and ranks likely takeovers with transparent scoring and remediation evidence. It never sends network traffic.

**Stack:** Cyber Security - Hacking / Recon

**Status:** v0.11.0 development checkpoint (2025-02-12)

## Recent checkpoints
- v0.6.0 (2022-06-09): takeover-audit: add saved HTTP claim-page response fixtures
- v0.7.0 (2022-06-17): expand takeover-audit: add provider suffix and body-marker fingerprint catalog implementation notes in DEVLOG
- v0.8.0 (2023-11-11): takeover-audit: add provider suffix and body-marker fingerprint catalog
- v0.9.0 (2024-07-08): takeover-audit: join DNS and HTTP fixtures to print raw provider matches
- v0.10.0 (2025-02-10): takeover-audit: add transparent risk scoring and confidence bands
- v0.11.0 (2025-02-12): summarize takeover-audit: render Markdown and JSON reports from the CLI implementation notes in DEVLOG

## Next milestone
- v0.12.0: takeover-audit: render Markdown and JSON reports from the CLI
