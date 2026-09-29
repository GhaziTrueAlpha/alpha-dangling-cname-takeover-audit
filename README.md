# Dangling CNAME Takeover Fixture Auditor

> Security teams save DNS answers and HTTP responses during authorized recon but still compare dangling CNAMEs to provider signatures by hand. This offline auditor joins both fixture sets, detects unclaimed-service fingerprints, and ranks likely takeovers with transparent scoring and remediation evidence. It never sends network traffic.

**Stack:** Cyber Security - Hacking / Recon

**Status:** v0.16.0 development checkpoint (2026-09-29)

## Recent checkpoints
- v0.11.0 (2025-02-12): summarize takeover-audit: render Markdown and JSON reports from the CLI implementation notes in DEVLOG
- v0.12.0 (2026-05-21): takeover-audit: render Markdown and JSON reports from the CLI
- v0.13.0 (2026-05-23): outline takeover-audit: add unit tests for fixture loaders, fingerprinting, and scoring implementation...
- v0.14.0 (2026-06-02): polish takeover_audit.py design notes ahead of v0.15.0
- v0.15.0 (2026-09-27): takeover-audit: add unit tests for fixture loaders, fingerprinting, and scoring
- v0.16.0 (2026-09-29): summarize takeover-audit: add CLI integration tests for JSON reports and exit codes implementation notes...

## Next milestone
- v0.17.0: takeover-audit: add CLI integration tests for JSON reports and exit codes
