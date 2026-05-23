# Dangling CNAME Takeover Fixture Auditor

> Security teams save DNS answers and HTTP responses during authorized recon but still compare dangling CNAMEs to provider signatures by hand. This offline auditor joins both fixture sets, detects unclaimed-service fingerprints, and ranks likely takeovers with transparent scoring and remediation evidence. It never sends network traffic.

**Stack:** Cyber Security - Hacking / Recon

**Status:** v0.13.0 development checkpoint (2026-05-23)

## Recent checkpoints
- v0.8.0 (2023-11-11): takeover-audit: add provider suffix and body-marker fingerprint catalog
- v0.9.0 (2024-07-08): takeover-audit: join DNS and HTTP fixtures to print raw provider matches
- v0.10.0 (2025-02-10): takeover-audit: add transparent risk scoring and confidence bands
- v0.11.0 (2025-02-12): summarize takeover-audit: render Markdown and JSON reports from the CLI implementation notes in DEVLOG
- v0.12.0 (2026-05-21): takeover-audit: render Markdown and JSON reports from the CLI
- v0.13.0 (2026-05-23): outline takeover-audit: add unit tests for fixture loaders, fingerprinting, and scoring implementation...

## Next milestone
- v0.15.0: takeover-audit: add unit tests for fixture loaders, fingerprinting, and scoring
