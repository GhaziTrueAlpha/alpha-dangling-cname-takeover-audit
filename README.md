# Dangling CNAME Takeover Fixture Auditor

> Security teams save DNS answers and HTTP responses during authorized recon but still compare dangling CNAMEs to provider signatures by hand. This offline auditor joins both fixture sets, detects unclaimed-service fingerprints, and ranks likely takeovers with transparent scoring and remediation evidence. It never sends network traffic.

**Stack:** Cyber Security - Hacking / Recon

**Status:** v0.7.0 development checkpoint (2022-06-17)

## Recent checkpoints
- v0.2.0 (2020-01-26): capture takeover-audit: add normalized DNS and HTTP fixture loaders with validation implementation notes...
- v0.3.0 (2022-03-02): takeover-audit: add normalized DNS and HTTP fixture loaders with validation
- v0.4.0 (2022-05-05): takeover-audit: add saved DNS answer fixture with dangling and healthy targets
- v0.5.0 (2022-05-12): expand takeover-audit: add saved HTTP claim-page response fixtures implementation notes in DEVLOG
- v0.6.0 (2022-06-09): takeover-audit: add saved HTTP claim-page response fixtures
- v0.7.0 (2022-06-17): expand takeover-audit: add provider suffix and body-marker fingerprint catalog implementation notes in DEVLOG

## Next milestone
- v0.8.0: takeover-audit: add provider suffix and body-marker fingerprint catalog
