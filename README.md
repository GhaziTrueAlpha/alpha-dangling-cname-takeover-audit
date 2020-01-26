# Dangling CNAME Takeover Fixture Auditor

> Security teams save DNS answers and HTTP responses during authorized recon but still compare dangling CNAMEs to provider signatures by hand. This offline auditor joins both fixture sets, detects unclaimed-service fingerprints, and ranks likely takeovers with transparent scoring and remediation evidence. It never sends network traffic.

**Stack:** Cyber Security - Hacking / Recon

**Status:** v0.2.0 development checkpoint (2020-01-26)

## Recent checkpoints
- v0.1.0 (2020-01-23): takeover-audit: add CLI skeleton that loads DNS and HTTP fixture bundles
- v0.2.0 (2020-01-26): capture takeover-audit: add normalized DNS and HTTP fixture loaders with validation implementation notes...

## Next milestone
- v0.3.0: takeover-audit: add normalized DNS and HTTP fixture loaders with validation
