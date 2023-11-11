from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Fingerprint:
    provider: str
    cname_suffixes: tuple[str, ...]
    body_markers: tuple[str, ...]
    status_codes: tuple[int, ...]
    remediation: str


FINGERPRINTS = (
    Fingerprint("AWS S3 website", (".s3-website-us-east-1.amazonaws.com", ".s3-website-us-west-2.amazonaws.com", ".s3-website.eu-west-1.amazonaws.com", ".s3-website.eu-central-1.amazonaws.com", ".s3.amazonaws.com"), ("nosuchbucket", "the specified bucket does not exist"), (404,), "Claim the bucket name or remove the CNAME."),
    Fingerprint("GitHub Pages", (".github.io",), ("there isn't a github pages site here", "for root urls"), (404,), "Release the custom domain or remove the CNAME."),
    Fingerprint("Heroku", (".herokuapp.com",), ("no such app", "heroku | no such app"), (404,), "Recreate the app or remove the CNAME."),
    Fingerprint("Azure App Service", (".azurewebsites.net",), ("error 404 - web app not found",), (404,), "Recreate the app or remove the CNAME."),
    Fingerprint("Shopify", (".myshopify.com",), ("sorry, this shop is currently unavailable",), (404,), "Disconnect the domain in Shopify admin."),
    Fingerprint("Netlify", (".netlify.app",), ("not found - requested site name does not exist",), (404,), "Reclaim the site name or remove DNS."),
)


def suffix_matches(cname: str, provider: Fingerprint) -> bool:
    return any(cname == suffix.lstrip(".") or cname.endswith(suffix) for suffix in provider.cname_suffixes)


def match_fingerprint(cname: str, response: dict[str, Any] | None):
    if not response:
        return None, []
    body = str(response.get("body", "")).lower()
    candidates = []
    for provider in FINGERPRINTS:
        if not suffix_matches(cname, provider):
            continue
        hits = [marker for marker in provider.body_markers if marker in body]
        if hits:
            candidates.append((provider, hits))
    if not candidates:
        return None, []
    provider, hits = max(candidates, key=lambda pair: (len(pair[1]), -FINGERPRINTS.index(pair[0])))
    return provider, hits
