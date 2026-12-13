"""GitHub organization references found in page content."""

import re

# Organizations that show up in nearly every page or dependency tree and never belong to a target.
VENDOR_ORGS = {"cloudflare", "amazonaws", "aws", "googleapis", "google", "w3", "w3c", "github", "microsoft", "apple",
               "facebook", "meta", "twitter", "jquery", "npm", "nodejs", "vercel", "netlify", "heroku", "getsentry",
               "stripe", "segmentio", "mozilla", "wordpress", "twbs", "fortawesome", "angular", "vuejs", "reactjs",
               "facebookresearch", "golang", "python", "docker", "kubernetes", "hashicorp", "actions", "sponsors",
               "orgs", "features", "about", "login", "join", "topics", "marketplace", "pricing", "settings"}
GITHUB_LINK = re.compile(r"(?i)https?://(?:www\.)?github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)"
                         r"(?=[/\"'\s?#<)]|$)")
HF_VENDOR_ORGS = VENDOR_ORGS | {"docs", "models", "datasets", "spaces", "tasks", "pricing", "enterprise", "blog",
                                "InferenceEndpoints", "inference-endpoints", "chat", "posts", "papers", "collections",
                                "openai", "meta-llama", "mistralai", "stabilityai", "huggingface", "bigscience"}
HUGGINGFACE_LINK = re.compile(r"(?i)https?://(?:www\.)?huggingface\.co/([A-Za-z0-9](?:[A-Za-z0-9_-]{0,37}[A-Za-z0-9])?)"
                              r"(?=[/\"'\s?#<)]|$)")


def github_orgs(text, limit=10):
    """Organization handles linked from a page, without well-known vendors."""
    found = {match.lower() for match in GITHUB_LINK.findall(text[:500000])}
    return sorted(handle for handle in found if handle not in VENDOR_ORGS)[:limit]


def huggingface_orgs(text, limit=10):
    """HuggingFace organization or author handles linked from a page, without generic Hub routes."""
    low_vendors = {item.lower() for item in HF_VENDOR_ORGS}
    found = {match for match in HUGGINGFACE_LINK.findall(text[:500000]) if match.lower() not in low_vendors}
    return sorted(found)[:limit]
