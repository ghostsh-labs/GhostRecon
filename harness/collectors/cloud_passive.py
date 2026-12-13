"""Built-in multi-cloud storage, BaaS (Firebase Realtime DB), and Entra federation/sibling-domain recon.

Runs passively against fixed cloud provider endpoints and case certificate SANs without needing external
Kali binaries such as ``cloud_enum``. Never downloads bucket objects or database records: S3/GCS checks
read top-level XML listing metadata (`max-keys=5`), Firebase checks use `/.json?shallow=true` (keys only),
Azure Blob uses DNS-over-HTTPS existence checks, and Entra federation queries Microsoft's public UserRealm JSON.
"""

import json
import re
from urllib.parse import urlencode, urlsplit
from xml.etree import ElementTree

from ..recon import ProviderHTTPError, clean_domain, clean_facts
from ..scope import domain
from ..secrets import digest
from . import tenant_passive

GCS_HOST = "storage.googleapis.com"
ENTRA_HOST = tenant_passive.HOST
INTERNAL_STEM_CHARS = re.compile(r"[^a-z0-9-]")
STEM_SUFFIXES = ("", "-prod", "-backups", "-public")


def brand_stems(root_domain, keyword=None):
    base = INTERNAL_STEM_CHARS.sub("", (keyword or root_domain.split(".")[0]).lower()).strip("-")
    if len(base) < 3:
        return []
    return [f"{base}{suffix}"[:48] for suffix in STEM_SUFFIXES]


def _bucket_keys(xml_bytes, limit=5):
    text = xml_bytes.decode("utf-8", errors="replace")
    if "<ListBucketResult" not in text or "<!" in text:
        return None
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return []
    keys = []
    for elem in root.iter():
        if elem.tag.rsplit("}", 1)[-1] == "Key" and elem.text:
            keys.append(elem.text.strip()[:160])
            if len(keys) >= limit:
                break
    return keys


def case_sibling_roots(db, root_domain):
    """Distinct root domains observed on verified TLS certificates in ``db`` alongside ``root_domain``
    (e.g., acquisition, subsidiary and shadow-brand domains sharing a multi-domain certificate)."""
    siblings = set()
    for artifact in db.planner["artifacts"].values():
        facts = artifact.get("facts")
        if artifact.get("confidence") != "confirmed" or not isinstance(facts, dict):
            continue
        sans = facts.get("sans")
        if not isinstance(sans, list):
            continue
        names = [clean_domain(val) for val in sans if isinstance(val, str)]
        names = [name for name in names if name]
        if not any(name == root_domain or name.endswith("." + root_domain) for name in names):
            continue
        for name in names:
            if name != root_domain and not name.endswith("." + root_domain):
                siblings.add(name)
    return sorted(siblings)[:40]


def entra_federation(network, root_domain):
    """Query Microsoft's public UserRealm metadata for federation brand & SSO IdP hostnames."""
    try:
        addr = network.provider_address(ENTRA_HOST, root_domain)
        path = "/getuserrealm.srf?" + urlencode({"login": f"info@{root_domain}", "json": "1"})
        exchange = network.fetch(ENTRA_HOST, addr, "GET", path)
        if exchange[0] != 200 or not exchange[2]:
            return {}, b""
        data = json.loads(exchange[2])
    except (ProviderHTTPError, ValueError, OSError):
        return {}, b""
    if not isinstance(data, dict):
        return {}, b""
    info = {}
    ns_type = str(data.get("NameSpaceType") or "").strip()
    if ns_type and ns_type.lower() != "unknown":
        info["namespace_type"] = ns_type[:40]
    brand = str(data.get("FederationBrandName") or "").strip()
    if brand:
        info["federation_brand"] = brand[:120]
    auth_url = str(data.get("AuthURL") or "").strip()
    if auth_url:
        host = clean_domain(urlsplit(auth_url).hostname or "")
        if host:
            info["federation_idp_host"] = host
    return info, exchange[2]


def collect(network, db, root_domain, *, keyword=None):
    """Check multi-cloud storage buckets, Firebase Realtime DBs, Entra federation, and certificate sibling domains."""
    if network.mode != "passive":
        raise ValueError("cloud-recon runs in passive mode only")
    target = domain(root_domain)
    stems = brand_stems(target, keyword)
    cloud_assets = []
    raw_bodies = []

    # 1. Google Cloud Storage (storage.googleapis.com/<stem>?max-keys=5)
    if stems:
        try:
            gcs_addr = network.provider_address(GCS_HOST, target)
        except ValueError:
            gcs_addr = None
        if gcs_addr is not None:
            for stem in stems[:3]:
                try:
                    ex = network.fetch(GCS_HOST, gcs_addr, "GET", f"/{stem}?max-keys=5")
                except (ProviderHTTPError, ValueError, OSError):
                    continue
                raw_bodies.append(ex[2][:8192])
                if ex[0] == 200:
                    keys = _bucket_keys(ex[2])
                    if keys is not None:
                        cloud_assets.append({
                            "service": "gcp_bucket", "name": stem,
                            "url": f"https://storage.googleapis.com/{stem}",
                            "access": "open", "sample_keys": keys,
                        })
                elif ex[0] == 403:
                    cloud_assets.append({
                        "service": "gcp_bucket", "name": stem,
                        "url": f"https://storage.googleapis.com/{stem}",
                        "access": "protected",
                    })

    # 2. AWS S3 (<stem>.s3.amazonaws.com/?max-keys=5)
    for stem in stems[:3]:
        s3_host = f"{stem}.s3.amazonaws.com"
        try:
            s3_addr = network.provider_address(s3_host, target)
            ex = network.fetch(s3_host, s3_addr, "GET", "/?max-keys=5")
        except (ProviderHTTPError, ValueError, OSError):
            continue
        raw_bodies.append(ex[2][:8192])
        if ex[0] == 200:
            keys = _bucket_keys(ex[2])
            if keys is not None:
                cloud_assets.append({
                    "service": "aws_s3", "name": stem,
                    "url": f"https://{s3_host}/",
                    "access": "open", "sample_keys": keys,
                })
        elif ex[0] == 403 and b"AccessDenied" in ex[2][:2048]:
            cloud_assets.append({
                "service": "aws_s3", "name": stem,
                "url": f"https://{s3_host}/",
                "access": "protected",
            })

    # 3. Firebase Realtime Database (<stem>.firebaseio.com/.json?shallow=true - keys only, never records)
    for stem in stems[:2]:
        for fb_host in (f"{stem}.firebaseio.com", f"{stem}-default-rtdb.firebaseio.com"):
            try:
                fb_addr = network.provider_address(fb_host, target)
                ex = network.fetch(fb_host, fb_addr, "GET", "/.json?shallow=true")
            except (ProviderHTTPError, ValueError, OSError):
                continue
            raw_bodies.append(ex[2][:4096])
            if ex[0] == 200:
                try:
                    parsed = json.loads(ex[2][:32768])
                except ValueError:
                    continue
                if parsed is not None:
                    top_keys = sorted(str(k)[:80] for k in parsed.keys())[:15] if isinstance(parsed, dict) else []
                    cloud_assets.append({
                        "service": "firebase_rtdb", "name": fb_host.split(".")[0],
                        "url": f"https://{fb_host}/.json?shallow=true",
                        "access": "open", "top_collections": top_keys,
                    })
            elif ex[0] == 401:
                cloud_assets.append({
                    "service": "firebase_rtdb", "name": fb_host.split(".")[0],
                    "url": f"https://{fb_host}/",
                    "access": "protected",
                })

    # 4. Azure Blob Storage account DNS existence via DoH (no direct socket needed when absent)
    for stem in stems[:3]:
        az_account = stem.replace("-", "")[:24]
        if len(az_account) < 3:
            continue
        az_host = f"{az_account}.blob.core.windows.net"
        try:
            dns_ex, answers = network.dns(az_host, "A")
            raw_bodies.append(dns_ex[2])
        except (ValueError, OSError):
            continue
        if answers:
            cloud_assets.append({
                "service": "azure_blob", "name": az_account,
                "url": f"https://{az_host}/",
                "access": "observed",
            })

    # 5. Entra federation brand/SSO IdP & certificate SAN sibling domains (acquisitions / shadow brands)
    federation, fed_raw = entra_federation(network, target)
    if fed_raw:
        raw_bodies.append(fed_raw)
    siblings = [name for name in case_sibling_roots(db, target) if not network.scope.excluded(name)]

    facts = clean_facts({
        "domain": target,
        "stems_checked": stems,
        "cloud_assets": cloud_assets,
        "open_assets": [asset["url"] for asset in cloud_assets if asset["access"] == "open"],
        **({"federation": federation} if federation else {}),
        **({"sibling_domains": siblings} if siblings else {}),
    })
    evidence_sha = digest(b"\n".join(raw_bodies) if raw_bodies else target.encode("ascii"))
    return facts, evidence_sha, "ghostrecon-cloud"
