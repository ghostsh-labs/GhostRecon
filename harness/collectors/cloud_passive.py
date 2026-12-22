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
S3_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
GCS_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$")
AZURE_ACCOUNT_RE = re.compile(r"^[a-z0-9]{3,24}$")
S3_VHOST_RE = re.compile(r"^([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$")
S3_PATH_HOST_RE = re.compile(r"^s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$")
GCS_VHOST_RE = re.compile(r"^([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com$")
AZURE_BLOB_HOST_RE = re.compile(r"^([a-z0-9]{3,24})\.blob\.core\.windows\.net$")
FIREBASE_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\.firebaseio\.com$")
SUPABASE_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.supabase\.co$")
R2_HOST_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:r2\.dev|r2\.cloudflarestorage\.com)$")
FIREBASE_STORAGE_PATH_RE = re.compile(r"^/v0/b/([A-Za-z0-9._-]{3,128})(?:/|$)")


def _ordered_unique(items, limit):
    seen = set()
    out = []
    for item in items:
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
        if len(out) >= limit:
            break
    return out


def case_cloud_leads(db):
    """Scan confirmed case artifacts in ``db`` for cloud storage URLs and BaaS endpoints extracted
    from JS bundles and source maps, returning discovered S3/GCS buckets, Firebase RTDB/Storage,
    Azure Blob accounts, Supabase hosts, and Cloudflare R2 URLs."""
    s3_buckets = set()
    gcs_buckets = set()
    firebase_hosts = set()
    azure_blob_accounts = set()
    supabase_hosts = set()
    r2_urls = set()
    firebase_storage = set()

    if db is None or not isinstance(getattr(db, "planner", None), dict):
        return {
            "s3_buckets": [], "gcs_buckets": [], "firebase_hosts": [],
            "azure_blob_accounts": [], "supabase_hosts": [], "r2_urls": [], "firebase_storage": [],
        }

    def inspect_entry(raw):
        if not isinstance(raw, str):
            return
        text = raw.strip()
        if not text or "[redacted]" in text:
            return
        candidate = text if "://" in text else f"https://{text}"
        try:
            parts = urlsplit(candidate)
            host = (parts.hostname or "").strip().lower()
        except ValueError:
            return
        if not host:
            return
        path = parts.path or ""
        first_seg = path.strip("/").split("/", 1)[0].lower() if path.strip("/") else ""

        m = S3_VHOST_RE.match(host)
        if m:
            if ".." not in m.group(1):
                s3_buckets.add(m.group(1))
            return
        if S3_PATH_HOST_RE.match(host) and first_seg and S3_BUCKET_RE.match(first_seg):
            if ".." not in first_seg:
                s3_buckets.add(first_seg)
            return
        if host == GCS_HOST and first_seg and GCS_BUCKET_RE.match(first_seg):
            if ".." not in first_seg:
                gcs_buckets.add(first_seg)
            return
        m = GCS_VHOST_RE.match(host)
        if m:
            if ".." not in m.group(1):
                gcs_buckets.add(m.group(1))
            return
        m = AZURE_BLOB_HOST_RE.match(host)
        if m:
            azure_blob_accounts.add(m.group(1))
            return
        if FIREBASE_HOST_RE.match(host):
            firebase_hosts.add(host)
            return
        if SUPABASE_HOST_RE.match(host):
            supabase_hosts.add(host)
            return
        if R2_HOST_RE.match(host):
            r2_urls.add(f"https://{host}")
            return
        if host == "firebasestorage.googleapis.com":
            fm = FIREBASE_STORAGE_PATH_RE.match(path)
            if fm:
                firebase_storage.add(f"https://firebasestorage.googleapis.com/v0/b/{fm.group(1)}")
            else:
                firebase_storage.add("https://firebasestorage.googleapis.com")

    for artifact in db.planner.get("artifacts", {}).values():
        facts = artifact.get("facts")
        if artifact.get("confidence") != "confirmed" or not isinstance(facts, dict):
            continue
        rows = [facts, *[row for row in facts.get("observations", []) if isinstance(row, dict)]]
        for row in rows:
            for key in ("external_cloud_urls", "baas_endpoints"):
                values = row.get(key)
                if isinstance(values, list):
                    for item in values[:50]:
                        inspect_entry(item)

    return {
        "s3_buckets": sorted(s3_buckets)[:10],
        "gcs_buckets": sorted(gcs_buckets)[:10],
        "firebase_hosts": sorted(firebase_hosts)[:10],
        "azure_blob_accounts": sorted(azure_blob_accounts)[:10],
        "supabase_hosts": sorted(supabase_hosts)[:10],
        "r2_urls": sorted(r2_urls)[:10],
        "firebase_storage": sorted(firebase_storage)[:10],
    }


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
    leads = case_cloud_leads(db)
    cloud_assets = []
    seen_assets = set()
    raw_bodies = []

    def add_asset(entry):
        key = (entry["service"], entry["url"])
        if key not in seen_assets:
            seen_assets.add(key)
            cloud_assets.append(entry)

    # 1. Google Cloud Storage (storage.googleapis.com/<bucket>?max-keys=5)
    gcs_targets = _ordered_unique([*stems[:3], *leads["gcs_buckets"][:5]], 8)
    if gcs_targets:
        try:
            gcs_addr = network.provider_address(GCS_HOST, target)
        except ValueError:
            gcs_addr = None
        if gcs_addr is not None:
            for bucket in gcs_targets:
                try:
                    ex = network.fetch(GCS_HOST, gcs_addr, "GET", f"/{bucket}?max-keys=5")
                except (ProviderHTTPError, ValueError, OSError):
                    continue
                raw_bodies.append(ex[2][:8192])
                if ex[0] == 200:
                    keys = _bucket_keys(ex[2])
                    if keys is not None:
                        add_asset({
                            "service": "gcp_bucket", "name": bucket,
                            "url": f"https://storage.googleapis.com/{bucket}",
                            "access": "open", "sample_keys": keys,
                        })
                elif ex[0] == 403:
                    add_asset({
                        "service": "gcp_bucket", "name": bucket,
                        "url": f"https://storage.googleapis.com/{bucket}",
                        "access": "protected",
                    })

    # 2. AWS S3 (<bucket>.s3.amazonaws.com/?max-keys=5)
    s3_targets = _ordered_unique([*stems[:3], *leads["s3_buckets"][:5]], 8)
    for bucket in s3_targets:
        s3_host = f"{bucket}.s3.amazonaws.com"
        try:
            s3_addr = network.provider_address(s3_host, target)
            ex = network.fetch(s3_host, s3_addr, "GET", "/?max-keys=5")
        except (ProviderHTTPError, ValueError, OSError):
            continue
        raw_bodies.append(ex[2][:8192])
        if ex[0] == 200:
            keys = _bucket_keys(ex[2])
            if keys is not None:
                add_asset({
                    "service": "aws_s3", "name": bucket,
                    "url": f"https://{s3_host}/",
                    "access": "open", "sample_keys": keys,
                })
        elif ex[0] == 403 and b"AccessDenied" in ex[2][:2048]:
            add_asset({
                "service": "aws_s3", "name": bucket,
                "url": f"https://{s3_host}/",
                "access": "protected",
            })

    # 3. Firebase Realtime Database (<host>/.json?shallow=true - keys only, never records)
    fb_stem_hosts = [h for stem in stems[:2] for h in (f"{stem}.firebaseio.com", f"{stem}-default-rtdb.firebaseio.com")]
    fb_targets = _ordered_unique([*fb_stem_hosts, *leads["firebase_hosts"][:4]], 8)
    fb_lead_set = set(leads["firebase_hosts"][:4])
    for fb_host in fb_targets:
        matched_fb = False
        try:
            fb_addr = network.provider_address(fb_host, target)
            ex = network.fetch(fb_host, fb_addr, "GET", "/.json?shallow=true")
        except (ProviderHTTPError, ValueError, OSError):
            ex = None
        if ex is not None:
            raw_bodies.append(ex[2][:4096])
            if ex[0] == 200:
                try:
                    parsed = json.loads(ex[2][:32768])
                except ValueError:
                    parsed = None
                if parsed is not None:
                    top_keys = sorted(str(k)[:80] for k in parsed.keys())[:15] if isinstance(parsed, dict) else []
                    add_asset({
                        "service": "firebase_rtdb", "name": fb_host.split(".")[0],
                        "url": f"https://{fb_host}/.json?shallow=true",
                        "access": "open", "top_collections": top_keys,
                    })
                    matched_fb = True
            elif ex[0] == 401:
                add_asset({
                    "service": "firebase_rtdb", "name": fb_host.split(".")[0],
                    "url": f"https://{fb_host}/",
                    "access": "protected",
                })
                matched_fb = True
        if not matched_fb and fb_host in fb_lead_set:
            add_asset({
                "service": "firebase_rtdb", "name": fb_host.split(".")[0],
                "url": f"https://{fb_host}/",
                "access": "observed", "source": "js_lead",
            })

    # 4. Azure Blob Storage account DNS existence via DoH (brand stems + JS leads)
    az_stem_accounts = [stem.replace("-", "")[:24] for stem in stems[:3] if len(stem.replace("-", "")[:24]) >= 3]
    az_targets = _ordered_unique([*az_stem_accounts, *leads["azure_blob_accounts"][:5]], 8)
    for az_account in az_targets:
        az_host = f"{az_account}.blob.core.windows.net"
        try:
            dns_ex, answers = network.dns(az_host, "A")
            raw_bodies.append(dns_ex[2])
        except (ValueError, OSError):
            continue
        if answers:
            add_asset({
                "service": "azure_blob", "name": az_account,
                "url": f"https://{az_host}/",
                "access": "observed",
            })

    # 5. Azure Static Web Apps & Azure Container Apps passive DoH existence (bounded to stems[:3])
    for stem in stems[:3]:
        for svc, suffix in (("azure_static_web_app", "azurestaticapps.net"),
                            ("azure_container_app", "azurecontainerapps.io")):
            az_app_host = f"{stem}.{suffix}"
            try:
                dns_ex, answers = network.dns(az_app_host, "A")
                raw_bodies.append(dns_ex[2])
            except (ValueError, OSError):
                continue
            if answers:
                add_asset({
                    "service": svc, "name": stem,
                    "url": f"https://{az_app_host}/",
                    "access": "observed",
                })

    # 6. Record JS-discovered Supabase, Cloudflare R2, and Firebase Storage references
    for sb_host in leads["supabase_hosts"][:5]:
        add_asset({
            "service": "supabase", "name": sb_host.split(".")[0],
            "url": f"https://{sb_host}/",
            "access": "observed", "source": "js_lead",
        })
    for r2_url in leads["r2_urls"][:5]:
        r2_host = urlsplit(r2_url).hostname or r2_url
        add_asset({
            "service": "cloudflare_r2", "name": r2_host.split(".")[0],
            "url": r2_url,
            "access": "observed", "source": "js_lead",
        })
    for fb_storage_url in leads["firebase_storage"][:5]:
        fm = FIREBASE_STORAGE_PATH_RE.match(urlsplit(fb_storage_url).path or "")
        name = fm.group(1) if fm else "firebasestorage"
        add_asset({
            "service": "firebase_storage", "name": name,
            "url": fb_storage_url,
            "access": "observed", "source": "js_lead",
        })

    # 7. Entra federation brand/SSO IdP & certificate SAN sibling domains (acquisitions / shadow brands)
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
