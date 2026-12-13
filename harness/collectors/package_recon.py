"""Passive package registry recon (npm): unclaimed scoped package detection (dependency confusion)
from source-map evidence, public package maintainer correlation, and in-memory release tarball (.tgz)
secret & sensitive-file scanning.
"""

import io
import re
import tarfile
from urllib.parse import quote, urlencode, urlsplit

from ..recon import MAX_BYTES, ProviderHTTPError, clean_domain, clean_facts, json_response
from ..scope import domain
from ..secrets import detect, digest, project_credentials

NPM_HOST = "registry.npmjs.org"
SCOPED_PKG = re.compile(r"@[a-z0-9-~][a-z0-9-._~]*/[a-z0-9-~][a-z0-9-._~]*")
MAX_TARBALLS = 4
MAX_TAR_MEMBERS = 40
MAX_MEMBER_BYTES = 131_072
PACKAGED_LEAK_FILE = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.npmrc|\.pypirc|id_(?:rsa|ed25519|ecdsa)|.*\.(?:pem|key)"
    r"|credentials\.json|service[-_]?account.*\.json|secrets?\.(?:ya?ml|json|toml))$"
)
SCANNABLE_EXT = (".js", ".mjs", ".cjs", ".ts", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".map", ".env", ".npmrc")


def case_scoped_packages(db):
    """Custom @scope/pkg names recorded across confirmed source-map artifacts in ``db``."""
    found = set()
    for artifact in db.planner["artifacts"].values():
        facts = artifact.get("facts")
        if artifact.get("confidence") != "confirmed" or not isinstance(facts, dict):
            continue
        for pkg in facts.get("scoped_packages") or []:
            if isinstance(pkg, str) and SCOPED_PKG.fullmatch(pkg.lower()):
                found.add(pkg.lower())
    return sorted(found)[:25]


def scan_tarball_bytes(raw_tgz, package_name):
    """Inspect a gzipped npm tarball strictly in memory (no disk writes).

    Returns (sensitive_filenames, credential_rows, detected_secret_values).
    """
    sensitive_files = []
    credential_rows = []
    secret_values = []
    try:
        archive = tarfile.open(fileobj=io.BytesIO(raw_tgz), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError):
        return sensitive_files, credential_rows, secret_values

    with archive:
        inspected = 0
        for member in archive:
            if inspected >= MAX_TAR_MEMBERS:
                break
            if not member.isfile() or member.size <= 0 or member.size > MAX_MEMBER_BYTES:
                continue
            rel_name = member.name.removeprefix("./").removeprefix("package/").lstrip("/")[:240]
            if not rel_name:
                continue
            is_leak_file = bool(PACKAGED_LEAK_FILE.search(rel_name))
            low = rel_name.lower()
            if not (is_leak_file or low.endswith(SCANNABLE_EXT) or "/.env" in "/" + low):
                continue
            inspected += 1
            if is_leak_file:
                sensitive_files.append({"package": package_name, "file": rel_name})
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            content = extracted.read(MAX_MEMBER_BYTES)
            text = content.decode("utf-8", errors="replace")
            is_code = low.endswith((".min.js", ".bundle.js", ".map"))
            found = list(detect(text, code=is_code))
            if found:
                secret_values.extend(val for _, val in found)
                locator = f"https://www.npmjs.com/package/{package_name}"
                credential_rows.extend(
                    project_credentials(
                        [(kind, val, {"File": rel_name}) for kind, val in found],
                        "npm",
                        locator,
                        context=text,
                    )
                )
    return sensitive_files, credential_rows, secret_values


def _fetch_and_scan_tarball(network, address, package_name):
    encoded = ("@" + quote(package_name[1:], safe="")) if package_name.startswith("@") else quote(package_name, safe="")
    try:
        latest_exchange = network.fetch(NPM_HOST, address, "GET", f"/{encoded}/latest")
        if latest_exchange[0] != 200:
            return [], [], [], b""
        meta = json_response(latest_exchange, NPM_HOST)
    except (ProviderHTTPError, ValueError):
        return [], [], [], b""
    dist = meta.get("dist") if isinstance(meta, dict) and isinstance(meta.get("dist"), dict) else {}
    tarball_url = str(dist.get("tarball") or "")
    parts = urlsplit(tarball_url)
    if parts.scheme != "https" or parts.hostname != NPM_HOST or not parts.path.endswith(".tgz"):
        return [], [], [], b""
    try:
        tgz_exchange = network.fetch(NPM_HOST, address, "GET", parts.path)
    except (ProviderHTTPError, ValueError):
        return [], [], [], b""
    if tgz_exchange[0] != 200 or not tgz_exchange[2] or len(tgz_exchange[2]) > MAX_BYTES:
        return [], [], [], b""
    files, rows, secrets_found = scan_tarball_bytes(tgz_exchange[2], package_name)
    return files, rows, secrets_found, tgz_exchange[2]


def collect(network, db, root_domain, *, org=None, scan_tarballs=True):
    """Check case-discovered ``@scope/pkg`` dependencies on npm, inventory public packages tied to ``root_domain``,
    and scan published release tarballs in memory for accidentally packaged `.env`/`.npmrc` secrets."""
    if network.mode != "passive":
        raise ValueError("packages runs in passive mode only")
    target = domain(root_domain)
    address = network.provider_address(NPM_HOST, target)
    scoped = case_scoped_packages(db)

    unclaimed = []
    claimed = []
    discovered_hosts = set()
    raw_bodies = []
    packaged_files = []
    credential_rows = []
    all_secrets = []

    for pkg in scoped[:15]:
        encoded_pkg = "@" + quote(pkg[1:], safe="")
        exchange = network.fetch(NPM_HOST, address, "GET", f"/{encoded_pkg}")
        raw_bodies.append(exchange[2])
        if exchange[0] == 404:
            unclaimed.append(pkg)
            continue
        try:
            meta = json_response(exchange, NPM_HOST)
        except ProviderHTTPError:
            continue
        if isinstance(meta, dict):
            maintainers = [
                str(m.get("email") or "")[:120]
                for m in (meta.get("maintainers") or [])[:10]
                if isinstance(m, dict) and str(m.get("email") or "").lower().endswith("@" + target)
            ]
            claimed.append({"name": pkg, "org_maintainers": maintainers})

    keyword = (org or target.split(".")[0]).strip().lower()
    org_packages = []
    if re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,38}", keyword):
        search_path = "/-/v1/search?" + urlencode({"text": f"@{keyword}", "size": 20})
        exchange = network.fetch(NPM_HOST, address, "GET", search_path)
        raw_bodies.append(exchange[2])
        if exchange[0] == 200:
            payload = json_response(exchange, NPM_HOST)
            for obj in (payload.get("objects") or [])[:20] if isinstance(payload, dict) else []:
                pkg_info = (obj or {}).get("package") if isinstance(obj, dict) else None
                if not isinstance(pkg_info, dict):
                    continue
                name = str(pkg_info.get("name") or "")[:120]
                publisher = pkg_info.get("publisher") if isinstance(pkg_info.get("publisher"), dict) else {}
                email = str(publisher.get("email") or "").lower()
                links = pkg_info.get("links") if isinstance(pkg_info.get("links"), dict) else {}
                affiliated = email.endswith("@" + target) or name.startswith(f"@{keyword}/")
                if name and affiliated:
                    org_packages.append({
                        "name": name,
                        "version": str(pkg_info.get("version") or "")[:40],
                        "domain_email_verified": email.endswith("@" + target),
                        "repository": str(links.get("repository") or "")[:200],
                    })
                for link_val in links.values():
                    if isinstance(link_val, str):
                        for token in re.findall(r"[A-Za-z0-9.-]+\." + re.escape(target), link_val):
                            host = clean_domain(token)
                            if host and not network.scope.excluded(host):
                                discovered_hosts.add(host)

    tarballs_scanned = []
    if scan_tarballs:
        candidates = [item["name"] for item in org_packages if item.get("domain_email_verified")]
        candidates += [item["name"] for item in claimed if item.get("org_maintainers")]
        candidates += [item["name"] for item in org_packages if item["name"] not in candidates]
        seen_pkgs = set()
        for pkg_name in candidates:
            if pkg_name in seen_pkgs or len(tarballs_scanned) >= MAX_TARBALLS:
                continue
            seen_pkgs.add(pkg_name)
            files, rows, secrets_found, raw_tgz = _fetch_and_scan_tarball(network, address, pkg_name)
            if raw_tgz:
                tarballs_scanned.append(pkg_name)
                raw_bodies.append(digest(raw_tgz).encode("ascii"))
                packaged_files.extend(files)
                credential_rows.extend(rows)
                all_secrets.extend(secrets_found)

    facts = clean_facts({
        "domain": target,
        "checked_scoped_packages": scoped[:15],
        "unclaimed_packages": unclaimed,
        "claimed_packages": claimed,
        "public_packages": org_packages[:20],
        "tarballs_scanned": tarballs_scanned,
        "packaged_sensitive_files": packaged_files[:30],
        "secret_hits": len(credential_rows),
        **({"hostnames": sorted(discovered_hosts)[:100]} if discovered_hosts else {}),
    }, all_secrets)
    return facts, digest(b"\n".join(raw_bodies) if raw_bodies else target.encode("ascii")), credential_rows, NPM_HOST
