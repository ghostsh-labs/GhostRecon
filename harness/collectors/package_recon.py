"""Passive package registry recon (npm + PyPI): unclaimed package detection (dependency confusion)
from source-map / case evidence, public package maintainer correlation, and in-memory release
archive (.tgz / .whl / .tar.gz) secret & sensitive-file scanning.
"""

import gzip
import io
import re
import tarfile
import zipfile
import zlib
from urllib.parse import quote, urlencode, urlsplit

from ..recon import MAX_BYTES, ProviderHTTPError, clean_domain, clean_facts, json_response
from ..scope import domain
from ..secrets import detect, digest, project_credentials

NPM_HOST = "registry.npmjs.org"
PYPI_HOST = "pypi.org"
PYPI_FILES_HOST = "files.pythonhosted.org"
SCOPED_PKG = re.compile(r"@[a-z0-9-~][a-z0-9-._~]*/[a-z0-9-~][a-z0-9-._~]*")
PYPI_PKG = re.compile(r"[a-z0-9][a-z0-9._-]{1,63}")
EMAIL_ADDR = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
MAX_TARBALLS = 4
MAX_TAR_MEMBERS = 40
MAX_TAR_ENTRIES = 500
MAX_TAR_DECOMPRESSED_BYTES = 8 * 1024 * 1024
MAX_MEMBER_BYTES = 131_072
PYPI_ARCHIVE_PATH = re.compile(r"/packages/[A-Za-z0-9._/%-]{1,300}\.(?:whl|tar\.gz)")
NPM_TARBALL_PATH = re.compile(r"/[A-Za-z0-9@._~/%-]{1,300}\.tgz")
PACKAGED_LEAK_FILE = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.npmrc|\.pypirc|id_(?:rsa|ed25519|ecdsa)|.*\.(?:pem|key)"
    r"|credentials\.json|service[-_]?account.*\.json|secrets?\.(?:ya?ml|json|toml))$"
)
SCANNABLE_EXT = (
    ".js", ".mjs", ".cjs", ".ts", ".py", ".json", ".yml", ".yaml",
    ".toml", ".ini", ".cfg", ".conf", ".map", ".env", ".npmrc", ".pypirc",
)
WHEEL_SCANNABLE_EXT = (".py", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".pypirc")


def _parse_requirement_name(spec):
    """Extract normalized PyPI package name from a requirement line/specifier, or None."""
    if not isinstance(spec, str):
        return None
    line = spec.split("#", 1)[0].strip().strip("\"',")
    if not line or line.startswith(("-", "--", ".", "/", "http://", "https://", "git+")):
        return None
    if " @ " in line:
        line = line.split(" @ ", 1)[0].strip()
    match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]{1,63})(?:\s*[\[\s=<>!~;,]|$)", line)
    if not match:
        return None
    name = match.group(1).lower()
    return name if PYPI_PKG.fullmatch(name) else None


def _extract_pyproject_deps(text):
    """Extract dependency package names from pyproject.toml text (full or truncated)."""
    found = []
    block = re.search(r"(?s)\bdependencies\s*=\s*\[(.*?)(?:\]|$)", text)
    if block:
        for item in re.findall(r"""["']([^"'\n]{2,160})["']""", block.group(1)):
            name = _parse_requirement_name(item)
            if name:
                found.append(name)
    return found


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


def case_python_packages(db):
    """Internal/custom Python package names recorded across confirmed case artifacts in ``db``."""
    found = set()
    for artifact in db.planner["artifacts"].values():
        facts = artifact.get("facts")
        if artifact.get("confidence") != "confirmed" or not isinstance(facts, dict):
            continue
        for key in ("python_packages", "requirements", "pyproject_dependencies"):
            items = facts.get(key)
            if isinstance(items, list):
                for item in items:
                    name = _parse_requirement_name(item)
                    if name:
                        found.add(name)
        req_text = facts.get("requirements_txt")
        if isinstance(req_text, str):
            for line in req_text.splitlines()[:200]:
                name = _parse_requirement_name(line)
                if name:
                    found.add(name)
        pyproj_text = facts.get("pyproject_toml")
        if isinstance(pyproj_text, str):
            found.update(_extract_pyproject_deps(pyproj_text))
        ref_path = str(facts.get("path") or facts.get("file") or facts.get("url") or "").lower()
        body = facts.get("body_preview") or facts.get("content") or ""
        if isinstance(body, str) and body:
            if ref_path.endswith("requirements.txt"):
                for line in body.splitlines()[:200]:
                    name = _parse_requirement_name(line)
                    if name:
                        found.add(name)
            elif ref_path.endswith("pyproject.toml"):
                found.update(_extract_pyproject_deps(body))
    return sorted(found)[:25]


class _BoundedReader:
    """Stream wrapper that caps total decompressed bytes read from a gzip stream."""

    def __init__(self, stream, limit):
        self._stream = stream
        self._limit = limit
        self._read = 0

    def read(self, size=-1):
        remaining = self._limit - self._read
        if remaining <= 0:
            if self._stream.read(1):
                raise EOFError("Decompressed archive exceeds safety limit")
            return b""
        to_read = remaining if (size is None or size < 0 or size > remaining) else size
        data = self._stream.read(to_read)
        self._read += len(data)
        return data


def scan_tarball_bytes(raw_tgz, package_name, *, platform="npm"):
    """Inspect a gzipped release tarball strictly in memory (no disk writes).

    Returns (sensitive_filenames, credential_rows, detected_secret_values).
    """
    sensitive_files = []
    credential_rows = []
    secret_values = []
    locator = (
        f"https://pypi.org/project/{package_name}/"
        if platform == "pypi"
        else f"https://www.npmjs.com/package/{package_name}"
    )
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw_tgz), mode="rb") as gz:
            bounded = _BoundedReader(gz, MAX_TAR_DECOMPRESSED_BYTES)
            with tarfile.open(fileobj=bounded, mode="r|") as archive:
                inspected = 0
                total_read = 0
                for entry_count, member in enumerate(archive, 1):
                    if entry_count > MAX_TAR_ENTRIES or inspected >= MAX_TAR_MEMBERS or total_read >= MAX_BYTES:
                        break
                    if not member.isfile() or member.size <= 0 or member.size > MAX_MEMBER_BYTES:
                        continue
                    rel_name = member.name.removeprefix("./").removeprefix("package/").lstrip("/")[:240]
                    if not rel_name:
                        continue
                    is_leak_file = bool(PACKAGED_LEAK_FILE.search(rel_name))
                    low = rel_name.lower()
                    if not (is_leak_file or low.endswith(SCANNABLE_EXT) or "/.env" in "/" + low or "/.pypirc" in "/" + low):
                        continue
                    inspected += 1
                    if is_leak_file:
                        entry = {"package": package_name, "file": rel_name}
                        if platform == "pypi":
                            entry["ecosystem"] = "pypi"
                        sensitive_files.append(entry)
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        continue
                    content = extracted.read(MAX_MEMBER_BYTES + 1)
                    if len(content) > MAX_MEMBER_BYTES:
                        continue
                    total_read += len(content)
                    text = content.decode("utf-8", errors="replace")
                    is_code = low.endswith((".min.js", ".bundle.js", ".map"))
                    found = list(detect(text, code=is_code))
                    if found:
                        secret_values.extend(val for _, val in found)
                        credential_rows.extend(
                            project_credentials(
                                [(kind, val, {"File": rel_name}) for kind, val in found],
                                platform,
                                locator,
                                context=text,
                            )
                        )
    except (tarfile.TarError, OSError, EOFError, zlib.error):
        pass
    return sensitive_files, credential_rows, secret_values


def scan_wheel_bytes(raw_whl, package_name):
    """Inspect a PyPI wheel (.whl zip archive) strictly in memory with zip-bomb size guards.

    Returns (sensitive_filenames, credential_rows, detected_secret_values).
    """
    sensitive_files = []
    credential_rows = []
    secret_values = []
    locator = f"https://pypi.org/project/{package_name}/"
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw_whl), mode="r")
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError):
        return sensitive_files, credential_rows, secret_values

    with archive:
        inspected = 0
        total_read = 0
        for info in archive.infolist():
            if inspected >= MAX_TAR_MEMBERS or total_read >= MAX_BYTES:
                break
            # Zip-bomb guard: check declared uncompressed size BEFORE reading anything.
            if info.is_dir() or info.file_size <= 0 or info.file_size > MAX_MEMBER_BYTES:
                continue
            rel_name = info.filename.removeprefix("./").lstrip("/")[:240]
            if not rel_name:
                continue
            is_leak_file = bool(PACKAGED_LEAK_FILE.search(rel_name))
            low = rel_name.lower()
            if not (is_leak_file or low.endswith(WHEEL_SCANNABLE_EXT)
                    or "/.env" in "/" + low or "/.pypirc" in "/" + low):
                continue
            inspected += 1
            if is_leak_file:
                sensitive_files.append({"package": package_name, "file": rel_name, "ecosystem": "pypi"})
            try:
                with archive.open(info, mode="r") as handle:
                    # Secondary zip-bomb guard against spoofed header file_size: bounded read.
                    content = handle.read(MAX_MEMBER_BYTES + 1)
            except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, zlib.error):
                continue
            if len(content) > MAX_MEMBER_BYTES:
                continue
            total_read += len(content)
            text = content.decode("utf-8", errors="replace")
            found = list(detect(text))
            if found:
                secret_values.extend(val for _, val in found)
                credential_rows.extend(
                    project_credentials(
                        [(kind, val, {"File": rel_name}) for kind, val in found],
                        "pypi",
                        locator,
                        context=text,
                    )
                )
    return sensitive_files, credential_rows, secret_values


def _select_pypi_archive(urls):
    """Pick the best wheel (.whl) or sdist (.tar.gz) release URL hosted on files.pythonhosted.org."""
    if not isinstance(urls, list):
        return None
    wheels = []
    sdists = []
    for entry in urls:
        if not isinstance(entry, dict):
            continue
        size = entry.get("size")
        if isinstance(size, int) and size > MAX_BYTES:
            continue
        url = str(entry.get("url") or "")
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            continue
        if (parts.scheme != "https" or parts.hostname != PYPI_FILES_HOST
                or port not in (None, 443)
                or parts.username is not None or parts.password is not None
                or ".." in parts.path
                or not PYPI_ARCHIVE_PATH.fullmatch(parts.path)):
            continue
        if parts.path.endswith(".whl"):
            wheels.append(("whl", parts.path))
        elif parts.path.endswith(".tar.gz"):
            sdists.append(("tgz", parts.path))
    if wheels:
        return wheels[0]
    if sdists:
        return sdists[0]
    return None


def _hosts_in_text(text, target, scope):
    hosts = set()
    if not isinstance(text, str) or not text:
        return hosts
    for token in re.findall(r"[A-Za-z0-9.-]+\." + re.escape(target), text):
        host = clean_domain(token)
        if host and not scope.excluded(host):
            hosts.add(host)
    parsed_host = clean_domain(urlsplit(text).hostname or "")
    if parsed_host and (parsed_host == target or parsed_host.endswith("." + target)) and not scope.excluded(parsed_host):
        hosts.add(parsed_host)
    return hosts


def collect_pypi(network, root_domain, *, package_names=(), scan_archives=True):
    """Passively check candidate Python package names on PyPI for unclaimed dependency-confusion risk,
    domain/maintainer affiliation, and in-memory wheel/sdist secret scanning."""
    if network.mode != "passive":
        raise ValueError("packages runs in passive mode only")
    target = domain(root_domain)

    candidates = []
    seen = set()
    for raw in package_names or ():
        if not isinstance(raw, str):
            continue
        pkg = raw.strip().lower()
        if pkg and pkg not in seen and PYPI_PKG.fullmatch(pkg):
            seen.add(pkg)
            candidates.append(pkg)
        if len(candidates) >= 15:
            break

    unclaimed = []
    claimed = []
    discovered_hosts = set()
    raw_bodies = []
    packaged_files = []
    credential_rows = []
    all_secrets = []
    archives_scanned = []

    if candidates:
        pypi_address = network.provider_address(PYPI_HOST, target)
        files_address = None

        for pkg in candidates:
            encoded = quote(pkg, safe="")
            try:
                exchange = network.fetch(PYPI_HOST, pypi_address, "GET", f"/pypi/{encoded}/json")
            except ProviderHTTPError as error:
                if error.status == 404:
                    unclaimed.append(pkg)
                    continue
                raise
            raw_bodies.append(exchange[2])
            if exchange[0] == 404:
                unclaimed.append(pkg)
                continue
            if exchange[0] != 200:
                continue
            try:
                meta = json_response(exchange, PYPI_HOST)
            except (ProviderHTTPError, ValueError):
                continue
            if not isinstance(meta, dict):
                continue

            info = meta.get("info") if isinstance(meta.get("info"), dict) else {}
            raw_emails = " ".join(
                str(info.get(field) or "")
                for field in ("author_email", "maintainer_email", "author", "maintainer")
            )
            org_maintainers = sorted({
                addr.lower()[:120]
                for addr in EMAIL_ADDR.findall(raw_emails)
                if addr.lower().endswith("@" + target)
            })

            pkg_hosts = set()
            for field in ("home_page", "package_url", "project_url"):
                pkg_hosts.update(_hosts_in_text(info.get(field), target, network.scope))
            project_urls = info.get("project_urls") if isinstance(info.get("project_urls"), dict) else {}
            for url_val in project_urls.values():
                pkg_hosts.update(_hosts_in_text(url_val, target, network.scope))
            discovered_hosts.update(pkg_hosts)

            affiliated = bool(org_maintainers or pkg_hosts)
            claimed.append({
                "name": pkg,
                "version": str(info.get("version") or "")[:40],
                "org_maintainers": org_maintainers,
                "domain_email_verified": bool(org_maintainers),
                "affiliated": affiliated,
            })

            if scan_archives and len(archives_scanned) < MAX_TARBALLS:
                selected = _select_pypi_archive(meta.get("urls"))
                if not selected:
                    continue
                kind, archive_path = selected
                if files_address is None:
                    files_address = network.provider_address(PYPI_FILES_HOST, target)
                try:
                    arch_exchange = network.fetch(PYPI_FILES_HOST, files_address, "GET", archive_path)
                except (ProviderHTTPError, ValueError):
                    continue
                if arch_exchange[0] != 200 or not arch_exchange[2] or len(arch_exchange[2]) > MAX_BYTES:
                    continue
                raw_archive = arch_exchange[2]
                if kind == "whl":
                    files, rows, secrets_found = scan_wheel_bytes(raw_archive, pkg)
                else:
                    files, rows, secrets_found = scan_tarball_bytes(raw_archive, pkg, platform="pypi")
                archives_scanned.append(pkg)
                raw_bodies.append(digest(raw_archive).encode("ascii"))
                packaged_files.extend(files)
                credential_rows.extend(rows)
                all_secrets.extend(secrets_found)

    facts = clean_facts({
        "domain": target,
        "checked_pypi_packages": candidates,
        "unclaimed_pypi_packages": unclaimed,
        "claimed_pypi_packages": claimed,
        "pypi_archives_scanned": archives_scanned,
        "packaged_sensitive_files": packaged_files[:30],
        "secret_hits": len(credential_rows),
        **({"hostnames": sorted(discovered_hosts)[:100]} if discovered_hosts else {}),
    }, all_secrets)
    return facts, digest(b"\n".join(raw_bodies) if raw_bodies else target.encode("ascii")), credential_rows, PYPI_HOST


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
    try:
        parts = urlsplit(tarball_url)
        port = parts.port
    except ValueError:
        return [], [], [], b""
    if (parts.scheme != "https" or parts.hostname != NPM_HOST
            or port not in (None, 443)
            or parts.username is not None or parts.password is not None
            or ".." in parts.path
            or not NPM_TARBALL_PATH.fullmatch(parts.path)):
        return [], [], [], b""
    try:
        tgz_exchange = network.fetch(NPM_HOST, address, "GET", parts.path)
    except (ProviderHTTPError, ValueError):
        return [], [], [], b""
    if tgz_exchange[0] != 200 or not tgz_exchange[2] or len(tgz_exchange[2]) > MAX_BYTES:
        return [], [], [], b""
    files, rows, secrets_found = scan_tarball_bytes(tgz_exchange[2], package_name)
    return files, rows, secrets_found, tgz_exchange[2]


def collect(network, db, root_domain, *, org=None, scan_tarballs=True, pypi_packages=()):
    """Check case-discovered ``@scope/pkg`` dependencies on npm, inventory public packages tied to ``root_domain``,
    scan published release tarballs in memory for accidentally packaged `.env`/`.npmrc` secrets, and
    when Python packages are present in case evidence or ``pypi_packages``, check PyPI as well."""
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

    pypi_extra = {}
    py_candidates = list(dict.fromkeys([
        *case_python_packages(db),
        *(pkg.strip().lower() for pkg in (pypi_packages or ()) if isinstance(pkg, str) and pkg.strip()),
    ]))
    if py_candidates:
        pypi_facts, pypi_sha, pypi_rows, _ = collect_pypi(
            network, target, package_names=py_candidates, scan_archives=scan_tarballs
        )
        raw_bodies.append(pypi_sha.encode("ascii"))
        credential_rows.extend(pypi_rows)
        packaged_files.extend(pypi_facts.get("packaged_sensitive_files") or [])
        discovered_hosts.update(pypi_facts.get("hostnames") or [])
        pypi_extra = {
            "checked_pypi_packages": pypi_facts.get("checked_pypi_packages", []),
            "unclaimed_pypi_packages": pypi_facts.get("unclaimed_pypi_packages", []),
            "claimed_pypi_packages": pypi_facts.get("claimed_pypi_packages", []),
            "pypi_archives_scanned": pypi_facts.get("pypi_archives_scanned", []),
        }

    facts = clean_facts({
        "domain": target,
        "checked_scoped_packages": scoped[:15],
        "unclaimed_packages": unclaimed,
        "claimed_packages": claimed,
        "public_packages": org_packages[:20],
        "tarballs_scanned": tarballs_scanned,
        "packaged_sensitive_files": packaged_files[:30],
        "secret_hits": len(credential_rows),
        **pypi_extra,
        **({"hostnames": sorted(discovered_hosts)[:100]} if discovered_hosts else {}),
    }, all_secrets)
    return facts, digest(b"\n".join(raw_bodies) if raw_bodies else target.encode("ascii")), credential_rows, NPM_HOST
