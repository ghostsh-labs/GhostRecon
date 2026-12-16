"""Run installed Kali/Debian recon tools with fixed argument lists.

No shell is involved: each tool gets an argv built here from a validated target, active targets are
scope-checked by the caller before launch, and the raw stdout is digested and handed to the same
bounded parsers used for --stdin imports. Nothing the tool prints is stored unparsed.
"""

import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from ..scope import ip
from ..secrets import scrub

MAX_OUTPUT = 16 * 1024 * 1024
MAX_TIMEOUT = 3600
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
PORTS = re.compile(r"-|(?:[TU]:)?[0-9]{1,5}(?:-[0-9]{1,5})?(?:,(?:[TU]:)?[0-9]{1,5}(?:-[0-9]{1,5})?)*")
SOURCES = re.compile(r"[A-Za-z0-9_-]+(?:,[A-Za-z0-9_-]+)*")
KEYWORD = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")
# Free theHarvester sources present in 4.x releases; override with --sources.
HARVESTER_SOURCES = "crtsh,certspotter,hackertarget,rapiddns,otx,duckduckgo,urlscan"
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}
GAU_SKIP = "png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,eot,ico,mp4,webp"


@dataclass(frozen=True)
class Tool:
    binaries: tuple
    package: str
    timeout: int
    streaming: bool  # Line-oriented output: results gathered before a timeout are still usable.


TOOLS = {
    "subfinder": Tool(("subfinder",), "subfinder", 600, True),
    "amass": Tool(("amass",), "amass", 900, True),
    "harvester": Tool(("theHarvester", "theharvester"), "theharvester", 600, False),
    "gau": Tool(("gau", "getallurls"), "getallurls", 600, True),
    "dnstwist": Tool(("dnstwist",), "dnstwist", 600, False),
    "cloud_enum": Tool(("cloud_enum",), "cloud-enum", 900, True),
    "trufflehog": Tool(("trufflehog",), "trufflehog", 900, True),
    "dnsx": Tool(("dnsx",), "dnsx", 60, True),
    "httpx": Tool(("httpx-toolkit", "httpx"), "httpx-toolkit", 120, True),
    "nmap": Tool(("nmap",), "nmap", 1200, False),
}


def projectdiscovery_httpx(path):
    # Debian's python3-httpx installs an unrelated "httpx" HTTP client under the same name.
    try:
        probe = subprocess.run([path, "-version"], stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return b"projectdiscovery" in (probe.stdout + probe.stderr).lower()


def on_path(binary):
    """Every match on PATH in order, so a shadowed binary (e.g. ~/go/bin/httpx) is still found."""
    seen = set()
    for folder in os.get_exec_path():
        path = shutil.which(binary, path=folder) if folder else None
        if path and os.path.normcase(os.path.abspath(path)) not in seen:
            seen.add(os.path.normcase(os.path.abspath(path)))
            yield path


def locate(name):
    if name == "amass":
        # Kali's /usr/bin/amass wrapper runs `sudo libpostal_data` when libpostal data is absent,
        # which fails under systemd NoNewPrivileges=yes. Call the real binary directly when present.
        direct = Path("/usr/lib/amass/amass")
        if direct.is_file() and os.access(direct, os.X_OK):
            return str(direct)
    for binary in TOOLS[name].binaries:
        for path in on_path(binary):
            if name != "httpx" or projectdiscovery_httpx(path):
                return path
            # Keep looking: the first httpx is often Debian's unrelated Python client.
    return None


def install_hint(name):
    return f"Install it with: sudo apt install {TOOLS[name].package}"


def missing(name):
    message = f"{TOOLS[name].binaries[0]} is not installed or not on PATH. {install_hint(name)}"
    if name == "httpx" and shutil.which("httpx"):
        message += " (the 'httpx' on PATH is not ProjectDiscovery httpx)"
    return message + ". Or import saved output with --stdin."


def cloud_keyword(target):
    labels = target.split(".")
    keyword = labels[-3] if len(labels) >= 3 and labels[-2] in SECOND_LEVEL else labels[-2]
    if not KEYWORD.fullmatch(keyword):
        raise ValueError("Pass --keyword with a lowercase cloud resource keyword")
    return keyword


def repository_source(repo):
    if not repo:
        raise ValueError("trufflehog runs need --repo with a local path or an https:// Git URL")
    url = urlsplit(repo)
    if url.scheme == "https":
        if url.username or url.password or url.query or url.fragment or not url.hostname:
            raise ValueError("Use an https:// Git URL without credentials, query or fragment")
        return ["git", repo]
    path = Path(repo).expanduser().resolve()
    if not path.exists():
        raise ValueError(f"Repository path not found: {repo}")
    return ["git", path.as_uri()] if (path / ".git").exists() else ["filesystem", str(path)]


def authority(host):
    return f"[{host}]" if ":" in host else host


def command(name, target, work, *, ports=None, sources=None, keyword=None, repo=None, targets=None, binary_name=None):
    """Return (argv after the executable, stdin bytes or None). ``targets`` feeds a whole host list
    to dnsx or httpx in one run (batch mode)."""
    if targets is not None and (name not in {"dnsx", "httpx"} or not targets):
        raise ValueError("Batch input applies only to dnsx and httpx, with at least one host")
    if ports is not None and not PORTS.fullmatch(ports):
        raise ValueError("--ports takes nmap port syntax such as 22,80,443 or 1-1024")
    if sources is not None and not SOURCES.fullmatch(sources):
        raise ValueError("--sources takes a comma-separated list of theHarvester source names")
    if keyword is not None and not KEYWORD.fullmatch(keyword):
        raise ValueError("--keyword takes one lowercase word such as the organization name")
    if name == "subfinder":
        return ["-d", target, "-silent", "-oJ", "-max-time", "8", "-disable-update-check"], None
    if name == "amass":
        return ["enum", "-passive", "-d", target, "-timeout", "12"], None
    if name == "harvester":
        return ["-d", target, "-b", sources or HARVESTER_SOURCES, "-l", "500", "-f", str(work / "harvest")], None
    if name == "gau":
        if binary_name == "getallurls":
            # Kali's Debian getallurls package ships gau v1.x, which only supports -subs / -retries.
            return ["-subs", "-retries", "3", target], None
        return ["--subs", "--threads", "5", "--timeout", "45", "--blacklist", GAU_SKIP, target], None
    if name == "dnstwist":
        return ["--registered", "--format", "json", target], None
    if name == "cloud_enum":
        return ["-k", keyword or cloud_keyword(target), "-qs"], None
    if name == "trufflehog":
        return [*repository_source(repo), "--json", "--no-verification", "--no-update"], None
    if name == "dnsx":
        resolvers = system_resolvers()
        return ["-silent", "-json", "-a", "-aaaa", "-cname", "-resp", "-rl", "10", "-disable-update-check",
                *(["-r", ",".join(resolvers)] if resolvers else [])], ("\n".join(targets or [target]) + "\n").encode()
    if name == "httpx":
        # No redirect following: the evidence must describe the approved host's HTTPS root. -rl 2 matches GHOST.
        flags = ["-json", "-silent", "-status-code", "-title", "-tech-detect", "-ip", "-tls-grab", "-no-color",
                 "-disable-update-check", "-timeout", "15", "-rl", "2"]
        if targets:
            return flags, ("\n".join("https://" + authority(host) for host in targets) + "\n").encode()
        return ["-u", "https://" + authority(target), *flags], None
    if name == "nmap":
        family = ["-6"] if ip(target).version == 6 else []
        selection = ["-p", ports] if ports else ["--top-ports", "1000"]
        # TCP connect scan (no raw packets, no root) with service detection at a polite timing template.
        return [*family, "-Pn", "-sT", "-sV", "-T3", "--host-timeout", "18m", *selection, "-oX", "-", target], None
    raise ValueError(f"GhostRecon cannot run {name}")


def system_resolvers(path="/etc/resolv.conf"):
    """The machine's own resolvers. dnsx defaults to public servers, which VPN kill switches such as
    Mullvad's block; the system resolver is the path the VPN allows."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    found = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                found.append(str(ip(parts[1])))
            except ValueError:
                continue
    return found[:3]


def last_line(data):
    lines = [line.strip() for line in ANSI.sub("", data.decode("utf-8", errors="replace")).splitlines()]
    lines = [line for line in lines if line]
    return scrub(lines[-1])[:200] if lines else "no diagnostic output"


def tail(handle, size=4096):
    handle.seek(0, os.SEEK_END)
    handle.seek(max(0, handle.tell() - size))
    return handle.read()


def run(name, target, *, executable=None, timeout=None, **options):
    """Run one tool and return (raw evidence bytes, run metadata)."""
    tool = TOOLS[name]
    limit = tool.timeout if timeout is None else timeout
    if not 1 <= limit <= MAX_TIMEOUT:
        raise ValueError(f"--timeout must be between 1 and {MAX_TIMEOUT} seconds")
    executable = executable or locate(name)
    if not executable:
        raise ValueError(missing(name))
    with tempfile.TemporaryDirectory(prefix=f"ghostrecon-{name}-") as folder:
        work = Path(folder)
        argv, stdin = command(name, target, work, binary_name=Path(executable).name, **options)
        feed = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
        environment = {**os.environ, "NO_COLOR": "1"}
        started = time.monotonic()
        timed_out = False
        with open(work / "stdout", "w+b") as out, open(work / "stderr", "w+b") as err:
            try:
                status = subprocess.run([executable, *argv], cwd=work, stdout=out, stderr=err, timeout=limit,
                                        env=environment, check=False, **feed).returncode
            except subprocess.TimeoutExpired:
                timed_out, status = True, None
            out.seek(0)
            raw = out.read(MAX_OUTPUT + 1)
            diagnostic = last_line(tail(err))
        if timed_out and not tool.streaming:
            raise ValueError(f"{name} did not finish within {limit}s. Raise --timeout (up to {MAX_TIMEOUT}) "
                             "or narrow the target.")
        if not timed_out and status != 0:
            raise ValueError(f"{name} exited with status {status}: {diagnostic}")
        if name == "harvester":
            reports = sorted(work.glob("harvest*.json"))
            if not reports:
                raise ValueError(f"theHarvester wrote no JSON report: {diagnostic}")
            with reports[0].open("rb") as handle:
                raw = handle.read(MAX_OUTPUT + 1)
    truncated = len(raw) > MAX_OUTPUT
    if truncated and not tool.streaming:
        raise ValueError(f"{name} output exceeds the {MAX_OUTPUT // (1024 * 1024)} MiB evidence limit")
    if truncated or timed_out:
        # Drop the incomplete final line so the parser sees whole records only.
        raw = raw[:raw.rfind(b"\n", 0, MAX_OUTPUT) + 1]
    if name in {"dnsx", "httpx"} and not raw.strip() and not options.get("targets"):
        raise ValueError(f"{name} returned no result for {target}: {diagnostic}")
    meta = {"binary": Path(executable).name, "exit_status": status, "seconds": round(time.monotonic() - started, 1),
            "timed_out": timed_out, "truncated": truncated, "output_bytes": len(raw)}
    return raw, meta
