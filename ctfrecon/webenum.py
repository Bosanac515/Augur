"""Vhost + API enumeration, run between AutoRecon and nuclei.

It only fires on a web service that shows a hostname hint (a redirect/cert hostname, or real
non-default page content), so boxes with no vhost don't burn scan time. Discovered vhosts are
appended to /etc/hosts (append-only, deduped, with a comment) and fed into nuclei; API indicator
paths are probed cheaply and, if any respond, an opt-in deeper sweep (--api) is recommended.

Every external call here is best-effort: this is an add-on to recon, so a failure warns and returns
what it has rather than breaking the core scan.
"""
from __future__ import annotations

import json
import re
import secrets
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from .scanner import _clock, _run_with_progress

WORDLIST_DIR = Path(__file__).parent / "wordlists"
HOSTS_FILE = Path("/etc/hosts")
# A hostname label chain: lowercase, no spaces, at least one dot. Guards every /etc/hosts line.
_VHOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9-]+)+$")
_LABEL_RE = re.compile(r"^[a-z0-9-]{1,63}$")
# Endings only a lab uses. Hostnames come from the box, so anything else (github.com, ...) is refused.
_LAB_TLDS = (".htb", ".thm", ".vl", ".hmv", ".local", ".lab", ".ctf", ".internal", ".test")
# Cheap always-on probe; the --api sweep uses wordlists/api.txt instead.
_API_PROBE_PATHS = ["/api", "/api/v1", "/swagger.json", "/openapi.json", "/api-docs",
                    "/graphql", "/v2/api-docs", "/actuator", "/rest", "/.well-known/openapi"]
_DEFAULT_PAGE = re.compile(
    r"iis windows server|internet information services|apache2 (ubuntu|debian) default|"
    r"welcome to nginx|it works!|test page for", re.IGNORECASE)


def web_services(services: list[dict]) -> list[dict]:
    """The http/https services from parsed nmap output."""
    return [s for s in services if "http" in (s.get("service_name") or "").lower()]


def _scheme(svc: dict) -> str:
    name = (svc.get("service_name") or "").lower()
    return "https" if svc.get("tls") or "https" in name or "ssl" in name else "http"


def _curl(args: list[str], timeout: int = 8) -> subprocess.CompletedProcess:
    return subprocess.run(["curl", "-s", "-k", "--max-time", str(timeout), *args],
                          capture_output=True, text=True, check=False)


def _host_from_url(url: str) -> str | None:
    m = re.match(r"\s*https?://([^/:\s]+)", url, re.IGNORECASE)
    host = m.group(1).lower() if m else None
    return host if host and not host.replace(".", "").isdigit() else None


def detect_domain(scheme: str, ip: str, port: int) -> str | None:
    """Best-effort base hostname for Host-header fuzzing: a redirect target or a TLS cert name.
    Returns something like 'precious.htb', or None. Never raises."""
    try:
        for line in _curl(["-I", f"{scheme}://{ip}:{port}/"]).stdout.splitlines():
            if line.lower().startswith("location:"):
                host = _host_from_url(line.split(":", 1)[1])
                if host:
                    return host
        if scheme == "https":
            cert = subprocess.run(
                ["openssl", "s_client", "-connect", f"{ip}:{port}"],
                input="", capture_output=True, text=True, timeout=8, check=False)
            for cn, dns in re.findall(r"CN\s*=\s*([a-z0-9.-]+\.[a-z]{2,})|DNS:([a-z0-9.-]+\.[a-z]{2,})",
                                      cert.stdout, re.IGNORECASE):
                host = (cn or dns).lower()
                if host and not host.startswith("*"):
                    return host
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def hostname_hint(scheme: str, ip: str, port: int) -> tuple[bool, str | None]:
    """(worth_fuzzing, detected_domain). True when a domain is detected, or the root serves real
    content that isn't a stock default page. False on bare/blank default pages."""
    domain = detect_domain(scheme, ip, port)
    if domain:
        return True, domain
    body = _curl([f"{scheme}://{ip}:{port}/"]).stdout
    return (bool(body.strip()) and not _DEFAULT_PAGE.search(body)), None


def _parse_ffuf(out: Path, fuzz_base: str) -> list[str]:
    try:
        results = json.loads(out.read_text()).get("results", [])
    except (OSError, ValueError):
        return []
    hosts: list[str] = []
    for res in results:
        word = (res.get("input", {}).get("FUZZ") or "").lower()
        host = f"{word}.{fuzz_base}"
        if _LABEL_RE.match(word) and _VHOST_RE.match(host) and host not in hosts:
            hosts.append(host)
    return hosts


def vhost_enum(scheme: str, ip: str, port: int, fuzz_base: str, box_name: str,
               scans_dir: Path, console, max_seconds: float | None) -> list[str]:
    """ffuf Host-header fuzz of FUZZ.<fuzz_base>; returns discovered vhosts. The box name is tried
    first (CTFs often use <box>.htb). -ac auto-calibrates away the catch-all baseline."""
    box = box_name.lower()
    names = ([box] if _LABEL_RE.match(box) else []) + WORDLIST_DIR.joinpath("vhosts.txt").read_text().split()
    wl = scans_dir / "_vhost_wordlist.txt"
    wl.write_text("\n".join(dict.fromkeys(names)) + "\n")
    out = scans_dir / "_ffuf_vhost.json"
    out.unlink(missing_ok=True)
    cmd = ["ffuf", "-w", f"{wl}:FUZZ", "-u", f"{scheme}://{ip}:{port}/",
           "-H", f"Host: FUZZ.{fuzz_base}", "-ac", "-noninteractive", "-s",
           "-maxtime", str(int(max_seconds) if max_seconds else 180),
           "-of", "json", "-o", str(out)]

    def header(elapsed: float, _log: str) -> str:
        return (f"[bold green]vhost enum[/bold green] · fuzzing FUZZ.{fuzz_base} on :{port} · "
                f"{_clock(elapsed)}\n  [dim]ffuf + {len(names)} names · Ctrl+C = skip[/dim]")

    try:
        _run_with_progress(cmd, console, scans_dir / "_ffuf_vhost.log", header, max_seconds)
    except FileNotFoundError:
        console.print("[yellow]ffuf isn't installed — skipping vhost enum.[/yellow] `sudo apt install ffuf`")
        return []
    return _parse_ffuf(out, fuzz_base)


def add_to_hosts(ip: str, vhosts: list[str], box_name: str, console,
                 domain: str | None = None) -> list[str]:
    """Append-only: adds `ip  vhost  # ctfrecon ...` lines to the bottom of /etc/hosts, never
    rewriting or removing anything. Skips any vhost already mapped. Only lab endings, or names under
    a --domain you typed yourself, are accepted. Returns the accepted vhosts that now resolve."""
    named = [v for v in vhosts if _VHOST_RE.match(v)]
    valid = [v for v in named
             if v.endswith(_LAB_TLDS) or (domain and (v == domain or v.endswith(f".{domain}")))]
    if refused := [v for v in named if v not in valid]:
        console.print(f"[yellow]Not adding to /etc/hosts (not a lab domain):[/yellow] {', '.join(refused)}\n"
                      "  If one really is the box's, rerun with --domain <name> -r")
    existing = HOSTS_FILE.read_text(encoding="utf-8", errors="replace") if HOSTS_FILE.exists() else ""
    mapped = set(existing.split())
    new = [v for v in valid if v not in mapped]
    if new:
        block = "".join(f"{ip}\t{v}\t# ctfrecon {box_name} {datetime.now().astimezone():%Y-%m-%d}\n" for v in new)
        done = subprocess.run(["sudo", "tee", "-a", str(HOSTS_FILE)],
                              input=block, text=True, stdout=subprocess.DEVNULL, check=False)
        if done.returncode != 0:
            console.print("[yellow]Couldn't write /etc/hosts.[/yellow] Add these yourself:\n"
                          + "".join(f"  {ip}\t{v}\n" for v in new))
            return [v for v in valid if v in mapped]
    return valid


def _probe(scheme: str, host: str, port: int, paths: list[str]) -> list[str]:
    """Which paths look real: non-404/000, and not the server's catch-all response. A random
    path is fetched first as a baseline; anything matching its (code, size) is a soft-404."""
    def fetch(path: str) -> tuple[str, str, str]:
        r = _curl(["-o", "/dev/null", "-w", "%{http_code} %{size_download}",
                   f"{scheme}://{host}:{port}{path}"], timeout=5)
        parts = r.stdout.split()
        return path, (parts[0] if parts else "000"), (parts[1] if len(parts) > 1 else "0")

    _, base_code, base_size = fetch(f"/ctfrecon-{secrets.token_hex(6)}")
    hits = []
    with ThreadPoolExecutor(max_workers=10) as pool:
        for path, code, size in pool.map(fetch, paths):
            if code in ("000", "404") or (code == base_code and size == base_size):
                continue
            hits.append(f"{path} [{code}]")
    return hits


def api_probe(scheme: str, host: str, port: int) -> list[str]:
    return _probe(scheme, host, port, _API_PROBE_PATHS)


def api_sweep(scheme: str, host: str, port: int) -> list[str]:
    """The opt-in deeper pass: the full api.txt path list."""
    return _probe(scheme, host, port, WORDLIST_DIR.joinpath("api.txt").read_text().split())


_FEROX_WORDLISTS = ["/usr/share/seclists/Discovery/Web-Content/common.txt",
                    "/usr/share/wordlists/dirb/common.txt",
                    str(Path.home() / ".local/share/AutoRecon/wordlists/dirbuster.txt")]


def _ferox_wordlist() -> str | None:
    return next((w for w in _FEROX_WORDLISTS if Path(w).is_file()), None)


def _parse_ferox(out: Path) -> list[str]:
    try:
        lines = out.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    hits: list[str] = []
    for line in lines:
        m = re.match(r"\s*(\d{3})\b.*?\s(https?://\S+)", line)
        if m and m.group(1) != "404":
            hit = f"{m.group(1)} {m.group(2)}"
            if hit not in hits:
                hits.append(hit)
    return hits[:40]


def vhost_content(scheme: str, vhost: str, port: int, scans_dir: Path, console,
                  max_seconds: float | None) -> list[str]:
    """feroxbuster content sweep on a discovered vhost. Returns 'STATUS url' lines; [] if no
    wordlist is installed or feroxbuster is missing."""
    wl = _ferox_wordlist()
    if not wl:
        return []
    out = scans_dir / f"_ferox_{vhost}.txt"
    out.unlink(missing_ok=True)
    cmd = ["feroxbuster", "-u", f"{scheme}://{vhost}:{port}/", "-w", wl,
           "-q", "-k", "-n", "-t", "20", "--no-state", "-o", str(out)]

    def header(elapsed: float, _log: str) -> str:
        return (f"[bold green]content scan[/bold green] · {vhost}:{port} · {_clock(elapsed)}\n"
                "  [dim]feroxbuster · Ctrl+C = skip[/dim]")

    try:
        _run_with_progress(cmd, console, scans_dir / f"_ferox_{vhost}.log", header, max_seconds)
    except FileNotFoundError:
        console.print("[yellow]feroxbuster not installed — skipping vhost content scan.[/yellow]")
        return []
    return _parse_ferox(out)


def run_web_enum(ip: str, box_name: str, services: list[dict], scans_dir: Path, console,
                 vhost_seconds: float | None = None, *, ferox_seconds: float | None = None,
                 domain: str | None = None, enable_vhost: bool = True, do_api_sweep: bool = False) -> dict:
    """Orchestrates vhost + API enum over the discovered web services. Returns
    {"vhosts": [...], "targets": [extra nuclei URLs], "api": {host:port -> [paths]},
     "api_recommended": bool}. Never raises -- any failure degrades to a warning."""
    out: dict = {"vhosts": [], "targets": [], "api": {}, "api_recommended": False, "notable_paths": []}
    domain = domain.lower() if domain else None
    web = web_services(services)
    if not web:
        return out
    try:
        for svc in web:
            scheme, port = _scheme(svc), svc["port"]
            run_vhost, detected = (True, domain) if domain else hostname_hint(scheme, ip, port)
            if enable_vhost and run_vhost:
                base = domain or detected or "htb"
                found = vhost_enum(scheme, ip, port, base, box_name, scans_dir, console, vhost_seconds)
                if detected and detected not in found:
                    found.insert(0, detected)  # the box's own hostname is a vhost too
                for vh in add_to_hosts(ip, found, box_name, console, domain):
                    if vh not in out["vhosts"]:
                        out["vhosts"].append(vh)
                    out["targets"].append(f"{scheme}://{vh}:{port}")
                    for line in vhost_content(scheme, vh, port, scans_dir, console, ferox_seconds):
                        out["notable_paths"].append({"source": f"vhost:{vh}", "line": line})

            # API: cheap probe on the IP always; the deeper sweep only when asked.
            hosts = [ip, *[vh for vh in out["vhosts"]]]
            for host in dict.fromkeys(hosts):
                hits = api_sweep(scheme, host, port) if do_api_sweep else api_probe(scheme, host, port)
                if hits:
                    out["api"][f"{host}:{port}"] = hits
                    out["api_recommended"] = True
    except Exception as exc:  # noqa: BLE001 - web enum must never sink the core scan
        console.print(f"[yellow]Web enum hit an error and was cut short:[/yellow] {exc}")
    return out


def web_enum_markdown(result: dict, api_was_swept: bool) -> str:
    """A deterministic report section (not LLM-written, so it can't invent a vhost)."""
    if not result["vhosts"] and not result["api"]:
        return ""
    lines = ["## Web enum", ""]
    if result["vhosts"]:
        lines.append("**Virtual hosts found** (added to `/etc/hosts`):")
        lines += [f"- `{vh}`" for vh in result["vhosts"]]
        lines.append("")
    if result["api"]:
        lines.append("**API endpoints responding:**")
        for host, paths in result["api"].items():
            lines.append(f"- `{host}` — {', '.join(paths)}")
        if not api_was_swept:
            lines += ["", "> API surface detected — rerun with `--api` for the full path sweep."]
    elif not api_was_swept:
        lines.append("_No API indicators on the quick probe._")
    return "\n".join(lines) + "\n"
