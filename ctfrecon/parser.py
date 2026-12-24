"""Parses raw AutoRecon (nmap XML) and nuclei (JSONL) output into one JSON-able data model.

Deliberately reads nmap's XML rather than AutoRecon's per-plugin text files: the XML schema
is a stable nmap contract, while AutoRecon's exact filenames/layout vary by version and
plugin config. We glob for every *.xml AutoRecon produced and merge them.
"""
from __future__ import annotations

import glob
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path

_DEFAULT_SHARES = {"ADMIN$", "C$", "IPC$", "PRINT$"}
# smbmap/smbclient spill a lot of spinner and status chatter; drop it.
_SPINNER = re.compile(r"\[[\\|/-]\]|Authenticating\.\.\.|Enumerating shares|Closing connections|"
                      r"Checking for open ports|Initializing hosts")
# nikto's header-advice and banner lines carry no attack value.
_NIKTO_NOISE = re.compile(
    r"security header missing|X-Frame-Options|X-Content-Type-Options|No CGI|requests:|"
    r"Target (IP|Hostname|Port)|Start Time|End Time|Platform:|Nikto v|^\+ Server:", re.IGNORECASE)
_SMB_PERM = re.compile(r"\bREAD ONLY\b|\bREAD, ?WRITE\b|\bREAD/WRITE\b|\bWRITABLE\b", re.IGNORECASE)
# A feroxbuster result line: a status, a method, then eventually a URL.
_FEROX = re.compile(r"^\s*(?:2\d\d|3\d\d|401|403|405|500)\s+[A-Z]+\s+.*\bhttps?://", re.IGNORECASE)
_SIGNALS = [
    re.compile(r"Anonymous (?:login|FTP|access).{0,20}(?:allow|success|ok)", re.IGNORECASE),
    re.compile(r"(?:password|passwd|pwd)\s*[:=]\s*\S|cleartext|plaintext pass", re.IGNORECASE),
    re.compile(r"directory listing|index of /\w", re.IGNORECASE),
    re.compile(r"default credential|guest access allowed", re.IGNORECASE),
]
_SKIP_FILES = ("nmap", "_commands", "_manual", "_patterns", "whatweb", "nbtscan",
               "nuclei", "vhost", "ffuf", "console")


def _notable_line(raw: str, source: str) -> dict | None:
    line = " ".join(raw.split())
    if not line or _SPINNER.search(line):
        return None
    if "nikto" in source:
        if not line.startswith("+ ") or _NIKTO_NOISE.search(line):
            return None
        return {"source": source, "line": line.lstrip("+ ").strip()[:200]}
    if _SMB_PERM.search(line):
        share = line.split()[0]
        return None if share.upper() in _DEFAULT_SHARES else {"source": source, "line": line[:200]}
    if _FEROX.match(line) or any(p.search(line) for p in _SIGNALS):
        return {"source": source, "line": line[:200]}
    return None


def parse_autorecon_notables(scans_dir: Path, cap: int = 50) -> list[dict]:
    """Greps AutoRecon's per-service text output for high-signal lines -- readable SMB shares,
    discovered web paths, nikto findings, anonymous access, leaked creds -- each tagged with the
    service folder it came from. A curated grep, not per-tool parsers: a tool changing its output
    format can't silently break this, the worst case is a missed or slightly noisy line.
    """
    notables: list[dict] = []
    seen: set[str] = set()
    for path in sorted(scans_dir.glob("**/*.txt")):
        if any(skip in path.name.lower() for skip in _SKIP_FILES):
            continue
        tool = re.sub(r"^tcp_?\d+_?|_?dirbuster|\.txt$", "", path.name.lower()).strip("_") or path.stem
        source = f"{path.parent.name}/{tool}"
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for raw in text.splitlines():
            hit = _notable_line(raw, source)
            if hit and hit["line"] not in seen:
                seen.add(hit["line"])
                notables.append(hit)
                if len(notables) >= cap:
                    return notables
    return notables


@dataclass
class Service:
    port: int
    protocol: str  # tcp/udp
    service_name: str | None
    product: str | None
    version: str | None
    extra_info: str | None
    tls: bool = False


@dataclass
class Finding:
    template_id: str
    name: str
    severity: str
    matched_at: str
    finding_type: str
    tags: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    description: str = ""


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def parse_nmap_xml_dir(scans_dir: Path) -> list[Service]:
    """Merge every nmap XML AutoRecon wrote under scans_dir into a deduped service list."""
    services: dict[tuple[str, int], Service] = {}
    for xml_path in sorted(glob.glob(str(scans_dir / "**" / "*.xml"), recursive=True)):
        try:
            root = ET.parse(xml_path).getroot()
        except ET.ParseError:
            continue  # a truncated/in-progress scan file; skip rather than crash the run
        for host in root.findall("host"):
            ports_el = host.find("ports")
            if ports_el is None:
                continue
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                protocol = port_el.get("protocol", "tcp")
                port_num = int(port_el.get("portid"))
                service_el = port_el.find("service")
                name = product = version = extra = None
                tls = False
                if service_el is not None:
                    name = service_el.get("name")
                    product = service_el.get("product")
                    version = service_el.get("version")
                    extra = service_el.get("extrainfo")
                    tls = service_el.get("tunnel") == "ssl"
                key = (protocol, port_num)
                existing = services.get(key)
                # prefer the entry that actually identified a service (full scans usually win)
                if existing is None or (existing.service_name is None and name is not None):
                    services[key] = Service(port_num, protocol, name, product, version, extra, tls)
    return sorted(services.values(), key=lambda s: (s.protocol, s.port))


def parse_nuclei_jsonl(path: Path) -> list[Finding]:
    """Parse nuclei's JSONL export. Returns [] if nuclei found nothing (file may be empty/absent)."""
    if not path.exists():
        return []
    findings: list[Finding] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = obj.get("info", {}) or {}
            classification = info.get("classification") or {}
            cve_ids = classification.get("cve-id") or []
            findings.append(
                Finding(
                    template_id=obj.get("template-id", "unknown"),
                    name=info.get("name", obj.get("template-id", "unnamed finding")),
                    severity=(info.get("severity") or "unknown").lower(),
                    matched_at=obj.get("matched-at", obj.get("host", "")),
                    finding_type=obj.get("type", "unknown"),
                    tags=info.get("tags", []) or [],
                    cves=cve_ids if isinstance(cve_ids, list) else [cve_ids],
                    description=(info.get("description") or "").strip(),
                )
            )
    findings.sort(key=lambda f: _SEVERITY_RANK.get(f.severity, 5))
    return findings


def guess_os_tag(scans_dir: Path) -> str | None:
    """Best-effort OS family guess from nmap's <osmatch> elements, for the index.md frontmatter
    tag the user asked for (e.g. #linux). Returns None rather than a shaky guess if nmap didn't
    fingerprint the OS confidently -- the user can always add the tag by hand in Obsidian.
    """
    best: tuple[int, str] | None = None
    for xml_path in glob.glob(str(scans_dir / "**" / "*.xml"), recursive=True):
        try:
            root = ET.parse(xml_path).getroot()
        except ET.ParseError:
            continue
        for osmatch in root.iter("osmatch"):
            name = (osmatch.get("name") or "").lower()
            try:
                accuracy = int(osmatch.get("accuracy", "0"))
            except ValueError:
                accuracy = 0
            if accuracy < 85:
                continue
            if best is None or accuracy > best[0]:
                best = (accuracy, name)
    if best is None:
        return None
    name = best[1]
    for family in ("linux", "windows", "bsd"):
        if family in name:
            return family
    return None


def build_data_model(box_name: str, target_ip: str, services: list[Service], findings: list[Finding]) -> dict:
    return {
        "box_name": box_name,
        "target_ip": target_ip,
        "services": [asdict(s) for s in services],
        "findings": [asdict(f) for f in findings],
        "top_leads": [],  # filled in by report.py once a checklist/exploit report has ranked findings
    }


def save_data_json(data: dict, path: Path) -> None:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def load_data_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))
