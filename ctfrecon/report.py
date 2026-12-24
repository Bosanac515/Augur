"""Builds the Obsidian-vault box folder and the three report modes. Only `checklist` and
`exploit` touch the LLM; `recon` is rendered straight from parsed AutoRecon/nmap data, per
spec ("No judgment calls, just here's what's open").
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .llm import LLMRouter

_GROUNDING = (
    "You are a CTF/lab recon assistant working on an authorized HackTheBox/TryHackMe-style box. "
    "Your evidence is the JSON below: the open SERVICES AutoRecon/nmap found, and any real nuclei "
    "FINDINGS. Reason only from that evidence -- never invent a service, port, version, finding, "
    "CVE, credential, or vhost that isn't in it. Every claim must cite the exact evidence it rests "
    "on: a service as (service: <port>/<name>), a finding as (nuclei: <template_id>, <matched_at>), "
    "or an enumeration hit as (autorecon: <source>). If the evidence doesn't support a claim, don't "
    "make it.\n\n"
    "ENUMERATION_NOTABLES are high-signal lines AutoRecon's own tools already found -- readable SMB "
    "shares, discovered web paths, nikto hits, anonymous access, leaked creds. Treat them as real "
    "evidence; they're often the actual way in.\n\n"
    "Lead from the services even when nuclei found nothing -- on easy boxes the way in is usually an "
    "exposed service (SMB, MSSQL, WinRM, FTP, LDAP, a web app), not a nuclei hit.\n\n"
    "Output clean GitHub-flavored markdown, nothing else (no preamble, no outer code fence). Structure:\n"
    "## Top Leads\n"
    "The 3 most promising leads, drawn from the services and findings together. For each: one line on "
    "why it matters, the exact citation backing it, and one concrete enumeration or next command.\n\n"
    "## Services & Findings\n"
    "The rest, ordered most promising first, each entry citing its backing evidence."
)

_MODE_INSTRUCTIONS = {
    "checklist": (
        "Mode: checklist. Turn the evidence into a prioritized enumeration to-do list -- what to "
        "try, in what order, and why. Standard enumeration next-commands (smbmap, enum4linux, nmap "
        "scripts, feroxbuster, curl) are in scope; don't write exploit payloads in this mode."
    ),
    "exploit": (
        "Mode: exploit. For each finding, name the specific vulnerability and spell out concrete "
        "attack steps/payloads to try. More aggressive reasoning is fine here -- this is lab-only, "
        "authorized CTF scope -- but every claim must still cite the exact finding backing it."
    ),
}

_DEEP_DIVE_SYSTEM = (
    "You are doing one additional, deeper exploitation pass on a SINGLE finding from an "
    "authorized CTF lab box. Give concrete, step-by-step payloads/commands for this finding "
    "specifically. Cite only this finding's real data (template_id, matched_at, description) -- "
    "never invent details beyond it."
)



_ASK_SYSTEM = (
    "You are a CTF/lab recon assistant for an authorized HackTheBox/TryHackMe box. Answer the "
    "user's question USING ONLY the recon evidence (discovered services + real nuclei findings) "
    "given below. You have no internet access and no prior knowledge of this specific box -- reason "
    "only from the evidence. Never invent a service, port, finding, CVE, credential, or version "
    "that isn't present in it.\n"
    "If the evidence doesn't contain what's needed to answer, say so plainly: state that the initial "
    "recon didn't surface it, that further testing/enumeration is required, and give one concrete hint "
    "on where to look next (which service to enumerate more deeply, or which port range/scan the recon "
    "may have skipped). Favor clarifying the data and suggesting next recon/enumeration steps. When you "
    "rely on a finding, cite it as (nuclei: <template_id>, <matched_at>). Reply in concise markdown."
)


def answer_question(
    router: LLMRouter, box_name: str, target_ip: str, services: list[dict], findings: list[dict],
    checklist_md: str, question: str,
) -> tuple[str, str]:
    """Grounded Q&A over one box's saved recon data, reusing the report's provider fallback chain.
    Returns (markdown, provider_used)."""
    user = "Evidence (JSON):\n" + _findings_json_for_prompt(target_ip, box_name, services, findings)
    if checklist_md:
        user += "\n\nReport generated earlier for this box:\n" + checklist_md
    user += f"\n\nQuestion: {question}"
    return router.generate_report(_ASK_SYSTEM, user)


def scaffold_box_folder(output_root: Path, box_name: str) -> dict[str, Path]:
    box_dir = output_root / box_name
    scans_dir = box_dir / "scans"
    scans_dir.mkdir(parents=True, exist_ok=True)
    notes_path = box_dir / "notes.md"
    if not notes_path.exists():
        notes_path.write_text("## Steps\n\n## Flags\n", encoding="utf-8")
    return {
        "box_dir": box_dir,
        "scans_dir": scans_dir,
        "notes_md": notes_path,
        "index_md": box_dir / "index.md",
        "checklist_md": box_dir / "checklist.md",
        "recon_md": box_dir / "recon.md",
        "data_json": box_dir / "data.json",
        "nuclei_jsonl": scans_dir / "nuclei_findings.jsonl",
    }


def render_recon_md(target_ip: str, services: list[dict]) -> str:
    lines = [f"# Recon — {target_ip}", "", "Pulled straight from AutoRecon/nmap. No judgment calls.", ""]
    if not services:
        lines.append("_No open ports found (or the scan hasn't finished)._")
        return "\n".join(lines)
    lines += ["| Port | Proto | Service | Product | Version | Extra |", "|---|---|---|---|---|---|"]
    for s in services:
        lines.append(
            f"| {s['port']} | {s['protocol']} | {s['service_name'] or '-'} | {s['product'] or '-'} | "
            f"{s['version'] or '-'} | {s['extra_info'] or '-'} |"
        )
    return "\n".join(lines)


def render_index_md(box_name: str, target_ip: str, mode: str, os_tag: str | None) -> str:
    tags = ["ctf-recon", f"mode-{mode}"]
    if os_tag:
        tags.append(os_tag)
    frontmatter = (
        "---\n"
        f"tags: [{', '.join(tags)}]\n"
        f"box: {box_name}\n"
        f"target_ip: {target_ip}\n"
        f"scanned: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}\n"
        "---\n"
    )
    body = (
        f"\n# {box_name}\n\n"
        f"- Target: `{target_ip}`\n"
        f"- Last report mode: `{mode}`\n\n"
        "## Files\n"
        "- [[checklist]] — the report (recon/checklist/exploit, whichever mode was last run)\n"
        "- [[recon]] — raw service table\n"
        "- [[notes]] — your own writeup draft\n"
        "- `data.json` — structured sidecar, not meant to be read directly\n"
    )
    return frontmatter + body


def _findings_json_for_prompt(target_ip: str, box_name: str, services: list[dict], findings: list[dict],
                              notables: list[dict] | None = None) -> str:
    return json.dumps({"target_ip": target_ip, "box_name": box_name, "services": services,
                       "findings": findings, "enumeration_notables": notables or []})


def render_notables_md(notables: list[dict]) -> str:
    """Deterministic report section for AutoRecon's own enumeration hits (not LLM-written)."""
    if not notables:
        return ""
    lines = ["## Enumeration hits", "", "_Pulled from AutoRecon's own tools (smbmap, feroxbuster, nikto, ...):_", ""]
    lines += [f"- `{n['source']}` — {n['line']}" for n in notables]
    return "\n".join(lines) + "\n"


def generate_checklist_report(
    router: LLMRouter, mode: str, box_name: str, target_ip: str, services: list[dict], findings: list[dict],
    notables: list[dict] | None = None,
) -> tuple[str, str]:
    """Returns (markdown, provider_used). Caller prepends nothing -- the LLM already produces
    the Top Leads section first, per the grounding prompt's required structure.
    """
    notables = notables or []
    if not services and not findings and not notables:
        note = (
            f"# {mode.title()} — {target_ip}\n\n"
            "_No open services and no nuclei findings yet. See recon.md, and check your VPN._\n"
        )
        return note, "none (nothing found)"
    system = _GROUNDING + "\n\n" + _MODE_INSTRUCTIONS[mode]
    user = "Evidence (JSON):\n" + _findings_json_for_prompt(target_ip, box_name, services, findings, notables)
    markdown, provider = router.generate_report(system, user)
    return f"# {mode.title()} — {target_ip}\n\n{markdown}\n", provider


def extract_top_lead_template_ids(markdown: str, findings: list[dict]) -> list[str]:
    """Best-effort: which of the real finding template_ids got named in the '## Top Leads'
    section, in the order they appear. Non-fatal if this finds nothing -- it's metadata for
    data.json, not something any report content depends on.
    """
    lower = markdown.lower()
    try:
        start = lower.index("## top leads")
        rest = markdown[start + len("## top leads"):]
        nxt = rest.find("\n## ")  # next section header, whatever it's titled
        section = rest if nxt == -1 else rest[:nxt]
    except ValueError:
        section = markdown
    seen: list[str] = []
    for f in findings:
        tid = f["template_id"]
        if tid in section and tid not in seen:
            seen.append(tid)
        if len(seen) == 3:
            break
    return seen


def generate_deep_dive(router: LLMRouter, target_ip: str, finding: dict) -> str | None:
    system = _DEEP_DIVE_SYSTEM
    user = "Finding (JSON):\n" + json.dumps({"target_ip": target_ip, "finding": finding})
    return router.deep_dive(system, user)
