"""`augur <IP> <Name> [--mode recon|checklist|exploit] [--deep-dive] [--rescan]`

One command: scan (if needed) + report, in a single run.
"""
from __future__ import annotations

import argparse
import getpass
import os
import re
import statistics
import subprocess
import sys
import time
from dataclasses import asdict
from pathlib import Path

from rich.console import Console
from rich.markdown import Markdown
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from . import parser as p
from . import report as r
from . import webenum
from .llm import LLMRouter
from .scanner import (
    ValidationError,
    _clock,
    autorecon_running,
    build_nuclei_targets,
    nuclei_percent,
    run_autorecon,
    run_nuclei,
    validate_box_name,
    validate_target_ip,
    vpn_appears_connected,
)

MODES = ["recon", "checklist", "exploit"]
CONFIG_PATH = Path.home() / ".config" / "ctf-recon" / "config.env"
DEFAULT_OUTPUT_ROOT = Path.home() / "ctf-recon" / "Boxes"
LINK_DIR = Path("/usr/local/bin")


def _env_int_or_none(name: str) -> int | None:
    try:
        return int(os.environ[name])
    except (KeyError, ValueError):
        return None


# Per-tool time budgets (seconds) by box difficulty -- easier boxes get shorter caps. On a cap, the
# tool is stopped and the run moves to the next one, then finishes so you can resume later.
BUDGETS = {
    "very-easy": {"autorecon": 300, "nuclei": 180, "vhost": 120, "ferox": 180},
    "easy":      {"autorecon": 480, "nuclei": 240, "vhost": 120, "ferox": 240},
    "medium":    {"autorecon": 720, "nuclei": 360, "vhost": 180, "ferox": 300},
    "hard":      {"autorecon": 1200, "nuclei": 480, "vhost": 240, "ferox": 360},
    "insane":    {"autorecon": 1800, "nuclei": 600, "vhost": 300, "ferox": 480},
}
_DIFF_BY_NUM = {"1": "very-easy", "2": "easy", "3": "medium", "4": "hard", "5": "insane"}


def _difficulty(value: str) -> str:
    v = value.strip().lower()
    if v in _DIFF_BY_NUM:
        return _DIFF_BY_NUM[v]
    if v in BUDGETS:
        return v
    raise argparse.ArgumentTypeError("difficulty must be 1-5 (1=very-easy ... 5=insane) or a name")


def _ding(enabled: bool) -> None:
    """A finished-scan chime. On WSL2 the terminal bell is usually silent, so reach Windows audio
    through powershell.exe; fall back to the ASCII bell on bare-metal Linux. Best-effort."""
    if not enabled:
        return
    try:
        done = subprocess.run(["powershell.exe", "-NoProfile", "-c",
                               "[console]::beep(988,150);[console]::beep(1319,220)"],
                              timeout=6, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        if done.returncode == 0:
            return
    except (OSError, subprocess.SubprocessError):
        pass
    print("\a", end="", flush=True)


def _preview_services(services: list[dict], console: Console) -> None:
    if not services:
        console.print(
            "[bold yellow]No open ports found.[/bold yellow] The box may still be booting or have "
            "expired, the IP may have changed, or your VPN is down.\n"
        )
        return
    table = Table(title=f"{len(services)} open port(s)", header_style="bold cyan")
    table.add_column("Port")
    table.add_column("Service")
    table.add_column("Product/Version")
    for s in services:
        version_bits = " ".join(v for v in (s.get("product"), s.get("version")) if v)
        table.add_row(f"{s['port']}/{s['protocol']}", escape(s.get("service_name") or ""), escape(version_bits))
    console.print(table)


def _preview_findings(findings: list[dict], console: Console) -> None:
    if not findings:
        console.print("[dim]nuclei found no matches against the discovered services.[/dim]\n")
        return
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = ", ".join(f"{n} {sev}" for sev, n in counts.items())
    console.print(f"[bold]{len(findings)} nuclei finding(s)[/bold] ({summary})\n")


def _preview_web(web: dict, console: Console) -> None:
    if web["vhosts"]:
        console.print(f"[bold green]Virtual host(s):[/bold green] {', '.join(web['vhosts'])} "
                      "[dim](added to /etc/hosts)[/dim]")
    if web["api"]:
        for host, paths in web["api"].items():
            console.print(f"[bold]API on {host}:[/bold] {', '.join(paths)}")
    elif web["vhosts"]:
        console.print("[dim]No API indicators on the quick probe.[/dim]")


# Seconds per step, used until you have finished runs to learn from.
FIRST_GUESS = {"autorecon": 600, "nuclei": 300}


def _typical_seconds(output_root: Path) -> dict[str, float]:
    """Median time each step took in your own finished runs."""
    past: dict[str, list[float]] = {step: [] for step in FIRST_GUESS}
    for path in output_root.glob("*/data.json"):
        try:
            timings = p.load_data_json(path).get("timings", {})
        except (OSError, ValueError, AttributeError):
            continue  # one unreadable old box shouldn't stop a scan
        for step, times_list in past.items():
            if step in timings:
                times_list.append(timings[step])
    return {step: statistics.median(times) if times else FIRST_GUESS[step] for step, times in past.items()}


def _time_left(elapsed: float, typical: float, percent: int | None = None, later: float = 0) -> str:
    """`later` is the expected time of the steps after this one."""
    if percent == 100:
        return "finishing up"
    # The first few percent swing too much to project from.
    left = elapsed * (100 - percent) / percent if percent and percent >= 5 else typical - elapsed
    return f"about {_clock(left + later)} left" if left > 0 else "taking longer than usual"


def _header(where: str, step: str, elapsed: float, left: str, detail: str) -> str:
    return (f"[bold green]{where}[/bold green] · {step} · {_clock(elapsed)} elapsed · [bold]{left}[/bold]\n"
            f"  [dim]{detail} · Ctrl+C = next step[/dim]")


API_KEYS = ["GROQ_API_KEY", "GEMINI_API_KEY"]
# Only these are ever read from a file, so it can't smuggle in PATH, LD_PRELOAD, proxies, etc.
ALLOWED_KEYS = [
    *API_KEYS, "GROQ_MODEL", "GEMINI_PRO_MODEL", "GEMINI_FLASH_LITE_MODEL",
    "CTF_RECON_OUTPUT_DIR", "CTF_RECON_MODE", "CTF_RECON_MAX_MINUTES",
]


def _read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip("\"'")
        if key in ALLOWED_KEYS and value:
            values[key] = value
    return values


def _load_config(path: Path = CONFIG_PATH) -> None:
    """Real environment variables win over the saved config."""
    for key, value in _read_env_file(path).items():
        os.environ.setdefault(key, value)


def run_setup(path: Path = CONFIG_PATH) -> int:
    """Interactive first-time setup. Enter keeps the value shown."""
    # A .env in the current folder is only imported here, when you explicitly run setup from there.
    values = {**_read_env_file(Path(".env")), **_read_env_file(path)}
    print("augur setup (press Enter to keep the value in brackets)\n")

    current = values.get("CTF_RECON_OUTPUT_DIR", str(DEFAULT_OUTPUT_ROOT))
    answer = input(f"Save reports to [{current}]: ").strip() or current
    out_dir = Path(answer).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    values["CTF_RECON_OUTPUT_DIR"] = str(out_dir)

    current = values.get("CTF_RECON_MODE", "checklist")
    mode = ""
    while mode not in MODES:
        mode = input(f"Default mode, {'/'.join(MODES)} [{current}]: ").strip().lower() or current
    values["CTF_RECON_MODE"] = mode

    current = values.get("CTF_RECON_MAX_MINUTES", "10")
    cap = ""
    while not cap.isdigit():
        cap = input(f"Auto-stop AutoRecon after N minutes, 0 = never [{current}]: ").strip() or current
    values["CTF_RECON_MAX_MINUTES"] = cap

    for key in API_KEYS:
        state = "keep saved" if values.get(key) else "skip"
        entered = getpass.getpass(f"{key}, hidden [Enter = {state}]: ").strip()
        if entered:
            values[key] = entered

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        os.chmod(path, 0o600)  # O_CREAT's mode is ignored if the file already existed
        fh.writelines(f"{k}={v}\n" for k, v in values.items())
    print(f"\nSaved to {path} (readable only by you).\n")
    _add_command_name()
    return 0


def _add_command_name() -> None:
    """Optionally links another name for this tool. Never replaces a command that already exists."""
    target = Path(sys.executable).parent / "augur"
    if not target.exists():  # running from source: nothing installed to link to
        return
    while name := input("Extra command name, needs sudo [Enter = skip]: ").strip():
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}", name):
            print("Use letters, numbers, '-' or '_' only (32 max).")
            continue
        link = LINK_DIR / name
        if link.resolve() == target.resolve():
            print(f"'{name}' already runs this tool.")
            return
        # `type` also catches shell builtins like `cd`, which would win over the link.
        shell = os.environ.get("SHELL", "/bin/sh")
        taken = subprocess.run([shell, "-c", f"type {name}"], capture_output=True, text=True, check=False)
        if taken.returncode == 0:
            print(f"Already taken: {taken.stdout.strip()}. Pick another.")
            continue
        made = subprocess.run(["sudo", "ln", "-s", "--", str(target), str(link)], check=False).returncode == 0
        print(f"Done, you can now run: {name}" if made else f"Couldn't create {link}. `augur` still works.")
        return


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="augur",
        description="Scan a single HTB/TryHackMe-style IP with AutoRecon + nuclei, then have an "
        "LLM rank/report the findings into an Obsidian-vault-friendly box folder.",
    )
    ap.add_argument("target_ip", nargs="?", help="single IP address to scan (CTF/lab box you're authorized to test)")
    ap.add_argument("name", nargs="?", help="box name; used as the output folder")
    ap.add_argument("-b", "--box-name", help="box name, if you'd rather use a flag")
    ap.add_argument("-s", "--setup", action="store_true", help="choose output folder, default mode and API keys")
    ap.add_argument(
        "-m", "--mode", choices=MODES, default=os.environ.get("CTF_RECON_MODE", "checklist"),
        help="report aggressiveness (default: %(default)s)",
    )
    ap.add_argument(
        "-d", "--deep-dive", action="store_true",
        help="extra Gemini-Pro pass that goes deeper on the #1 top lead (checklist/exploit modes only)",
    )
    ap.add_argument(
        "-r", "--rescan", action="store_true",
        help="force a fresh scan even if this box's output folder already has one",
    )
    ap.add_argument(
        "-svc", "--skip-vpn-check", action="store_true",
        help="don't check for a VPN tunnel interface (tun/wg) before scanning, and don't ask to confirm",
    )
    ap.add_argument(
        "--domain", help="vhost fuzzing base, e.g. box.htb (default: detect, else .htb)",
    )
    ap.add_argument(
        "--api", action="store_true", help="run the deeper API path sweep, not just the quick probe",
    )
    ap.add_argument(
        "--no-vhost", action="store_true", help="skip vhost enumeration (and its /etc/hosts edits)",
    )
    ap.add_argument(
        "-a", "--ask", metavar="QUESTION",
        help="ask about an already-scanned box's data instead of scanning (grounded in that data, no web lookup)",
    )
    ap.add_argument(
        "-dif", "--difficulty", type=_difficulty, default="medium", metavar="1-5",
        help="box difficulty 1-5 (1=very-easy, 3=medium, 5=insane); shorter time caps for easier boxes",
    )
    ap.add_argument(
        "-t", "--max-minutes", type=int, default=_env_int_or_none("CTF_RECON_MAX_MINUTES"),
        help="override just AutoRecon's cap, in minutes (0 = no cap); otherwise --difficulty decides",
    )
    ap.add_argument(
        "--no-sound", action="store_true", help="don't play the finished-scan chime",
    )
    ap.add_argument(
        "-o", "--output-dir", default=os.environ.get("CTF_RECON_OUTPUT_DIR", str(DEFAULT_OUTPUT_ROOT)),
        help="root output directory (default: %(default)s)",
    )
    return ap



def _run_ask(args, ap: argparse.ArgumentParser, console: Console) -> int:
    box = args.box_name or args.name or args.target_ip
    if not box:
        ap.error('--ask needs a box name, e.g.: augur Archetype --ask "what should I try first?"')
    try:
        box = validate_box_name(box)
    except ValidationError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        return 2
    box_dir = Path(args.output_dir) / box
    if not (box_dir / "data.json").exists():
        console.print(f"[yellow]No scan data for '{box}' yet.[/yellow] Scan it first: augur <IP> {box}")
        return 2
    data = p.load_data_json(box_dir / "data.json")
    checklist = box_dir / "checklist.md"
    checklist_md = checklist.read_text(encoding="utf-8") if checklist.exists() else ""
    try:
        answer, provider = r.answer_question(
            LLMRouter(console), box, data.get("target_ip", ""), data.get("services", []),
            data.get("findings", []), checklist_md, args.ask,
        )
    except Exception as exc:  # noqa: BLE001 - surface any provider/config failure plainly
        console.print(f"[bold red]Couldn't answer:[/bold red] {escape(str(exc))}")
        return 1
    console.print(Markdown(answer))
    console.print(f"[dim]— answered from this box's saved recon data only ({provider}); no web lookup[/dim]")
    return 0


def main(argv: list[str] | None = None) -> int:
    console = Console()
    try:
        return _run(argv, console)
    except KeyboardInterrupt:
        console.print("[yellow]Stopped.[/yellow] Finished steps are kept; run the same command to carry on.")
        return 130


def _run(argv: list[str] | None, console: Console) -> int:
    _load_config()
    ap = build_arg_parser()
    args = ap.parse_intermixed_args(argv)  # lets a flag sit between the IP and the name
    if os.environ.get("SUDO_USER", "root") != "root" and os.geteuid() == 0:
        ap.error("run it without sudo: root can't see your saved settings, and it asks for your "
                 "password itself when AutoRecon needs it")
    if args.setup:
        return run_setup()
    if args.ask is not None:
        return _run_ask(args, ap, console)
    if args.name and args.box_name and args.name != args.box_name:
        ap.error("you gave two different box names")
    args.box_name = args.box_name or args.name
    if not args.target_ip or not args.box_name:
        ap.error("give the IP and a box name, like: augur 10.10.11.42 Fawn (first time? run: augur --setup)")
    if args.mode not in MODES:  # argparse doesn't check defaults against choices
        ap.error(f"CTF_RECON_MODE must be one of {', '.join(MODES)}")

    try:
        target_ip = validate_target_ip(args.target_ip)
        box_name = validate_box_name(args.box_name)
    except ValidationError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        return 2

    started = time.monotonic()
    paths = r.scaffold_box_folder(Path(args.output_dir), box_name)

    reuse = paths["data_json"].exists() and not args.rescan
    data = p.load_data_json(paths["data_json"]) if reuse else {}
    have_ports = bool(data.get("services"))  # a scan that found nothing (VPN down, box asleep) gets retried
    need_nuclei = not have_ports or not data.get("nuclei_done", True)

    if need_nuclei and not args.skip_vpn_check and not vpn_appears_connected():
        try:
            answer = console.input(
                "[bold yellow]No VPN tunnel interface found (no tun/wg device) -- is your "
                "HTB/THM VPN connected?[/bold yellow] Continue anyway? [y/N]: "
            ).strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            console.print("[dim]Stopped -- connect your VPN and rerun (or pass -svc to skip this check).[/dim]")
            return 2

    where = f"{box_name} · {target_ip}"
    typical = _typical_seconds(Path(args.output_dir))
    budget = dict(BUDGETS[args.difficulty])
    if args.max_minutes is not None:  # -t / env overrides AutoRecon's budget only
        budget["autorecon"] = args.max_minutes * 60 if args.max_minutes > 0 else None

    if have_ports:
        todo = "running nuclei, which didn't finish last time" if need_nuclei else "skipping straight to the report"
        console.print(f"[dim]Found existing scan data for '{box_name}' — {todo} (-r to scan again).[/dim]")
        _preview_services(data["services"], console)
        if not need_nuclei:
            _preview_findings(data["findings"], console)
    else:
        def autorecon_header(elapsed: float, log: str) -> str:
            running = autorecon_running(log)
            names = ", ".join(running[:3]) + (f" +{len(running) - 3} more" if len(running) > 3 else "")
            return _header(where, "step 1 of 3: AutoRecon", elapsed,
                           _time_left(elapsed, typical["autorecon"], later=typical["nuclei"]),
                           f"running: {names or 'starting up'}")

        step_started = time.monotonic()
        try:
            reason = run_autorecon(target_ip, paths["scans_dir"], console, autorecon_header, budget["autorecon"])
        except RuntimeError as exc:
            console.print(f"[bold red]AutoRecon failed:[/bold red] {escape(str(exc))}")
            return 1
        data = p.build_data_model(box_name, target_ip, p.parse_nmap_xml_dir(paths["scans_dir"]), [])
        data["notables"] = p.parse_autorecon_notables(paths["scans_dir"])
        # Saved before nuclei, so quitting there doesn't cost you the AutoRecon run.
        data["nuclei_done"] = False
        data["timings"] = {}
        if data["services"] and reason is None:  # a cut-short run isn't a clean time to learn from
            data["timings"]["autorecon"] = round(time.monotonic() - step_started)
        p.save_data_json(data, paths["data_json"])
        if reason == "timecap":
            cap_min = int((budget["autorecon"] or 0) / 60)
            console.print(f"[yellow]AutoRecon hit its {cap_min}-min cap[/yellow] — moved on, keeping what it "
                          "found (--difficulty hard for longer, -t N to set it, -r to redo).")
        elif reason == "interrupt":
            console.print("[yellow]AutoRecon stopped early (Ctrl+C).[/yellow] Keeping what it found (-r to scan again).")
        _preview_services(data["services"], console)

    if need_nuclei and data["services"]:
        web = webenum.run_web_enum(
            target_ip, box_name, data["services"], paths["scans_dir"], console, budget["vhost"],
            ferox_seconds=budget["ferox"], domain=args.domain, enable_vhost=not args.no_vhost,
            do_api_sweep=args.api)
        data["vhosts"], data["api"], data["api_swept"] = web["vhosts"], web["api"], args.api
        data["api_recommended"] = web["api_recommended"]
        seen_lines = {n["line"] for n in data.get("notables", [])}
        data["notables"] = data.get("notables", []) + [n for n in web["notable_paths"] if n["line"] not in seen_lines]
        _preview_web(web, console)

        def nuclei_header(elapsed: float, log: str) -> str:
            percent = nuclei_percent(log)
            return _header(where, "step 2 of 3: nuclei", elapsed, _time_left(elapsed, typical["nuclei"], percent),
                           "running: CVE and misconfig checks" + (f", {percent}% done" if percent is not None else ""))

        step_started = time.monotonic()
        try:
            reason = run_nuclei(
                build_nuclei_targets(target_ip, data["services"]) + web["targets"],
                paths["nuclei_jsonl"], console, nuclei_header, budget["nuclei"])
        except RuntimeError as exc:
            console.print(f"[bold red]nuclei failed:[/bold red] {escape(str(exc))}")
            return 1
        data["target_ip"] = target_ip
        data["findings"] = [asdict(f) for f in p.parse_nuclei_jsonl(paths["nuclei_jsonl"])]
        data["nuclei_done"] = True
        if reason:
            console.print("[yellow]nuclei stopped early (time cap or Ctrl+C).[/yellow] Keeping what it found (-r to redo).")
        else:
            data["timings"]["nuclei"] = round(time.monotonic() - step_started)
        p.save_data_json(data, paths["data_json"])
        _preview_findings(data["findings"], console)

    os_tag = p.guess_os_tag(paths["scans_dir"])

    # recon.md is always the raw table (+ web enum), regardless of --mode
    web_md = webenum.web_enum_markdown(
        {"vhosts": data.get("vhosts", []), "api": data.get("api", {})}, data.get("api_swept", False))
    notables_md = r.render_notables_md(data.get("notables", []))
    recon_body = (r.render_recon_md(target_ip, data["services"])
                  + (f"\n{notables_md}" if notables_md else "") + (f"\n{web_md}" if web_md else ""))
    paths["recon_md"].write_text(recon_body, encoding="utf-8")

    if args.mode == "recon":
        checklist_md = recon_body
        provider = "none (recon mode)"
    else:
        try:
            router = LLMRouter(console)
            with console.status(f"[bold green]{where}[/bold green] · step 3 of 3: writing the report"):
                checklist_md, provider = r.generate_checklist_report(
                    router, args.mode, box_name, target_ip, data["services"], data["findings"],
                    data.get("notables", []),
                )
        except Exception as exc:  # noqa: BLE001 - surface any provider/config failure plainly
            console.print(f"[bold red]Report generation failed:[/bold red] {exc}")
            return 1

        data["top_leads"] = r.extract_top_lead_template_ids(checklist_md, data["findings"])

        if args.deep_dive and data["findings"]:
            target_finding = next(
                (f for f in data["findings"] if f["template_id"] in data["top_leads"]), data["findings"][0]
            )
            console.print("[dim]Running --deep-dive pass on the #1 top lead via Gemini Pro...[/dim]")
            deep = r.generate_deep_dive(LLMRouter(console), target_ip, target_finding)
            if deep:
                checklist_md += f"\n---\n\n## Deep Dive: {target_finding['name']}\n\n{deep}\n"

    if args.mode != "recon" and web_md:
        checklist_md += f"\n{web_md}"
    paths["checklist_md"].write_text(checklist_md, encoding="utf-8")
    paths["index_md"].write_text(r.render_index_md(box_name, target_ip, args.mode, os_tag), encoding="utf-8")

    data["mode_last_run"] = args.mode
    p.save_data_json(data, paths["data_json"])

    console.print(Markdown(checklist_md))

    elapsed = time.monotonic() - started
    console.print(
        Panel.fit(
            f"Box: [bold]{box_name}[/bold]\nMode: [bold]{args.mode}[/bold]"
            + (" (+deep-dive)" if args.deep_dive else "")
            + f"\nTime: {elapsed:.1f}s\nProvider: {provider if args.mode != 'recon' else '—'}\n"
            f"Report: [bold]{paths['checklist_md']}[/bold]",
            title="augur done",
            border_style="green",
        )
    )
    _ding(not args.no_sound)
    return 0


if __name__ == "__main__":
    sys.exit(main())
