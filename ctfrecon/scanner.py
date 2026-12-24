"""Shells out to AutoRecon and nuclei. No shell=True, no string-built commands: every argument
is a validated, separate list element, so a hostile box name or target can't inject anything.
"""
from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import signal
import subprocess
import time
from pathlib import Path

BOX_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class ValidationError(ValueError):
    pass


def vpn_appears_connected() -> bool:
    """Best-effort check for a VPN tunnel interface (tun*/wg*): HTB/THM are only reachable over
    one, so if none exists, a scan is about to find nothing for ~20+ minutes. Checks for the
    interface's existence, not its link state -- OpenVPN tunnel devices commonly report state
    UNKNOWN rather than UP even while fully working, so state isn't a reliable signal here.
    Returns True (benefit of the doubt) if this can't be determined, e.g. not on Linux or `ip`
    is missing -- that alone should never block a scan.
    """
    try:
        result = subprocess.run(["ip", "-brief", "link", "show"], capture_output=True, text=True, timeout=5, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return True
    if result.returncode != 0:
        return True
    return any(
        line.split()[0].startswith(("tun", "wg")) for line in result.stdout.splitlines() if line.strip()
    )


def _clock(seconds: float) -> str:
    return f"{int(seconds) // 60}:{int(seconds) % 60:02d}"


def _run_with_progress(cmd: list[str], console, log_path: Path, header, max_seconds: float | None = None) -> tuple[subprocess.CompletedProcess, str | None]:
    """Runs cmd with a live header, streaming its output to log_path (a pipe could fill up and
    deadlock a verbose tool). `header(elapsed, log_text)` returns the text to show.
    Returns (result, reason): reason is None if it finished, "interrupt" if Ctrl+C skipped it
    (a second Ctrl+C raises KeyboardInterrupt), or "timecap" if it ran past max_seconds and was
    auto-stopped. Either stop keeps whatever the tool wrote so far.
    """
    start = time.monotonic()
    reason = None
    with open(log_path, "w", encoding="utf-8") as log_fh:
        # stdin is detached because sudo otherwise swallows Ctrl+C and only the child sees it.
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log_fh, stderr=subprocess.STDOUT)
        with console.status("Starting...", spinner="dots") as status:
            while proc.poll() is None:
                try:
                    elapsed = time.monotonic() - start
                    if max_seconds and reason is None and elapsed > max_seconds:
                        reason = "timecap"
                        proc.send_signal(signal.SIGINT)  # AutoRecon catches this and kills its own children
                    status.update("[yellow]Wrapping up (Ctrl+C again to quit)..." if reason else header(
                        elapsed, log_path.read_text(encoding="utf-8", errors="replace")))
                    time.sleep(1)
                except KeyboardInterrupt:  # the child got the same Ctrl+C from the terminal
                    if reason:
                        with contextlib.suppress(subprocess.TimeoutExpired):
                            proc.wait(timeout=10)  # let it die before its files are handed back
                        raise
                    reason = "interrupt"
    output = log_path.read_text(encoding="utf-8", errors="replace")
    return subprocess.CompletedProcess(cmd, proc.returncode, output, output), reason


def autorecon_running(log_text: str) -> list[str]:
    """What AutoRecon is running now, from its latest heartbeat line: ['nikto (80)', ...]."""
    beats = re.findall(r"still running against \S+: (.+)", re.sub(r"\x1b\[[0-9;]*m", "", log_text))
    if not beats:
        return []
    running = []
    for tag in beats[-1].split(", "):
        parts = re.sub(r"[^\w/.-]", "", tag).split("/")  # service names come from the target: keep them plain
        running.append(f"{parts[-1]} ({parts[1]})" if len(parts) > 2 else parts[-1])
    return running


def nuclei_percent(log_text: str) -> int | None:
    """Nuclei's own progress, from its latest --stats-json line."""
    found = re.findall(r'"percent":\s*"?(\d+)', log_text)
    return min(int(found[-1]), 100) if found else None


def validate_target_ip(value: str) -> str:
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValidationError(
            f"'{value}' isn't a valid IP address. This tool scans a single IP (per-box scope, HTB/THM-style)."
        ) from exc
    return value


def validate_box_name(value: str) -> str:
    if not BOX_NAME_RE.match(value):
        raise ValidationError(
            f"--box-name '{value}' must be letters, numbers, '-' or '_' only (it becomes a folder name)."
        )
    return value


def run_autorecon(target_ip: str, scans_dir: Path, console, header, max_seconds: float | None = None) -> str | None:
    """Runs `autorecon <ip> --single-target -o scans_dir`, so results land directly in scans_dir
    instead of scans_dir/<ip>/ (that's what --single-target buys us for a one-box-per-folder layout).
    Returns the stop reason (see _run_with_progress), or None if it finished on its own.
    """
    scans_dir.mkdir(parents=True, exist_ok=True)
    cmd = ["autorecon", target_ip, "--single-target", "-o", str(scans_dir),
           "-v", "--heartbeat", "5", "--disable-keyboard-control"]  # display only: feeds the live header
    # Only AutoRecon needs root (SYN/UDP scans); keys, reports and the LLM calls stay unprivileged.
    elevate = hasattr(os, "geteuid") and os.geteuid() != 0
    if elevate:
        if subprocess.run(["sudo", "-v"], check=False).returncode != 0:  # prompt before the spinner hides it
            raise RuntimeError("sudo is needed for AutoRecon's raw-socket scans.")
        cmd = ["sudo", *cmd]
    try:
        result, reason = _run_with_progress(cmd, console, scans_dir / "_autorecon_console.log", header, max_seconds)
    except FileNotFoundError as exc:
        raise RuntimeError(
            "'autorecon' isn't on PATH. Run this inside the provided Docker image, or install it "
            "yourself (see README)."
        ) from exc
    finally:
        if elevate:  # hand root-owned scan files back to you, even if the scan failed
            owner = f"{os.getuid()}:{os.getgid()}"
            subprocess.run(["sudo", "chown", "-R", "--", owner, str(scans_dir)], check=False)
    if result.returncode != 0 and reason is None:
        raise RuntimeError(
            f"AutoRecon exited with code {result.returncode}.\n--- stderr (tail) ---\n"
            + "\n".join(result.stderr.splitlines()[-20:])
        )
    return reason


def build_nuclei_targets(target_ip: str, services: list) -> list[str]:
    """Web-ish services get http(s):// URLs (what nuclei's http templates expect); everything
    else is passed as bare ip:port so nuclei's non-http (network/tcp) templates can still match.
    """
    targets: list[str] = []
    for svc in services:
        name = (svc.get("service_name") or "").lower()
        host_port = f"{target_ip}:{svc['port']}"
        if "http" in name:
            targets.append(f"{'https' if svc.get('tls') else 'http'}://{host_port}")
        else:
            targets.append(host_port)
    return targets


def run_nuclei(targets: list[str], output_jsonl: Path, console, header, max_seconds: float | None = None) -> str | None:
    """Returns the stop reason (see _run_with_progress), or None if it finished."""
    if not targets:
        return None
    output_jsonl.unlink(missing_ok=True)  # a skipped rescan must not show the last run's findings
    targets_file = output_jsonl.parent / "_nuclei_targets.txt"
    targets_file.write_text("\n".join(targets), encoding="utf-8")
    cmd = [
        "nuclei",
        "-l", str(targets_file),
        "-jsonl-export", str(output_jsonl),
        "-omit-raw",
        "-silent",
        "-stats", "-stats-json",  # display only: feeds the live header
    ]
    try:
        result, reason = _run_with_progress(cmd, console, output_jsonl.parent / "_nuclei_console.log", header, max_seconds)
    except FileNotFoundError as exc:
        raise RuntimeError(
            "'nuclei' isn't on PATH. Run this inside the provided Docker image, or install it "
            "yourself (see README)."
        ) from exc
    # nuclei returns non-zero on "no templates matched" in some versions; that's not a failure
    # for us, so only surface it if the targets file genuinely couldn't be processed at all.
    if result.returncode != 0 and reason is None and not output_jsonl.exists():
        raise RuntimeError(
            f"nuclei exited with code {result.returncode} and wrote no output.\n--- stderr (tail) ---\n"
            + "\n".join(result.stderr.splitlines()[-20:])
        )
    return reason
