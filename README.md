# Augur

One command, one shot: scan a single HTB/TryHackMe-style box with [AutoRecon](https://github.com/Tib3rius/AutoRecon)
+ [nuclei](https://github.com/projectdiscovery/nuclei), then have an LLM turn the raw findings into a
ranked, readable report, dropped straight into an Obsidian vault folder.

**Scope:** personal CTF/lab tool for boxes you're authorized to test (HTB, TryHackMe, your own lab).
Not for client, professional, or production pentest work.

## What it does

```
augur <IP> <Name>
```

| Flag | What it does |
|---|---|
| `-b`, `--box-name` | the box name, if you'd rather use a flag |
| `-m`, `--mode` | `recon`, `checklist` or `exploit` |
| `-d`, `--deep-dive` | extra Gemini Pro pass on the top lead |
| `-r`, `--rescan` | scan again even if this box already has results |
| `-svc`, `--skip-vpn-check` | don't check for a VPN first |
| `--difficulty` | `very-easy`…`insane`; shorter per-tool time caps for easier boxes (default `medium`) |
| `-t`, `--max-minutes` | override just AutoRecon's cap in minutes (0 = no cap); else `--difficulty` decides |
| `--no-sound` | don't play the finished-scan chime |
| `-a`, `--ask` | ask a question about an already-scanned box, grounded in its data (no scan) |
| `--domain` | vhost fuzzing base, e.g. `box.htb` (default: detect, else `.htb`) |
| `--api` | run the deeper API path sweep, not just the quick probe |
| `--no-vhost` | skip vhost enumeration and its /etc/hosts edits |
| `-o`, `--output-dir` | where box folders go |
| `-s`, `--setup` | output folder, default mode, API keys, command name |

1. **Scan** — runs AutoRecon in `--single-target` mode (nmap + full service enumeration), then runs
   nuclei against every discovered port for CVE/misconfig detection. If `Boxes/<Name>/` already has
   open ports on file, this step is skipped — so re-running with a different `--mode` is instant.
   A scan that found nothing is retried.
2. **Report** — an LLM ranks the open **services**, the real **nuclei findings**, and the high-signal
   lines AutoRecon's own tools already found — readable SMB shares, discovered web paths, nikto hits,
   anonymous access, leaked creds (the **Enumeration hits** section) — into one of three modes. It's told
   never to invent anything; every claim cites its exact service, finding, or `autorecon:<source>`:
   - `recon` — just the open services/ports/versions, no LLM call at all.
   - `checklist` *(default)* — a prioritized to-do list: what to try, in what order, and why.
   - `exploit` — names the vulnerability and spells out concrete attack steps/payloads. More
     aggressive reasoning, lab-only.
   - `--deep-dive` adds one extra, stronger pass (via Gemini Pro) on the #1 top lead.

## Output

```
Boxes/
  <BoxName>/
    index.md      # overview, YAML frontmatter + [[wiki-links]], drops into Obsidian's graph view
    checklist.md  # the generated report — whichever mode you ran, this is what you read
    recon.md      # raw service table, always regenerated, no LLM involved
    notes.md      # YOUR notes/writeup. Created empty on first run, never overwritten after
    data.json     # structured sidecar (host, findings, CVEs, top leads) for feeding other tools
    scans/        # raw AutoRecon + nuclei output, kept so you can sanity-check the LLM's claims
```

## Setup

You need two free API keys (no credit card for either):

| Provider | Get a key at | Used for |
|---|---|---|
| Groq | https://console.groq.com | the default/primary pass (`checklist`, `exploit`) |
| Gemini | https://aistudio.google.com/apikey | `--deep-dive`, and as an automatic fallback if Groq errors out |

`--mode recon` needs neither key — it never calls an LLM.

```bash
cp .env.example .env
# edit .env and paste in your key(s)
```

`.env` is for Docker (`--env-file` below). For native use, install the global command instead:

```bash
pipx install .       # after code changes: pipx install --force .
augur --setup        # output folder, default mode, API keys, your own command name
augur <IP> <Name>
```

`ctfrecon` and `ctf-recon` also still work. The extra name you pick in `--setup` is a link in `/usr/local/bin`
(that's the part that needs sudo). It refuses names already in use. To remove one:
`sudo rm /usr/local/bin/<name>`. `ctfr` isn't a default because
[another recon tool](https://github.com/UnaPibaGeek/ctfr) already uses it.

Run it without `sudo`; it asks for your password only for AutoRecon. Settings are saved in
`~/.config/ctf-recon/config.env` (mode 600). Reports go to `~/ctf-recon/Boxes` unless you change it.
Running `--setup` from a folder with a `.env` offers its keys as the values to keep.

Before scanning, it checks for a VPN tunnel interface (`tun*`/`wg*`) and asks you to confirm if it
doesn't find one — HTB/THM are only reachable over one, and a scan against a dead tunnel just burns
20+ minutes to tell you every port is filtered. Pass `--skip-vpn-check` to skip the check and the
prompt (e.g. for scripted runs, or if your VPN client uses an interface name this doesn't recognize).

While a scan runs, a header shows the box, the step, what's running and roughly how long is left.
AutoRecon doesn't report progress, so its estimate is the median of your own finished runs (15 minutes
for the first scan, nuclei included). nuclei's comes from its real percentage. Raw output goes to
`_autorecon_console.log` / `_nuclei_console.log` in the box's `scans/` folder.

**Ctrl+C once** stops the current step, keeps what it found and moves on. **Twice** quits. If you quit
during nuclei, the same command picks up there instead of repeating AutoRecon.

Each tool has a **time cap set by `--difficulty`** — easier boxes get shorter caps (very-easy ≈ 5 min
AutoRecon, insane ≈ 30). When a tool hits its cap it's stopped, the run moves to the next tool, and
finishes cleanly so you can `augur <ip> <box>` again later (or `-r` to redo) to go deeper. Override
just AutoRecon with `-t <minutes>` (`-t 0` = no cap); `--difficulty` still sets the rest.

The report is **printed in the terminal** when it's done, and a chime plays on completion (handy over
WSL2 — turn it off with `--no-sound`).

### Vhost + API enum

On any HTTP service that looks like it expects a hostname — a redirect or TLS-cert name, or real page
content; bare default IIS/Apache/nginx pages are skipped — it fuzzes virtual hosts with `ffuf`, using
the box name plus a bundled list. Found vhosts are **appended** to `/etc/hosts` (with a dated comment;
it never rewrites or removes anything) and folded into the nuclei scan. It also probes common API
paths on the IP and each vhost; if any respond it flags that in the report, and `--api` runs the full
path sweep. Needs `ffuf` (`sudo apt install ffuf`). Set the fuzz domain with `--domain box.htb`, or
turn the whole step off with `--no-vhost`. Each found vhost also gets a `feroxbuster` content sweep
(needs a wordlist: SecLists, dirb, or AutoRecon's), and the API probe baselines a random path to skip
soft-404 catch-alls.

### Asking about a box afterwards

```
augur <Name> --ask "what should I try first?"
```

Answers from that box's own saved recon data — services and real nuclei findings — with no internet
lookup. If the data doesn't cover what you asked, it says the recon missed it, that further testing is
needed, and points at where to look next, rather than guessing. Needs an API key like the report does.

## Docker quickstart

```bash
docker build -t ctf-recon .

docker run --rm -it \
  --env-file .env \
  -v "$(pwd)/Boxes:/app/Boxes" \
  ctf-recon 10.10.11.42 --box-name Fawn --mode checklist
```

That's it — `Boxes/Fawn/checklist.md` has your ranked report when it finishes.

### Example run, end to end

```bash
# First pass: scan + default checklist report
docker run --rm -it --env-file .env -v "$(pwd)/Boxes:/app/Boxes" \
  ctf-recon 10.10.11.42 --box-name Fawn

# Didn't need a rescan, just want exploit-mode detail instead — reuses the existing scan data:
docker run --rm -it --env-file .env -v "$(pwd)/Boxes:/app/Boxes" \
  ctf-recon 10.10.11.42 --box-name Fawn --mode exploit --deep-dive

# Box reset / IP changed, need fresh data:
docker run --rm -it --env-file .env -v "$(pwd)/Boxes:/app/Boxes" \
  ctf-recon 10.10.11.43 --box-name Fawn --rescan
```

Point Obsidian at the `Boxes/` folder (or symlink it into an existing vault) and each box shows up as
its own linked note with `index.md` as the hub.

## LLM routing

```
checklist / exploit report:  Groq (1 retry on 429/503)  ─fail─>  Gemini Pro  ─fail─>  Gemini Flash-Lite
--deep-dive pass:            always Gemini Pro directly (not an error fallback — you asked for it)
```

Model IDs live in `.env`, not in the code — Groq in particular has renamed/deprecated hosted models
every couple of months, so bumping `GROQ_MODEL` is a one-line change, not a code change.

## Notes

- `--single-target` is what makes AutoRecon write straight into `Boxes/<Name>/scans/` instead of
  `scans/<IP>/` — that's also why boxes are keyed by name, not IP: IPs change between sessions (HTB
  resets, THM re-spawns), names don't.
- `notes.md` is yours. The tool creates it empty (or with a bare `## Steps` / `## Flags` skeleton) the
  first time, and never touches it again on reruns.
- The container runs as root (same as a bare-metal Kali install) so nmap can do raw-socket SYN scans —
  normal `docker run` already grants `CAP_NET_RAW`, no `--privileged` needed.
