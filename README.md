<p align="center">
  <img src="docs/banner.svg" alt="Augur: reads the signs a box gives off" width="100%">
</p>

<p align="center">
  <b>One command from a box's IP to a ranked list of what to try first.</b><br>
  For HackTheBox and TryHackMe style machines you're authorized to test.
</p>

<p align="center">
  <a href="https://github.com/Bosanac515/Augur/actions/workflows/tests.yml"><img src="https://github.com/Bosanac515/Augur/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/platform-Kali%20%7C%20Linux-557C94?logo=kalilinux&logoColor=white" alt="Kali and Linux">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#flags">Flags</a> ·
  <a href="#output">Output</a> ·
  <a href="#safety">Safety</a> ·
  <a href="#faq">FAQ</a>
</p>

<p align="center">
  <img src="docs/demo.svg" alt="Augur output for one box: the open Redis port and three ranked leads, each with its evidence and next command" width="100%">
</p>
<p align="center"><sub>Real output from a run against HTB's Redeemer, trimmed to the top leads.</sub></p>

> [!IMPORTANT]
> For CTF and lab boxes only. Not for client, professional, or production pentest work.

## Why Augur

Recon on an easy box is the same ritual every time: scan, enumerate, run a CVE scanner, then dig
through a pile of text files. Augur runs the ritual and reads the pile for you.

- **Ranks more than CVEs.** Easy boxes often trip no scanner at all, so open services, readable shares,
  web paths and anonymous logins count as leads too.
- **Shows its evidence.** Each lead cites the service, nuclei finding or AutoRecon file behind it, and the
  raw output is kept so you can check.
- **Doesn't run forever.** Time caps scale with box difficulty, and Ctrl+C skips a step without losing it.

## How it works

```mermaid
flowchart LR
    A(["IP + box name"]) --> B["AutoRecon<br/>ports and services"]
    B --> C["vhost and API enum<br/>ffuf, feroxbuster"]
    C --> D["nuclei<br/>CVEs and misconfigs"]
    D --> E["LLM<br/>ranks the leads"]
    E --> F[("Box folder<br/>Markdown + JSON")]
```

## Features

| Feature | What you get |
|---|---|
| **Three report modes** | `recon` (no AI), `checklist` (default), `exploit` (names the vulnerability and the attack steps) |
| **Ask about a box** | `--ask` answers from that box's saved data, and says so when the data doesn't cover it |
| **Vhost and API enum** | Runs when a web service hints at a hostname; adds found lab domains to `/etc/hosts` |
| **Live progress** | What's running, elapsed time and a rough time left, with a chime when done |
| **Resumable** | Rerunning a box reuses its scan, and picks up at nuclei if you quit there |
| **Obsidian ready** | One folder per box, wiki-linked, with a `notes.md` it never overwrites |

## Install

Kali is the easiest place to run it, including under WSL2.

```bash
sudo apt install autorecon nuclei ffuf feroxbuster seclists pipx
pipx ensurepath          # once, then open a new terminal

git clone https://github.com/Bosanac515/Augur.git
cd Augur
pipx install .
augur --setup            # report folder, default mode, API keys, an extra command name
```

Both API keys are free. `recon` mode needs neither.

| Key | Get it at | Used for |
|---|---|---|
| Groq | <https://console.groq.com> | the main report and `--ask` |
| Gemini | <https://aistudio.google.com/apikey> | `--deep-dive`, and as the fallback if Groq fails |

To update: `git pull && pipx install --force .`

## Usage

Connect your HTB or THM VPN, then:

```bash
augur 10.10.11.42 Fawn                        # scan and report
augur 10.10.11.42 Fawn -dif 1                 # easy box, shorter time caps
augur 10.10.11.42 Fawn -m exploit             # same scan data, more direct report
augur Fawn --ask "what should I try first?"   # no scan, answers from saved data
augur 10.10.11.43 Fawn -r                     # box reset or new IP, scan again
```

`ctfrecon` and `ctf-recon` work as aliases. Run it without `sudo`; it asks for your password when a
step needs it.

**Ctrl+C once** skips to the next step and keeps what was found. **Twice** quits.

## Flags

| Flag | What it does |
|---|---|
| `-dif`, `--difficulty` `1-5` | time caps by box difficulty (default `3`) |
| `-m`, `--mode` | `recon`, `checklist` or `exploit` |
| `-a`, `--ask` | question about an already scanned box |
| `-d`, `--deep-dive` | extra Gemini Pro pass on the top nuclei finding, if there is one |
| `-r`, `--rescan` | scan again even if results exist |
| `--domain` | the box's domain, such as `box.htb` (default: detect, else `.htb`) |
| `--api` | full API path sweep instead of the quick probe |
| `--no-vhost` | skip vhost enum and leave `/etc/hosts` alone |
| `-t`, `--max-minutes` | override AutoRecon's time cap (`0` = none) |
| `-o`, `--output-dir` | where box folders go (default `~/ctf-recon/Boxes`) |
| `-svc`, `--skip-vpn-check` | don't look for a VPN interface first |
| `--no-sound` | no chime at the end |
| `-b`, `--box-name` | box name as a flag |
| `-s`, `--setup` | run setup |

| `-dif` | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| AutoRecon cap (min) | 5 | 8 | 12 | 20 | 30 |
| nuclei cap (min) | 3 | 4 | 6 | 8 | 10 |

## Output

```
Boxes/
  Fawn/
    index.md       # overview with frontmatter and wiki links
    checklist.md   # the report, also printed in your terminal
    recon.md       # raw services and enumeration hits, no AI involved
    notes.md       # yours, created empty and never overwritten
    data.json      # the same data, structured
    scans/         # raw AutoRecon and nuclei output
```

## Safety

- **What leaves your machine:** in `checklist` and `exploit` modes, `--ask` and `--deep-dive`, the box's IP,
  services, findings and notable lines go to Groq or Gemini. Those lines can include credentials found on the
  box. `-m recon` sends nothing to an AI provider.
- **`/etc/hosts`:** lines are only appended, never edited or removed. Since hostnames come from the box, only
  lab endings (`.htb`, `.thm`, `.local` and similar) or names under your own `--domain` are accepted.
- **sudo:** used for AutoRecon, the `/etc/hosts` append, and the optional extra command name.
- **Keys:** saved to `~/.config/ctf-recon/config.env`, readable only by you.
- **AI output can be wrong.** Check a lead against `scans/` before spending an hour on it.

## FAQ

<details>
<summary><b>It says there's no VPN, but I'm connected</b></summary>

It looks for a `tun*` or `wg*` interface. If your client names it something else, pass `-svc`.
</details>

<details>
<summary><b>The scan hit its time cap</b></summary>

Results so far are kept. Run again with a higher `-dif`, or `-t 0`, plus `-r`.
</details>

<details>
<summary><b>Why is the time left only a rough guess?</b></summary>

AutoRecon reports no progress, so Augur uses the median of your own past runs. nuclei's figure comes from
its real percentage.
</details>

<details>
<summary><b>Can I use Docker?</b></summary>

There is a `Dockerfile`, but native install is the supported way. The image is untested and doesn't include
ffuf or feroxbuster.

```bash
cp .env.example .env     # add your keys
docker build -t augur .
docker run --rm -it --env-file .env -v "$(pwd)/Boxes:/app/Boxes" augur 10.10.11.42 Fawn
```
</details>

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install .
.venv/bin/python -m unittest discover -s tests -t .
```

## Built on

[AutoRecon](https://github.com/Tib3rius/AutoRecon), [nuclei](https://github.com/projectdiscovery/nuclei),
[ffuf](https://github.com/ffuf/ffuf), [feroxbuster](https://github.com/epi052/feroxbuster) and
[Rich](https://github.com/Textualize/rich).

## License

[MIT](LICENSE)
