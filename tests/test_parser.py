"""Self-check for the parsing logic -- the one part of this tool that runs unsupervised on
whatever AutoRecon/nuclei happen to emit. Run with: python -I -m unittest discover -s tests
"""
import json
import tempfile
import unittest
from pathlib import Path

from ctfrecon import parser, report
from ctfrecon.scanner import (
    ValidationError,
    build_nuclei_targets,
    validate_box_name,
    validate_target_ip,
)

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.10.11.42" addrtype="ipv4"/>
    <os>
      <osmatch name="Linux 5.X" accuracy="93"/>
    </os>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1" extrainfo="Ubuntu"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.18.0" tunnel=""/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0" tunnel="ssl"/>
      </port>
      <port protocol="tcp" portid="9999">
        <state state="closed"/>
        <service name="unknown"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

NUCLEI_JSONL = "\n".join(
    [
        json.dumps(
            {
                "template-id": "CVE-2021-41773",
                "info": {
                    "name": "Apache Path Traversal",
                    "severity": "critical",
                    "tags": ["cve", "rce"],
                    "classification": {"cve-id": ["CVE-2021-41773"]},
                    "description": "Path traversal leading to RCE.",
                },
                "matched-at": "http://10.10.11.42:80/icons/.%2e/",
                "type": "http",
            }
        ),
        json.dumps(
            {
                "template-id": "ssh-sha1-hostkey",
                "info": {"name": "SSH weak host key", "severity": "info", "tags": ["ssh"]},
                "matched-at": "10.10.11.42:22",
                "type": "network",
            }
        ),
        "",  # trailing blank line, like a real jsonl file
    ]
)


class TestParsing(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.scans_dir = Path(self.tmp.name) / "scans"
        (self.scans_dir / "xml").mkdir(parents=True)
        (self.scans_dir / "xml" / "_full_tcp_nmap.xml").write_text(NMAP_XML)
        self.nuclei_path = self.scans_dir / "nuclei_findings.jsonl"
        self.nuclei_path.write_text(NUCLEI_JSONL)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_nmap_xml_finds_only_open_ports(self):
        services = parser.parse_nmap_xml_dir(self.scans_dir)
        ports = {s.port for s in services}
        self.assertEqual(ports, {22, 80, 443})  # 9999 was "closed", must be excluded
        https_svc = next(s for s in services if s.port == 443)
        self.assertTrue(https_svc.tls)

    def test_guess_os_tag(self):
        self.assertEqual(parser.guess_os_tag(self.scans_dir), "linux")

    def test_parse_nuclei_jsonl_sorts_by_severity_and_skips_blank_lines(self):
        findings = parser.parse_nuclei_jsonl(self.nuclei_path)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].severity, "critical")  # critical ranks above info
        self.assertEqual(findings[0].cves, ["CVE-2021-41773"])

    def test_parse_nuclei_jsonl_missing_file_returns_empty(self):
        self.assertEqual(parser.parse_nuclei_jsonl(self.scans_dir / "nope.jsonl"), [])

    def test_build_nuclei_targets_splits_http_vs_raw(self):
        services = [s.__dict__ for s in parser.parse_nmap_xml_dir(self.scans_dir)]
        targets = build_nuclei_targets("10.10.11.42", services)
        self.assertIn("http://10.10.11.42:80", targets)
        self.assertIn("https://10.10.11.42:443", targets)
        self.assertIn("10.10.11.42:22", targets)

    def test_extract_top_lead_template_ids(self):
        findings = [f.__dict__ for f in parser.parse_nuclei_jsonl(self.nuclei_path)]
        markdown = "## Top Leads\n- (nuclei: CVE-2021-41773, http://...)\n## Findings\n..."
        ids = report.extract_top_lead_template_ids(markdown, findings)
        self.assertEqual(ids, ["CVE-2021-41773"])


class TestValidation(unittest.TestCase):
    def test_rejects_non_ip(self):
        with self.assertRaises(ValidationError):
            validate_target_ip("not-an-ip")

    def test_accepts_ip(self):
        self.assertEqual(validate_target_ip("10.10.11.42"), "10.10.11.42")

    def test_rejects_path_traversal_box_name(self):
        with self.assertRaises(ValidationError):
            validate_box_name("../../etc")

    def test_accepts_normal_box_name(self):
        self.assertEqual(validate_box_name("Fawn-2"), "Fawn-2")



class TestNotables(unittest.TestCase):
    def test_extracts_high_signal_and_drops_noise(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "scans" / "scans"
            (root / "tcp445").mkdir(parents=True)
            (root / "tcp80").mkdir(parents=True)
            (root / "tcp445" / "smbmap-share-permissions.txt").write_text(
                "[\\] Enumerating shares...\n\tADMIN$\tNO ACCESS\n\tbackups\tREAD ONLY\n"
                "\tIPC$\tREAD ONLY\tRemote IPC\n")
            (root / "tcp80" / "tcp_80_http_nikto.txt").write_text(
                "+ Server: nginx\n+ [013] /: Suggested security header missing: x\n+ /admin/: login found\n")
            (root / "_manual_commands.txt").write_text("smbmap -H x\n")  # must be ignored
            lines = [n["line"] for n in parser.parse_autorecon_notables(Path(d) / "scans")]
        self.assertIn("backups READ ONLY", lines)
        self.assertIn("/admin/: login found", lines)
        self.assertFalse(any("IPC$" in ln or "ADMIN$" in ln for ln in lines))  # default shares dropped
        self.assertFalse(any("security header" in ln for ln in lines))         # nikto noise dropped
        self.assertFalse(any("smbmap -H" in ln for ln in lines))               # _manual_commands skipped


if __name__ == "__main__":
    unittest.main()
