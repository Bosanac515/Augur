"""Self-check for config loading and --setup. Run with: python -I -m unittest discover -s tests"""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

from ctfrecon import cli
from ctfrecon.cli import _add_command_name, _load_config, _read_env_file, run_setup
from ctfrecon.parser import Service


class TestConfig(unittest.TestCase):
    def test_loads_keys_and_skips_comments_blanks(self):
        with tempfile.TemporaryDirectory() as d:
            env_path = Path(d) / ".env"
            env_path.write_text(
                "# comment\n\nGROQ_API_KEY=abc123\nGEMINI_API_KEY=\"quoted-value\"\n", encoding="utf-8"
            )
            for key in ("GROQ_API_KEY", "GEMINI_API_KEY"):
                os.environ.pop(key, None)
            try:
                _load_config(env_path)
                self.assertEqual(os.environ["GROQ_API_KEY"], "abc123")
                self.assertEqual(os.environ["GEMINI_API_KEY"], "quoted-value")
            finally:
                os.environ.pop("GROQ_API_KEY", None)
                os.environ.pop("GEMINI_API_KEY", None)

    def test_does_not_override_real_env_var(self):
        with tempfile.TemporaryDirectory() as d:
            env_path = Path(d) / ".env"
            env_path.write_text("GROQ_API_KEY=from_dotenv\n", encoding="utf-8")
            os.environ["GROQ_API_KEY"] = "from_shell"
            try:
                _load_config(env_path)
                self.assertEqual(os.environ["GROQ_API_KEY"], "from_shell")
            finally:
                os.environ.pop("GROQ_API_KEY", None)

    def test_missing_file_is_a_noop(self):
        _load_config(Path("/nonexistent/.env"))  # must not raise

    def test_ignores_keys_outside_allowlist(self):
        with tempfile.TemporaryDirectory() as d:
            env_path = Path(d) / ".env"
            env_path.write_text("LD_PRELOAD=/tmp/evil.so\nPATH=/tmp\n", encoding="utf-8")
            self.assertEqual(_read_env_file(env_path), {})

    def test_setup_saves_private_config(self):
        with tempfile.TemporaryDirectory() as d:
            cfg, out = Path(d) / "cfg" / "config.env", Path(d) / "out"
            with mock.patch("builtins.input", side_effect=[str(out), "bogus", "exploit"]), \
                    mock.patch("getpass.getpass", side_effect=["k1", ""]), mock.patch("builtins.print"), \
                    mock.patch("ctfrecon.cli._add_command_name"):
                run_setup(cfg)
            saved = _read_env_file(cfg)
            self.assertEqual(saved["CTF_RECON_MODE"], "exploit")
            self.assertNotIn("CTF_RECON_MAX_MINUTES", saved)  # must not override -dif
            self.assertEqual(saved["GROQ_API_KEY"], "k1")
            self.assertEqual(saved["CTF_RECON_OUTPUT_DIR"], str(out.resolve()))
            self.assertEqual(cfg.stat().st_mode & 0o777, 0o600)


class TestCommandName(unittest.TestCase):
    def test_rejects_unsafe_and_taken_names_then_links(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "augur"
            target.touch()
            real_run, sudo_calls = subprocess.run, []

            def fake_run(cmd, **kw):
                if cmd[0] != "sudo":
                    return real_run(cmd, **kw)
                sudo_calls.append(cmd)
                return mock.Mock(returncode=0)

            # unsafe, option-like, on PATH, shell builtin, then a free one
            names = ["x;id", "-f", "ls", "cd", "zz-free-name"]
            with mock.patch("sys.executable", str(Path(d) / "python")), \
                    mock.patch("builtins.input", side_effect=names), mock.patch("builtins.print"), \
                    mock.patch("subprocess.run", side_effect=fake_run):
                _add_command_name()
            self.assertEqual(
                sudo_calls, [["sudo", "ln", "-s", "--", str(target), "/usr/local/bin/zz-free-name"]])


class TestRuns(unittest.TestCase):
    def _run(self, d, services):
        box = Path(d) / "Box"
        box.mkdir()
        (box / "data.json").write_text(json.dumps({"services": services, "findings": []}))
        with mock.patch("ctfrecon.cli.run_autorecon", return_value=False) as scan:
            rc = cli.main(["10.0.0.5", "--box-name", "Box", "--mode", "recon", "--output-dir", d, "--skip-vpn-check"])
        self.assertEqual(rc, 0)
        return scan

    def test_empty_scan_is_retried_but_real_one_is_reused(self):
        with tempfile.TemporaryDirectory() as d:
            self._run(d, []).assert_called_once()
        with tempfile.TemporaryDirectory() as d:
            self._run(d, [{"port": 80, "protocol": "tcp", "service_name": "http", "product": "",
                         "version": "", "extra_info": ""}]).assert_not_called()

    def test_box_name_forms(self):
        for argv in (["10.0.0.5", "Box"], ["10.0.0.5", "-b", "Box"], ["10.0.0.5", "-svc", "Box"], ["-m", "recon", "10.0.0.5", "Box"]):
            with self.subTest(argv), tempfile.TemporaryDirectory() as d, \
                    mock.patch("ctfrecon.cli.vpn_appears_connected", return_value=True), \
                    mock.patch("ctfrecon.cli.run_autorecon", return_value=False):
                self.assertEqual(cli.main([*argv, "-m", "recon", "-o", d]), 0)
                self.assertTrue((Path(d) / "Box" / "recon.md").exists())

    def test_quitting_in_nuclei_keeps_ports_and_resumes_there(self):
        svc = Service(80, "tcp", "http", "nginx", "1.0", None)
        argv = ["10.0.0.5", "Box", "-m", "recon", "-svc", "-o"]
        with tempfile.TemporaryDirectory() as d, \
                mock.patch("ctfrecon.cli.p.parse_nmap_xml_dir", return_value=[svc]), \
                mock.patch("ctfrecon.cli.webenum.run_web_enum",
                           return_value={"vhosts": [], "targets": [], "api": {}, "api_recommended": False, "notable_paths": []}), \
                mock.patch("ctfrecon.cli.run_autorecon", return_value=False) as scan, \
                mock.patch("ctfrecon.cli.run_nuclei", side_effect=[KeyboardInterrupt, False]) as nuclei:
            self.assertEqual(cli.main([*argv, d]), 130)
            self.assertEqual(cli.main([*argv, d]), 0)
            self.assertEqual((scan.call_count, nuclei.call_count), (1, 2))
            self.assertEqual(cli.main([*argv, d]), 0)  # finished: nothing left to run
            self.assertEqual((scan.call_count, nuclei.call_count), (1, 2))

    def test_time_left(self):
        self.assertEqual(cli._time_left(60, 300, later=30), "about 4:30 left")
        self.assertEqual(cli._time_left(60, 300, percent=50), "about 1:00 left")
        self.assertEqual(cli._time_left(301, 300), "taking longer than usual")
        self.assertEqual(cli._time_left(60, 300, percent=100), "finishing up")

    def test_typical_seconds_learns_from_past_runs(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(cli._typical_seconds(Path(d)), cli.FIRST_GUESS)
            for i, text in enumerate(['{"timings": {"autorecon": 100}}', '{"timings": {"autorecon": 300}}', "{}", "broken"]):
                (Path(d) / str(i)).mkdir()
                (Path(d) / str(i) / "data.json").write_text(text)
            self.assertEqual(cli._typical_seconds(Path(d)), {"autorecon": 200, "nuclei": 300})

    def test_refuses_to_run_under_sudo(self):
        with mock.patch.dict(os.environ, {"SUDO_USER": "aden"}), mock.patch("os.geteuid", return_value=0), \
                mock.patch("sys.stderr"), self.assertRaises(SystemExit):
            cli.main(["--setup"])



class TestBudgetsAndDing(unittest.TestCase):
    _WEB: ClassVar[dict] = {"vhosts": [], "targets": [], "api": {}, "api_recommended": False, "notable_paths": []}

    def test_difficulty_sets_each_tool_cap(self):
        svc = Service(80, "tcp", "http", "nginx", "1.0", None)
        with tempfile.TemporaryDirectory() as d, \
                mock.patch("ctfrecon.cli.vpn_appears_connected", return_value=True), \
                mock.patch("ctfrecon.cli.p.parse_nmap_xml_dir", return_value=[svc]), \
                mock.patch("ctfrecon.cli.webenum.run_web_enum", return_value=self._WEB) as web, \
                mock.patch("ctfrecon.cli.run_autorecon", return_value=None) as scan, \
                mock.patch("ctfrecon.cli.run_nuclei", return_value=None) as nuclei:
            cli.main(["10.0.0.5", "Box", "-m", "recon", "-svc", "--difficulty", "very-easy", "-o", d])
        self.assertEqual(scan.call_args.args[4], 300)       # AutoRecon cap (seconds)
        self.assertEqual(nuclei.call_args.args[4], 180)     # nuclei cap
        self.assertEqual(web.call_args.args[5], 120)        # vhost (ffuf) cap
        self.assertEqual(web.call_args.kwargs["ferox_seconds"], 180)

    def test_max_minutes_overrides_only_autorecon(self):
        svc = Service(80, "tcp", "http", "nginx", "1.0", None)
        with tempfile.TemporaryDirectory() as d, \
                mock.patch("ctfrecon.cli.vpn_appears_connected", return_value=True), \
                mock.patch("ctfrecon.cli.p.parse_nmap_xml_dir", return_value=[svc]), \
                mock.patch("ctfrecon.cli.webenum.run_web_enum", return_value=self._WEB), \
                mock.patch("ctfrecon.cli.run_autorecon", return_value=None) as scan, \
                mock.patch("ctfrecon.cli.run_nuclei", return_value=None) as nuclei:
            cli.main(["10.0.0.5", "Box", "-m", "recon", "-svc", "--difficulty", "very-easy", "-t", "9", "-o", d])
        self.assertEqual(scan.call_args.args[4], 540)       # -t 9 overrides AutoRecon
        self.assertEqual(nuclei.call_args.args[4], 180)     # nuclei still from difficulty

    def test_numeric_difficulty_maps_to_names(self):
        self.assertEqual(cli.build_arg_parser().parse_args(["1.2.3.4", "B", "-dif", "1"]).difficulty, "very-easy")
        self.assertEqual(cli.build_arg_parser().parse_args(["1.2.3.4", "B", "-dif", "5"]).difficulty, "insane")
        self.assertEqual(cli.build_arg_parser().parse_args(["1.2.3.4", "B", "--difficulty", "hard"]).difficulty, "hard")
        with self.assertRaises(SystemExit):
            cli.build_arg_parser().parse_args(["1.2.3.4", "B", "-dif", "9"])

    def test_ding_prefers_powershell_and_falls_back(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0)) as run:
            cli._ding(True)
        self.assertEqual(run.call_args.args[0][0], "powershell.exe")
        with mock.patch("subprocess.run") as run2:
            cli._ding(False)
        run2.assert_not_called()
        with mock.patch("subprocess.run", side_effect=FileNotFoundError), mock.patch("builtins.print") as pr:
            cli._ding(True)  # no powershell: ASCII bell, no raise
        pr.assert_called_once()

if __name__ == "__main__":
    unittest.main()
