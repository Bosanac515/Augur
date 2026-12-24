"""vpn_appears_connected's interface detection, and _run_with_progress's logging/return shape."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctfrecon.scanner import (
    _run_with_progress,
    autorecon_running,
    nuclei_percent,
    vpn_appears_connected,
)


class TestVpnDetection(unittest.TestCase):
    def test_true_when_a_tun_interface_exists(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(
                returncode=0, stdout="lo               UNKNOWN\neth0             UP\ntun0             UNKNOWN\n")):
            self.assertTrue(vpn_appears_connected())

    def test_false_when_no_tun_or_wg_interface(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(
                returncode=0, stdout="lo               UNKNOWN\neth0             UP\n")):
            self.assertFalse(vpn_appears_connected())

    def test_missing_ip_command_gives_benefit_of_the_doubt(self):
        with mock.patch("subprocess.run", side_effect=FileNotFoundError):
            self.assertTrue(vpn_appears_connected())


class TestRunWithProgress(unittest.TestCase):
    def test_streams_output_to_log_and_reports_returncode(self):
        with tempfile.TemporaryDirectory() as d:
            log_path = Path(d) / "run.log"
            result, reason = _run_with_progress(
                ["python3", "-c", "print('hello'); import sys; sys.exit(3)"],
                mock.MagicMock(), log_path, lambda elapsed, log: "",
            )
            self.assertIsNone(reason)
            self.assertEqual(result.returncode, 3)
            self.assertIn("hello", log_path.read_text())
            self.assertEqual(result.stderr, result.stdout)

    def _interrupt(self, presses):
        """Runs a sleeping child; each header refresh stands in for one Ctrl+C."""
        with tempfile.TemporaryDirectory() as d, \
                mock.patch("time.sleep", side_effect=[KeyboardInterrupt] * presses + [None] * 10**6):
            return _run_with_progress(["sleep", "1"], mock.MagicMock(), Path(d) / "l", lambda e, log: "")

    def test_one_ctrl_c_skips_and_two_quit(self):
        self.assertEqual(self._interrupt(1)[1], "interrupt")
        with self.assertRaises(KeyboardInterrupt):
            self._interrupt(2)

    def test_time_cap_auto_stops_the_process(self):
        with tempfile.TemporaryDirectory() as d:
            result, reason = _run_with_progress(
                ["sleep", "30"], mock.MagicMock(), Path(d) / "l", lambda e, log: "", max_seconds=0.1)
            self.assertEqual(reason, "timecap")
            self.assertNotEqual(result.returncode, 0)  # SIGINT killed it, didn't finish


class TestHeaderData(unittest.TestCase):
    def test_autorecon_running_uses_latest_line_and_strips_control_codes(self):
        log = ("[*] 13:23:05 - There are 2 scans still running against 10.0.0.5: all-tcp-ports, top-100-udp-ports\n"
               "[*] 13:23:10 - There is \x1b[33m1\x1b[39m scan still running against 10.0.0.5: tcp/80/ht\x07tp[red]/nikto\n")
        self.assertEqual(autorecon_running(log), ["nikto (80)"])
        self.assertEqual(autorecon_running("[*] Scanning target 10.0.0.5"), [])

    def test_nuclei_percent(self):
        self.assertEqual(nuclei_percent('{"percent":"3"}\n{"hosts":"1","percent":"41","total":"9"}\n'), 41)
        self.assertEqual(nuclei_percent('{"percent":"130"}'), 100)
        self.assertIsNone(nuclei_percent("nothing yet"))


if __name__ == "__main__":
    unittest.main()
