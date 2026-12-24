"""main() asks before scanning if no VPN tunnel interface is found, unless --skip-vpn-check
is passed. Uses --mode recon and mocks run_autorecon so no real binaries are needed."""
import tempfile
import unittest
from unittest import mock

from ctfrecon import cli


def _run(output_dir, extra_args=()):
    return cli.main(["10.0.0.5", "--box-name", "VpnTest", "--mode", "recon",
                      "--output-dir", output_dir, *extra_args])


class TestVpnPrompt(unittest.TestCase):
    def test_declining_aborts_before_any_scan(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch("ctfrecon.cli.vpn_appears_connected", return_value=False), \
                mock.patch("ctfrecon.cli.run_autorecon", return_value=None) as run_autorecon, \
                mock.patch("rich.console.Console.input", return_value="n"):
            rc = _run(d)
        self.assertEqual(rc, 2)
        run_autorecon.assert_not_called()

    def test_answering_yes_proceeds(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch("ctfrecon.cli.vpn_appears_connected", return_value=False), \
                mock.patch("ctfrecon.cli.run_autorecon", return_value=None) as run_autorecon, \
                mock.patch("rich.console.Console.input", return_value="y"):
            rc = _run(d)
        self.assertEqual(rc, 0)
        run_autorecon.assert_called_once()

    def test_skip_flag_bypasses_check_and_prompt_entirely(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch("ctfrecon.cli.vpn_appears_connected", return_value=False) as vpn_check, \
                mock.patch("ctfrecon.cli.run_autorecon", return_value=None) as run_autorecon, \
                mock.patch("rich.console.Console.input") as console_input:
            rc = _run(d, extra_args=["--skip-vpn-check"])
        self.assertEqual(rc, 0)
        run_autorecon.assert_called_once()
        console_input.assert_not_called()
        vpn_check.assert_not_called()

    def test_connected_vpn_skips_prompt(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch("ctfrecon.cli.vpn_appears_connected", return_value=True), \
                mock.patch("ctfrecon.cli.run_autorecon", return_value=None) as run_autorecon, \
                mock.patch("rich.console.Console.input") as console_input:
            rc = _run(d)
        self.assertEqual(rc, 0)
        run_autorecon.assert_called_once()
        console_input.assert_not_called()


if __name__ == "__main__":
    unittest.main()
