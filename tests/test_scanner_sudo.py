"""Only AutoRecon is elevated, and its root-owned output is handed back."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctfrecon.scanner import run_autorecon


class TestElevation(unittest.TestCase):
    def test_non_root_uses_sudo_then_chowns(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch("os.geteuid", return_value=1000), \
                mock.patch("ctfrecon.scanner._run_with_progress",
                           return_value=(mock.Mock(returncode=0), None)) as run_progress, \
                mock.patch("subprocess.run", return_value=mock.Mock(returncode=0)) as run:
            run_autorecon("10.0.0.1", Path(d) / "scans", mock.MagicMock(), mock.Mock())
            self.assertEqual(run_progress.call_args.args[0][:2], ["sudo", "autorecon"])
            cmds = [c.args[0][:2] for c in run.call_args_list]
            self.assertEqual(cmds, [["sudo", "-v"], ["sudo", "chown"]])


if __name__ == "__main__":
    unittest.main()
