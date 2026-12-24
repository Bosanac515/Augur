"""webenum: the pure parsers, the append-only /etc/hosts writer, the API classifier, and that the
orchestrator never raises. External tools (curl/ffuf/openssl/sudo) are stubbed."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctfrecon import webenum


def _cp(stdout="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout, "")


class TestPure(unittest.TestCase):
    def test_web_services_filters_http(self):
        svcs = [{"service_name": "http", "port": 80}, {"service_name": "ssh", "port": 22},
                {"service_name": "https", "port": 443}, {"service_name": None, "port": 1}]
        self.assertEqual([s["port"] for s in webenum.web_services(svcs)], [80, 443])

    def test_scheme(self):
        self.assertEqual(webenum._scheme({"service_name": "http"}), "http")
        self.assertEqual(webenum._scheme({"service_name": "http", "tls": True}), "https")
        self.assertEqual(webenum._scheme({"service_name": "ssl/http"}), "https")

    def test_host_from_url_rejects_ip(self):
        self.assertEqual(webenum._host_from_url("http://precious.htb/login"), "precious.htb")
        self.assertIsNone(webenum._host_from_url("http://10.10.11.42/"))
        self.assertIsNone(webenum._host_from_url("/relative"))

    def test_parse_ffuf_validates_and_dedups(self):
        out = {"results": [{"input": {"FUZZ": "admin"}}, {"input": {"FUZZ": "admin"}},
                           {"input": {"FUZZ": "dev"}}, {"input": {"FUZZ": "bad host"}}, {"input": {}}]}
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "o.json"
            f.write_text(json.dumps(out))
            self.assertEqual(webenum._parse_ffuf(f, "box.htb"), ["admin.box.htb", "dev.box.htb"])
        self.assertEqual(webenum._parse_ffuf(Path("/nope"), "x.htb"), [])


class TestAddToHosts(unittest.TestCase):
    def _fake_tee(self, hosts_file):
        def run(cmd, **kw):  # mimic `sudo tee -a <file>`
            if cmd[:3] == ["sudo", "tee", "-a"]:
                with Path(cmd[3]).open("a") as fh:
                    fh.write(kw["input"])
                return _cp(rc=0)
            return _cp(rc=0)
        return run

    def test_append_only_and_dedup(self):
        with tempfile.TemporaryDirectory() as d:
            hosts = Path(d) / "hosts"
            hosts.write_text("127.0.0.1\tlocalhost\n10.10.11.42\tpast.htb\n")
            with mock.patch.object(webenum, "HOSTS_FILE", hosts), \
                    mock.patch("subprocess.run", side_effect=self._fake_tee(hosts)):
                got = webenum.add_to_hosts("10.10.11.42", ["new.htb", "past.htb", "bad host"], "Box", mock.Mock())
            text = hosts.read_text()
            # append-only: the original content is untouched at the top
            self.assertTrue(text.startswith("127.0.0.1\tlocalhost\n10.10.11.42\tpast.htb\n"))
            self.assertIn("10.10.11.42\tnew.htb\t# ctfrecon Box", text)
            self.assertEqual(text.count("past.htb"), 1)          # already there, not re-added
            self.assertEqual(set(got), {"new.htb", "past.htb"})  # both resolvable, "bad host" rejected

    def test_sudo_failure_is_nonfatal(self):
        with tempfile.TemporaryDirectory() as d:
            hosts = Path(d) / "hosts"
            hosts.write_text("")
            with mock.patch.object(webenum, "HOSTS_FILE", hosts), \
                    mock.patch("subprocess.run", return_value=_cp(rc=1)):
                got = webenum.add_to_hosts("10.0.0.1", ["x.htb"], "Box", mock.Mock())
            self.assertEqual(got, [])  # couldn't add, so not reported as resolvable

    def test_box_supplied_real_domain_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            hosts = Path(d) / "hosts"
            hosts.write_text("")
            with mock.patch.object(webenum, "HOSTS_FILE", hosts), \
                    mock.patch("subprocess.run", side_effect=self._fake_tee(hosts)):
                got = webenum.add_to_hosts("10.0.0.1", ["github.com", "evilhtb.com", "ok.htb"], "Box", mock.Mock())
                named = webenum.add_to_hosts("10.0.0.1", ["a.corp.com", "corp.com", "xcorp.com"], "Box",
                                             mock.Mock(), domain="corp.com")
            self.assertEqual(got, ["ok.htb"])
            self.assertEqual(named, ["a.corp.com", "corp.com"])  # only under the --domain you typed
            self.assertNotIn("github.com", hosts.read_text())
            self.assertNotIn("xcorp.com", hosts.read_text())


class TestApiAndHints(unittest.TestCase):
    def test_api_probe_keeps_non_404(self):
        codes = {"/api/v1": "401", "/api": "200", "/swagger.json": "404", "/graphql": "000"}

        def fake_curl(args, timeout=5):
            url = args[-1]
            for path in sorted(codes, key=len, reverse=True):  # longest match first
                if url.endswith(path):
                    return _cp(codes[path])
            return _cp("404")

        with mock.patch.object(webenum, "_curl", fake_curl):
            hits = webenum._probe("http", "10.0.0.1", 80, ["/api", "/api/v1", "/swagger.json", "/graphql"])
        self.assertEqual(sorted(hits), ["/api [200]", "/api/v1 [401]"])

    def test_hostname_hint(self):
        with mock.patch.object(webenum, "detect_domain", return_value="precious.htb"):
            self.assertEqual(webenum.hostname_hint("http", "1.2.3.4", 80), (True, "precious.htb"))
        with mock.patch.object(webenum, "detect_domain", return_value=None), \
                mock.patch.object(webenum, "_curl", return_value=_cp("<h1>Welcome to nginx!</h1>")):
            self.assertEqual(webenum.hostname_hint("http", "1.2.3.4", 80), (False, None))
        with mock.patch.object(webenum, "detect_domain", return_value=None), \
                mock.patch.object(webenum, "_curl", return_value=_cp("<h1>Acme Corp Portal</h1>")):
            self.assertEqual(webenum.hostname_hint("http", "1.2.3.4", 80), (True, None))

    def test_markdown_recommends_api_sweep_when_not_swept(self):
        md = webenum.web_enum_markdown({"vhosts": ["admin.htb"], "api": {"10.0.0.1:80": ["/api [200]"]}}, False)
        self.assertIn("admin.htb", md)
        self.assertIn("--api", md)
        self.assertEqual(webenum.web_enum_markdown({"vhosts": [], "api": {}}, False), "")


class TestOrchestrator(unittest.TestCase):
    def test_disabling_vhost_still_probes_api_and_never_raises(self):
        svcs = [{"service_name": "http", "port": 80}]
        with mock.patch.object(webenum, "api_probe", return_value=["/api [200]"]) as api, \
                mock.patch.object(webenum, "vhost_enum") as vhost:
            out = webenum.run_web_enum("10.0.0.1", "Box", svcs, Path("/tmp"), mock.Mock(), None, enable_vhost=False)
        vhost.assert_not_called()
        self.assertTrue(out["api_recommended"])
        self.assertEqual(out["vhosts"], [])
        self.assertEqual(api.call_count, 1)

    def test_error_is_swallowed(self):
        svcs = [{"service_name": "http", "port": 80}]
        with mock.patch.object(webenum, "hostname_hint", side_effect=RuntimeError("boom")):
            out = webenum.run_web_enum("10.0.0.1", "Box", svcs, Path("/tmp"), mock.Mock(), None)
        self.assertEqual(out["vhosts"], [])  # returned partial, didn't raise



class TestFeroxAndSoft404(unittest.TestCase):
    def test_probe_filters_soft_404_catchall(self):
        def fake_curl(args, timeout=5):
            url = args[-1]
            if "/ctfrecon-" in url:           # random baseline path
                return _cp("200 500")
            if url.endswith("/api"):
                return _cp("200 999")          # real: same code, different size
            return _cp("200 500")              # everything else mirrors the catch-all

        with mock.patch.object(webenum, "_curl", fake_curl):
            hits = webenum._probe("http", "h", 80, ["/api", "/nope", "/other"])
        self.assertEqual(hits, ["/api [200]"])

    def test_parse_ferox_keeps_status_and_urls(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "f.txt"
            out.write_text("200   GET   10l  http://h/uploads\n404 GET http://h/nope\n301 GET http://h/admin\n")
            self.assertEqual(webenum._parse_ferox(out), ["200 http://h/uploads", "301 http://h/admin"])

if __name__ == "__main__":
    unittest.main()
