"""Protect 'Second opinion scans': official links only, allowlisted.

The app must only open the vendor's official download page in the
default browser. It must never download, bundle, redistribute,
install, or run these tools.
"""
import sys
import unittest
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import second_opinion as so

ROOT = Path(__file__).resolve().parent.parent

EXPECTED = {
    "malwarebytes_free":
        "https://www.malwarebytes.com/solutions/free-antivirus",
    "adwcleaner": "https://www.malwarebytes.com/adwcleaner/",
    "kaspersky_kvrt":
        "https://www.kaspersky.com/downloads/free-virus-removal-tool",
    "sophos_scan_clean": "https://www.sophos.com/en-us/free-tools",
    "microsoft_safety_scanner":
        "https://learn.microsoft.com/en-us/defender-endpoint/"
        "safety-scanner-download",
    "eset_online_scanner":
        "https://www.eset.com/us/home/online-scanner/",
}
EXPECTED_LABELS = [
    "Malwarebytes Free",
    "AdwCleaner (by Malwarebytes)",
    "Kaspersky Virus Removal Tool (KVRT)",
    "Sophos Scan & Clean",
    "Microsoft Safety Scanner",
    "ESET Online Scanner",
]


class TestCatalogue(unittest.TestCase):
    def test_exactly_the_six_tools_with_official_pages(self):
        self.assertEqual([t.label for t in so.TOOLS], EXPECTED_LABELS)
        self.assertEqual({t.key: t.url for t in so.TOOLS}, EXPECTED)

    def test_plain_language_free_on_demand_notes(self):
        for tool in so.TOOLS:
            self.assertTrue(tool.help.strip(), tool.key)
            self.assertIn("free", tool.help.lower(), tool.key)
        joined = " ".join(t.help for t in so.TOOLS).lower()
        self.assertIn("on-demand", joined)
        self.assertIn("nothing to install", joined)
        # Honest availability notes, not silent dead ends.
        self.assertIn("not offer downloads in every country",
                      so.TOOLS_BY_KEY["kaspersky_kvrt"].help)
        self.assertIn("HitmanPro",
                      so.TOOLS_BY_KEY["sophos_scan_clean"].help)
        self.assertIn("expires after 10 days",
                      so.TOOLS_BY_KEY["microsoft_safety_scanner"].help)

    def test_warnings_one_at_a_time_and_no_multiple_real_time(self):
        text = (so.INTRO + " " + so.WARNINGS).lower()
        self.assertIn("only one", text)
        self.assertIn("at a time", text)
        self.assertIn("more than one always-on", text)
        self.assertIn("not a replacement", text)
        self.assertIn("does not download, install, or run", text)
        self.assertIn("you download from the maker yourself", text)


class TestUrlAllowlist(unittest.TestCase):
    def test_every_catalogue_url_is_allowed_https_official_host(self):
        for tool in so.TOOLS:
            self.assertTrue(so.is_allowed_url(tool.url), tool.url)
            parsed = urlparse(tool.url)
            self.assertEqual(parsed.scheme, "https")
            self.assertEqual(parsed.hostname, tool.host)
            self.assertIn(parsed.hostname, so.ALLOWED_HOSTS)
            self.assertFalse(parsed.query or parsed.fragment)
            # A download *page*, never a direct executable.
            self.assertFalse(parsed.path.lower().endswith(
                (".exe", ".msi", ".zip")), tool.url)

    def test_lookalikes_and_tampering_are_refused(self):
        bad = [
            "http://www.malwarebytes.com/adwcleaner/",       # not https
            "https://malwarebytes.com.evil.example/adwcleaner/",
            "https://www.malwarebytes.com.evil.example/",
            "https://evil.example/?next=www.malwarebytes.com",
            "https://www.malwarebytes.com@evil.example/adwcleaner/",
            "https://www.malwarebytes.com:8443/adwcleaner/",
            "https://www.malwarebytes.com/adwcleaner/?x=1",
            "https://www.malwarebytes.com/adwcleaner/#frag",
            "https://www.malwarebytes.com/other-page",
            "https://downloads.example.com/adwcleaner.exe",
            "file:///C:/Windows/System32/calc.exe",
            "javascript:alert(1)",
            "",
            None,
        ]
        for url in bad:
            self.assertFalse(so.is_allowed_url(url), repr(url))


class TestOpenSelected(unittest.TestCase):
    def test_opens_only_ticked_official_pages_in_order(self):
        opened = []
        outcome = so.open_selected(
            ["eset_online_scanner", "adwcleaner", "eset_online_scanner"],
            opener=lambda url: opened.append(url) or True)
        self.assertEqual(opened, [EXPECTED["eset_online_scanner"],
                                  EXPECTED["adwcleaner"]])
        self.assertEqual(outcome.opened,
                         ["eset_online_scanner", "adwcleaner"])
        self.assertEqual(outcome.refused, "")
        self.assertEqual(outcome.errors, {})

    def test_unknown_key_refuses_everything_before_opening(self):
        opened = []
        outcome = so.open_selected(
            ["adwcleaner", "https://evil.example/x.exe"],
            opener=lambda url: opened.append(url) or True)
        self.assertEqual(opened, [])  # validated all before opening any
        self.assertEqual(outcome.opened, [])
        self.assertIn("not on the official list", outcome.refused)

    def test_nothing_ticked_opens_nothing(self):
        for keys in ([], None):
            outcome = so.open_selected(
                keys, opener=lambda url: self.fail("must not open"))
            self.assertEqual(outcome.opened, [])
            self.assertIn("Tick at least one", outcome.refused)

    def test_browser_failure_is_reported_not_hidden(self):
        def flaky(url):
            if "eset" in url:
                raise OSError("no browser")
            return True
        outcome = so.open_selected(
            ["adwcleaner", "eset_online_scanner"], opener=flaky)
        self.assertEqual(outcome.opened, ["adwcleaner"])
        self.assertIn("no browser",
                      outcome.errors["eset_online_scanner"])


class TestNoDownloadBundleOrRun(unittest.TestCase):
    def test_module_has_no_download_or_execution_code(self):
        src = (ROOT / "second_opinion.py").read_text(encoding="utf-8")
        for forbidden in ("subprocess", "os.system", "Popen",
                          "urllib.request", "urlretrieve", "requests",
                          "socket", "shutil", "ctypes", "eval(",
                          "exec("):
            self.assertNotIn(forbidden, src, forbidden)
        self.assertIn("webbrowser.open", src)

    def test_gui_section_tickboxes_and_one_action_button(self):
        gui = (ROOT / "junk_cleaner.py").read_text(encoding="utf-8")
        for needle in ("Second opinion scans",
                       "import second_opinion as _second",
                       "for tool in _second.TOOLS:",
                       "tk.Checkbutton(",
                       "Open official download page(s) in my browser",
                       "_second.open_selected(keys)",
                       "Run only one scan at a time",
                       "do not install more than one always-on "
                       "antivirus"):
            self.assertIn(needle, gui, needle)
        # Never pre-ticked.
        self.assertIn("var = tk.BooleanVar(value=False)  "
                      "# never pre-ticked", gui)


if __name__ == "__main__":
    unittest.main()
