import re, sys, unittest
from pathlib import Path
from urllib.parse import urlparse
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ROOT = Path(__file__).resolve().parent.parent
ISS = (ROOT / "installer" / "PlainClean.iss").read_text(encoding="utf-8")
PS1 = (ROOT / "installer" / "install.ps1").read_text(encoding="utf-8")
NOTICES = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
INSTALL = (ROOT / "INSTALL.md").read_text(encoding="utf-8")

ALLOWED_HOSTS = {"clamav.net", "www.clamav.net", "docs.clamav.net",
                 "database.clamav.net", "github.com", "www.gnu.org"}
UNOFFICIAL = ("sourceforge", "softonic", "filehippo", "majorgeeks",
              "download.com", "cnet.com", "chocolatey", "winget",
              "clamwin", "clamav-windows", "mirror")

def hosts(text):
    return {urlparse(u).hostname for u in
            re.findall(r"https?://[^\s\"'\)\]]+", text)}

class TestOfficialDomainOnly(unittest.TestCase):
    def test_only_official_hosts_anywhere(self):
        for name, text in (("iss", ISS), ("ps1", PS1),
                           ("notices", NOTICES), ("install", INSTALL)):
            extra = hosts(text) - ALLOWED_HOSTS
            self.assertEqual(extra, set(), f"{name}: {extra}")

    def test_no_unofficial_mirrors_or_repacks(self):
        # "mirror" alone appears only in "unofficial mirrors" warnings /
        # FreshClam DatabaseMirror; check download-source names instead.
        for name, text in (("iss", ISS), ("ps1", PS1)):
            low = text.lower()
            for bad in UNOFFICIAL[:-1]:
                self.assertNotIn(bad, low, f"{name} mentions {bad}")
        self.assertIn("https://www.clamav.net/downloads", ISS)
        self.assertIn("https://www.clamav.net/downloads", PS1)

    def test_host_allowlist_enforced_in_code(self):
        self.assertIn("https://www.clamav.net/", ISS)
        self.assertIn("Refusing non-official", ISS)
        self.assertIn("$AllowedClamAVHosts", PS1)
        self.assertIn("Refusing non-official", PS1)

class TestInnoScript(unittest.TestCase):
    def test_installs_app_exe_from_dist(self):
        self.assertIn(r"..\dist\{#MyAppExeName}", ISS)
        self.assertIn("PlainClean.exe", ISS)
        self.assertIn("LicenseFile=..\\LICENSE", ISS)
        self.assertIn("InfoBeforeFile=..\\THIRD_PARTY_NOTICES.md", ISS)

    def test_detection_registry_and_file_paths(self):
        for needle in (r"C:\Program Files\ClamAV\freshclam.exe",
                       r"C:\Program Files (x86)\ClamAV\freshclam.exe",
                       r"Software\ClamAV", "ConfDir", "DataDir",
                       "WOW6432Node", "ClamAVInstalled"):
            self.assertIn(needle, ISS)

    def test_consent_checkbox_unchecked_and_only_when_missing(self):
        task = next(l for l in ISS.splitlines()
                    if l.startswith('Name: "installclamav"'))
        self.assertIn("Flags: unchecked", task)
        self.assertIn("Check: not ClamAVInstalled", task)
        self.assertIn("WizardIsTaskSelected('installclamav')", ISS)
        self.assertIn("/TASKS=installclamav", ISS)  # silent consent flag

    def test_download_verify_then_msiexec(self):
        self.assertIn("DownloadTemporaryFile", ISS)
        self.assertIn("Get-AuthenticodeSignature", ISS)
        self.assertIn("Cisco", ISS)
        self.assertIn("msiexec.exe", ISS)
        self.assertIn("/passive /norestart", ISS)
        # No ClamAV binary in [Files]
        files = ISS.split("[Files]")[1].split("[")[0]
        self.assertNotIn("freshclam", files.lower().replace(
            "no freshclam.exe", ""))

class TestPowerShellFallback(unittest.TestCase):
    def test_detection_and_consent_model(self):
        for needle in (r"C:\Program Files\ClamAV", "HKLM:\\SOFTWARE\\ClamAV",
                       "freshclam.exe", "[switch]$InstallClamAV",
                       "[switch]$SkipClamAV", "[switch]$Silent",
                       "Silence is", "Read-Host"):
            self.assertIn(needle, PS1)

    def test_verification_fail_closed_and_silent_msi(self):
        for needle in ("Get-AuthenticodeSignature", "Get-FileHash",
                       "SHA256", "$ClamAVSha256", "MSI was NOT run",
                       "msiexec.exe", "'/qn'", "'/passive'", "/norestart",
                       "SupportsShouldProcess"):
            self.assertIn(needle, PS1)

class TestNoticesAndDocs(unittest.TestCase):
    def test_gpl_notices_source_offer_no_rebranding(self):
        for needle in ("GPLv2", "GNU General Public License, version 2",
                       "Cisco Talos", "https://www.clamav.net",
                       "github.com/Cisco-Talos/clamav", "No rebranding",
                       "MIT", "not affiliated"):
            self.assertIn(needle, NOTICES)

    def test_bundled_primary_installer_secondary_documented(self):
        self.assertIn("bundled", NOTICES.lower())
        self.assertIn("download-on-install", NOTICES.lower())
        self.assertIn("single-file all-in-one", INSTALL.lower())
        self.assertIn("no install steps", INSTALL.lower())
        self.assertIn("secondary", INSTALL.lower())
        self.assertIn("/VERYSILENT", INSTALL)
        self.assertIn("-Silent -InstallClamAV", INSTALL)

    def test_no_binary_in_installer_dir(self):
        binaries = [p for p in (ROOT / "installer").rglob("*")
                    if p.suffix.lower() in (".exe", ".msi", ".zip", ".dll")]
        self.assertEqual(binaries, [])

if __name__ == "__main__":
    unittest.main()
