"""Second-opinion scans for the Protect tab (official links only).

Safety / licensing boundary, enforced here and covered by tests:
- This app only opens the vendor's official download *page* in the
  user's default browser (``webbrowser.open``).
- It never downloads, bundles, redistributes, installs, or runs any
  of these tools. The user downloads from the vendor themselves and
  decides whether to run what they downloaded, under the vendor's
  own terms. Product names are the vendors' trademarks, used only
  to identify their tools; this project is not affiliated with or
  endorsed by any of them.
- URLs are an exact allowlist (https, exact host, exact path, no
  query/fragment/userinfo/port). Anything else is refused before
  the browser is asked to open anything, so a tampered or mistyped
  entry can never send the user to a look-alike download site.
"""
from __future__ import annotations

import webbrowser
from dataclasses import dataclass, field
from urllib.parse import urlparse

INTRO = (
    "Want another antivirus to double-check this PC? Tick a tool and "
    "press the button: it only opens that maker's official download "
    "page in your browser. This app does not download, install, or "
    "run these tools for you - you download from the maker yourself "
    "and choose whether to run it."
)
WARNINGS = (
    "Run only ONE of these scans at a time, and let it finish (and "
    "restart if it asks) before starting another. Do not install "
    "more than one always-on (real-time) antivirus: they fight each "
    "other and slow the PC down. These are free, on-demand "
    "second-opinion scans to use alongside your normal antivirus "
    "(for example Microsoft Defender) - they are not a replacement "
    "for it, so keep your normal antivirus turned on. Only download "
    "from the official page that opens; ignore ads and other "
    "download sites, and you never need to pay or start a trial to "
    "run the free scan."
)


@dataclass(frozen=True)
class SecondOpinionTool:
    key: str
    label: str          # plain name shown next to the tickbox
    help: str           # plain language: what it does, free/on-demand
    url: str            # official vendor download page (allowlisted)
    host: str           # exact official host for that page

    @property
    def domain_note(self):
        return f"Official page: {self.host}"


# Official download pages, verified against the vendors' own sites
# on 2026-12-17. Pages, not direct .exe links: the user sees the
# vendor's page, terms, and current version, and downloads manually.
TOOLS = (
    SecondOpinionTool(
        "malwarebytes_free", "Malwarebytes Free",
        "Scans for and removes malware, spyware, and adware when "
        "you run it. Free on-demand scanner (it installs as an app; "
        "the free version has no always-on protection, and it may "
        "offer a paid trial you can decline).",
        "https://www.malwarebytes.com/solutions/free-antivirus",
        "www.malwarebytes.com"),
    SecondOpinionTool(
        "adwcleaner", "AdwCleaner (by Malwarebytes)",
        "Finds adware, pop-ups, browser hijackers, unwanted "
        "toolbars, and junk programs bundled with other downloads. "
        "Free and portable: nothing to install, just run it when "
        "needed.",
        "https://www.malwarebytes.com/adwcleaner/",
        "www.malwarebytes.com"),
    SecondOpinionTool(
        "kaspersky_kvrt", "Kaspersky Virus Removal Tool (KVRT)",
        "Scans for and removes viruses, trojans, and rootkits. "
        "Free, portable, on-demand, nothing to install; download a "
        "fresh copy each time because it does not update itself. "
        "Kaspersky does not offer downloads in every country - if "
        "the page says unavailable where you are, pick another "
        "tool here instead of using a mirror site.",
        "https://www.kaspersky.com/downloads/free-virus-removal-tool",
        "www.kaspersky.com"),
    SecondOpinionTool(
        "sophos_scan_clean", "Sophos Scan & Clean",
        "Sophos's free second-opinion scan for viruses, trojans, "
        "rootkits, and spyware. Note: Sophos now lists this on its "
        "Free Tools page as HitmanPro - Malware Removal Tool "
        "(no install; free scan with a free 30-day licence to "
        "remove what it finds), so look for that name on the page.",
        "https://www.sophos.com/en-us/free-tools",
        "www.sophos.com"),
    SecondOpinionTool(
        "microsoft_safety_scanner", "Microsoft Safety Scanner",
        "Microsoft's own tool to find and remove malware. Free, "
        "portable, and on-demand: nothing to install, it only "
        "scans when you start it, and each download expires after "
        "10 days, so get a fresh copy each time.",
        "https://learn.microsoft.com/en-us/defender-endpoint/"
        "safety-scanner-download",
        "learn.microsoft.com"),
    SecondOpinionTool(
        "eset_online_scanner", "ESET Online Scanner",
        "A free one-time scan that finds and removes malware and "
        "can run alongside your normal antivirus. No always-on "
        "protection and no subscription needed for the scan; it "
        "may offer a paid trial you can decline.",
        "https://www.eset.com/us/home/online-scanner/",
        "www.eset.com"),
)
TOOLS_BY_KEY = {tool.key: tool for tool in TOOLS}
ALLOWED_URLS = frozenset(tool.url for tool in TOOLS)
ALLOWED_HOSTS = frozenset(tool.host for tool in TOOLS)


def is_allowed_url(url):
    """True only for an exact allowlisted official download page."""
    if url not in ALLOWED_URLS:
        return False
    parsed = urlparse(url)
    return (
        parsed.scheme == "https"
        and parsed.hostname in ALLOWED_HOSTS
        and parsed.netloc == parsed.hostname  # no userinfo / port
        and not parsed.query
        and not parsed.fragment
    )


@dataclass
class OpenOutcome:
    opened: list = field(default_factory=list)   # keys opened
    refused: str = ""                             # why nothing opened
    errors: dict = field(default_factory=dict)    # key -> error text


def open_selected(keys, opener=None):
    """Open the official download page for each ticked tool.

    Every key is validated against the allowlist BEFORE anything is
    opened: one unknown/tampered key refuses the whole request.
    ``opener`` defaults to ``webbrowser.open`` (the user's default
    browser). Nothing is downloaded or run here.
    """
    outcome = OpenOutcome()
    seen, ordered = set(), []
    for key in keys or ():
        if key not in TOOLS_BY_KEY:
            outcome.refused = (
                "That tool is not on the official list, so no page "
                "was opened.")
            return outcome
        if key not in seen:
            seen.add(key)
            ordered.append(key)
    if not ordered:
        outcome.refused = "Tick at least one tool first."
        return outcome
    for key in ordered:  # validate all before opening any
        if not is_allowed_url(TOOLS_BY_KEY[key].url):
            outcome.refused = (
                "That download page is not on the official list, "
                "so no page was opened.")
            return outcome
    opener = opener or webbrowser.open
    for key in ordered:
        try:
            if opener(TOOLS_BY_KEY[key].url):
                outcome.opened.append(key)
            else:
                outcome.errors[key] = "the browser did not open"
        except Exception as exc:  # report, keep going with the rest
            outcome.errors[key] = str(exc)
    return outcome
