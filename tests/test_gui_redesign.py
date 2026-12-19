"""PlainClean rename + simple GUI redesign (headless).

Covers: new name/exe/repo constants, independent-project note
appear, one-big-primary-button state machine, plain-language labels
(no jargon in the main view), exactly two Clean/Protect sections (bloatware inside Clean),
accessible contrast, collapsed advanced details, and that every
safety confirmation survived the redesign.
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import antivirus
import bloatware
import junk_cleaner as jc
import trust
import updater

ROOT = Path(__file__).resolve().parent.parent
GUI_SRC = (ROOT / "junk_cleaner.py").read_text(encoding="utf-8")


class TestRename(unittest.TestCase):
    def test_name_exe_and_repo(self):
        self.assertEqual(jc.APP_NAME, "PlainClean")
        self.assertEqual(antivirus.APP_NAME, "PlainClean")
        self.assertEqual(updater.ASSET_NAME, "PlainClean.exe")
        self.assertEqual(updater.GITHUB_OWNER, "andresgastelo")
        self.assertEqual(updater.GITHUB_REPO, "plainclean")
        self.assertEqual(
            bloatware.DB_URL,
            "https://raw.githubusercontent.com/andresgastelo/"
            "plainclean/main/bloatware_db.json")
        self.assertTrue((ROOT / "plainclean.spec").is_file())
        self.assertTrue((ROOT / "installer" / "PlainClean.iss").is_file())
        spec = (ROOT / "plainclean.spec").read_text(encoding="utf-8")
        self.assertIn('name="PlainClean"', spec)
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("PlainClean.exe", workflow)
        self.assertIn("plainclean.spec", workflow)

    def test_no_old_brand_in_user_facing_files(self):
        # FINDINGS.md / TEAM_PROMPTS.md are dated historical records and
        # intentionally keep the old name; legacy data-folder constants
        # in antivirus.py / bloatware.py are migration fallbacks.
        for name in ("README.md", "INSTALL.md", "THIRD_PARTY_NOTICES.md",
                     "gui.py", "updater.py", "plainclean.spec",
                     "installer/PlainClean.iss", "installer/install.ps1",
                     ".github/workflows/release.yml"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertNotIn("PC Junk Cleaner", text, name)
            self.assertNotIn("PC-Junk-Cleaner", text, name)
            self.assertNotIn("pc-junk-cleaner", text, name)

    def test_independent_note_everywhere(self):
        for text in (jc.TRADEMARK_DISCLAIMER, antivirus.TRADEMARK_DISCLAIMER,
                     antivirus.about_text(), trust.onboarding_text(),
                     (ROOT / "README.md").read_text(encoding="utf-8"),
                     (ROOT / "INSTALL.md").read_text(encoding="utf-8"),
                     (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")):
            self.assertIn("independent open-source", text.lower())
            self.assertNotIn("Procter", text)

    def test_legacy_data_folder_not_orphaned(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # Fresh install: new folder name.
            self.assertEqual(antivirus._app_data_dir(base),
                             base / "PlainClean")
            self.assertEqual(
                antivirus.extracted_clamav_dir({"LOCALAPPDATA": td}),
                base / "PlainClean" / "vendor" / "clamav")
            # Pre-rename install: legacy folder keeps being used, so
            # quarantine/DB are not orphaned by the rename.
            (base / "PC-Junk-Cleaner-Antivirus").mkdir()
            self.assertEqual(antivirus._app_data_dir(base),
                             base / "PC-Junk-Cleaner-Antivirus")


class TestSimpleGui(unittest.TestCase):
    def test_one_big_primary_button_states(self):
        self.assertEqual(jc.primary_action_state(False, 0, False),
                         ("Scan my PC", True))
        text, enabled = jc.primary_action_state(True, 3, False, 5 * 1024**2)
        self.assertTrue(text.startswith("Clean now"))
        self.assertIn("5.0 MB", text)
        self.assertTrue(enabled)
        self.assertEqual(jc.primary_action_state(True, 0, False),
                         ("Scan again", True))
        text, enabled = jc.primary_action_state(True, 3, True)
        self.assertFalse(enabled)  # busy: cannot double-run

    def test_exactly_two_sections_clean_and_protect(self):
        self.assertEqual([name for name, _ in jc.GUI_SECTIONS],
                         ["Clean", "Protect"])
        self.assertNotIn("bloat_tab", GUI_SRC)
        for needle in ("ttk.Notebook", "clean_tab", "protect_tab",
                       "Scan my PC", "Clean now",
                       # bloatware removal lives inside Clean
                       "bloat_frame = tk.Frame(clean_tab",
                       "Check for unwanted pre-installed apps",
                       # Protect: viruses + hardening checklist
                       "Check a folder for viruses",
                       "Make this PC safer",
                       "Apply ticked safety fixes",
                       "Show advanced details", "ttk.Progressbar"):
            self.assertIn(needle, GUI_SRC)

    def test_plain_labels_cover_every_category_without_jargon(self):
        cats = jc.default_categories(Path(tempfile.gettempdir()))
        jargon = ("cache", "gpu", "shader", "wer", "winsxs", "dism",
                  "hiberfil", "thumbcache", "temp files (", "appdata")
        for cat in cats:
            label, help_text = jc.plain_category_label(cat)
            self.assertTrue(label and help_text, cat.key)
            if not cat.report_only:  # main view must be jargon-free
                for word in jargon:
                    self.assertNotIn(word, label.lower(), cat.key)
        # Risky choices are clearly flagged and never pre-ticked.
        self.assertIn("⚠", jc.PLAIN_CATEGORY_LABELS["old_downloads"][0])
        self.assertIn("⚠", jc.PLAIN_CATEGORY_LABELS["recycle_bin"][0])
        self.assertNotIn("old_downloads", jc.SAFE_DEFAULT_TICKED)
        self.assertNotIn("recycle_bin", jc.SAFE_DEFAULT_TICKED)

    def test_accessible_contrast_and_large_text(self):
        c = jc.GUI_COLORS
        for fg, bg in ((c["text"], c["background"]),
                       (c["muted"], c["background"]),
                       (c["primary_text"], c["primary_background"]),
                       (c["danger_text"], c["danger_background"])):
            self.assertGreaterEqual(jc.contrast_ratio(fg, bg), 4.5,
                                    f"{fg} on {bg}")
        # Large readable tickboxes / primary button in the layout.
        self.assertIn('font=("Segoe UI", 13)', GUI_SRC)
        self.assertIn('font=("Segoe UI", 16, "bold")', GUI_SRC)

    def test_advanced_details_collapsed_by_default(self):
        # Created unpacked; only packed when the toggle is pressed.
        self.assertIn("advanced_frame.pack_forget()", GUI_SRC)
        self.assertIn("def toggle_advanced():", GUI_SRC)
        # Report-only (technical) rows live in advanced, not main list.
        self.assertIn("row = tk.Frame(advanced_frame", GUI_SRC)

    def test_safety_confirmations_kept(self):
        for needle in ("confirmation_text(cats, chosen)",
                       "I understand emptying the Recycle Bin is permanent",
                       "Keep them", "Yes, clean now",
                       "Continue erasing WITHOUT a restore point?",
                       "restore_ask=ask_continue",
                       "Make a safety restore point before cleaning",
                       # bloatware: confirm + required restore point
                       "Remove these apps?", "required=True",
                       # quarantine: confirm before restore
                       "Restore quarantined files?"):
            self.assertIn(needle, GUI_SRC)
        # Confirmation still lists items, total, and permanence warnings.
        cats = jc.default_categories(Path(tempfile.gettempdir()))
        text = jc.confirmation_text(cats, {"user_temp", "recycle_bin"})
        self.assertIn("Temporary files", text)
        self.assertIn("RECYCLE BIN WARNING", text)
        self.assertIn("cannot be undone", text)


if __name__ == "__main__":
    unittest.main()


class TestScrollbars(unittest.TestCase):
    """v0.2.1: no setting hidden below the window edge."""

    def test_clean_and_protect_pages_scroll(self):
        for needle in ("def make_scrollable(parent",
                       "clean_tab, clean_canvas, clean_scrollbar = "
                       "make_scrollable(clean_page)",
                       "protect_tab, protect_canvas, protect_scrollbar",
                       "make_scrollable(\n        protect_page)",
                       'ttk.Scrollbar(outer, orient="vertical"',
                       'scrollbar.grid(row=0, column=1, sticky="ns")',
                       'hscrollbar.grid(row=1, column=0, sticky="ew")'):
            self.assertIn(needle, GUI_SRC)

    def test_nested_lists_and_clean_now_confirmation_scroll(self):
        for needle in ("rows_scroll = ttk.Scrollbar(rows_outer",
                       "hardening_scroll = ttk.Scrollbar(hardening_outer",
                       "confirm_inner, confirm_canvas, confirm_scrollbar",
                       "make_scrollable(dlg)",
                       '"Yes, clean now"'):
            self.assertIn(needle, GUI_SRC)

    def test_mousewheel_scrolls_innermost_area(self):
        self.assertIn("def _mousewheel_scroll(event):", GUI_SRC)
        self.assertIn('root.bind_all("<MouseWheel>", _mousewheel_scroll)',
                      GUI_SRC)
        self.assertIn("_plainclean_scroll_canvas", GUI_SRC)
        # The junk list must not hijack the wheel for the whole app.
        self.assertNotIn('rows_canvas.bind_all("<MouseWheel>"', GUI_SRC)
