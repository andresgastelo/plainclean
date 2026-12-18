"""Copilot / OneDrive / Edge tickboxes: HKCU-only, gated, reversible.

Rules under test: Copilot+OneDrive in Clean, Edge in Protect (with
the explanation); only per-user registry/startup changes, never
HKLM/admin, never deleting Edge/WebView2 binaries or user files;
confirmation AND a successful restore point before any write;
previous values captured, failed writes rolled back, Undo restores
exactly (and only allowlisted entries); OneDrive sync/placeholder
report is read-only (stat only, cloud-only files never opened).
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import microsoft_apps as m

ROOT = Path(__file__).resolve().parent.parent
GUI_SRC = (ROOT / "junk_cleaner.py").read_text(encoding="utf-8")


class FakeRegistry:
    def __init__(self, initial=None):
        self.store = dict(initial or {})  # (hive, path, name) -> (v, t)
        self.writes = []

    def reader(self, hive, path, name):
        return self.store.get((hive, path, name))

    def lister(self, hive, path):
        return {name: vt for (h, p, name), vt in self.store.items()
                if h == hive and p == path}

    def writer(self, hive, path, name, value, reg_type):
        self.writes.append((hive, path, name, value, reg_type))
        if value is None:
            self.store.pop((hive, path, name), None)
        else:
            self.store[(hive, path, name)] = (value, reg_type)

    def get(self, path, name, hive="HKCU"):
        got = self.store.get((hive, path, name))
        return None if got is None else got[0]


def restore_ok_factory(reg):
    calls = []

    def restore():
        calls.append(1)
        assert reg.writes == [], "restore point must precede writes"
        return True, "created"
    return restore, calls


class TestPlacementAndSafetyShape(unittest.TestCase):
    def test_sections_and_plain_labels(self):
        self.assertEqual(m.CLEAN_KEYS, ["copilot_off", "onedrive_off"])
        self.assertEqual(m.PROTECT_KEYS, ["edge_off"])
        for item in m.ITEMS:
            self.assertTrue(item.label and item.help and item.warning)
        # Edge placement is explained, in Protect not Clean.
        edge = m.ITEMS_BY_KEY["edge_off"]
        self.assertIn("Protect, not Clean", edge.help)
        self.assertIn("WebView2", edge.help)
        self.assertIn("report-only", edge.help)

    def test_every_change_is_hkcu_and_no_binaries_deleted(self):
        reg = FakeRegistry({
            ("HKCU", m.RUN_KEY, "MicrosoftEdgeAutoLaunch_ABC"):
                ('"msedge.exe" --no-startup-window', m.SZ),
            ("HKCU", m.RUN_KEY, "OneDrive"):
                ('"OneDrive.exe" /background', m.SZ),
        })
        for key in m.ITEMS_BY_KEY:
            for change in m.resolve_changes(key, lister=reg.lister):
                self.assertEqual(change.hive, "HKCU", (key, change))
                self.assertNotIn("msedgewebview2",
                                 (change.path + change.name).lower())
                self.assertNotIn("program files",
                                 change.path.lower())

    def test_confirmation_warnings_plain_language(self):
        text = m.confirmation_text(
            ["copilot_off", "onedrive_off", "edge_off"],
            {"onedrive_off": "cloud-only files: 3"})
        for needle in ("Turn off Microsoft Copilot",
                       "finish syncing", "backup", "cloud-only",
                       "Nothing is deleted",
                       "another browser your default", "WebView2",
                       "NOT deleted",
                       "restore point will be made first",
                       "If that fails, nothing will be changed",
                       "undo"):
            self.assertIn(needle, text)


class TestStatus(unittest.TestCase):
    def test_copilot_states(self):
        on = m.evaluate_item("copilot_off", {})
        self.assertEqual((on.status, on.status_text, on.tickable),
                         (m.ON, "Copilot is still on", True))
        partly = m.evaluate_item("copilot_off", {"turn_off": 1})
        self.assertEqual(partly.status, m.PARTLY)
        off = m.evaluate_item("copilot_off", {
            "turn_off": 1, "show_button": 0, "edge_sidebar": 0})
        self.assertEqual((off.status, off.tickable), (m.OFF, False))
        managed = m.evaluate_item("copilot_off",
                                  {"managed_turn_off": 0})
        self.assertIn("administrator policy", managed.detail)

    def test_onedrive_states_and_admin_report_only(self):
        on = m.evaluate_item("onedrive_off", {
            "run_value": '"OneDrive.exe" /background', "running": True,
            "report_text": "cloud-only files: 2"})
        self.assertEqual(on.status, m.ON)
        self.assertIn("finish", on.detail)
        self.assertIn("never deleted", on.detail)
        off = m.evaluate_item("onedrive_off",
                              {"run_value": None, "nav_pinned": 0})
        self.assertEqual((off.status, off.tickable), (m.OFF, False))
        admin = m.evaluate_item("onedrive_off", {
            "run_value": '"OneDrive.exe" /background', "admin_block": 1})
        self.assertEqual(admin.status, m.OFF)
        self.assertIn("report-only", admin.detail)
        self.assertFalse(admin.tickable)

    def test_edge_states_default_browser_and_webview2(self):
        on = m.evaluate_item("edge_off", {"default_prog_id": "MSEdgeHTM"})
        self.assertEqual(on.status, m.ON)
        self.assertIn("still your default browser", on.detail)
        self.assertIn("WebView2", on.detail)
        off = m.evaluate_item("edge_off", {
            "disallow_run": 1, "disallow_list": ["msedge.exe"],
            "startup_boost": 0, "background_mode": 0, "autolaunch": [],
            "default_prog_id": "ChromeHTML"})
        self.assertEqual((off.status, off.tickable), (m.OFF, False))
        self.assertIn("still installed", off.detail)
        partly = m.evaluate_item("edge_off", {"startup_boost": 0,
                                              "background_mode": 0})
        self.assertEqual(partly.status, m.PARTLY)

    def test_check_all_injected_and_non_windows_cant_check(self):
        reg = FakeRegistry({
            ("HKCU", m.COPILOT_POLICY_KEY, "TurnOffWindowsCopilot"):
                (1, m.DWORD),
            ("HKCU", m.RUN_KEY, "OneDrive"):
                ('"OneDrive.exe" /background', m.SZ),
        })
        with tempfile.TemporaryDirectory() as td:
            results = m.check_all(
                reader=reg.reader, lister=reg.lister, platform="win32",
                environ={}, home=td,
                runner=lambda cmd: type("P", (), {"stdout": ""})())
        by_key = {r.key: r for r in results}
        self.assertEqual(by_key["copilot_off"].status, m.PARTLY)
        self.assertEqual(by_key["onedrive_off"].status, m.ON)
        self.assertIn("No OneDrive folder", by_key["onedrive_off"].detail)
        self.assertEqual(by_key["edge_off"].status, m.ON)
        cant = m.check_all(platform="linux")
        self.assertTrue(all(r.status == m.CANT_CHECK
                            and r.status_text == "Can't check"
                            and not r.tickable for r in cant))


class TestApplyGatesAndUndo(unittest.TestCase):
    def setUp(self):
        self.reg = FakeRegistry({
            ("HKCU", m.RUN_KEY, "OneDrive"):
                (r'"C:\Users\me\AppData\Local\Microsoft\OneDrive'
                 r'\OneDrive.exe" /background', m.SZ),
            ("HKCU", m.RUN_KEY, "MicrosoftEdgeAutoLaunch_XYZ"):
                ('"msedge.exe" --no-startup-window', m.SZ),
            # User already blocks another app: must be preserved.
            ("HKCU", m.DISALLOW_RUN_KEY, "1"): ("notepad.exe", m.SZ),
            ("HKCU", m.EDGE_POLICY_KEY, "StartupBoostEnabled"):
                (1, m.DWORD),
        })
        self.restore, self.restore_calls = restore_ok_factory(self.reg)

    def apply(self, keys, confirmed=True, restore=None, writer=None):
        return m.apply_selected(
            keys, confirmed=confirmed,
            restore_point=restore or self.restore,
            reader=self.reg.reader, writer=writer or self.reg.writer,
            lister=self.reg.lister)

    def test_no_confirmation_or_failed_restore_no_change(self):
        out = self.apply(["copilot_off"], confirmed=False)
        self.assertEqual(out.applied, [])
        self.assertIn("Not confirmed", out.refused)
        self.assertEqual(self.reg.writes, [])
        self.assertEqual(self.restore_calls, [])
        out = self.apply(["copilot_off", "edge_off", "onedrive_off"],
                         restore=lambda: (False, "admin needed"))
        self.assertEqual(out.applied, [])
        self.assertIn("restore point", out.refused)
        self.assertEqual(self.reg.writes, [])
        out = self.apply(["nonsense"])
        self.assertEqual(out.applied, [])
        self.assertEqual(self.reg.writes, [])

    def test_apply_all_three_then_undo_restores_exactly(self):
        before = dict(self.reg.store)
        out = self.apply(["copilot_off", "onedrive_off", "edge_off"])
        self.assertEqual(out.applied,
                         ["copilot_off", "onedrive_off", "edge_off"])
        self.assertEqual(out.errors, {})
        self.assertEqual(len(self.restore_calls), 1)
        r = self.reg
        self.assertEqual(r.get(m.COPILOT_POLICY_KEY,
                               "TurnOffWindowsCopilot"), 1)
        self.assertEqual(r.get(m.EDGE_POLICY_KEY, "HubsSidebarEnabled"), 0)
        self.assertIsNone(r.get(m.RUN_KEY, "OneDrive"))
        self.assertEqual(r.get(m.ONEDRIVE_CLSID_KEY,
                               "System.IsPinnedToNameSpaceTree"), 0)
        self.assertEqual(r.get(m.EXPLORER_POLICY_KEY, "DisallowRun"), 1)
        # Existing blocked app kept; Edge took the next free slot.
        self.assertEqual(r.get(m.DISALLOW_RUN_KEY, "1"), "notepad.exe")
        self.assertEqual(r.get(m.DISALLOW_RUN_KEY, "2"), "msedge.exe")
        self.assertEqual(r.get(m.EDGE_POLICY_KEY, "StartupBoostEnabled"), 0)
        self.assertEqual(r.get(m.EDGE_POLICY_KEY, "BackgroundModeEnabled"), 0)
        self.assertIsNone(r.get(m.RUN_KEY, "MicrosoftEdgeAutoLaunch_XYZ"))
        # Undo (fresh restore-point gate) restores byte-for-byte.
        self.reg.writes.clear()
        restore2, calls2 = restore_ok_factory(self.reg)
        undone = m.undo_selected(out.previous, confirmed=True,
                                 restore_point=restore2,
                                 writer=self.reg.writer)
        self.assertEqual(set(undone.applied),
                         {"copilot_off", "onedrive_off", "edge_off"})
        self.assertEqual(len(calls2), 1)
        self.assertEqual(self.reg.store, before)

    def test_undo_without_confirmation_changes_nothing(self):
        out = self.apply(["copilot_off"])
        self.reg.writes.clear()
        refused = m.undo_selected(out.previous, confirmed=False,
                                  restore_point=self.restore,
                                  writer=self.reg.writer)
        self.assertEqual(refused.applied, [])
        self.assertEqual(self.reg.writes, [])

    def test_failed_write_rolls_back_item(self):
        calls = {"n": 0}

        def flaky(hive, path, name, value, reg_type):
            calls["n"] += 1
            if calls["n"] == 2:  # fail mid-Copilot
                raise OSError("registry busy")
            self.reg.writer(hive, path, name, value, reg_type)

        out = self.apply(["copilot_off"], writer=flaky)
        self.assertEqual(out.applied, [])
        self.assertIn("put back how it was", out.errors["copilot_off"])
        self.assertIsNone(self.reg.get(m.COPILOT_POLICY_KEY,
                                       "TurnOffWindowsCopilot"))
        self.assertEqual(out.previous, [])

    def test_undo_allowlist_and_persistence(self):
        out = self.apply(["onedrive_off"])
        tampered = out.previous + [
            {"key": "onedrive_off", "hive": "HKLM",
             "path": m.ONEDRIVE_POLICY_KEY, "name": "DisableFileSyncNGSC",
             "value": 1, "reg_type": m.DWORD},
            {"key": "edge_off", "hive": "HKCU",
             "path": r"Software\Microsoft\Windows\CurrentVersion\Run",
             "name": "Evil", "value": "evil.exe", "reg_type": m.SZ},
            {"key": "edge_off", "hive": "HKCU",
             "path": m.DISALLOW_RUN_KEY, "name": "9",
             "value": "calc.exe", "reg_type": m.SZ},
        ]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "undo.json"
            m.save_previous(tampered, path=path)
            loaded = m.load_previous(path=path)
        self.assertEqual(loaded, out.previous)  # tampered entries dropped
        self.reg.writes.clear()
        undone = m.undo_selected(tampered, confirmed=True,
                                 restore_point=lambda: True,
                                 writer=self.reg.writer)
        self.assertEqual(undone.applied, ["onedrive_off"])
        self.assertTrue(all(w[0] == "HKCU" for w in self.reg.writes))
        self.assertNotIn("Evil", [w[2] for w in self.reg.writes])


class TestOneDriveReport(unittest.TestCase):
    def test_placeholder_and_known_folder_report_read_only(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "OneDrive"
            (root / "Documents").mkdir(parents=True)
            (root / "local.txt").write_text("here")
            (root / "Documents" / "cloud.docx").write_text("placeholder")
            (root / "Documents" / "also-local.txt").write_text("here")

            def attrs(path):
                return 0x400000 if path.endswith("cloud.docx") else 0x20

            report = m.onedrive_report(
                [root],
                shell_folders={"Documents": str(root / "Documents"),
                               "Desktop": r"C:\Users\me\Desktop"},
                attrs_fn=attrs, environ={})
            self.assertEqual(report["files"], 3)
            self.assertEqual(report["cloud_only"], 1)
            self.assertEqual(report["known_folders_in_onedrive"],
                             ["Documents"])
            self.assertIn("cloud-only files", report["text"])
            self.assertIn("will NOT open", report["text"])
            self.assertIn("never delete or move", report["text"])
            # Files untouched.
            self.assertTrue((root / "Documents" / "cloud.docx").exists())

    def test_report_cap_and_no_folder(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for i in range(5):
                (root / f"f{i}.txt").write_text("x")
            report = m.onedrive_report([root], cap=2,
                                       attrs_fn=lambda p: 0, environ={})
            self.assertTrue(report["truncated"])
        empty = m.onedrive_report([], environ={})
        self.assertIn("No OneDrive folder", empty["text"])
        self.assertEqual(m.onedrive_roots(environ={}, home="/nonexistent"),
                         [])


class TestGuiWiring(unittest.TestCase):
    def test_clean_and_protect_frames_gated(self):
        for needle in ("build_ms_apps_frame(\n        clean_tab, "
                       "_msapps.CLEAN_KEYS",
                       "build_ms_apps_frame(\n        protect_tab, "
                       "_msapps.PROTECT_KEYS",
                       "Microsoft apps you may not want",
                       "Turn off ticked Microsoft apps",
                       "Block Edge for my account",
                       "_msapps.confirmation_text(",
                       "_msapps.apply_selected(",
                       "_msapps.undo_selected(",
                       "_msapps.load_previous()",
                       "_msapps.save_previous(",
                       "required=True",
                       "result.status_text",
                       "result.tickable"):
            self.assertIn(needle, GUI_SRC)
        # Never pre-ticked.
        self.assertIn("var = tk.BooleanVar(value=False)  # never pre-ticked",
                      GUI_SRC)


if __name__ == "__main__":
    unittest.main()
