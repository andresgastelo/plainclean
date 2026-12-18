"""Protect-tab hardening checklist: plain status, safe-only apply.

Rules under test: every requested item exists with Good / Needs
attention / Can't check plain status; unknown is never guessed as
Good; only safe reversible per-user fixes are tickable/applied;
risky/admin items are report-only; applying/undoing requires
confirmation AND a successful restore point, in that order.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import hardening as h

ROOT = Path(__file__).resolve().parent.parent
GUI_SRC = (ROOT / "junk_cleaner.py").read_text(encoding="utf-8")

EXPECTED_KEYS = [
    "defender_tamper", "defender_cloud", "firewall", "uac",
    "smartscreen", "auto_updates", "bitlocker", "secure_boot_tpm",
    "rdp_off", "smbv1_off", "autorun_off", "browser_protections",
    "password_2fa",
]


class TestChecklistShape(unittest.TestCase):
    def test_all_requested_items_present_in_order(self):
        self.assertEqual([i.key for i in h.ITEMS], EXPECTED_KEYS)
        for item in h.ITEMS:
            self.assertTrue(item.label and item.help, item.key)

    def test_plain_status_text(self):
        self.assertEqual(h.STATUS_TEXT, {
            "good": "Good",
            "needs_attention": "Needs attention",
            "cant_check": "Can't check",
        })

    def test_only_safe_reversible_items_are_tickable(self):
        tickable = {i.key for i in h.ITEMS if i.tickable}
        self.assertEqual(tickable, {"smartscreen", "autorun_off"})
        for key in tickable:  # per-user only, never HKLM/admin
            self.assertEqual(h.ITEMS_BY_KEY[key].registry[0], "HKCU")
        for key in ("defender_tamper", "defender_cloud", "firewall",
                    "uac", "auto_updates", "bitlocker",
                    "secure_boot_tpm", "rdp_off", "smbv1_off",
                    "browser_protections"):
            self.assertEqual(h.ITEMS_BY_KEY[key].kind, h.REPORT, key)
        self.assertEqual(h.ITEMS_BY_KEY["password_2fa"].kind, h.GUIDANCE)


class TestEvaluation(unittest.TestCase):
    def status(self, key, values):
        return h.evaluate_item(key, values).status

    def test_good_states(self):
        cases = [
            ("defender_tamper", {"tamper_protection": 5}),
            ("defender_cloud", {"spynet_reporting": 2}),
            ("firewall", {"firewall_profiles":
                          {"Domain": True, "Private": True,
                           "Public": True}}),
            ("uac", {"enable_lua": 1, "consent_prompt": 5}),
            ("smartscreen", {"enable_web_content_evaluation": 1}),
            ("auto_updates", {"no_auto_update": 0,
                              "updates_paused": False}),
            ("bitlocker", {"bitlocker_protection": True}),
            ("secure_boot_tpm", {"secure_boot": True, "tpm_ready": True}),
            ("rdp_off", {"f_deny_ts_connections": 1}),
            ("smbv1_off", {"smb1": 0}),
            ("autorun_off", {"no_drive_type_autorun": 0xFF}),
            ("browser_protections", {"edge_smartscreen": True,
                                     "chrome_safe_browsing": True}),
        ]
        for key, values in cases:
            self.assertEqual(self.status(key, values), h.GOOD, key)

    def test_needs_attention_states(self):
        cases = [
            ("defender_tamper", {"tamper_protection": 4}),
            ("defender_cloud", {"spynet_reporting": 0}),
            ("firewall", {"firewall_profiles":
                          {"Domain": True, "Private": True,
                           "Public": False}}),
            ("uac", {"enable_lua": 0}),
            ("uac", {"enable_lua": 1, "consent_prompt": 0}),
            ("smartscreen", {"enable_web_content_evaluation": 0}),
            ("auto_updates", {"no_auto_update": 1}),
            ("auto_updates", {"updates_paused": True}),
            ("bitlocker", {"bitlocker_protection": False}),
            ("secure_boot_tpm", {"secure_boot": False, "tpm_ready": True}),
            ("rdp_off", {"f_deny_ts_connections": 0}),
            ("smbv1_off", {"smb1": 1}),
            ("autorun_off", {"no_drive_type_autorun": 0x91}),
            ("browser_protections", {"edge_smartscreen": False,
                                     "chrome_safe_browsing": True}),
        ]
        for key, values in cases:
            result = h.evaluate_item(key, values)
            self.assertEqual(result.status, h.NEEDS_ATTENTION, key)
            self.assertEqual(result.status_text, "Needs attention")
            self.assertTrue(result.detail, key)  # plain guidance

    def test_unknown_is_cant_check_never_good(self):
        for key in EXPECTED_KEYS:
            result = h.evaluate_item(key, {})
            self.assertEqual(result.status, h.CANT_CHECK, key)
            self.assertEqual(result.status_text, "Can't check")
        # Partial firewall data and odd tamper values are not guessed.
        self.assertEqual(self.status(
            "firewall", {"firewall_profiles": {"Public": True}}),
            h.CANT_CHECK)
        self.assertEqual(self.status(
            "defender_tamper", {"tamper_protection": 1}), h.CANT_CHECK)

    def test_bitlocker_parse_never_guesses(self):
        self.assertIs(h.parse_bitlocker_status(
            "Protection Status:    Protection On"), True)
        self.assertIs(h.parse_bitlocker_status(
            "Protection Status:    Protection Off"), False)
        self.assertIsNone(h.parse_bitlocker_status("Access denied"))
        self.assertIsNone(h.parse_bitlocker_status(""))

    def test_check_all_with_injected_reader(self):
        store = {
            ("HKLM", r"SOFTWARE\Microsoft\Windows Defender\Features",
             "TamperProtection"): 5,
            ("HKCU",
             r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
             "NoDriveTypeAutoRun"): 0x91,
        }
        results = h.check_all(
            reader=lambda hive, path, name: store.get((hive, path, name)),
            platform="win32", home="/nonexistent")
        by_key = {r.key: r for r in results}
        self.assertEqual([r.key for r in results], EXPECTED_KEYS)
        self.assertEqual(by_key["defender_tamper"].status, h.GOOD)
        self.assertEqual(by_key["autorun_off"].status, h.NEEDS_ATTENTION)
        self.assertEqual(by_key["password_2fa"].status, h.CANT_CHECK)


class TestApplyGates(unittest.TestCase):
    def setUp(self):
        self.writes = []
        self.store = {}

        def reader(hive, path, name):
            return self.store.get((hive, path, name))

        def writer(hive, path, name, value):
            self.writes.append((hive, path, name, value))
            if value is None:
                self.store.pop((hive, path, name), None)
            else:
                self.store[(hive, path, name)] = value

        self.reader, self.writer = reader, writer
        self.restore_calls = 0

    def restore_ok(self):
        self.restore_calls += 1
        # Restore point must happen before any write.
        self.assertEqual(self.writes, [])
        return True, "created"

    def test_apply_safe_fix_after_confirmation_and_restore_point(self):
        outcome = h.apply_selected(
            ["autorun_off"], confirmed=True,
            restore_point=self.restore_ok,
            reader=self.reader, writer=self.writer)
        self.assertEqual(outcome.applied, ["autorun_off"])
        self.assertEqual(self.restore_calls, 1)
        self.assertEqual(list(self.store.values()), [0xFF])
        self.assertEqual(outcome.previous, {"autorun_off": None})

    def test_no_confirmation_no_change(self):
        outcome = h.apply_selected(
            ["autorun_off"], confirmed=False,
            restore_point=self.restore_ok,
            reader=self.reader, writer=self.writer)
        self.assertEqual(outcome.applied, [])
        self.assertIn("Not confirmed", outcome.refused)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.restore_calls, 0)

    def test_failed_restore_point_no_change(self):
        outcome = h.apply_selected(
            ["smartscreen", "autorun_off"], confirmed=True,
            restore_point=lambda: (False, "admin needed"),
            reader=self.reader, writer=self.writer)
        self.assertEqual(outcome.applied, [])
        self.assertIn("restore point", outcome.refused)
        self.assertEqual(self.writes, [])

    def test_report_only_and_guidance_never_applied(self):
        outcome = h.apply_selected(
            ["defender_tamper", "firewall", "bitlocker", "rdp_off",
             "smbv1_off", "password_2fa", "nonsense"],
            confirmed=True, restore_point=self.restore_ok,
            reader=self.reader, writer=self.writer)
        self.assertEqual(outcome.applied, [])
        self.assertEqual(self.writes, [])

    def test_undo_restores_previous_value_with_same_gates(self):
        key = ("HKCU",
               r"Software\Microsoft\Windows\CurrentVersion\AppHost",
               "EnableWebContentEvaluation")
        self.store[key] = 0
        outcome = h.apply_selected(
            ["smartscreen"], confirmed=True,
            restore_point=self.restore_ok,
            reader=self.reader, writer=self.writer)
        self.assertEqual(self.store[key], 1)
        self.writes.clear()
        undone = h.undo_selected(
            outcome.previous, confirmed=True,
            restore_point=self.restore_ok, writer=self.writer)
        self.assertEqual(undone.applied, ["smartscreen"])
        self.assertEqual(self.store[key], 0)
        # Undo without confirmation changes nothing.
        self.writes.clear()
        refused = h.undo_selected(
            {"smartscreen": 1}, confirmed=False,
            restore_point=self.restore_ok, writer=self.writer)
        self.assertEqual(refused.applied, [])
        self.assertEqual(self.writes, [])


class TestProtectGuiWiring(unittest.TestCase):
    def test_gui_gates_and_plain_status(self):
        for needle in ("Apply ticked safety fixes",
                       "Apply these safety fixes?",
                       "A safety restore point will be made first. If that",
                       "Undo last safety fixes",
                       "result.status_text",
                       "item.tickable and result.status",
                       "_hardening.apply_selected(",
                       "_hardening.undo_selected(",
                       "required=True"):
            self.assertIn(needle, GUI_SRC)


if __name__ == "__main__":
    unittest.main()
