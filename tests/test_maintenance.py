"""Tron-inspired check-up tickboxes (maintenance.py + GUI wiring).

Safety contract under test: checks are report-only (SFC /verifyonly,
DISM /CheckHealth, chkdsk without /f, winget list only, update search
only, USB list only, logs copied never cleared); repair/optimize need
confirmation + admin + restore point; custom scripts are off by
default, hash-shown, and refused if the file changed.
"""
import hashlib
import sys
import tempfile
import unittest
from unittest import mock
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import maintenance as m

ROOT = Path(__file__).resolve().parent.parent
GUI_SRC = (ROOT / "junk_cleaner.py").read_text(encoding="utf-8")
WHEN = datetime(2026, 12, 17, 20, 38, 0)


class Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeRunner:
    """Records commands; answers from a handler(cmd) -> Proc."""

    def __init__(self, handler=None):
        self.calls = []
        self.handler = handler or (lambda cmd: Proc(0, ""))

    def __call__(self, cmd, capture_output=True, text=True,
                 timeout=None):
        self.calls.append(list(cmd))
        return self.handler(list(cmd))

    def flat(self):
        return [" ".join(c) for c in self.calls]


def healthy_runner(cmd):
    joined = " ".join(cmd)
    if cmd[0] == "reg":
        Path(cmd[3]).write_text("reg backup", encoding="utf-8")
        return Proc(0, "The operation completed successfully.")
    if cmd[0] == "wevtutil":
        Path(cmd[3]).write_text("log", encoding="utf-8")
        return Proc(0, "")
    if cmd[:2] == ["sfc", "/verifyonly"]:
        return Proc(0, "Windows Resource Protection did not find "
                       "any integrity violations.")
    if cmd[0] == "sfc":
        return Proc(0, "Windows Resource Protection found corrupt "
                       "files and successfully repaired them.")
    if "/CheckHealth" in cmd:
        return Proc(0, "No component store corruption detected.")
    if "/RestoreHealth" in cmd:
        return Proc(0, "The restore operation completed "
                       "successfully.")
    if cmd[0] == "chkdsk":
        return Proc(0, "Windows has scanned the file system and "
                       "found no problems.")
    if cmd[0] == "w32tm":
        return Proc(0, "Source: time.windows.com\nStratum: 3\n"
                       "Last Successful Sync Time: 12/17/2026")
    if cmd[0] == "winget":
        return Proc(0, "No available upgrade found.")
    if "Get-Volume" in joined:
        return Proc(0, '[{"DriveLetter":"C","MediaType":"SSD",'
                       '"SizeGB":931.5,"FreeGB":200.0},'
                       '{"DriveLetter":"D","MediaType":"HDD",'
                       '"SizeGB":1863.0,"FreeGB":900.0},'
                       '{"DriveLetter":"E","MediaType":"",'
                       '"SizeGB":100.0,"FreeGB":50.0}]')
    if "Get-PhysicalDisk" in joined and "FriendlyName" in joined:
        return Proc(0, '[{"FriendlyName":"SSD 970","MediaType":'
                       '"SSD","HealthStatus":"Healthy","SizeGB":'
                       '931.5}]')
    if "Optimize-Volume" in joined:
        return Proc(0, "")
    if "Win32_PageFileUsage" in joined:
        return Proc(0, '[{"Name":"C:\\\\pagefile.sys",'
                       '"AllocatedBaseSize":8192,"CurrentUsage":'
                       '1024,"PeakUsage":2048}]')
    if "AutomaticManagedPagefile" in joined:
        return Proc(0, "True")
    if "Microsoft.Update.Session" in joined:
        return Proc(0, "[]")
    if "DriveType=2" in joined:
        return Proc(0, "")
    return Proc(0, "")


def run(keys, runner=None, **kw):
    kw.setdefault("platform", "win32")
    kw.setdefault("when", WHEN)
    kw.setdefault("elevated", True)
    return m.run_selected(keys, confirmed=True,
                          restore_point=lambda: (True, "ok"),
                          runner=runner or FakeRunner(healthy_runner),
                          **kw)


class TestCatalog(unittest.TestCase):
    def test_placement_and_kinds(self):
        self.assertEqual(
            set(m.CLEAN_KEYS),
            {"registry_backup", "smart_health", "time_sync",
             "repair_check", "repair_fix", "optimize_check",
             "optimize_run", "pagefile_report", "wrapup_report"})
        self.assertEqual(
            set(m.PROTECT_KEYS),
            {"windows_updates", "app_updates", "event_log_backup",
             "usb_report"})
        actions = {i.key for i in m.ITEMS if i.kind == m.ACTION}
        self.assertEqual(actions, {"repair_fix", "optimize_run"})
        for item in m.ITEMS:
            self.assertTrue(item.label and item.help, item.key)
            if item.kind == m.ACTION:
                self.assertTrue(item.needs_admin, item.key)

    def test_nothing_ticked_refused(self):
        outcome = run([])
        self.assertTrue(outcome.refused)
        self.assertEqual(outcome.results, [])

    def test_non_windows_reports_cant_check_without_running(self):
        runner = FakeRunner(healthy_runner)
        outcome = m.run_selected(["smart_health"], confirmed=True,
                                 runner=runner, platform="linux",
                                 when=WHEN)
        self.assertEqual(outcome.results[0].status, m.CANT_CHECK)
        self.assertEqual(runner.calls, [])


class TestReportFirst(unittest.TestCase):
    def test_repair_check_is_read_only(self):
        runner = FakeRunner(healthy_runner)
        outcome = run(["repair_check"], runner)
        self.assertEqual(outcome.results[0].status, m.GOOD)
        flat = runner.flat()
        self.assertIn("sfc /verifyonly", flat)
        self.assertTrue(any("/CheckHealth" in c for c in flat))
        self.assertIn("chkdsk C:", flat)
        for forbidden in ("/scannow", "/RestoreHealth", "/f"):
            self.assertFalse(any(forbidden in c.split()
                                 for c in flat), forbidden)

    def test_patch_checks_never_install(self):
        def handler(cmd):
            if cmd[0] == "winget":
                return Proc(0, "Name Id Version Available Source\n"
                               "---- -- ------- --------- ------\n"
                               "App app.id 1.0 2.0 winget\n"
                               "1 upgrade available.\n")
            if "Microsoft.Update.Session" in " ".join(cmd):
                return Proc(0, '["2026-12 Cumulative Update"]')
            return healthy_runner(cmd)
        runner = FakeRunner(handler)
        outcome = run(["windows_updates", "app_updates"], runner)
        self.assertEqual([r.status for r in outcome.results],
                         [m.NEEDS_ATTENTION, m.NEEDS_ATTENTION])
        flat = " ".join(runner.flat()).lower()
        for forbidden in ("winget upgrade --all", ".install(",
                          "createupdateinstaller", "download"):
            self.assertNotIn(forbidden, flat)

    def test_prep_and_backups_only_add_files(self):
        with tempfile.TemporaryDirectory() as td:
            runner = FakeRunner(healthy_runner)
            outcome = run(["registry_backup", "smart_health",
                           "time_sync", "event_log_backup"],
                          runner, output_dir=Path(td))
            self.assertEqual([r.status for r in outcome.results],
                             [m.GOOD] * 4)
            saved = [a for r in outcome.results for a in r.artifacts]
            self.assertEqual(len(saved), 4)  # HKCU, HKLM, System, App
            for path in saved:
                self.assertTrue(Path(path).is_file(), path)
            flat = runner.flat()
            self.assertFalse(any(c.startswith("wevtutil cl")
                                 for c in flat))
            self.assertFalse(any("reg import" in c for c in flat))

    def test_optimize_check_and_pagefile_change_nothing(self):
        runner = FakeRunner(healthy_runner)
        outcome = run(["optimize_check", "pagefile_report"], runner)
        self.assertEqual([r.status for r in outcome.results],
                         [m.GOOD, m.GOOD])
        self.assertFalse(any("Optimize-Volume" in c
                             for c in runner.flat()))
        lines = "\n".join(outcome.results[0].lines)
        self.assertIn("TRIM", lines)
        self.assertIn("defrag", lines)
        self.assertIn("skipped", lines)  # unknown type E:


class TestActionGates(unittest.TestCase):
    def test_repair_needs_confirmation_admin_and_restore(self):
        for kw, label in (
                (dict(confirmed=False), "unconfirmed"),
                (dict(elevated=False), "not admin"),
                (dict(elevated=None), "admin unknown"),
                (dict(restore_point=lambda: (False, "no")), "no RP"),
                (dict(restore_point=None), "no RP arranged")):
            runner = FakeRunner(healthy_runner)
            args = dict(confirmed=True, platform="win32", when=WHEN,
                        elevated=True,
                        restore_point=lambda: (True, "ok"),
                        runner=runner)
            args.update(kw)
            if label == "admin unknown":
                with mock.patch.object(m, "is_elevated", return_value=None):
                    outcome = m.run_selected(["repair_fix"], **args)
            else:
                outcome = m.run_selected(["repair_fix"], **args)
            self.assertEqual(outcome.results[0].status,
                             m.CANT_CHECK, label)
            self.assertEqual(runner.calls, [], label)

    def test_repair_runs_only_after_restore_point(self):
        order = []
        runner = FakeRunner(lambda cmd: (order.append(cmd[0]),
                                         healthy_runner(cmd))[1])
        outcome = m.run_selected(
            ["repair_fix", "optimize_run"], confirmed=True,
            restore_point=lambda: (order.append("restore"),
                                   (True, "ok"))[1],
            runner=runner, platform="win32", when=WHEN,
            elevated=True)
        self.assertEqual([r.status for r in outcome.results],
                         [m.GOOD, m.GOOD])
        self.assertEqual(order[0], "restore")
        self.assertEqual(order.count("restore"), 1)  # once per run
        flat = runner.flat()
        self.assertIn("sfc /scannow", flat)
        self.assertTrue(any("/RestoreHealth" in c for c in flat))
        self.assertFalse(any("/f" in c.split() for c in flat),
                         "chkdsk /f is guidance only, never run")

    def test_optimize_by_drive_type_skips_unknown(self):
        runner = FakeRunner(healthy_runner)
        outcome = run(["optimize_run"], runner)
        self.assertEqual(outcome.results[0].status, m.GOOD)
        flat = runner.flat()
        self.assertTrue(any("DriveLetter C -ReTrim" in c
                            for c in flat))
        self.assertTrue(any("DriveLetter D -Defrag" in c
                            for c in flat))
        self.assertFalse(any("DriveLetter E" in c for c in flat))
        self.assertIn("skipped", "\n".join(outcome.results[0].lines))

    def test_report_items_still_run_when_action_refused(self):
        outcome = m.run_selected(
            ["time_sync", "repair_fix"], confirmed=True,
            restore_point=lambda: (True, "ok"),
            runner=FakeRunner(healthy_runner), platform="win32",
            when=WHEN, elevated=False)
        by_key = {r.key: r.status for r in outcome.results}
        self.assertEqual(by_key["time_sync"], m.GOOD)
        self.assertEqual(by_key["repair_fix"], m.CANT_CHECK)
        self.assertIn("administrator",
                      outcome.results[1].detail.lower())


class TestParsers(unittest.TestCase):
    def test_sfc_dism_chkdsk(self):
        self.assertEqual(m.parse_sfc(
            "did not find any integrity violations")[0], m.GOOD)
        self.assertEqual(m.parse_sfc(
            "found corrupt files but was unable to fix")[0],
            m.NEEDS_ATTENTION)
        self.assertEqual(m.parse_sfc(
            "You must be an administrator running a console "
            "session")[0], m.CANT_CHECK)
        self.assertEqual(m.parse_dism(
            "The component store is repairable.")[0],
            m.NEEDS_ATTENTION)
        self.assertEqual(m.parse_chkdsk(
            "Errors found. CHKDSK cannot continue in read-only "
            "mode.")[0], m.NEEDS_ATTENTION)
        self.assertIn("chkdsk C: /f", m.parse_chkdsk(
            "file system errors found")[1])
        self.assertEqual(m.parse_sfc("???")[0], m.CANT_CHECK)

    def test_smart_time_updates_winget_pagefile(self):
        self.assertEqual(m.parse_smart(
            [{"FriendlyName": "Disk", "MediaType": "HDD",
              "HealthStatus": "Warning"}])[0], m.NEEDS_ATTENTION)
        self.assertEqual(m.parse_smart([])[0], m.CANT_CHECK)
        self.assertEqual(m.parse_w32tm(
            "Source: Local CMOS Clock\nStratum: 0")[0],
            m.NEEDS_ATTENTION)
        self.assertEqual(m.parse_w32tm("")[0], m.CANT_CHECK)
        self.assertEqual(m.parse_windows_updates([])[0], m.GOOD)
        self.assertEqual(m.parse_windows_updates(None)[0],
                         m.CANT_CHECK)
        self.assertEqual(m.parse_winget_upgrade(
            "No installed package found matching input "
            "criteria.")[0], m.GOOD)
        self.assertEqual(m.parse_pagefile([], automatic=True)[0],
                         m.NEEDS_ATTENTION)
        self.assertEqual(m.parse_pagefile(None)[0], m.CANT_CHECK)

    def test_optimize_plan_validation(self):
        plan = m.optimize_plan([
            {"DriveLetter": "c", "MediaType": "SSD"},
            {"DriveLetter": "D:", "MediaType": "HDD"},
            {"DriveLetter": "E", "MediaType": "Unspecified"},
            {"DriveLetter": "F; evil", "MediaType": "SSD"},
            "junk"])
        self.assertEqual([(l, a) for l, a, _ in plan],
                         [("C", "ReTrim"), ("E", "skip")])


class TestUsbAndWrapup(unittest.TestCase):
    def test_usb_report_flags_but_never_deletes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "autorun.inf").write_text("[autorun]")
            (root / "photos.lnk").write_text("x")
            (root / "holiday.jpg").write_text("x")
            status, detail, lines = m.scan_usb_roots([root])
            self.assertEqual(status, m.NEEDS_ATTENTION)
            self.assertTrue((root / "autorun.inf").is_file())
            self.assertTrue((root / "photos.lnk").is_file())
        self.assertEqual(m.scan_usb_roots([])[0], m.CANT_CHECK)
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "notes.txt").write_text("x")
            self.assertEqual(m.scan_usb_roots([td])[0], m.GOOD)

    def test_wrapup_report_written_last_and_covers_run(self):
        with tempfile.TemporaryDirectory() as td:
            outcome = run(["wrapup_report", "time_sync"],
                          output_dir=Path(td))
            self.assertEqual([r.key for r in outcome.results],
                             ["time_sync", "wrapup_report"])
            report = Path(outcome.report_path)
            self.assertTrue(report.is_file())
            text = report.read_text(encoding="utf-8")
            self.assertIn("Check the clock is in sync", text)
            self.assertIn("[Good]", text)
            self.assertIn("never cleared", text)


class TestCustomScripts(unittest.TestCase):
    def _folder_with_script(self, td):
        folder = Path(td) / "scripts"
        folder.mkdir()
        script = folder / "tidy.ps1"
        script.write_text("Write-Host hi\n", encoding="utf-8")
        (folder / "notes.txt").write_text("not a script")
        return folder, script

    def test_discovery_lists_hash_and_skips_non_scripts(self):
        with tempfile.TemporaryDirectory() as td:
            folder, script = self._folder_with_script(td)
            found = m.discover_custom_scripts(folder)
            self.assertEqual([s.name for s in found], ["tidy.ps1"])
            self.assertEqual(
                found[0].sha256,
                hashlib.sha256(script.read_bytes()).hexdigest())
            self.assertEqual(m.discover_custom_scripts(
                Path(td) / "missing"), [])

    def test_off_by_default_and_gates(self):
        self.assertFalse(m.CUSTOM_SCRIPTS_ENABLED_BY_DEFAULT)
        with tempfile.TemporaryDirectory() as td:
            folder, script = self._folder_with_script(td)
            digest = m.sha256_of(script)
            runner = FakeRunner()
            base = dict(folder=folder, expected_sha256=digest,
                        confirmed=True, enabled=True,
                        restore_point=lambda: (True, "ok"),
                        runner=runner, platform="win32")
            for override in (dict(enabled=False),
                             dict(confirmed=False),
                             dict(restore_point=None),
                             dict(restore_point=lambda: (False, "x")),
                             dict(platform="linux")):
                args = {**base, **override}
                result = m.run_custom_script(script, **args)
                self.assertEqual(result.status, m.CANT_CHECK,
                                 override)
            self.assertEqual(runner.calls, [])

    def test_changed_hash_and_outside_folder_refused(self):
        with tempfile.TemporaryDirectory() as td:
            folder, script = self._folder_with_script(td)
            digest = m.sha256_of(script)
            script.write_text("Write-Host changed\n",
                              encoding="utf-8")
            runner = FakeRunner()
            result = m.run_custom_script(
                script, folder, digest, confirmed=True,
                enabled=True, restore_point=lambda: (True, "ok"),
                runner=runner, platform="win32")
            self.assertEqual(result.status, m.NEEDS_ATTENTION)
            self.assertIn("NOT run", result.detail)
            outside = Path(td) / "evil.ps1"
            outside.write_text("x", encoding="utf-8")
            result = m.run_custom_script(
                outside, folder, m.sha256_of(outside),
                confirmed=True, enabled=True,
                restore_point=lambda: (True, "ok"), runner=runner,
                platform="win32")
            self.assertEqual(result.status, m.CANT_CHECK)
            self.assertEqual(runner.calls, [])

    def test_confirmed_script_runs_after_restore_point(self):
        with tempfile.TemporaryDirectory() as td:
            folder, script = self._folder_with_script(td)
            order = []
            runner = FakeRunner(
                lambda cmd: (order.append("run"), Proc(0, "done"))[1])
            result = m.run_custom_script(
                script, folder, m.sha256_of(script), confirmed=True,
                enabled=True,
                restore_point=lambda: (order.append("restore"),
                                       (True, "ok"))[1],
                runner=runner, platform="win32")
            self.assertEqual(result.status, m.GOOD)
            self.assertEqual(order, ["restore", "run"])
            self.assertEqual(runner.calls[0][-2:], ["-File",
                                                    str(script.resolve())])


class TestGuiWiring(unittest.TestCase):
    def test_frames_in_clean_and_protect_never_preticked(self):
        for needle in (
                "build_maintenance_frame(\n        clean_tab, "
                "_maint.CLEAN_KEYS",
                "build_maintenance_frame(\n        protect_tab, "
                "_maint.PROTECT_KEYS",
                "build_custom_scripts_frame(protect_tab)",
                "PC check-up (prep, repair, optimize)",
                "Updates, log backup, and USB check",
                "Your own scripts (advanced, off by ",
                "CUSTOM_SCRIPTS_ENABLED_BY_DEFAULT",
                "SHA-256",
                "Run ticked check-up items",
                "Run ticked safety checks"):
            self.assertIn(needle, GUI_SRC)
        # Maintenance tickboxes start unticked.
        self.assertIn("maint_vars[key] = var", GUI_SRC)


if __name__ == "__main__":
    unittest.main()
