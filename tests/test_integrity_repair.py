# -*- coding: utf-8 -*-
"""0.8.12 整体修复的无注册表回归：持久化、TOCTOU、恢复去重与弹窗失败语义。"""
import copy
import os
import sys
import threading
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import baseline as baseline_mod
from baseline import BaselineManager
from privilege import (build_restart_commandline, build_nsudo_target,
                       _wait_nsudo_new_instance)
from ui.dialogs import SpecInterceptToast
from ui.main_window import MainWindow


class _Var:
    def __init__(self, value=False):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class TestBaselineFailureAtomicity(unittest.TestCase):
    def _manager(self):
        mgr = BaselineManager.__new__(BaselineManager)
        mgr._lock = threading.Lock()
        mgr.baseline = {".txt": {"old": 1}}
        mgr.config = {"initialized": True}
        mgr._push_history = mock.Mock()
        return mgr

    @mock.patch.object(baseline_mod, "snapshot_extension", return_value={"new": 2})
    def test_single_save_failure_rolls_back_memory(self, _snapshot):
        mgr = self._manager()
        mgr._save_signed = mock.Mock(return_value=False)
        self.assertFalse(mgr.update_extension(".txt"))
        self.assertEqual(mgr.baseline, {".txt": {"old": 1}})
        self.assertEqual(mgr._save_signed.call_count, 2)
        rollback = mgr._save_signed.call_args_list[1]
        self.assertEqual(rollback.args[1], {".txt": {"old": 1}})
        self.assertIn("回滚", rollback.args[2])

    @mock.patch.object(baseline_mod, "snapshot_extension")
    def test_batch_snapshot_failure_cancels_whole_batch(self, snapshot):
        snapshot.side_effect = [{"new": 2}, OSError("read failed")]
        mgr = self._manager()
        mgr._save_signed = mock.Mock(return_value=True)
        self.assertEqual(mgr.update_selected_extensions([".txt", ".md"]), 0)
        mgr._save_signed.assert_not_called()
        self.assertEqual(mgr.baseline, {".txt": {"old": 1}})

    @mock.patch.object(baseline_mod, "snapshot_extension")
    def test_batch_save_failure_rolls_back_every_item(self, snapshot):
        snapshot.side_effect = [{"new": 2}, {"new": 3}]
        mgr = self._manager()
        mgr.baseline[".md"] = {"old": 9}
        mgr._save_signed = mock.Mock(return_value=False)
        self.assertEqual(mgr.update_selected_extensions([".txt", ".md"]), 0)
        self.assertEqual(mgr.baseline, {".txt": {"old": 1}, ".md": {"old": 9}})

    def test_group_commit_failure_does_not_switch_memory(self):
        mgr = self._manager()
        # 新基准写成功、新配置写失败，随后两项旧状态回滚成功。
        mgr._save_signed = mock.Mock(side_effect=[True, False, True, True])
        old_baseline = copy.deepcopy(mgr.baseline)
        old_config = copy.deepcopy(mgr.config)
        self.assertFalse(mgr._commit_baseline_state({"new": {}}, {"initialized": False}))
        self.assertEqual(mgr.baseline, old_baseline)
        self.assertEqual(mgr.config, old_config)
        self.assertEqual(mgr._save_signed.call_count, 4)


class TestConsentRecheckAndRecovery(unittest.TestCase):
    def test_toctou_fails_closed_without_monitor(self):
        win = MainWindow.__new__(MainWindow)
        win.monitor = None
        win._append_log = mock.Mock()
        mm = [("hkcr_ext", "old", "new", {"path": "HKCU\\X", "value": "new"})]
        self.assertFalse(win._toctou_check(".txt", mm))

    def test_toctou_detects_command_only_change(self):
        win = MainWindow.__new__(MainWindow)
        win.monitor = mock.Mock()
        win._append_log = mock.Mock()
        shown = [("hkcr_ext", "old", "Same.Prog", {
            "path": "HKCU\\Software\\Classes\\.txt", "value": "Same.Prog"})]
        current = [("hkcr_ext", "old", "Same.Prog", {
            "path": "HKCU\\Software\\Classes\\.txt", "value": "Same.Prog"}),
            ("new_progid_command", None, "Same.Prog", {
                "path": "HKCU\\Software\\Classes\\Same.Prog\\shell\\open\\command",
                "value": "second-stage.exe"})]
        win.monitor.engine.check_extension.return_value = current
        self.assertFalse(win._toctou_check(".txt", shown))

    def test_recovery_requests_are_deduplicated(self):
        started = threading.Event()
        release = threading.Event()

        class Mon:
            def __init__(self):
                self.calls = 0

            def _recover_with_verify(self, ext, mm):
                self.calls += 1
                started.set()
                release.wait(2)
                return 1, 0, [], True

        win = MainWindow.__new__(MainWindow)
        win.monitor = Mon()
        win._recovering = set()
        win._recovering_lock = threading.Lock()
        win._append_log = mock.Mock()
        win._ui_post = lambda fn: fn()
        mm = [("hkcr_ext", "old", "new", {})]
        with mock.patch("ui.main_window.log_event"):
            self.assertTrue(win._recover_async(".txt", mm, "test"))
            self.assertTrue(started.wait(1))
            self.assertTrue(win._recover_async(".txt", mm, "test duplicate"))
            self.assertEqual(win.monitor.calls, 1)
            release.set()
            for _ in range(100):
                if not win._recovering:
                    break
                threading.Event().wait(0.01)
        self.assertFalse(win._recovering)
        self.assertEqual(win.monitor.calls, 1)

    def test_rejection_dispatches_actual_recovery(self):
        win = MainWindow.__new__(MainWindow)
        win.baseline_mgr = mock.Mock()
        win.baseline_mgr.baseline = {".txt": {}}
        win._recover_async = mock.Mock(return_value=True)
        win._pending_ask = set()
        win.change_history = mock.Mock()
        win._append_log = mock.Mock()
        mm = [("hkcr_ext", "old", "new", {})]
        result = win._process_change_items([(".txt", mm, (0, 0, []), "app")], "auto_blocked")
        self.assertEqual(result, {".txt"})
        win._recover_async.assert_called_once()
        self.assertEqual(win.change_history.add_record.call_args[0][-1], "recovery_pending")
    def test_whitelist_save_failure_rolls_back_runtime_and_disk(self):
        win = MainWindow.__new__(MainWindow)
        mgr = BaselineManager.__new__(BaselineManager)
        mgr._lock = threading.Lock()
        mgr.config = {"whitelist_exts": []}
        mgr._save_signed = mock.Mock(return_value=False)
        win.baseline_mgr = mgr
        win._wl_runtime_added = set()
        win._wl_ext_listbox = None
        win._append_log = mock.Mock()
        self.assertFalse(win._wl_add_runtime([".txt"]))
        self.assertEqual(win.baseline_mgr.config["whitelist_exts"], [])
        self.assertNotIn(".txt", win._wl_runtime_added)
        rollback = win.baseline_mgr._save_signed.call_args
        self.assertEqual(rollback.args[1], {"whitelist_exts": []})


class TestToastFailureSemantics(unittest.TestCase):
    def _toast(self, callback):
        toast = SpecInterceptToast.__new__(SpecInterceptToast)
        toast._closed = False
        toast.close_reason = None
        toast.kind = "single"
        toast.ext = ".txt"
        toast.items = [(".txt", [], None)]
        toast.callbacks = {"allow": callback}
        toast._close = mock.Mock()
        return toast

    def test_failed_consent_keeps_toast_open(self):
        toast = self._toast(mock.Mock(return_value=False))
        toast._on_consent()
        self.assertFalse(toast._closed)
        self.assertIsNone(toast.close_reason)
        toast._close.assert_not_called()

    def test_successful_consent_closes_toast(self):
        toast = self._toast(mock.Mock(return_value=True))
        toast._on_consent()
        self.assertTrue(toast._closed)
        self.assertEqual(toast.close_reason, "consent")
        toast._close.assert_called_once_with()

    def test_no_ask_permanent_ignore_is_not_followed_by_restore(self):
        toast = self._toast(mock.Mock())
        toast.callbacks = {"mute": mock.Mock(return_value=True)}
        toast._no_ask_var = _Var(True)
        toast._on_cancel()
        self.assertEqual(toast.close_reason, "forever")
        toast._close.assert_called_once_with()


class TestElevationCommandAndInstanceVerification(unittest.TestCase):
    def test_restart_command_quotes_path_and_carries_restart(self):
        with mock.patch.object(sys, "executable", r"C:\Program Files\OPST\OPSTcontroller.exe"), \
             mock.patch.object(sys, "argv", [r"C:\Program Files\OPST\OPSTcontroller.exe"]), \
             mock.patch.object(sys, "frozen", True, create=True):
            cmd = build_restart_commandline()
        self.assertTrue(cmd.startswith(r'"C:\Program Files\OPST\OPSTcontroller.exe"'))
        self.assertIn("--restart", cmd)

    def test_old_pid_is_not_accepted_as_new_elevated_instance(self):
        with mock.patch("privilege.os.getpid", return_value=100), \
             mock.patch("privilege._list_opst_pids", return_value={200}), \
             mock.patch("privilege._process_token_sid") as token:
            self.assertFalse(_wait_nsudo_new_instance(
                timeout=0.01, interval=0, known_pids={200}))
        token.assert_not_called()

    def test_new_ti_pid_is_accepted(self):
        import privilege
        with mock.patch("privilege.os.getpid", return_value=100), \
             mock.patch("privilege._list_opst_pids", return_value={201}), \
             mock.patch("privilege._process_token_sid", return_value=privilege._TI_SID):
            self.assertTrue(_wait_nsudo_new_instance(timeout=0.1, interval=0))

    def test_nsudo_target_has_no_dash_restart_flag(self):
        with mock.patch.object(sys, "executable", r"C:\Program Files\OPST\OPSTcontroller.exe"), \
             mock.patch.object(sys, "argv", [r"C:\Program Files\OPST\OPSTcontroller.exe", "--restart"]), \
             mock.patch.object(sys, "frozen", True, create=True):
            cmd = build_nsudo_target()
        self.assertEqual(cmd, r'"C:\Program Files\OPST\OPSTcontroller.exe"')

    def test_unreadable_ti_pid_is_accepted_after_grace(self):
        import privilege
        with mock.patch("privilege.os.getpid", return_value=100), \
             mock.patch("privilege._list_opst_pids", return_value={202}), \
             mock.patch("privilege._process_token_sid", return_value=None), \
             mock.patch.object(privilege, "_NSUDO_UNREADABLE_GRACE", 0.01):
            self.assertTrue(_wait_nsudo_new_instance(timeout=0.5, interval=0.01))
class TestReleaseDefaults(unittest.TestCase):
    def test_release_does_not_package_machine_baseline_by_default(self):
        import release
        args = release.parse_args([])
        self.assertIsNone(args.userdata)
        self.assertIsNone(release.DEFAULT_USERDATA)


if __name__ == "__main__":
    unittest.main(verbosity=2)
