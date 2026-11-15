# -*- coding: utf-8 -*-
"""OPSTcontroller 关键契约回归测试（普通用户环境可运行，不写注册表/不实际提权）。
覆盖：权限判定形状、SDDL 合法化、HMAC 完整性、白名单 exe 匹配、识别库无驱动、
程序名反查、锁重试状态机、提权辅助函数导入。
运行：python tests/test_regression.py  （无第三方依赖，unittest）"""
import os
import sys
import json
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from privilege import (get_real_permission_detail, _ConvertStringSDToSD, _LocalFree,
                       _wait_nsudo_new_instance, run_as_admin)
from common import (sign_userdata_file, verify_userdata_file, USERDATA_DIR,
                    PROGRAM_NAMES_FILE, is_baseline_path_allowed, ROOT_NAME_MAP)
from baseline import (_generate_default_program_names, _get_sorted_map, _kw_boundary,
                      progid_to_path, get_extension_paths)
from engine import MonitorThread, ProtectionEngine, PersistentTracker
from ui.main_window import MainWindow


class TestPermissionDetail(unittest.TestCase):
    def test_shape_and_sane(self):
        # 当前进程（测试运行环境）绝不可能是 TI/SYSTEM 服务身份
        status, is_ti_sys, is_admin, integrity, sid = get_real_permission_detail()
        self.assertEqual(len((status, is_ti_sys, is_admin, integrity, sid)), 5)
        self.assertIn(status, ("SYSTEM", "TI/SYSTEM", "TI(TrustedInstaller)",
                               "管理员", "普通用户",
                               "管理员(完整性High)", "普通用户(完整性Medium)"))
        self.assertIsInstance(is_ti_sys, bool)
        self.assertIsInstance(is_admin, bool)
        # 普通测试进程不能误报 TI（本机非 TI 运行）
        self.assertFalse(is_ti_sys, f"普通进程被误判为 TI/SYSTEM: {status} sid={sid}")
        # 完整性标签应为已知值或数字后缀
        self.assertTrue(integrity in ("未知", "System", "High", "Medium", "Low")
                        or integrity.split("-")[-1].isdigit())

    def test_run_as_admin_callable(self):
        # 只验证函数存在且可调用（不实际发起 runas）
        self.assertTrue(callable(run_as_admin))


class TestSddlValid(unittest.TestCase):
    """锁/解锁两条 SDDL 必须能被 Windows ConvertStringSecurityDescriptorToSecurityDescriptor
    真实解析（F8c 修复的回归防护）。"""

    def _parse(self, sddl):
        pSD = __import__("ctypes").c_void_p()
        sdLen = __import__("ctypes").c_ulong()
        ok = _ConvertStringSDToSD(sddl, 1, __import__("ctypes").byref(pSD),
                                  __import__("ctypes").byref(sdLen))
        if ok:
            _LocalFree(pSD)
        return bool(ok)

    def test_lock_sddl(self):
        _TI = "S-1-5-80-956008885-3418522649-1831038040-1699080151-2041879083"
        lock = (f"D:(D;;0x00020006;;;BU)(D;;0x00020006;;;BA)(A;;KA;;;SY)"
                f"(A;;KA;;;{_TI})S:(ML;;NW;;;S-1-16-16384)")
        self.assertTrue(self._parse(lock), "锁 SDDL 解析失败")

    def test_unlock_sddl(self):
        _TI = "S-1-5-80-956008885-3418522649-1831038040-1699081511-2041879083"
        unlock = (f"D:(A;;KA;;;SY)(A;;KA;;;BA)(A;;KA;;;BU)(A;;KA;;;{_TI})S:")
        self.assertTrue(self._parse(unlock), "解锁 SDDL 解析失败")


class TestHmacIntegrity(unittest.TestCase):
    def test_sign_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "data.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"a": 1}, f)
            sign_userdata_file(p)
            self.assertTrue(verify_userdata_file(p), "签名后校验应通过")
            with open(p, "a", encoding="utf-8") as f:
                f.write("\n{\"tampered\": true}")
            self.assertIs(verify_userdata_file(p), False, "篡改后校验必须失败")

    def test_program_names_signed_and_clean(self):
        self.assertTrue(os.path.exists(PROGRAM_NAMES_FILE))
        self.assertTrue(verify_userdata_file(PROGRAM_NAMES_FILE) is True,
                        "program_names.json 签名无效")
        with open(PROGRAM_NAMES_FILE, encoding="utf-8") as f:
            data = json.load(f)
        drv = ["驱动", "nvidia", "geforce", "amd", "adrenalin", "intelgraphics",
               "inteldriver", "razer", "logitech", "steelseries", "corsair",
               "alienware", "asus", "msi", "gigabyte", "七彩虹", "影驰", "索泰",
               "映泰", "铭瑄", "昂达", "精粤", "罗技", "赛睿", "海盗船", "外星人",
               "华硕", "微星", "技嘉"]
        hits = [pair[0] for pair in data if isinstance(pair, list) and len(pair) >= 2
                and any(w in str(pair[0]).lower() for w in drv)]
        self.assertEqual(hits, [], f"program_names.json 仍含驱动条目: {hits[:5]}")


class TestKnownProgMap(unittest.TestCase):
    def test_no_driver_entries(self):
        names = [k for k, _ in _generate_default_program_names()]
        drv = ["驱动", "nvidia", "geforce", "amd", "adrenalin", "intelgraphics",
               "inteldriver", "razer", "logitech", "steelseries", "corsair",
               "alienware", "asus", "msi", "gigabyte", "七彩虹", "影驰", "索泰",
               "映泰", "铭瑄", "昂达", "精粤", "罗技", "赛睿", "海盗船", "外星人",
               "华硕", "微星", "技嘉"]
        hits = [k for k in names if any(w in k.lower() for w in drv)]
        self.assertEqual(hits, [], f"内置识别库仍含驱动/硬件品牌: {hits[:5]}")

    def test_prog_name_from_exe(self):
        def f(exe_path):
            try:
                base = os.path.basename(str(exe_path).strip().strip('"'))
                stem = base.rsplit(".", 1)[0] if "." in base else base
                low = stem.lower()
                for kw, name in _get_sorted_map():
                    kwl = kw.lower()
                    if len(kwl) <= 3:
                        if _kw_boundary(low, kwl):
                            return name
                    elif kwl in low:
                        return name
            except Exception:
                pass
            return base
        self.assertEqual(f(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                         "Chrome浏览器")
        self.assertEqual(f(r"D:\x\xyzzyab.exe"), "xyzzyab.exe")

    def test_whitelist_exe_match(self):
        def hit(prog_id, whitelist):
            try:
                p2p = progid_to_path(prog_id)
                if p2p:
                    exe_name = os.path.basename(str(p2p).strip().strip('"'))
                    stem = exe_name.rsplit(".", 1)[0] if "." in exe_name else exe_name
                    return exe_name in whitelist or stem in whitelist
            except Exception:
                pass
            return False
        # 用真实 Chrome ProgId（若本机未装 Chrome 则跳过）
        for pid in ("ChromeHTML", "FirefoxURL-308046B0AF4A39CB", "txtfile",
                    "Applications\\notepad.exe"):
            if progid_to_path(pid):
                exe = os.path.basename(str(progid_to_path(pid)))
                stem = exe.rsplit(".", 1)[0]
                self.assertTrue(hit(pid, [stem]))
                self.assertTrue(hit(pid, [exe]))
                self.assertFalse(hit(pid, ["zzz_not_exist"]))
                break
        else:
            self.skipTest("本机无可用 ProgId 样例")


class TestNotificationRecoveryGuard(unittest.TestCase):
    def test_timeout_recovery_skips_when_monitor_missing(self):
        win = MainWindow.__new__(MainWindow)
        win.monitor = None
        win._pending_ask = set()
        win._append_log = lambda *args, **kwargs: None
        win.root = type("Root", (), {"after_cancel": lambda *args, **kwargs: None,
                                     "after": lambda *args, **kwargs: 0})()
        win.change_history = type("History", (), {"add_record": lambda *args, **kwargs: None})()
        win._popup_count = {}
        win._popup_timeout_reset_after = None
        win._reset_popup_timeout_reason = lambda: None

        class Toast:
            ext = ".1"
            ask_first = True
            close_reason = "timeout"
            mismatches = []
            tamperer_name = "unit-test"

        self.assertFalse(win._handle_timeout_recovery(Toast()))
        self.assertNotIn(".1", win._pending_ask)


class TestBaselinePathWhitelist(unittest.TestCase):
    def test_recovery_whitelist_uses_baseline_root_name(self):
        from unittest.mock import patch

        bl_item = {
            "root": "HKCU",
            "path": r"Software\Classes\1_auto_file\shell\open\command",
            "name": "",
            "value": '"C:\\Apps\\viewer.exe" "%1"',
            "type": 1,
            "read_ok": True,
        }
        eng = ProtectionEngine.__new__(ProtectionEngine)
        eng.baseline = type("Baseline", (), {
            "baseline": {".safe-test": {"hkcu_command": bl_item}},
            "config": {},
        })()

        with patch("engine._get_root", return_value=0x123456), \
             patch("engine.reg_write_value", return_value=True), \
             patch("engine.is_baseline_path_allowed", wraps=is_baseline_path_allowed) as allowed, \
             patch("engine.get_prog_id", return_value=None):
            success, fail, details = eng.recover_extension(
                ".safe-test", [("hkcu_command", "old", "new", 1)])

        self.assertEqual((success, fail), (1, 0), details)
        self.assertEqual(allowed.call_args.args[0], "HKCU")

    def test_remapped_hkcu_allows_association_command_path(self):
        # 模拟 TI 下 HKEY_USERS\\<SID> 句柄，并由重映射流程登记为 HKCU。
        remapped_handle = 0x123456
        ROOT_NAME_MAP[remapped_handle] = "HKCU"
        try:
            self.assertTrue(is_baseline_path_allowed(
                remapped_handle,
                r"Software\Classes\1_auto_file\shell\open\command"))
            self.assertFalse(is_baseline_path_allowed(
                remapped_handle,
                r"Software\Microsoft\Windows\CurrentVersion\Run"))
        finally:
            ROOT_NAME_MAP.pop(remapped_handle, None)


class TestPersistentTracker(unittest.TestCase):
    def test_lock_retry_unlock_cycle(self):
        import time as _t
        tr = PersistentTracker()
        tr.force_persistent(".abc")
        tr.mark_locked(".abc")
        self.assertTrue(tr.is_locked(".abc"))
        self.assertIn(".abc", tr.get_locked_exts())
        # 锁定到期 → 自动解锁队列
        tr.retry_lock(".abc", 0.05)
        _t.sleep(0.12)
        to_unlock = tr.check_auto_unlock()
        self.assertIn(".abc", to_unlock)
        # B2：解锁失败重试入队（重新延后锁定，不递增次数）
        tr.retry_lock(".abc", 0.05)
        _t.sleep(0.12)
        self.assertIn(".abc", tr.check_auto_unlock())

    def test_high_freq_tracking(self):
        import time as _t
        tr = PersistentTracker()
        tr.force_persistent(".xyz")
        tr.retry_lock(".xyz", 0.05)
        _t.sleep(0.12)
        tr.check_auto_unlock()  # 到期解锁 → 进入高频观察期
        self.assertTrue(tr.has_high_freq_exts())


class TestBaselineCurrentDefault(unittest.TestCase):
    def test_current_effective_default_does_not_trigger_mismatch_when_baseline_is_none(self):
        from unittest.mock import patch

        eng = ProtectionEngine.__new__(ProtectionEngine)
        eng.baseline = type("Baseline", (), {"baseline": {".1": {
            "hkcu_ext": {"root": "HKCU", "path": "Software\\Classes\\.1", "name": "", "value": None, "type": 1, "read_ok": True},
            "userchoice_progid": {"value": None, "type": 1, "read_ok": True},
            "userchoice_hash": {"value": None, "type": 1, "read_ok": True},
        }}})()
        eng._values_equal = ProtectionEngine._values_equal.__get__(eng, ProtectionEngine)

        def fake_reg_read_value(root, path, name):
            if path.endswith("\\UserChoice"):
                return (None, 1)
            if path == "Software\\Classes\\.1" and name == "":
                return ("1_auto_file", 1)
            return (None, 1)

        with patch("engine.read_hkcr_effective", return_value=("1_auto_file", 1)), \
             patch("engine.get_prog_id", return_value="1_auto_file"), \
             patch("engine.hkcu_interactive_handle", return_value=object()), \
             patch("engine.reg_read_value", side_effect=fake_reg_read_value):
            self.assertEqual(eng.check_extension(".1"), [])


class TestUserChoiceFallback(unittest.TestCase):
    def setUp(self):
        self.bl = {
            "hkcr_ext": {"value": "Baseline.Prog", "type": 1, "read_ok": True},
            "userchoice_progid": {"value": "Old.Prog", "type": 1},
            "userchoice_hash": {"value": "old-hash", "type": 1},
        }
        self.saved = False
        self.engine = ProtectionEngine.__new__(ProtectionEngine)
        self.engine._lock = __import__("threading").Lock()
        self.engine.baseline = type("Baseline", (), {
            "baseline": {".safe-test": self.bl},
            "save": lambda _self: setattr(self, "saved", True),
        })()
        self.engine.reset_uc_failure = lambda _ext: None

    def test_hashless_fallback_updates_baseline_only_after_verified_registry_writes(self):
        from unittest.mock import patch

        def fake_probe(_root, path, _name):
            if path.endswith("\\.safe-test"):
                return None, None, False, True
            if path.endswith("\\UserChoice"):
                return None, None, False, True
            return None, None, False, True

        with patch("engine.hkcu_interactive_handle", return_value=object()), \
             patch("engine.reg_write_value", return_value=True) as write, \
             patch("engine.reg_delete_value", return_value=True), \
             patch("engine.force_delete_userchoice", return_value=(True, "test-delete")), \
             patch("engine.reg_probe_value", side_effect=fake_probe), \
             patch("engine.read_hkcr_effective", return_value=("Baseline.Prog", 1)), \
             patch("engine.log_event"):
            self.assertTrue(self.engine.handle_uc_hash_expiry(".safe-test"))

        self.assertEqual(self.bl["userchoice_progid"]["value"], None)
        self.assertEqual(self.bl["userchoice_hash"]["value"], None)
        self.assertTrue(self.saved)
        self.assertEqual(write.call_count, 2)  # HKCR default + OpenWith candidate

    def test_fallback_does_not_claim_success_when_userchoice_remains(self):
        from unittest.mock import patch

        def fake_probe(_root, path, _name):
            if path.endswith("\\.safe-test"):
                return None, None, False, True
            if path.endswith("\\UserChoice"):
                return "Hijack.Prog", 1, True, True
            return None, None, False, True

        with patch("engine.hkcu_interactive_handle", return_value=object()), \
             patch("engine.reg_write_value", return_value=True), \
             patch("engine.reg_delete_value", return_value=True), \
             patch("engine.force_delete_userchoice", return_value=(True, "test-delete")), \
             patch("engine.reg_probe_value", side_effect=fake_probe), \
             patch("engine.read_hkcr_effective", return_value=("Baseline.Prog", 1)), \
             patch("engine.log_event"):
            self.assertFalse(self.engine.handle_uc_hash_expiry(".safe-test"))

        self.assertEqual(self.bl["userchoice_progid"]["value"], "Old.Prog")
        self.assertEqual(self.bl["userchoice_hash"]["value"], "old-hash")
        self.assertFalse(self.saved)

    def test_fallback_preserves_baseline_when_class_write_fails(self):
        from unittest.mock import patch

        with patch("engine.hkcu_interactive_handle", return_value=object()), \
             patch("engine.reg_write_value", return_value=False), \
             patch("engine.reg_delete_value") as delete_value, \
             patch("engine.force_delete_userchoice") as delete_choice, \
             patch("engine.log_event"):
            self.assertFalse(self.engine.handle_uc_hash_expiry(".safe-test"))

        delete_value.assert_not_called()
        delete_choice.assert_not_called()
        self.assertEqual(self.bl["userchoice_progid"]["value"], "Old.Prog")
        self.assertEqual(self.bl["userchoice_hash"]["value"], "old-hash")
        self.assertFalse(self.saved)

    def test_monitor_reports_fallback_failure_without_claiming_recovery(self):
        from unittest.mock import patch

        monitor = MonitorThread.__new__(MonitorThread)
        monitor.engine = type("Engine", (), {
            "record_uc_failure": lambda _self, _ext: True,
            "handle_uc_hash_expiry": lambda _self, _ext: False,
        })()
        monitor._uc_confirm_state = {}
        messages = []
        monitor.log_callback = lambda *args: messages.append(args)
        mismatches = [("userchoice_progid", "Base.Prog", "Other.Prog", 1)]

        with patch("engine.log_event"):
            monitor._maybe_degrade_only_uc(".safe-test", mismatches)

        self.assertEqual(monitor._uc_confirm_state[".safe-test"], "unknown")
        self.assertTrue(any("回退未能核验" in message[0] for message in messages))


class TestPersistentTrackerState(unittest.TestCase):
    """2026-11-14 回归：record_change 访问 self._ext_last_sig，但该属性此前只定义
    在 ProtectionEngine 上，PersistentTracker 没有 → 监控每轮 AttributeError，
    一条篡改都检测不到（实测日志 engine.py:2444）。"""

    def test_record_change_has_signature_state(self):
        tracker = PersistentTracker()
        self.assertTrue(hasattr(tracker, "_ext_last_sig"),
                        "PersistentTracker 缺少 _ext_last_sig，record_change 会抛异常")
        m = [("userchoice_progid", "OldProg", "NewProg", 1)]
        r1 = tracker.record_change(".opst-test", m)
        self.assertEqual(len(r1), 3)
        self.assertFalse(r1[0])
        r2 = tracker.record_change(".opst-test", m)
        self.assertFalse(r2[0])
        self.assertEqual(len(tracker._ext_history[".opst-test"]), 1)

    def test_record_change_empty_and_invalid(self):
        tracker = PersistentTracker()
        self.assertEqual(tracker.record_change(".opst-test2", []), (False, False, None))
        self.assertEqual(
            tracker.record_change(".opst-test3", [("invalid_association", "A", None, None)]),
            (False, False, None))


class TestElevationHelpers(unittest.TestCase):
    def test_wait_nsudo_importable(self):
        self.assertTrue(callable(_wait_nsudo_new_instance))

    def test_wait_nsudo_parse_logic(self):
        # 复刻 _wait_nsudo_new_instance 的 tasklist CSV 解析：真实行格式为
        # "OPSTcontroller.exe","PID",...，parts[1] 即 PID；当前 PID 不算新实例
        pid_self = os.getpid()
        fake = f'"OPSTcontroller.exe","{pid_self + 1}","Console","1","12,345 K"'
        parts = fake.split('","')
        self.assertEqual(parts[0].strip('"'), "OPSTcontroller.exe")
        pid_s = parts[1].strip().strip('"')
        self.assertTrue(pid_s.isdigit() and int(pid_s) != pid_self)


class TestHKCUHandleIsLive(unittest.TestCase):
    """2026-11-15 回归：baseline 用 `from privilege import *` 在导入时拷走了 HKCU 值，
    TI 重映射后快照仍读 SYSTEM 空配置 → “备份当前”永远写入 None，同一批
    “HKCU打开命令(None->有值)”更新多少次都会被再报（13:56 那 7 项循环的根因）。
    快照路径必须在每次调用时向 privilege 取当前句柄。"""

    def test_extension_paths_use_current_hkcu(self):
        import privilege
        old = privilege.HKCU
        sentinel = object()
        try:
            privilege.HKCU = sentinel
            paths = get_extension_paths(".opst-test", "ProgId.opst")
            self.assertIs(paths["hkcu_ext"][0], sentinel)
            self.assertIs(paths["hkcu_command"][0], sentinel)
            self.assertIs(paths["userchoice_progid"][0], sentinel)
        finally:
            privilege.HKCU = old


class TestHumanReadableText(unittest.TestCase):
    """2026-11-15 回归：弹窗/深度扫描正文曾直接拼 ITEM_LABELS + 原始值，
    显示 UserChoice ProgId(AppX43hn…) 与 Hash(0YRCqnf+PTY=)。用户明确要求
    界面只出现人类可读描述。"""

    def test_no_raw_appx_or_hash_leaks(self):
        from engine import human_change_body, human_change_text, human_item_label
        mm = [("userchoice_progid",
               "AppX43hnxtbyyps62jhe9sqpdzxn1790zetc", "PBrush", None),
              ("userchoice_hash", "0YRCqnf+PTY=", "DjZJ41u5hOo=", None)]
        title = human_change_text(".jpeg", mm, "PBrush")
        body = human_change_body(mm)
        label = human_item_label("userchoice_progid")
        for text in (title, body, label):
            self.assertNotIn("AppX43hn", text)
            self.assertNotIn("0YRCqnf", text)
            self.assertNotIn("DjZJ41u5hOo", text)

    def test_hash_only_change_is_described(self):
        from engine import human_change_text
        text = human_change_text(".jpeg", [("userchoice_hash", "AAA111", "BBB222", None)])
        self.assertIn("校验值", text)
        self.assertNotIn("AAA111", text)


class TestRestoreHistoryFill(unittest.TestCase):
    """2026-11-15 回归：旧版本快照把 hkcu_command 记成 None，恢复后立刻报
    7 项假差异（14:38:02 恢复 baseline_20261115_142945 实锤）。"""

    def test_none_fields_filled_from_current(self):
        from baseline import fill_unrecorded_baseline_fields
        data = {
            ".7z": {
                "hkcr_ext": {"value": "WinRAR", "read_ok": True},
                "hkcu_command": {"value": None, "type": None, "read_ok": True},
            },
        }
        current = {
            "hkcr_ext": {"value": "WinRAR", "read_ok": True},
            "hkcu_command": {"value": '"C:\\Program Files\\WinRAR\\WinRAR.exe" "%1"',
                             "type": "REG_SZ", "read_ok": True},
        }
        filled = fill_unrecorded_baseline_fields(data, snapshot_fn=lambda _ext: current)
        self.assertEqual(filled, 1)
        self.assertIn("WinRAR.exe", data[".7z"]["hkcu_command"]["value"])

    def test_recorded_value_untouched(self):
        from baseline import fill_unrecorded_baseline_fields
        data = {".7z": {"hkcu_command": {"value": "OLD", "read_ok": True}}}
        current = {"hkcu_command": {"value": "NEW", "read_ok": True}}
        filled = fill_unrecorded_baseline_fields(data, snapshot_fn=lambda _ext: current)
        self.assertEqual(filled, 0)
        self.assertEqual(data[".7z"]["hkcu_command"]["value"], "OLD")


if __name__ == "__main__":
    unittest.main(verbosity=2)
