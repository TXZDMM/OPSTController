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
                       _wait_nsudo_new_instance, run_as_admin,
                       _compute_userchoice_hash_core)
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


class TestConsentScope(unittest.TestCase):
    """R-01：同意必须绑定“当时被批准的这批值”，改成别的值不能继续免检。"""

    def setUp(self):
        from engine import _TimedAllowSet
        self.c = _TimedAllowSet(300.0)

    def test_same_values_are_covered(self):
        self.c.add(".abc", {"hkcr_ext": "evil.exe", "userchoice_progid": "evil.Prog"})
        self.assertTrue(self.c.covers(".abc", {"hkcr_ext": "evil.exe"}))
        self.assertTrue(self.c.covers(".abc", {"userchoice_progid": "evil.Prog"}))

    def test_new_target_value_is_not_covered(self):
        self.c.add(".abc", {"hkcr_ext": "evil.exe"})
        self.assertFalse(self.c.covers(".abc", {"hkcr_ext": "other.exe"}))

    def test_new_key_is_not_covered(self):
        self.c.add(".abc", {"hkcr_ext": "evil.exe"})
        self.assertFalse(self.c.covers(".abc", {"hkcu_ext": "evil.exe"}))

    def test_other_extension_is_not_covered(self):
        self.c.add(".abc", {"hkcr_ext": "evil.exe"})
        self.assertFalse(self.c.covers(".xyz", {"hkcr_ext": "evil.exe"}))


class TestAutostartPath(unittest.TestCase):
    """R-08：自启项必须指向当前 exe，移动后不能继续算“已设置”。"""

    def test_parse_quoted_and_bare(self):
        from privilege import _autostart_value_exe
        self.assertEqual(_autostart_value_exe(r'"C:\A\app.exe" --background'),
                         r"C:\A\app.exe")
        self.assertEqual(_autostart_value_exe(r'"C:\A B\app.exe" -m'),
                         r"C:\A B\app.exe")
        self.assertEqual(_autostart_value_exe(r"C:\A\app.exe --background"),
                         r"C:\A\app.exe")
        self.assertEqual(_autostart_value_exe(""), "")


@unittest.skipUnless(sys.platform == "win32", "SDDL 需 Windows advapi32 真实解析")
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
        import ntpath   # 测试输入是 Windows 路径，Linux 下 os.path 不认反斜杠

        def f(exe_path):
            try:
                base = ntpath.basename(str(exe_path).strip().strip('"'))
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
            "value": r'"C:\Program Files\Apps\viewer.exe" "%1"',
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
             patch("common._assoc_resolve_exe",
                   return_value=r"C:\Program Files\Apps\viewer.exe"), \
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
        def _clear_userchoice(_self, _ext):
            # R-09：真实 Baseline.clear_userchoice 会把两项置 None 并 save，
            # 旧夹具缺这个方法，导致 handle_uc_hash_expiry 路径固定报 AttributeError。
            for _k in ("userchoice_progid", "userchoice_hash"):
                self.bl[_k]["value"] = None
                self.bl[_k]["type"] = None
            self.saved = True
            return True

        self.engine.baseline = type("Baseline", (), {
            "baseline": {".safe-test": self.bl},
            "save": lambda _self: setattr(self, "saved", True),
            "clear_userchoice": _clear_userchoice,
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


class TestSanitizeLockedDefaults(unittest.TestCase):
    """2026-12-19 回归（fix6）：`_sanitize_locked_defaults` 里 `_hkcu = _hkcu()`
    把同名模块级函数遮蔽成局部变量，UnboundLocalError 被 except 吞掉后静默
    回退到 TI 的 HKCU，P1-3 的 locked_defaults 校验在提权环境下形同虚设。
    这里锁定：路径型目标必须用实时 `_hkcu()` 句柄校验，而不是回退常量。"""

    @staticmethod
    def _manager(config):
        from baseline import BaselineManager
        mgr = BaselineManager.__new__(BaselineManager)
        mgr.config = config
        mgr.save_config = lambda *a, **k: True
        return mgr

    def test_path_target_checked_with_live_hkcu_handle(self):
        from unittest.mock import patch
        sentinel = object()
        seen = {}

        def _fake_check(target, hkcu_root=None, trusted_publishers=None):
            seen["target"] = target
            seen["hkcu_root"] = hkcu_root
            seen["trusted_publishers"] = trusted_publishers
            return False, "测试：不可信"

        cfg = {"locked_defaults": {".abc": r"C:\Users\someone\evil.exe"},
               "trusted_publishers": ["A" * 40]}
        mgr = self._manager(cfg)
        with patch("baseline._hkcu", return_value=sentinel) as _m, \
             patch("baseline.is_safe_lock_target_value", side_effect=_fake_check):
            mgr._sanitize_locked_defaults()
        self.assertTrue(_m.called)
        self.assertIs(seen.get("hkcu_root"), sentinel)  # 不是回退的 HKCU
        self.assertEqual(seen.get("trusted_publishers"), ["A" * 40])
        self.assertNotIn(".abc", mgr.config["locked_defaults"])  # 已剔除

    def test_trusted_path_target_is_kept(self):
        from unittest.mock import patch
        target = r"C:\Program Files\Apps\viewer.exe"
        cfg = {"locked_defaults": {".abc": target}}
        mgr = self._manager(cfg)
        with patch("baseline._hkcu", return_value=None), \
             patch("baseline.is_safe_lock_target_value", return_value=(True, "")):
            mgr._sanitize_locked_defaults()
        self.assertEqual(mgr.config["locked_defaults"], {".abc": target})

    def test_progid_target_deferred_to_runtime_check(self):
        from unittest.mock import patch
        cfg = {"locked_defaults": {".txt": "txtfile"}}
        mgr = self._manager(cfg)
        with patch("baseline._hkcu", return_value=None), \
             patch("baseline.is_safe_lock_target_value",
                   side_effect=AssertionError("ProgId 目标不应在加载期校验")):
            mgr._sanitize_locked_defaults()
        self.assertEqual(mgr.config["locked_defaults"], {".txt": "txtfile"})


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


class TestUserChoiceRebuildPending(unittest.TestCase):
    """2026-11-26 P1：重建 UserChoice 之后必须做存活对账。

    重建只是"写入成功"，Windows 判 Hash 无效会删除整个 UserChoice 键。
    若此时已解除登记，检测会进入"UC 丢失但类根默认=基准 → continue"的
    静默分支：用户默认应用丢失、界面显示一致、永不重建。"""

    _EXT = ".pendtest"

    def _engine(self):
        eng = ProtectionEngine.__new__(ProtectionEngine)
        eng._uc_manual = {}
        eng._warned_no_path = set()
        eng.baseline = type("Baseline", (), {"baseline": {self._EXT: {
            "hkcr_ext": {"root": "HKCR", "path": self._EXT, "name": "",
                         "value": "Old.Prog", "type": 1, "read_ok": True},
            "userchoice_progid": {"value": "Old.Prog", "type": 1, "read_ok": True},
            "userchoice_hash": {"value": "old-hash", "type": 1, "read_ok": True},
        }}})()
        eng._values_equal = ProtectionEngine._values_equal.__get__(eng, ProtectionEngine)
        return eng

    def test_rebuilt_then_deleted_is_reported_not_silent(self):
        import time as _t
        from unittest.mock import patch
        eng = self._engine()
        eng._uc_rebuilt_pending = {self._EXT: ("Old.Prog", _t.time() - 120)}

        with patch("engine.read_hkcr_effective", return_value=("Old.Prog", 1)), \
             patch("engine.get_prog_id", return_value="Old.Prog"), \
             patch("engine.hkcu_interactive_handle", return_value=object()), \
             patch("engine.reg_read_value", return_value=(None, 1)), \
             patch("engine.log_event") as log:
            mismatches = eng.check_extension(self._EXT)

        keys = [m[0] for m in mismatches]
        self.assertIn("userchoice_progid", keys)
        self.assertEqual(eng._uc_manual.get(self._EXT), "Old.Prog")
        self.assertNotIn(self._EXT, eng._uc_rebuilt_pending)
        self.assertTrue(any("重建后被系统回退" in str(c.args[2])
                            for c in log.call_args_list))

    def test_rebuilt_survives_confirmation_window(self):
        import time as _t
        from unittest.mock import patch
        eng = self._engine()
        eng._uc_rebuilt_pending = {self._EXT: ("Old.Prog", _t.time())}

        with patch("engine.read_hkcr_effective", return_value=("Old.Prog", 1)), \
             patch("engine.get_prog_id", return_value="Old.Prog"), \
             patch("engine.hkcu_interactive_handle", return_value=object()), \
             patch("engine.reg_read_value", return_value=("Old.Prog", 1)):
            mismatches = eng.check_extension(self._EXT)

        self.assertEqual(mismatches, [])
        self.assertIn(self._EXT, eng._uc_rebuilt_pending)
        self.assertNotIn(self._EXT, eng._uc_manual)


class TestAppxTakeoverNormalization(unittest.TestCase):
    """2026-11-28 P1：商店应用（AppX）改写 UserChoice 不应报篡改。

    实锤：设完基准 13 秒后 .jpg 报 PBrush->AppX43hn…（照片接管），
    旧逻辑按篡改恢复，又因 Hash 重建失败删键，用户每轮看到"又篡改、又需重选"。
    """

    _EXT = ".axx"
    _APPX = "AppX43hnxtbyyps62jhe9sqpdzxn1790zetc"

    def _engine(self):
        eng = ProtectionEngine.__new__(ProtectionEngine)
        eng._uc_manual = {}
        eng._warned_no_path = set()
        eng._uc_rebuilt_pending = {}
        calls = []

        class _B:
            baseline = {self._EXT: {
                "hkcr_ext": {"root": "HKCR", "path": self._EXT, "name": "",
                             "value": "jpegfile", "type": 1, "read_ok": True},
                "userchoice_progid": {"value": "PBrush", "type": 1, "read_ok": True},
                "userchoice_hash": {"value": "old-hash", "type": 1, "read_ok": True},
            }}

            def set_userchoice(self, ext, pid, h):
                calls.append((ext, pid, h))
                return True

        eng.baseline = _B()
        eng._values_equal = ProtectionEngine._values_equal.__get__(eng, ProtectionEngine)
        return eng, calls

    def test_dead_baseline_change_is_reported(self):
        """2026-11-28 三次修订：空壳基准（PBrush）也不得静默采纳当前值。

        用户实测：基准 PBrush 已无 open command，改 照片→画图 被"静默采纳"吞掉，
        既不弹窗、深度扫描也查不出差异。现在运行期一律上报；空壳基准改由
        repair_dead_baseline() 在启动时修正。
        """
        from unittest.mock import patch
        eng, calls = self._engine()

        def fake_read(handle, path, name):
            if name == "ProgId":
                return self._APPX, 1
            if name == "Hash":
                return "new-hash", 1
            if name == "":
                return "jpegfile", 1
            return None, None

        with patch("engine.read_hkcr_effective", return_value=("jpegfile", 1)), \
             patch("engine.get_prog_id", return_value="jpegfile"), \
             patch("engine.hkcu_interactive_handle", return_value=object()), \
             patch("engine.reg_read_value", side_effect=fake_read), \
             patch("engine._progid_is_usable",
                   side_effect=lambda p: str(p).lower().startswith("appx")), \
             patch("engine.log_event") as log:
            mismatches = eng.check_extension(self._EXT)

        keys = [m[0] for m in mismatches]
        self.assertIn("userchoice_progid", keys)
        self.assertFalse(calls, "不得在检测阶段静默写回基准")
        self.assertFalse(any("基准应用已失效" in str(c.args[2])
                             for c in log.call_args_list))

    def test_alive_baseline_change_is_still_reported(self):
        """基准 ProgId 仍可用（如 txtfile）时，改成 AppX 必须照常上报，不能被吞。

        这是 2026-11-28 用户实测反馈的核心：在 照片/3D画图/画图 之间切换时，
        原"只要是 AppX 就静默同步"的宽规则把弹窗吞了。
        """
        from unittest.mock import patch
        eng, calls = self._engine()
        eng.baseline.baseline[self._EXT]["userchoice_progid"]["value"] = "txtfile"

        def fake_read(handle, path, name):
            if name == "ProgId":
                return self._APPX, 1
            if name == "Hash":
                return "new-hash", 1
            if name == "":
                return "txtfile", 1
            return None, None

        with patch("engine.read_hkcr_effective", return_value=("txtfile", 1)), \
             patch("engine.get_prog_id", return_value="txtfile"), \
             patch("engine.hkcu_interactive_handle", return_value=object()), \
             patch("engine.reg_read_value", side_effect=fake_read), \
             patch("engine._progid_is_usable", return_value=True), \
             patch("engine.log_event"):
            mismatches = eng.check_extension(self._EXT)

        keys = [m[0] for m in mismatches]
        self.assertIn("userchoice_progid", keys)
        self.assertEqual(calls, [])


class TestAppxProgIdRecognition(unittest.TestCase):
    """2026-11-28：系统商店应用（AppX）接管的判型基础函数。"""

    def test_two_real_forms(self):
        from engine import _is_windows_appx_progid
        self.assertTrue(_is_windows_appx_progid(
            "AppX43hnxtbyyps62jhe9sqpdzxn1790zetc"))
        self.assertTrue(_is_windows_appx_progid(
            "Microsoft.Windows.Photos_8wekyb3d8bbwe!App"))

    def test_plain_progids_rejected(self):
        from engine import _is_windows_appx_progid
        for pid in ("PBrush", "jpegfile", "WinRAR", None, ""):
            self.assertFalse(_is_windows_appx_progid(pid))



class TestConfigSaveResults(unittest.TestCase):
    """0.8.13：save_config 失败时只返回 False、不抛异常。

    界面入口如果只 try/except，就会把「签名失败」当成「已保存」——
    这是本轮修掉的一类假成功，用源码守卫防止再退化。
    """

    def test_no_unchecked_save_config_call(self):
        path = os.path.join(ROOT, "ui", "main_window.py")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        offenders = []
        for no, line in enumerate(lines, 1):
            stripped = line.strip()
            if "save_config(" not in line or stripped.startswith("#"):
                continue
            if "def _persist_config" in line:
                continue
            if "if not self.baseline_mgr.save_config" in line:
                continue
            if "ok = self.baseline_mgr.save_config" in line:
                continue
            if "previous_config=" in line:
                continue
            if "persist-best-effort" in line:
                continue
            offenders.append((no, stripped))
        self.assertEqual([], offenders, f"存在未检查返回值的保存调用: {offenders}")

    def test_persist_helper_reports_failure(self):
        """辅助函数必须在 save_config 返回 False 时返回 False，而不是静默吞掉。"""
        path = os.path.join(ROOT, "ui", "main_window.py")
        with open(path, encoding="utf-8") as f:
            src = f.read()
        start = src.index("def _persist_config(")
        end = src.index("def _save_settings_if_ready(", start)
        body = src[start:end]
        self.assertIn("ok = self.baseline_mgr.save_config", body)
        self.assertIn("if not ok:", body)
        self.assertIn("return ok", body)

class TestPersistHonesty(unittest.TestCase):
    """0.8.14：保存类动作不得"界面报成功、磁盘没写"。
    0.8.13 收口的是 save_config 返回值；这里守住另外三处同类旁路：
    开机自启动、进程黑名单文件、重建基准后的重新锁定计数。"""

    def test_process_enforcer_save_reports_success(self):
        from unittest import mock
        from process import ProcessEnforcer
        with tempfile.TemporaryDirectory() as d:
            bl = os.path.join(d, "bl.json")
            pe = ProcessEnforcer(bl)
            pe._blacklist.add("chrome.exe")
            with mock.patch("process.sign_userdata_file", return_value=True):
                self.assertIs(pe._save(), True)
            with open(bl, encoding="utf-8") as f:
                data = json.load(f)
            self.assertIn("chrome.exe", data["blacklist"])

    def test_process_enforcer_save_reports_failure(self):
        """写不进去（目录不存在）必须返回 False，供界面提示"未落盘"。"""
        from process import ProcessEnforcer
        bad = os.path.join(tempfile.gettempdir(), "opst_no_such_dir_9f3a", "bl.json")
        pe = ProcessEnforcer(bad)
        pe._blacklist.add("chrome.exe")
        self.assertIs(pe._save(), False)

    def test_process_enforcer_save_reports_sign_failure(self):
        """文件写了但签名失败也算没保存成功（与 save_config 同口径）。"""
        from unittest import mock
        from process import ProcessEnforcer
        with tempfile.TemporaryDirectory() as d:
            pe = ProcessEnforcer(os.path.join(d, "bl.json"))
            with mock.patch("process.sign_userdata_file", return_value=False):
                self.assertIs(pe._save(), False)

    def test_autostart_result_is_not_discarded(self):
        """add/remove_from_autostart 返回 bool，不能被当成无返回值语句调用。"""
        path = os.path.join(ROOT, "ui", "main_window.py")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        offenders = []
        for no, line in enumerate(lines, 1):
            st = line.strip()
            if st.startswith("#"):
                continue
            for fn in ("add_to_autostart()", "remove_from_autostart()"):
                if fn in st and not ("=" in st or "if " in st):
                    offenders.append((no, st))
        self.assertEqual([], offenders, f"自启动调用丢弃了返回值: {offenders}")

    def test_save_signed_keeps_old_file_when_sign_fails(self):
        """签名失败时正式文件必须保持旧内容（否则"保存失败"是假的）。"""
        from unittest import mock
        from baseline import BaselineManager
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cfg.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"old": 1}, f)
            mgr = object.__new__(BaselineManager)
            with mock.patch("baseline.sign_userdata_bytes", return_value=False), \
                 mock.patch("baseline.sign_userdata_file", return_value=True):
                self.assertIs(mgr._save_signed(path, {"new": 2}, "测试"), False)
            with open(path, encoding="utf-8") as f:
                self.assertEqual({"old": 1}, json.load(f))
            self.assertFalse(os.path.exists(path + ".tmp"))

    def test_save_signed_replaces_after_sign_success(self):
        """签名成功后落盘内容必须与签名时的字节完全一致。"""
        from unittest import mock
        from baseline import BaselineManager
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cfg.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"old": 1}, f)
            mgr = object.__new__(BaselineManager)
            signed = {}
            def _fake_sign(_p, blob):
                signed["blob"] = blob
                return True
            with mock.patch("baseline.sign_userdata_bytes", side_effect=_fake_sign):
                self.assertIs(mgr._save_signed(path, {"new": 2}, "测试"), True)
            with open(path, "rb") as f:
                self.assertEqual(signed["blob"], f.read())
            self.assertFalse(os.path.exists(path + ".tmp"))

    def test_auto_actions_failure_rolls_back_memory_config(self):
        """后台处置开关保存失败时，cfg 里不能残留新值（否则下次保存会偷偷写进去）。"""
        path = os.path.join(ROOT, "ui", "main_window.py")
        with open(path, encoding="utf-8") as f:
            src = f.read()
        start = src.index("def _set_automatic_process_actions(")
        end = src.index("tk.Checkbutton(", start)
        body = src[start:end]
        self.assertIn('cfg["automatic_process_actions"] = not enabled', body)

    def test_reapply_locked_counts_failures(self):
        """重建基准后重新锁定必须区分成功/失败/基准未同步，不能再 ok += 1 一把梭。"""
        import inspect
        from baseline import BaselineManager
        body = inspect.getsource(BaselineManager._reapply_locked_defaults)
        self.assertIn("fail += 1", body)
        self.assertIn("unsynced += 1", body)
        self.assertIn("部分成功", body)
        self.assertIn("基准未同步", body)


class TestLockJournalLifecycle(unittest.TestCase):
    """0.8.15：锁清单按 ProgId 记账、共享 ProgId 引用计数（审查 R-01/R-02/R-05）。"""

    class _BL:
        def __init__(self, config=None, baseline=None):
            self.config = config if config is not None else {}
            self.baseline = baseline if baseline is not None else {}
            self.saves = 0

        def save_config(self, previous_config=None):
            self.saves += 1
            return True

    def _engine(self, config=None, baseline=None):
        from engine import ProtectionEngine
        return ProtectionEngine(self._BL(config, baseline))

    def test_old_single_value_format_is_read(self):
        from engine import _journal_progids
        self.assertEqual(["txtfile"], _journal_progids({"progid": "txtfile"}))
        self.assertEqual([], _journal_progids(None))

    def test_journal_keeps_each_progid(self):
        """同一扩展名换过 ProgId 时，两个 ProgId 都要留痕（R-01）。"""
        eng = self._engine()
        eng._record_lock_journal(".txt", "txtfile", True, 2)
        eng._record_lock_journal(".txt", "Typora.txt", True, 3)
        self.assertEqual({"txtfile", "Typora.txt"}, set(eng._journal_targets(".txt")))
        eng._record_lock_journal(".txt", "txtfile", False, 2)
        self.assertEqual(["Typora.txt"], eng._journal_targets(".txt"))
        eng._record_lock_journal(".txt", "Typora.txt", False, 3)
        self.assertEqual([], eng._journal_targets(".txt"))
        self.assertNotIn(".txt", eng.baseline.config.get("lock_journal", {}))

    def test_userchoice_only_lock_is_recorded(self):
        """没有 ProgId（只锁 UserChoice）也要留清单项，否则永远清不到（R-01）。"""
        eng = self._engine()
        eng._record_lock_journal(".foo", "", True, 1)
        self.assertIn(".foo", eng.baseline.config.get("lock_journal", {}))
        eng._record_lock_journal(".foo", "", False, 1)
        self.assertNotIn(".foo", eng.baseline.config.get("lock_journal", {}))

    def test_userchoice_only_release_unlocks_without_progid(self):
        """清单只有空 ProgId 时也要解 UserChoice，并把清单项清掉。"""
        from unittest import mock
        eng = self._engine(config={"lock_journal": {".foo": {"progids": []}}})
        seen = []

        def _fake(ext, pid=None, _sddl_map=None):
            seen.append(pid)
            eng._record_lock_journal(ext, pid, False, 1)
            return (1, 1, "")

        with mock.patch("engine.unlock_all_protected_keys", side_effect=_fake):
            ok, total, _skip = eng.release_extension_locks(".foo")
        self.assertEqual([None], seen)
        self.assertEqual(1, ok)
        self.assertNotIn(".foo", eng.baseline.config.get("lock_journal", {}))

    def test_release_uses_journal_progids_before_current(self):
        """R-01 修复建议 4：baseline 换过 ProgId 后，旧 ProgId 仍在解锁调用列表里。"""
        from unittest import mock
        cfg = {"lock_journal": {".txt": {"progids": ["old1", "old2"]}}}
        bl = {".txt": {"userchoice_progid": {"value": "new", "type": "REG_SZ"}}}
        eng = self._engine(config=cfg, baseline=bl)
        seen = []

        def _fake(ext, pid=None, _sddl_map=None):
            seen.append(pid)
            eng._record_lock_journal(ext, pid, False, 1)
            return (1, 1, "")

        with mock.patch("engine.unlock_all_protected_keys", side_effect=_fake):
            eng.release_extension_locks(".txt", "new")
        self.assertEqual(["old1", "old2", "new"], seen)
        self.assertNotIn(".txt", eng.baseline.config.get("lock_journal", {}))

    def test_shared_progid_lock_is_preserved(self):
        """共享 ProgId 仍被别人锁着时不得清 ACL；force 才解（R-02）。"""
        from unittest import mock
        cfg = {"lock_journal": {".txt": {"progids": ["txtfile"]},
                                ".md": {"progids": ["txtfile"]}},
               "locked_defaults": {".txt": "txtfile", ".md": "txtfile"}}
        eng = self._engine(config=cfg)
        with mock.patch("engine.unlock_all_protected_keys",
                        return_value=(3, 4, "ok")) as m:
            ok, _total, kept = eng.release_extension_locks(".txt", "txtfile")
            self.assertEqual(0, ok)
            self.assertTrue(kept)
            m.assert_not_called()
            ok, _total, _kept = eng.release_extension_locks(".txt", "txtfile", force=True)
            self.assertEqual(3, ok)
            m.assert_called_once()

    def test_batch_defers_disk_writes(self):
        """批量加锁期间不逐条写盘，结束只写一次（R-05）。"""
        eng = self._engine()
        eng.begin_journal_batch()
        eng._record_lock_journal(".txt", "txtfile", True, 2)
        eng._record_lock_journal(".md", "txtfile", True, 2)
        self.assertEqual(0, eng.baseline.saves)
        self.assertTrue(eng.end_journal_batch())
        self.assertEqual(1, eng.baseline.saves)

    def test_batch_flushes_every_25(self):
        """批量期间每 25 条先落盘，避免进程被杀后"锁了但没清单"（R-05 的代价）。"""
        eng = self._engine()
        eng.begin_journal_batch()
        for i in range(25):
            eng._record_lock_journal(f".t{i}", "p", True, 1)
        self.assertEqual(1, eng.baseline.saves)
        eng._record_lock_journal(".t25", "p", True, 1)  # 第 26 条：留在内存
        self.assertEqual(1, eng.baseline.saves)
        eng.end_journal_batch()
        self.assertEqual(2, eng.baseline.saves)

    def test_mismatch_signature_compares_type(self):
        """TOCTOU 指纹要真的比较展示值（R-03：原来读的是不存在的 dict 字段）。"""
        from ui.main_window import MainWindow
        a = MainWindow._mismatch_signature([("userchoice_progid", None, "A", "REG_SZ")])
        b = MainWindow._mismatch_signature([("userchoice_progid", None, "A", None)])
        self.assertNotEqual(a, b)
        c = MainWindow._mismatch_signature([("userchoice_progid", None, "B", "REG_SZ")])
        self.assertNotEqual(a, c)


class TestUserChoiceFixedVectors(unittest.TestCase):
    """P2-5：用 Mozilla SetDefaultBrowserTest.cpp 的固定向量锁死哈希算法。

    这些向量来自真实 Windows 生成的 UserChoice Hash；算法一改就会红，
    不再依赖“在本机改一次注册表看是否生效”这种不可复现验证。
    Mozilla 的实现会先把 SYSTEMTIME 的秒/毫秒清零，再转 FILETIME。
    """

    @staticmethod
    def _ft(y, mo, d, h, mi):
        import datetime as _dt
        # SystemTimeToFileTime 按 UTC 解释；秒/毫秒清零后换算 100ns
        base = _dt.datetime(y, mo, d, h, mi, 0, tzinfo=_dt.timezone.utc)
        epoch = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)
        delta = base - epoch
        return int(delta.total_seconds()) * 10_000_000

    def test_mozilla_vectors(self):
        sid = "S-1-5-21-636376821-3290315252-1794850287-1001"
        # 注意 Mozilla 用的是 SYSTEMTIME 聚合初始化：
        # {wYear,wMonth,wDayOfWeek,wDay,wHour,wMinute,wSecond,wMilliseconds}
        # 第三个字段是星期，不是“日”。例：{2021,4,1,19,23,7,56,506}
        # 实际是 2021-04-19 23:07:56.506，不是 4 月 1 日。
        cases = [
            ("https", "FirefoxURL-308046B0AF4A39CB", (2021, 4, 19, 23, 7), "uzpIsMVyZ1g="),
            (".html", "FirefoxHTML-308046B0AF4A39CB", (2021, 4, 19, 23, 7), "7fjRtUPASlc="),
            ("https", "MSEdgeHTM", (2021, 4, 19, 23, 3), "Fz0kA3Ymmps="),
            (".html", "ChromeHTML", (2021, 4, 19, 23, 6), "R5TD9LGJ5Xw="),
            (".html", "FirefoxHTML-ÀBÇDË😀†", (2021, 4, 20, 0, 38), "F3NsK3uNv5E="),
        ]
        for ext, progid, tm, expected in cases:
            with self.subTest(ext=ext, progid=progid):
                got = _compute_userchoice_hash_core(
                    ext, sid, progid, self._ft(*tm))
                self.assertEqual(expected, got)


if __name__ == "__main__":
    unittest.main(verbosity=2)

