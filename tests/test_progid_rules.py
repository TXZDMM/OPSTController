# -*- coding: utf-8 -*-
"""0.8.8 注册完整性规则测试（真机模拟，仅用 HKCU 临时键）。

覆盖旧版踩过的坑："把真实应用的 open 命令当残留删掉"，以及新的
"死链才允许清理 / 缺命令可按应用自身命令自愈"两条规则。
"""
import os
import sys
import unittest
import winreg

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import engine as E  # noqa: E402

TMP = ("OpstT.RegApp", "OpstT.Dead", "OpstT.Alive", "OpstT.Broken",
       "OpstT.Spaced", "OpstT.SpacedDead", "OpstT.PrintOnly")


def _setval(path, name_, val):
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,
                            "Software\\Classes\\" + path, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name_ or None, 0, winreg.REG_SZ, val)


def _rm(path):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_ALL_ACCESS) as k:
            while True:
                try:
                    sub = winreg.EnumKey(k, 0)
                except OSError:
                    break
                _rm(path + "\\" + sub)
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
    except OSError:
        pass


def _cleanup():
    for p in TMP:
        _rm("Software\\Classes\\" + p)


class _DummyBaseline:
    baseline = {}
    config = {}


@unittest.skipUnless(os.name == "nt", "需要 Windows 注册表")
class TestProgidIntegrityRules(unittest.TestCase):
    def setUp(self):
        _cleanup()
        # 真实应用：CLSID + edit 命令，缺 open（画图 PBrush 同构）
        _setval("OpstT.RegApp", "CLSID", "{00000000-0000-0000-0000-000000000001}")
        _setval(r"OpstT.RegApp\shell\edit\command", "",
                r'"C:\Windows\System32\notepad.exe" "%1"')
        # 死链：只有 open，指向不存在的程序
        _setval(r"OpstT.Dead\shell\open\command", "",
                r'"C:\NoSuchDir\ghost.exe" "%1"')
        # 正常应用
        _setval(r"OpstT.Alive\shell\open\command", "",
                r'"C:\Windows\System32\notepad.exe" "%1"')
        # 只有 CLSID，无任何命令
        _setval("OpstT.Broken", "CLSID", "{00000000-0000-0000-0000-000000000002}")
        # 审查 G8：未加引号、路径含空格的命令，不能被截断成 C:\Program
        _setval(r"OpstT.Spaced\shell\open\command", "",
                r'C:\Program Files\Windows NT\Accessories\wordpad.exe "%1"')
        # 同样未加引号但指向不存在的目录 → 仍应判死链
        _setval(r"OpstT.SpacedDead\shell\open\command", "",
                r'C:\NoSuch Folder\ghost.exe "%1"')
        # 只有 print 动词（notepad），绝不能拿来当 open（.reg 被改成记事本的教训）
        _setval(r"OpstT.PrintOnly\shell\print\command", "",
                r'"C:\Windows\System32\notepad.exe" "%1"')

    def tearDown(self):
        _cleanup()

    def test_real_app_is_not_blank_shell(self):
        self.assertTrue(E._progid_is_registered_app("OpstT.RegApp"))
        self.assertFalse(E._progid_is_usable("OpstT.RegApp"))

    def test_real_app_is_never_deleted_as_residue(self):
        # 核心回归：真实应用缺 open 时，旧逻辑会删它的命令；现在必须判"非死链"
        self.assertFalse(E._progid_is_dead("OpstT.RegApp"))

    def test_dead_chain_is_deletable(self):
        self.assertTrue(E._progid_is_dead("OpstT.Dead"))
        self.assertFalse(E._progid_is_registered_app("OpstT.Dead"))

    def test_separate_dead_from_alive(self):
        self.assertTrue(E._progid_is_usable("OpstT.Alive"))
        self.assertFalse(E._progid_is_dead("OpstT.Alive"))

    def test_heal_only_when_command_borrowable(self):
        self.assertTrue(E._progid_is_healable("OpstT.RegApp"))
        self.assertFalse(E._progid_is_healable("OpstT.Broken"))

    def test_ensure_restores_open_command(self):
        eng = E.ProtectionEngine(_DummyBaseline())
        self.assertTrue(eng.ensure_progid_open_command("OpstT.RegApp", "单元测试"))
        self.assertTrue(E._progid_is_usable("OpstT.RegApp"))
        cmd, _ = E._progid_verb_command("OpstT.RegApp", "open")
        self.assertIn("notepad.exe", cmd)

    def test_unquoted_spaced_path_is_parsed_and_alive(self):
        exe = E._progid_command_exe(
            r'C:\Program Files\Windows NT\Accessories\wordpad.exe "%1"')
        self.assertTrue(exe.lower().endswith("wordpad.exe"), exe)
        self.assertTrue(E._progid_is_usable("OpstT.Spaced"))
        self.assertFalse(E._progid_is_dead("OpstT.Spaced"))

    def test_unquoted_spaced_dead_chain_still_detected(self):
        self.assertTrue(E._progid_is_dead("OpstT.SpacedDead"))

    def test_unparseable_command_is_never_deleted(self):
        # 解析不出可执行文件时必须保守：不判死链、不删
        self.assertIsNone(E._progid_command_exe("some-weird-launcher --open %1"))

    def test_dead_chain_is_not_usable(self):
        # 审查 P2-06：命令存在但 exe 不存在 → 不可用，避免被固化进基准
        self.assertFalse(E._progid_is_usable("OpstT.Dead"))
        self.assertFalse(E._progid_is_usable("OpstT.SpacedDead"))

    def test_lock_journal_records_and_clears(self):
        # 审查 P0-01：加锁/解锁必须落清单，启动清锁只认清单
        class _BL:
            config = {}
            def save_config(self, previous_config=None):
                # 0.8.12 起 _record_lock_journal 会用 previous_config 做磁盘回滚，
                # 假对象必须接受该关键字，否则 TypeError 被吞掉、清单看起来没记上。
                return True
        eng = E.ProtectionEngine.__new__(E.ProtectionEngine)
        eng.baseline = _BL()
        eng._record_lock_journal(".txt", "txtfile", True, 2)
        self.assertIn(".txt", eng.baseline.config.get("lock_journal", {}))
        eng._record_lock_journal(".txt", "txtfile", False, 2)
        self.assertNotIn(".txt", eng.baseline.config.get("lock_journal", {}))

    def test_print_verb_is_never_used_as_open(self):
        # 2026-11-28 实测：.reg 的 print=notepad 被借成 open，双击 .reg 变成记事本
        cmd, hive = E._progid_heal_source("OpstT.PrintOnly")
        self.assertIsNone(cmd, (cmd, hive))

    def test_bare_exe_name_is_resolved(self):
        # `regedit.exe "%1"` 不带路径，旧实现按 cwd 判断 → 误判死链并触发错误自愈
        self.assertTrue(E._exe_exists("regedit.exe"))
        self.assertTrue(E._progid_is_usable("regfile"))

    def test_sync_baseline_after_heal(self):
        class _BL:
            baseline = {
                ".ttf": {"hkcr_ext": {"value": "ttffile"}},
                ".txt": {"hkcr_ext": {"value": "txtfile"}},
            }
            def __init__(self):
                self.updated = None
            def update_selected_extensions(self, exts):
                self.updated = list(exts)
                return len(exts)

        eng = E.ProtectionEngine.__new__(E.ProtectionEngine)
        eng.baseline = _BL()
        n = eng._sync_baseline_after_heal(["ttffile"])
        self.assertEqual(n, 1)
        self.assertEqual(eng.baseline.updated, [".ttf"])

    @unittest.skipUnless(os.name == "nt", "需要 Windows")
    def test_paint_is_usable_and_not_dead(self):
        # 本机画图（PBrush）修复后应当是可用、且永不被判死链
        self.assertFalse(E._progid_is_dead("PBrush"))


if __name__ == "__main__":
    unittest.main()
