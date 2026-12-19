import base64
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import autostart


class FakeWinreg:
    """足够 autostart.py 使用的内存注册表桩。"""
    HKEY_CURRENT_USER = 101
    HKEY_LOCAL_MACHINE = 102
    KEY_READ = 0x20019
    KEY_SET_VALUE = 0x0002
    KEY_WOW64_64KEY = 0x0100
    KEY_WOW64_32KEY = 0x0200
    REG_SZ = 1
    REG_EXPAND_SZ = 2
    REG_BINARY = 3
    REG_DWORD = 4
    REG_MULTI_SZ = 7

    def __init__(self):
        self.tree = {101: {}, 102: {}}
        self.next_handle = 1000
        self.handles = {}

    def _norm(self, root, path):
        return str(path).strip("\\").lower()

    def ensure_key(self, root, path):
        p = self._norm(root, path)
        d = self.tree.setdefault(root, {})
        parts = p.split("\\") if p else []
        cur = ""
        for part in parts:
            cur = part if not cur else cur + "\\" + part
            if cur not in d:
                d[cur] = {}
        if p not in d:
            d[p] = {}
        return d[p]

    def set_val(self, root, path, name, val, typ):
        self.ensure_key(root, path)[name.lower()] = (val, typ, name)

    def OpenKey(self, root, path, reserved=0, access=0):
        p = self._norm(root, path)
        if p not in self.tree.get(root, {}):
            raise FileNotFoundError(path)
        h = self.next_handle
        self.next_handle += 1
        self.handles[h] = (root, p)
        return h

    def CreateKeyEx(self, root, path, reserved=0, access=0):
        self.ensure_key(root, path)
        return self.OpenKey(root, path)

    def CloseKey(self, h):
        pass

    def QueryValueEx(self, h, name):
        root, p = self.handles[h]
        v = self.tree[root][p].get(name.lower())
        if v is None:
            raise FileNotFoundError(name)
        return v[0], v[1]

    def SetValueEx(self, h, name, reserved, typ, val):
        root, p = self.handles[h]
        self.tree[root][p][str(name).lower()] = (val, typ, str(name))

    def DeleteValue(self, h, name):
        root, p = self.handles[h]
        if str(name).lower() not in self.tree[root][p]:
            raise FileNotFoundError(name)
        del self.tree[root][p][str(name).lower()]

    def DeleteKey(self, root, path):
        p = self._norm(root, path)
        if p not in self.tree.get(root, {}):
            raise FileNotFoundError(path)
        # 桩里允许删除空键或不空键；调用方负责递归
        del self.tree[root][p]

    def EnumValue(self, h, i):
        root, p = self.handles[h]
        vals = list(self.tree[root][p].values())
        if i >= len(vals):
            raise OSError("no more")
        v, t, name = vals[i]
        return name, v, t

    def EnumKey(self, h, i):
        root, p = self.handles[h]
        subs = []
        prefix = p + "\\" if p else ""
        for key in self.tree[root]:
            if key.startswith(prefix) and "\\" not in key[len(prefix):]:
                subs.append(key[len(prefix):])
        if i >= len(subs):
            raise OSError("no more")
        return subs[i]


class AutostartTests(unittest.TestCase):
    def setUp(self):
        self.fw = FakeWinreg()
        autostart.winreg = self.fw
        self.old_is_windows = autostart._is_windows
        autostart._is_windows = lambda: False  # 测试绝不调用真实 sc.exe/schtasks.exe
        self.old_roots = autostart._reg_roots
        autostart._reg_roots = lambda: {"HKCU": self.fw.HKEY_CURRENT_USER,
                                        "HKLM": self.fw.HKEY_LOCAL_MACHINE}
        self.tmp = tempfile.mkdtemp(prefix="opst_auto_test_")
        self.task_dir = os.path.join(self.tmp, "Tasks")
        self.start_dir = os.path.join(self.tmp, "Startup")
        os.makedirs(self.task_dir)
        os.makedirs(self.start_dir)
        self.old_task_dirs = autostart._task_dirs
        self.old_startup_dirs = autostart._startup_dirs
        autostart._task_dirs = lambda custom=None: [self.task_dir]
        autostart._startup_dirs = lambda custom=None: [("启动文件夹", self.start_dir)]

        W = self.fw
        W.set_val(W.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                  "Updater", '"C:\\App\\updater.exe" /min', W.REG_SZ)
        W.set_val(W.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run",
                  "ServiceHelper", r"C:\App\helper.exe", W.REG_SZ)
        W.set_val(W.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                  "Userinit", r"C:\Windows\system32\userinit.exe,", W.REG_SZ)
        W.set_val(W.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                  "Updater", b"\x02\x00\x00", W.REG_BINARY)
        W.set_val(W.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Active Setup\Installed Components\Comp1",
                  "StubPath", r"C:\App\setup.exe /silent", W.REG_SZ)
        W.set_val(W.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Active Setup\Installed Components\Comp1",
                  "IsInstalled", 1, W.REG_DWORD)
        W.set_val(W.HKEY_CURRENT_USER,
                  r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\Pkg1\App1\StartupTasks\Task1",
                  "State", 2, W.REG_DWORD)
        W.set_val(W.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\EvilSvc",
                  "Start", 2, W.REG_DWORD)
        W.set_val(W.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\EvilSvc",
                  "ImagePath", r"C:\Evil\svc.exe", W.REG_EXPAND_SZ)
        W.set_val(W.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\DisabledSvc",
                  "Start", 4, W.REG_DWORD)
        W.set_val(W.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\DisabledSvc",
                  "ImagePath", r"C:\Disabled\svc.exe", W.REG_EXPAND_SZ)

        with open(os.path.join(self.task_dir, "BootTask"), "w", encoding="utf-8") as f:
            f.write('''<?xml version="1.0" encoding="UTF-8"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions><Exec><Command>C:\\App\\boot.exe</Command><Arguments>/run</Arguments></Exec></Actions>
</Task>''')
        with open(os.path.join(self.task_dir, "desktop.ini"), "w", encoding="utf-8") as f:
            f.write("ignored")
        with open(os.path.join(self.start_dir, "tray.lnk"), "wb") as f:
            f.write(b"LNK-BYTES")

    def tearDown(self):
        autostart._is_windows = self.old_is_windows
        autostart._reg_roots = self.old_roots
        autostart._task_dirs = self.old_task_dirs
        autostart._startup_dirs = self.old_startup_dirs
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_snapshot_coverage(self):
        snap = autostart.snapshot_autostart()
        cats = {v["category"] for v in snap.values()}
        self.assertIn("启动项", cats)
        self.assertIn("服务", cats)
        self.assertIn("计划任务", cats)
        self.assertIn("启动文件夹", cats)
        self.assertIn("系统登录", cats)
        self.assertIn("启动开关", cats)
        ids = set(snap)
        self.assertTrue(any(i == "service:evilsvc" for i in ids))
        self.assertFalse(any("disabledsvc" in i for i in ids))
        self.assertTrue(any(i.startswith("task:\\boottask") for i in ids))
        self.assertFalse(any("desktop.ini" in i.lower() for i in ids))
        self.assertTrue(any(i.startswith("file:") for i in ids))
        self.assertTrue(any(i.startswith("active:") for i in ids))

    def test_diff_add_change_remove(self):
        base = autostart.snapshot_autostart()
        # add registry value
        self.fw.set_val(self.fw.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                        "NewMalware", r"C:\Evil\new.exe", self.fw.REG_SZ)
        # change existing value
        self.fw.set_val(self.fw.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                        "Updater", r"C:\Hacked\updater.exe", self.fw.REG_SZ)
        # mutate task XML
        tp = os.path.join(self.task_dir, "BootTask")
        with open(tp, "r", encoding="utf-8") as f:
            txt = f.read().replace("/run", "/hacked")
        with open(tp, "w", encoding="utf-8") as f:
            f.write(txt)
        # delete startup file
        os.remove(os.path.join(self.start_dir, "tray.lnk"))
        # change service start from auto to disabled
        self.fw.set_val(self.fw.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\EvilSvc",
                        "Start", 4, self.fw.REG_DWORD)
        cur = autostart.snapshot_autostart()
        diffs = {d["id"]: d for d in autostart.diff_autostart(base, cur)}
        self.assertTrue(any(d["kind"] == "added" and "newmalware" in i for i, d in diffs.items()))
        self.assertEqual(diffs["reg:hkcu|software\\microsoft\\windows\\currentversion\\run|updater"]["kind"], "changed")
        self.assertEqual(diffs["service:evilsvc"]["kind"], "removed")
        self.assertTrue(any(d["kind"] == "removed" and "tray.lnk" in d.get("location", "").lower()
                            or (d["kind"] == "removed" and "tray.lnk" in d.get("name", "").lower())
                            for d in diffs.values()))
        self.assertTrue(any(d["kind"] == "changed" and d["category"] == "计划任务" for d in diffs.values()))

    def test_restore_all_kinds(self):
        base = autostart.snapshot_autostart()
        # mutations
        self.fw.set_val(self.fw.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                        "NewMalware", r"C:\Evil\new.exe", self.fw.REG_SZ)
        self.fw.set_val(self.fw.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                        "Updater", r"C:\Hacked\updater.exe", self.fw.REG_SZ)
        self.fw.set_val(self.fw.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\EvilSvc",
                        "ImagePath", r"C:\Evil\svc2.exe", self.fw.REG_EXPAND_SZ)
        os.remove(os.path.join(self.start_dir, "tray.lnk"))
        with open(os.path.join(self.start_dir, "added.lnk"), "wb") as f:
            f.write(b"NEW")
        with open(os.path.join(self.task_dir, "NewTask"), "w", encoding="utf-8") as f:
            f.write("<Task><Settings><Enabled>true</Enabled></Settings></Task>")
        cur = autostart.snapshot_autostart()
        diffs = autostart.diff_autostart(base, cur)
        self.assertTrue(diffs)
        for d in diffs:
            ok, msg = autostart.restore_autostart_diff(d)
            self.assertTrue(ok, f"{d['id']}: {msg}")
        restored = autostart.snapshot_autostart()
        # Updater restored, malware removed, service restored, startup file restored, added file removed, task removed
        self.assertNotIn("reg:hkcu|software\\microsoft\\windows\\currentversion\\run|newmalware", restored)
        self.assertEqual(
            restored["reg:hkcu|software\\microsoft\\windows\\currentversion\\run|updater"]["snapshot"]["value"],
            base["reg:hkcu|software\\microsoft\\windows\\currentversion\\run|updater"]["snapshot"]["value"])
        self.assertEqual(restored["service:evilsvc"]["snapshot"], base["service:evilsvc"]["snapshot"])
        self.assertTrue(os.path.isfile(os.path.join(self.start_dir, "tray.lnk")))
        self.assertFalse(os.path.exists(os.path.join(self.start_dir, "added.lnk")))
        self.assertFalse(os.path.exists(os.path.join(self.task_dir, "NewTask")))
        for idn in ("active:hklm|software\\microsoft\\active setup\\installed components\\comp1",
                    "uwp:hkcu|software\\classes\\local settings\\software\\microsoft\\windows\\currentversion\\appmodel\\systemappdata\\pkg1\\app1\\startuptasks\\task1"):
            self.assertIn(idn, restored)

    def test_sanitize_rejects_unsafe_baseline(self):
        base = autostart.snapshot_autostart()
        bad = {}
        # valid entries
        for k, v in base.items():
            bad[k] = v
        # malicious registry path outside whitelist
        bad["reg:hklm|software\\microsoft\\windows\\currentversion\\run\\evil|bad"] = {
            "id": "reg:hklm|software\\microsoft\\windows\\currentversion\\run\\evil|bad",
            "kind": "reg", "category": "启动项", "name": "bad",
            "location": "HKLM\\evil", "value": "x",
            "snapshot": {"root": "HKLM", "path": r"Software\Microsoft\Windows\CurrentVersion\Run\Evil",
                         "reg_name": "bad", "type": 1, "value": "x"},
        }
        # malicious file outside startup root
        bad["file:c:\\windows\\system32\\evil.exe"] = {
            "id": "file:c:\\windows\\system32\\evil.exe", "kind": "file",
            "category": "启动文件夹", "name": "evil.exe", "location": r"C:\Windows\System32\evil.exe",
            "value": "x",
            "snapshot": {"path": r"C:\Windows\System32\evil.exe",
                         "root_dir": r"C:\Windows\System32",
                         "sha256": "0", "size": 1, "content_b64": "eA=="},
        }
        # malicious task path traversal
        bad["task:\\..\\evil"] = {
            "id": "task:\\..\\evil", "kind": "task", "category": "计划任务",
            "name": "\\..\\evil", "location": "计划任务\\..\\evil", "value": "x",
            "snapshot": {"task_name": "\\..\\evil", "rel_path": "../evil",
                         "xml": "<Task/>", "sha256": "0", "enabled": True},
        }
        clean = autostart.sanitize_autostart_baseline(bad)
        self.assertIn("service:evilsvc", clean)
        self.assertNotIn("reg:hklm|software\\microsoft\\windows\\currentversion\\run\\evil|bad", clean)
        self.assertNotIn("file:c:\\windows\\system32\\evil.exe", clean)
        self.assertNotIn("task:\\..\\evil", clean)

    def test_consent_updates_baseline(self):
        base = autostart.snapshot_autostart()
        self.fw.set_val(self.fw.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                        "Allowed", r"C:\OK\app.exe", self.fw.REG_SZ)
        cur = autostart.snapshot_autostart()
        diffs = autostart.diff_autostart(base, cur)
        cfg = {"autostart": {"baseline": base, "enabled": True}}
        for d in diffs:
            if d["kind"] == "added" and "allowed" in d["id"]:
                self.assertTrue(autostart.apply_autostart_consent_to_baseline(cfg, d))
        self.assertIn("reg:hkcu|software\\microsoft\\windows\\currentversion\\run|allowed",
                      cfg["autostart"]["baseline"])
        # consent removed
        d_removed = {"id": "reg:fake", "kind": "removed",
                     "baseline": {"id": "reg:fake"}, "current": None}
        cfg["autostart"]["baseline"]["reg:fake"] = {
            "id": "reg:fake", "kind": "reg", "category": "启动项", "name": "x",
            "location": "HKCU\\Environment", "value": "x",
            "snapshot": {"root": "HKCU", "path": "Environment", "reg_name": "UserInitMprLogonScript",
                         "type": 1, "value": "x"}}
        self.assertTrue(autostart.apply_autostart_consent_to_baseline(cfg, d_removed))
        self.assertNotIn("reg:fake", cfg["autostart"]["baseline"])

    def test_migrate_sanitizes_config(self):
        cfg = {"autostart": {"baseline": {"bad": {"id": "bad", "kind": "reg",
                                                  "snapshot": {"root": "HKLM", "path": "Software\\Evil",
                                                               "reg_name": "x", "type": 1, "value": "x"}}}}}
        changed = autostart.migrate_autostart_config(cfg)
        self.assertTrue(changed)
        self.assertEqual(cfg["autostart"]["baseline"], {})
        self.assertTrue(cfg["autostart"]["enabled"])


if __name__ == "__main__":
    unittest.main()
