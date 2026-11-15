"""OPSTcontroller 公共底座：常量/路径/ctypes 句柄/日志/隐藏子进程封装。"""
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# （由 extension_protector.py 保守拆分而来；本模块为自动生成分层文件）
import winreg
import json
import os
import sys
import time
import threading
import logging
import ctypes
import shutil
import glob
import tempfile
import subprocess
import collections
import zipfile
import posixpath
import traceback
import re
import io
import base64
import hmac
import hashlib
from ctypes import wintypes
from tkinter import filedialog
from datetime import datetime
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox


r"""
扩展名保护卫士 (Extension Association Protector)
阻止第三方软件私自改写文件扩展名默认打开方式

保护7项注册表位置：
  1. HKCR\.ext                          (默认值)
  2. HKCU\Software\Classes\.ext         (默认值)
  3. HKLM\SOFTWARE\Classes\.ext         (默认值)
  4. UserChoice ProgId
  5. UserChoice Hash
  6. HKCR\{ProgId}\shell\open\command   (默认值)
  7. HKCU\Software\Classes\{ProgId}\shell\open\command (默认值)
"""


def _safe_filedialog_dir():
    """返回一个必定存在的目录，作为所有文件对话框的初始位置。
    不指定 initialdir 时 Windows 对话框会沿用上次记忆目录，若该目录已被删除
    则会弹出系统「位置不可用」提示。依次尝试：桌面 → 用户主目录 → 程序目录 → 当前目录。"""
    _base = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else None
    for cand in (os.path.join(os.path.expanduser("~"), "Desktop"),
                 os.path.expanduser("~"),
                 _base,
                 os.getcwd()):
        if cand and os.path.isdir(cand):
            return cand
    return os.path.expanduser("~")


def _final_exit(code=0):
    """统一退出入口：先调度独立进程延迟删除自身 _MEI 临时目录（避免 PyInstaller
    bootloader 下次启动清理旧 _MEI 失败弹出 'Failed to remove temporary directory'
    警告），再立即 os._exit 跳过 bootloader 退出清理（防安全软件锁 _MEI 弹窗）。
    onedir 模式（_MEIPASS 为程序目录下 _internal）不做任何清理，避免误删依赖。"""
    # 仅 onefile 模式的 _MEI 临时目录需要清理（目录名以 _MEI 开头且在临时目录下）；
    # onedir 模式的 _internal 是程序固定依赖目录，严禁删除
    mei = getattr(sys, "_MEIPASS", None)
    mei_name = os.path.basename(mei) if mei else ""
    is_onefile_tmp = bool(mei) and mei_name.startswith("_MEI")
    try:
        if is_onefile_tmp and os.path.isdir(mei):
            _q = mei.replace('"', '""')
            # 第一路：普通令牌延迟删除（普通实例创建的 _MEI 可直接删）。
            # 循环重试 10 次（每次间隔 5 秒），覆盖安全软件锁定/延迟扫描导致的删除失败，
            # 确保下次启动 bootloader 清理旧 _MEI 时不再弹出 Warning 弹窗
            try:
                _script1 = ('Start-Sleep -Seconds 6; $q="{}"; $n=0; while($n -lt 10) {{ try {{ '
                            'Remove-Item -LiteralPath $q -Recurse -Force -ErrorAction Stop; break }} '
                            'catch {{ Start-Sleep 5; $n++ }} }}').format(_q)
                subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", _script1],
                                 creationflags=0x08000000)
            except Exception:
                pass
            # 第二路（仅高权限实例）：管理员令牌延迟删除回退——
            # TI/SYSTEM 实例创建的 _MEI 普通令牌删除被 DACL 拒绝，需管理员权限；
            # UAC 关闭时 RunAs 静默成功；普通用户实例不启用以免弹出 UAC 确认
            try:
                if ctypes.windll.shell32.IsUserAnAdmin():
                    _script2 = ('Start-Sleep -Seconds 8; $q="{}"; $n=0; while($n -lt 10) {{ try {{ '
                                'Start-Process powershell -Verb RunAs -Wait -ArgumentList '
                                '"-NoProfile","-Command",\'Remove-Item -LiteralPath $q -Recurse '
                                '-Force -ErrorAction SilentlyContinue\'; break }} catch {{ Start-Sleep 5; $n++ }} }}').format(_q)
                    subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", _script2],
                                     creationflags=0x08000000)
            except Exception:
                pass
        # 根治"弹窗卡死 → 锁 _MEI → 下次启动必弹 Warning"循环：
        # onefile 下 bootloader 父进程可能卡在"Failed to remove temporary directory"
        # 模态弹窗等待用户，即使子进程已退出也不释放 _MEI 占用，导致延迟删除永远失败。
        # 子进程退出前调度独立进程延迟 kill 父进程（同权限可杀），弹窗随之关闭，
        # _MEI 释放后由上面两路延迟删除完成清理。仅 frozen 且 onefile 时启用
        # （源码运行时父进程是用户终端，严禁误杀；onedir 无 _MEI 弹窗问题，无需 kill）。
        if getattr(sys, "frozen", False) and is_onefile_tmp:
            try:
                _ppid = os.getppid()
                if _ppid and _ppid > 4:
                    _sk = ('Start-Sleep -Seconds 4; Stop-Process -Id {} -Force '
                           '-ErrorAction SilentlyContinue').format(_ppid)
                    subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", _sk],
                                     creationflags=0x08000000)
            except Exception:
                pass
    except Exception:
        pass
    try:
        os._exit(code)
    except Exception:
        pass


_HIDDEN_SI = subprocess.STARTUPINFO()


_HIDDEN_SI.dwFlags |= subprocess.STARTF_USESHOWWINDOW


_HIDDEN_SI.wShowWindow = 0  # SW_HIDE


_CREATE_NO_WINDOW = 0x08000000


def _run(cmd, **kwargs):
    """运行外部命令，完全隐藏窗口"""
    kwargs.setdefault('startupinfo', _HIDDEN_SI)
    kwargs.setdefault('creationflags', _CREATE_NO_WINDOW)
    # 修复(2026-11-15)：Windows 中文系统的 tasklist/reg/sc 输出是 ANSI(GBK)，
    # 原实现强按 UTF-8 解码 → 中文进程名、注册表值全变替换符乱码（日志与
    # "谁改了什么"展示可读性受损）。改为按系统 ANSI 代码页解码；ASCII 关键串
    # （进程名、键名）不受影响，解码失败仍以替换符兜底不抛异常。
    if kwargs.get('text', False) and 'encoding' not in kwargs:
        try:
            import locale
            _enc = locale.getpreferredencoding(False) or 'utf-8'
        except Exception:
            _enc = 'utf-8'
        kwargs['encoding'] = _enc
        kwargs.setdefault('errors', 'replace')
    return subprocess.run(cmd, **kwargs)


def _popen(cmd, **kwargs):
    """Popen封装，隐藏窗口"""
    kwargs.setdefault('startupinfo', _HIDDEN_SI)
    kwargs.setdefault('creationflags', _CREATE_NO_WINDOW)
    return subprocess.Popen(cmd, **kwargs)


APP_NAME = "OPSTcontroller"


APP_VERSION = "0.8.1"


UPDATE_URL = "https://raw.githubusercontent.com/TXZDMM/OPSTController/main/update.json"


MUTEX_NAME = "OPSTcontroller_SingleInstance_Mutex"


EXIT_EVENT_NAME = "OPSTcontroller_Exit_Event"


SHOW_EVENT_NAME = "OPSTcontroller_Show_Window_Event"


AUTOSTART_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


NSUDO_ROOT = ""  # 在 RUNTIME_DIR 计算后赋值，见下方


NSUDO_CANDIDATES = ("NSudoLC.exe", "NSudoLG.exe", "NSudo.exe")


if getattr(sys, 'frozen', False):
    APP_DIR = os.path.dirname(sys.executable)
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))


def _ensure_dir(path, name):
    """模块级建目录，失败时回退到用户可写目录（修复 2026-11-15）。
    原实现在 import 阶段直接 os.makedirs，程序放在 Program Files 等只读
    位置时抛 PermissionError，启动即崩且没有任何提示。"""
    try:
        os.makedirs(path, exist_ok=True)
        return path
    except Exception:
        try:
            _fb = os.path.join(tempfile.gettempdir(), "OPST_" + name)
            os.makedirs(_fb, exist_ok=True)
            return _fb
        except Exception:
            return path


RUNTIME_DIR = _ensure_dir(os.path.join(APP_DIR, "runtime"), "runtime")

USERDATA_DIR = _ensure_dir(os.path.join(APP_DIR, "userdata"), "userdata")


NSUDO_ROOT = os.environ.get("OPST_NSudo_PATH", "") or RUNTIME_DIR


BASELINE_FILE = os.path.join(USERDATA_DIR, "baseline.json")


HISTORY_DIR = os.path.join(USERDATA_DIR, "baseline_history")


LOG_FILE = os.path.join(USERDATA_DIR, "protector.log")


CONFIG_FILE = os.path.join(USERDATA_DIR, "config.json")


PROGRAM_NAMES_FILE = os.path.join(USERDATA_DIR, "program_names.json")


# === 修复(缺陷#5/F1)：userdata 完整性校验与恢复路径白名单 ===
# 攻击面：同用户本地攻击者改写 baseline/config/process_blacklist/program_names，
# 可致检测失明，甚至把 Run 键等任意路径塞进 baseline 借工具的 TI 令牌写出（提权链）。
INTEGRITY_MANIFEST_FILE = os.path.join(USERDATA_DIR, "userdata_integrity.json")

# 恢复/写回允许的注册表前缀（路径白名单）——即使完整性校验被绕过，也写不出白名单外
BASELINE_ALLOWED_UC_PREFIX = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"


def _integrity_key():
    """派生 userdata 完整性密钥（机器 GUID + 固定盐）。

    修复(2026-11-14 P0-2)：原先密钥里混入 os.environ["USERNAME"]，导致同一台机器
    上"普通用户进程 / NSudo TI 进程 / SYSTEM 进程"算出的 HMAC 各不相同：
    主进程以 TI 写盘签名，子进程用普通用户身份复核时必然不匹配 → 每次启动都
    报"userdata 被改动"并清空基准（实测桌面版 baseline.json 大小与清单一致，
    但 HMAC 在 TXZDMM / SYSTEM / 空 三种身份下都不匹配）。密钥必须与进程身份无关，
    只保留机器级信息。

    说明：HMAC 用于检测意外损坏/明显篡改并在加载时告警；密钥可从本机派生，
    不能防"能读文件就能算 HMAC"的同用户攻击者，真正的防线是
    is_baseline_path_allowed 路径白名单（阻止借 TI 令牌写 Run 键等任意位置）。"""
    try:
        _k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Cryptography")
        try:
            machine_guid = winreg.QueryValueEx(_k, "MachineGuid")[0]
        finally:
            winreg.CloseKey(_k)
    except Exception:
        machine_guid = "OPST-default-guid"
    return ("OPSTController::userdata::integrity::v2::"
            + str(machine_guid)).encode("utf-8")


def sign_userdata_file(filename):
    """对 userdata 数据文件计算 HMAC-SHA256 并写入清单（原子替换）。
    返回 True/False。"""
    try:
        with open(filename, 'rb') as _f:
            _data = _f.read()
        _digest = hmac.new(_integrity_key(), _data, hashlib.sha256).hexdigest()
        manifest = {}
        if os.path.exists(INTEGRITY_MANIFEST_FILE):
            try:
                with open(INTEGRITY_MANIFEST_FILE, 'r', encoding='utf-8') as _f:
                    manifest = json.load(_f)
            except Exception:
                manifest = {}
        manifest[os.path.basename(filename)] = {"hmac": _digest, "size": len(_data)}
        _tmp = INTEGRITY_MANIFEST_FILE + ".tmp"
        with open(_tmp, 'w', encoding='utf-8') as _f:
            json.dump(manifest, _f, ensure_ascii=False, indent=2)
        os.replace(_tmp, INTEGRITY_MANIFEST_FILE)
        return True
    except Exception:
        return False


def verify_userdata_file(filename):
    """校验 userdata 数据文件 HMAC。
    返回 True(通过) / False(清单有记录但校验失败=文件被改动) /
    None(无清单记录或清单损坏=未受保护/首次运行，不告警)。"""
    try:
        with open(filename, 'rb') as _f:
            _data = _f.read()
        if not os.path.exists(INTEGRITY_MANIFEST_FILE):
            return None
        with open(INTEGRITY_MANIFEST_FILE, 'r', encoding='utf-8') as _f:
            manifest = json.load(_f)
        _rec = manifest.get(os.path.basename(filename))
        if not _rec:
            return None
        _digest = hmac.new(_integrity_key(), _data, hashlib.sha256).hexdigest()
        return hmac.compare_digest(_digest, str(_rec.get("hmac", "")))
    except Exception:
        return None


def _is_ext_segment(seg):
    """扩展名形态：.7z / .json / .tar.gz 这类纯扩展名段（不含反斜杠/空格）。
    注册表里真实存在 .bc! 这类带标点的扩展名，不能只允许字母数字。"""
    if not seg or not seg.startswith("."):
        return False
    body = seg[1:]
    if not body or len(body) > 40:
        return False
    return all(ch.isalnum() or ch in "._+-!#$%&()~@'{}[]" for ch in body)


def _is_progid_segment(seg):
    """ProgId 形态：WinRAR / MSEdgeHTM / Ex:Phiedit v4.5（单段、无路径分隔符）"""
    if not seg or len(seg) > 120 or ".." in seg:
        return False
    if seg.strip() != seg:
        return False
    return all(ch.isalnum() or ch in "._+- :{}()[]&!'" for ch in seg)


def _is_clsid_segment(seg):
    """CLSID 形态：{9E56BE61-C50F-11CF-9A2C-00A0C90A90CE}"""
    if not seg or len(seg) > 80:
        return False
    return all(ch.isalnum() or ch in "{}_-" for ch in seg)


def is_baseline_path_allowed(root, path):
    """恢复/写回路径白名单（修复F1提权链）：只允许文件关联保护相关的注册表位置。
    攻击者篡改 baseline.json 塞入 Run 键等任意路径时，即使完整性校验被绕过
    也写不出去（借 TI 令牌写任意注册表=持久化提权链）。

    修复(2026-11-14 P0-1)：原实现要求所有路径都以 software\\classes\\ 开头，
    但 HKCR 下的扩展名项路径就是扩展名本身（".7z"），于是程序自己写的每一份
    快照（918 项）在加载时都被判"非法路径"整条丢弃 → 基准恒为空 →
    每次启动都退化成"首次运行校准基准"，"备份当前"保存后重启即失效。
    改为按"允许的四种路径形态"校验（HKCR 没有 Software\\Classes 前缀）：
      1) <扩展名>
      2) <扩展名>\\shell\\open\\command
      3) <ProgId>\\shell\\open\\command（含 Applications\\foo.exe\\shell\\open\\command）
      4) HKCU 下 ...\\FileExts\\<扩展名>\\UserChoice
    其余（Run / Services / Policies / 任意多层路径）一律拒绝。"""
    if not path:
        return False
    p = str(path).replace("/", "\\").strip("\\")
    p_l = p.lower()
    if not p or ".." in p_l:
        return False

    _root_name = ""
    try:
        _root_name = str(getattr(root, "name", root)).lower()
    except Exception:
        pass
    # TI/SYSTEM 下 HKCU 会重映射为 HKEY_USERS\\<SID> 句柄。该句柄既不等于
    # winreg.HKEY_CURRENT_USER，也不一定有可读的 name 属性；但 privilege
    # 会同步更新共享 ROOT_NAME_MAP。先用句柄映射识别根，否则合法的
    # HKCU\\Software\\Classes\\<ProgId>\\shell\\open\\command 会被误拒。
    try:
        _mapped_name = ROOT_NAME_MAP.get(int(root), "").lower()
        if _mapped_name:
            _root_name = _mapped_name
    except (TypeError, ValueError, OSError):
        pass

    _is_hkcr = ("hkcr" in _root_name
                or _root_name in ("hkey_classes_root",)
                or root in (winreg.HKEY_CLASSES_ROOT,))
    _is_hkcu = ("hkcu" in _root_name
                or _root_name.startswith("hkey_users")
                or root in (winreg.HKEY_CURRENT_USER,))
    _is_hklm = ("hklm" in _root_name
                or _root_name in ("hkey_local_machine",)
                or root in (winreg.HKEY_LOCAL_MACHINE,))
    if not (_is_hkcr or _is_hkcu or _is_hklm):
        return False

    # 形态 4：UserChoice（只允许 HKCU 蜂巢）
    _uc_prefix = BASELINE_ALLOWED_UC_PREFIX.lower()
    if p_l.startswith(_uc_prefix + "\\"):
        if not _is_hkcu:
            return False
        _rest = p_l[len(_uc_prefix) + 1:].split("\\")
        return (len(_rest) == 2 and _is_ext_segment(_rest[0])
                and _rest[1] == "userchoice")

    if p_l.startswith("software\\classes\\"):
        p_l = p_l[len("software\\classes\\"):]
    elif not _is_hkcr:
        # HKCU/HKLM 下的关联项必须位于 Software\\Classes 之内
        return False

    parts = p_l.split("\\")
    if len(parts) == 1:
        # 形态 1：HKCR\\.7z 及 HKCU/HKLM\\Software\\Classes\\.7z
        return _is_ext_segment(parts[0])
    if (len(parts) == 4 and parts[1] == "shell"
            and parts[2] == "open" and parts[3] == "command"):
        # 形态 2/3：<扩展名|ProgId>\\shell\\open\\command
        return _is_ext_segment(parts[0]) or _is_progid_segment(parts[0])
    if (len(parts) == 5 and parts[0] == "applications"
            and parts[2] == "shell" and parts[3] == "open"
            and parts[4] == "command"):
        return parts[1].lower().endswith(".exe") and _is_progid_segment(parts[1])
    # 形态 5：CLSID\{GUID}\shell\open\command —— 桌面快捷方式/邮件/文档等
    # 真实系统关联会通过 CLSID 指向命令（.desklink/.mydocs/.mapimail 等）
    if (len(parts) == 5 and parts[0] == "clsid"
            and parts[2] == "shell" and parts[3] == "open"
            and parts[4] == "command"):
        return _is_clsid_segment(parts[1])
    return False


def filter_baseline_items(baseline_data):
    """修复(缺陷#5/F1)：加载/导入基准时过滤非法路径项（Run 键等），
    返回 (过滤后数据, 被过滤条目数)。不抛出异常，保证启动不被坏数据阻断。"""
    if not isinstance(baseline_data, dict):
        return baseline_data, 0
    dropped = 0
    out = {}
    for ext, item in baseline_data.items():
        if isinstance(item, dict):
            bad = False
            for _field in ("hkcr_ext", "hkcu_ext", "hklm_ext",
                           "hkcr_command", "hkcu_command", "hklm_command"):
                _bl = item.get(_field)
                if not isinstance(_bl, dict):
                    continue
                _root = _bl.get("root")
                _path = _bl.get("path")
                if _root and _path and not is_baseline_path_allowed(_root, _path):
                    bad = True
                    break
            if bad:
                dropped += 1
                continue
        out[ext] = item
    return out, dropped


MAX_HISTORY_VERSIONS = 5


POLL_INTERVAL = 2          # 轮询间隔(秒)


DEEP_SCAN_INTERVAL = 600   # 深层扫描间隔(秒)，7位置全量扫描较慢，10分钟一次


NOTIFY_TIMEOUT = 15         # 通知显示时长(秒)，超时默认阻止（用户要求弹窗时间不能太短）


COOLDOWN_SECONDS = 30       # 同一扩展名恢复后冷却时间(秒)，期间静默恢复不弹窗


OPERATION_MODES = [
    "normal",
    "quiet",
    "game",
    "demo",
    "silent",
    "paused",
]


AUDIT_LEVELS = ["minimal", "normal", "detailed", "full"]


HKCR = winreg.HKEY_CLASSES_ROOT


HKCU = winreg.HKEY_CURRENT_USER  # 注意：TI/SYSTEM下会被重映射到当前用户配置单元


HKLM = winreg.HKEY_LOCAL_MACHINE


HKEY_USERS = winreg.HKEY_USERS


USERCHOICE_BASE = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"


KEY_ALL_ACCESS_64 = winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_64KEY


KEY_READ_64 = winreg.KEY_READ | winreg.KEY_WOW64_64KEY


KEY_SET_VALUE_64 = winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY


advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)


kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)


LONG = ctypes.c_long


DWORD = ctypes.c_uint32


BOOL = ctypes.c_int


HKEY_T = ctypes.c_void_p


HANDLE = ctypes.c_void_p


_RegNotifyChangeKeyValue = advapi32.RegNotifyChangeKeyValue


_RegNotifyChangeKeyValue.restype = LONG


_RegNotifyChangeKeyValue.argtypes = [HKEY_T, BOOL, DWORD, HANDLE, BOOL]


_CreateEventW = kernel32.CreateEventW


_CreateEventW.restype = HANDLE


_CreateEventW.argtypes = [ctypes.c_void_p, BOOL, BOOL, ctypes.c_wchar_p]


_WaitForSingleObject = kernel32.WaitForSingleObject


_WaitForSingleObject.restype = DWORD


_WaitForSingleObject.argtypes = [HANDLE, DWORD]


_ResetEvent = kernel32.ResetEvent


_ResetEvent.restype = BOOL


_ResetEvent.argtypes = [HANDLE]


_CloseHandle = kernel32.CloseHandle


_CloseHandle.restype = BOOL


_CloseHandle.argtypes = [HANDLE]


_CreateMutexW = kernel32.CreateMutexW


_CreateMutexW.restype = HANDLE


_CreateMutexW.argtypes = [ctypes.c_void_p, BOOL, ctypes.c_wchar_p]


REG_NOTIFY_CHANGE_NAME = 0x00000001


REG_NOTIFY_CHANGE_ATTRIBUTES = 0x00000002


REG_NOTIFY_CHANGE_LAST_SET = 0x00000004


REG_NOTIFY_CHANGE_SECURITY = 0x00000008


REG_NOTIFY_FILTER = (REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET
                     | REG_NOTIFY_CHANGE_ATTRIBUTES | REG_NOTIFY_CHANGE_SECURITY)


KEY_NOTIFY = 0x0010  # 注册表通知权限（winreg 模块未提供，自行定义）


INFINITE = 0xFFFFFFFF


WAIT_OBJECT_0 = 0x00000000


WAIT_TIMEOUT = 0x00000102


def setup_logger():
    logger = logging.getLogger("ExtProtector")
    logger.setLevel(logging.DEBUG)
    # 安全日志轮转：写入前手动检查大小并备份（多进程共用日志文件时
    # RotatingFileHandler 的 rename 轮转会因另一进程占用句柄而异常，
    # 故采用"检查-截断-备份"的轻量轮转，不依赖文件重命名）
    fh = _SafeRotatingFileHandler(LOG_FILE, max_bytes=2 * 1024 * 1024,
                                  backup_count=3, encoding='utf-8')
    fh.setLevel(logging.DEBUG)
    fmt = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s',
                            datefmt='%Y-%m-%d %H:%M:%S')
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    return logger


class _SafeRotatingFileHandler(logging.FileHandler):
    """轻量安全轮转：追加写入前检查文件大小，超限先做截断备份。
    不使用重命名（多进程下 rename 会因句柄占用抛 PermissionError）。"""

    def __init__(self, filename, max_bytes=2 * 1024 * 1024, backup_count=3,
                 encoding=None):
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        super().__init__(filename, mode="a", encoding=encoding)

    def _maybe_rotate(self):
        try:
            size = os.path.getsize(self.baseFilename)
        except OSError:
            return
        if size < self.max_bytes:
            return
        try:
            # 轮转前必须先关闭本进程的打开句柄，否则 Windows 下
            # rename 被占用文件会抛 PermissionError（Python 默认共享不含 DELETE）
            if self.stream is not None:
                try:
                    self.stream.close()
                except Exception:
                    pass
                self.stream = None
            # 备份：protector.log -> protector.log.1 -> .2 -> .3
            for i in range(self.backup_count - 1, 0, -1):
                src = f"{self.baseFilename}.{i}"
                dst = f"{self.baseFilename}.{i + 1}"
                if os.path.exists(src):
                    os.replace(src, dst)
            if os.path.exists(self.baseFilename):
                os.replace(self.baseFilename, f"{self.baseFilename}.1")
        except OSError:
            pass  # 轮转失败不影响主日志记录
        finally:
            if self.stream is None:
                try:
                    self.stream = self._open()
                except Exception:
                    pass

    def emit(self, record):
        try:
            self._maybe_rotate()
        except Exception:
            pass
        try:
            super().emit(record)
        except Exception:
            pass


logger = setup_logger()


def log_event(extension, action, status, reason=""):
    """统一日志格式: 扩展名:操作:状态:原因"""
    msg = f"{extension}:{action}:{status}"
    if reason:
        msg += f":{reason}"
    logger.info(msg)
    return msg


ROOT_MAP = {
    "HKCR": HKCR,
    "HKCU": HKCU,
    "HKLM": HKLM,
}


ROOT_NAME_MAP = {v: k for k, v in ROOT_MAP.items()}


__all__ = [
    'APP_NAME',
    'APP_DIR',
    'APP_VERSION',
    'AUDIT_LEVELS',
    'AUTOSTART_KEY',
    'BASELINE_ALLOWED_UC_PREFIX',
    'BASELINE_FILE',
    'BOOL',
    'CONFIG_FILE',
    'COOLDOWN_SECONDS',
    'DEEP_SCAN_INTERVAL',
    'DWORD',
    'EXIT_EVENT_NAME',
    'HANDLE',
    'HISTORY_DIR',
    'HKCR',
    'HKCU',
    'HKEY_T',
    'HKEY_USERS',
    'HKLM',
    'INFINITE',
    'INTEGRITY_MANIFEST_FILE',
    'KEY_ALL_ACCESS_64',
    'KEY_NOTIFY',
    'KEY_READ_64',
    'KEY_SET_VALUE_64',
    'LOG_FILE',
    'LONG',
    'MAX_HISTORY_VERSIONS',
    'MUTEX_NAME',
    'NOTIFY_TIMEOUT',
    'NSUDO_CANDIDATES',
    'NSUDO_ROOT',
    'OPERATION_MODES',
    'POLL_INTERVAL',
    'PROGRAM_NAMES_FILE',
    'REG_NOTIFY_CHANGE_ATTRIBUTES',
    'REG_NOTIFY_CHANGE_LAST_SET',
    'REG_NOTIFY_CHANGE_NAME',
    'REG_NOTIFY_CHANGE_SECURITY',
    'REG_NOTIFY_FILTER',
    'ROOT_MAP',
    'ROOT_NAME_MAP',
    'RUNTIME_DIR',
    'SHOW_EVENT_NAME',
    'UPDATE_URL',
    'USERCHOICE_BASE',
    'USERDATA_DIR',
    'WAIT_OBJECT_0',
    'WAIT_TIMEOUT',
    '_CREATE_NO_WINDOW',
    '_CloseHandle',
    '_CreateEventW',
    '_CreateMutexW',
    '_HIDDEN_SI',
    '_RegNotifyChangeKeyValue',
    '_ResetEvent',
    '_SafeRotatingFileHandler',
    '_WaitForSingleObject',
    '_final_exit',
    '_integrity_key',
    '_popen',
    '_run',
    '_safe_filedialog_dir',
    'advapi32',
    'filter_baseline_items',
    'is_baseline_path_allowed',
    'kernel32',
    'log_event',
    'logger',
    'setup_logger',
    'sign_userdata_file',
    'verify_userdata_file',
]
