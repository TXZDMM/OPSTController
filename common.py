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
from winverify import verify_authenticode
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
        # 修复(2026-11-16)：--verify-ext 子进程的父进程就是主程序本身。
        # 它若照常调度"延迟 kill 父进程"，只读二次检测失败退出 4 秒后会把
        # 正在运行的主程序杀掉（自伤）。验证子进程一律不参与 kill 父进程。
        if (getattr(sys, "frozen", False) and is_onefile_tmp
                and "--verify-ext" not in sys.argv):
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


APP_VERSION = "0.8.18-fix8"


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


def _ensure_data_dir(path, name):
    """机器级/用户级数据目录：建不出来就保留原路径，绝不回退 TEMP。

    回退 TEMP 会让“机器级基准/配置”落到每个用户都能改的临时目录，
    既破坏多用户一致性，也让 P1-3 的可信输入边界失效。失败应在首次
    读写时明确报错，而不是静默换目录。"""
    try:
        os.makedirs(path, exist_ok=True)
    except Exception:
        pass
    return path


def _machine_data_base():
    if os.name == "nt":
        base = os.environ.get("ProgramData") or os.environ.get("ALLUSERSPROFILE")
        if not base:
            base = r"C:\ProgramData"
    else:
        base = os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "OPSTController")


def _user_data_base():
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            base = os.path.join(os.path.expanduser("~"), "AppData", "Local")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(
            os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "OPSTController")


RUNTIME_DIR = _ensure_dir(os.path.join(APP_DIR, "runtime"), "runtime")

# P2-4：机器级数据（基准/配置/完整性清单/黑名单）与用户级数据（日志/
# 操作历史）分开存放。机器级不再回退 TEMP，避免普通用户改临时目录。
MACHINE_DATA_DIR = _ensure_data_dir(_machine_data_base(), "machine_userdata")
USER_DATA_DIR = _ensure_data_dir(_user_data_base(), "user_userdata")
USERDATA_DIR = MACHINE_DATA_DIR  # 兼容旧引用：默认指机器级目录


NSUDO_ROOT = os.environ.get("OPST_NSudo_PATH", "") or RUNTIME_DIR


BASELINE_FILE = os.path.join(MACHINE_DATA_DIR, "baseline.json")


HISTORY_DIR = os.path.join(MACHINE_DATA_DIR, "baseline_history")


LOG_FILE = os.path.join(USER_DATA_DIR, "protector.log")


CONFIG_FILE = os.path.join(MACHINE_DATA_DIR, "config.json")


PROGRAM_NAMES_FILE = os.path.join(MACHINE_DATA_DIR, "program_names.json")


# === 修复(缺陷#5/F1)：userdata 完整性校验与恢复路径白名单 ===
# 攻击面：同用户本地攻击者改写 baseline/config/process_blacklist/program_names，
# 可致检测失明，甚至把 Run 键等任意路径塞进 baseline 借工具的 TI 令牌写出（提权链）。
INTEGRITY_MANIFEST_FILE = os.path.join(MACHINE_DATA_DIR, "userdata_integrity.json")


def _migrate_legacy_userdata():
    """把旧版 APP_DIR\\userdata 里的数据一次性复制到新的机器级/用户级目录。

    只复制、不删除旧目录；目标已存在时不覆盖，避免用旧基准覆盖新数据。
    迁移失败不阻塞启动，后续读写会在新目录报明确错误。"""
    legacy = os.path.join(APP_DIR, "userdata")
    try:
        if not os.path.isdir(legacy):
            return
        if os.path.normcase(os.path.abspath(legacy)) == os.path.normcase(
                os.path.abspath(MACHINE_DATA_DIR)):
            return
    except Exception:
        return
    machine_files = ("baseline.json", "config.json", "program_names.json",
                     "userdata_integrity.json", "process_blacklist.json",
                     "process_blacklist_history.json")
    for name in machine_files:
        src = os.path.join(legacy, name)
        dst = os.path.join(MACHINE_DATA_DIR, name)
        try:
            if os.path.isfile(src) and not os.path.exists(dst):
                shutil.copy2(src, dst)
        except Exception:
            pass
    src_hist = os.path.join(legacy, "baseline_history")
    try:
        if os.path.isdir(src_hist):
            os.makedirs(HISTORY_DIR, exist_ok=True)
            for fn in os.listdir(src_hist):
                s = os.path.join(src_hist, fn)
                d = os.path.join(HISTORY_DIR, fn)
                if os.path.isfile(s) and not os.path.exists(d):
                    shutil.copy2(s, d)
    except Exception:
        pass
    for name in ("protector.log", "change_history.json"):
        src = os.path.join(legacy, name)
        dst = os.path.join(USER_DATA_DIR, name)
        try:
            if os.path.isfile(src) and not os.path.exists(dst):
                shutil.copy2(src, dst)
        except Exception:
            pass


try:
    _migrate_legacy_userdata()
except Exception:
    pass


# 恢复/写回允许的注册表前缀（路径白名单）——即使完整性校验被绕过，也写不出白名单外
BASELINE_ALLOWED_UC_PREFIX = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"


def _integrity_key():
    """派生 userdata 完整性密钥（机器 GUID + 固定盐）。

    修复(2026-11-14 P0-2)：原先密钥里混入 os.environ["USERNAME"]，导致同一台机器
    上"普通用户进程 / NSudo TI 进程 / SYSTEM 进程"算出的 HMAC 各不相同：
    主进程以 TI 写盘签名，子进程用普通用户身份复核时必然不匹配 → 每次启动都
    报"userdata 被改动"并清空基准（实测桌面版 baseline.json 大小与清单一致，
    但 HMAC 在 普通用户 / SYSTEM / 空 三种身份下都不匹配）。密钥必须与进程身份无关，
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


# 清单文件是"读-改-写"结构：主线程保存基准、监控线程保存黑名单时会并发签名，
# 两个 read-modify-write 交错会丢掉对方的条目（下次启动该文件被误判"缺记录"）。
# 只保护进程内访问，跨进程并发仍由原子替换 + 加载侧自愈兜底。
_INTEGRITY_LOCK = threading.RLock()


def sign_userdata_file(filename):
    """对 userdata 数据文件计算 HMAC-SHA256 并写入清单（原子替换）。
    返回 True/False。"""
    try:
        with _INTEGRITY_LOCK:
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
            if not isinstance(manifest, dict):
                manifest = {}
            manifest[os.path.basename(filename)] = {"hmac": _digest, "size": len(_data)}
            _tmp = INTEGRITY_MANIFEST_FILE + ".tmp"
            with open(_tmp, 'w', encoding='utf-8') as _f:
                json.dump(manifest, _f, ensure_ascii=False, indent=2)
            os.replace(_tmp, INTEGRITY_MANIFEST_FILE)
            return True
    except Exception:
        return False


def sign_userdata_bytes(filename, data):
    """对「尚未落盘的新内容」提前签完整性清单，清单键仍用目标文件名。

    修复(0.8.14)：baseline._save_signed 原来是「先替换正式文件、再签名」，
    签名失败时新数据其实已经落盘——界面提示的「保存失败、已回滚」是假的，
    重启后读到的仍是新值。改为先写 .tmp、按 .tmp 内容签名、成功后再
    os.replace，签名失败时正式文件保持旧状态，「保存失败」才名副其实。
    返回 True/False（与 sign_userdata_file 同口径，不抛异常）。"""
    try:
        with _INTEGRITY_LOCK:
            manifest = {}
            if os.path.exists(INTEGRITY_MANIFEST_FILE):
                try:
                    with open(INTEGRITY_MANIFEST_FILE, 'r', encoding='utf-8') as _f:
                        manifest = json.load(_f)
                except Exception:
                    manifest = {}
            if not isinstance(manifest, dict):
                manifest = {}
            manifest[os.path.basename(filename)] = {
                "hmac": hmac.new(_integrity_key(), data, hashlib.sha256).hexdigest(),
                "size": len(data),
            }
            _tmp = INTEGRITY_MANIFEST_FILE + ".tmp"
            with open(_tmp, 'w', encoding='utf-8') as _f:
                json.dump(manifest, _f, ensure_ascii=False, indent=2)
            os.replace(_tmp, INTEGRITY_MANIFEST_FILE)
            return True
    except Exception:
        return False


def verify_userdata_file(filename):
    """校验 userdata 数据文件 HMAC。
    返回 True(通过) / False(校验失败=文件被改动，或清单在但没有本文件记录) /
    None(清单不存在或无法解析=首次运行/清单被整体删除，不告警)。

    修复(2026-11-16)：清单存在而其中没有本文件条目时，此前返回 None 被调用方
    当成"未受保护"放过——只要删掉清单里这一条就能绕过完整性校验。现改为
    False（视为篡改），使绕过代价从"删一个条目"变成"删整个清单文件"。"""
    try:
        with open(filename, 'rb') as _f:
            _data = _f.read()
        if not os.path.exists(INTEGRITY_MANIFEST_FILE):
            return None
        with open(INTEGRITY_MANIFEST_FILE, 'r', encoding='utf-8') as _f:
            manifest = json.load(_f)
        if not isinstance(manifest, dict):
            return None
        _rec = manifest.get(os.path.basename(filename))
        if not isinstance(_rec, dict) or not str(_rec.get("hmac", "")):
            return False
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
        # 兼容旧快照（2026-11-28）：早期版本把 root 记成 "?"，升级后加载时
        # 会把整份基准按"非法路径"丢弃（实锤：已过滤 1284 项，随即退化成
        # 重新建基准）。仅在路径形态仍在文件关联白名单内时按 HKCR 处理，
        # 其余保持拒绝（F1 的提权链约束不放宽）。
        if p_l.startswith("software\\classes\\") or (
                len(p_l.split("\\")) == 1 and _is_ext_segment(p_l)):
            _is_hkcr = True
        else:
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


# P1-3：baseline/config 里的 command 值不能当可信输入。TI 身份写回前必须
# 验证目标 exe 位于受信任目录，且命令确实带 %1 文件参数；否则普通用户只要
# 改 userdata 就能借保护器把任意 exe 注册成机器级文件关联。
_ASSOC_BLOCKED_EXE_NAMES = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe",
    "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "msiexec.exe",
    "rundll32.exe", "explorer.exe", "dllhost.exe", "wmic.exe",
    "bitsadmin.exe", "certutil.exe", "installutil.exe", "msbuild.exe",
    "mmc.exe", "control.exe", "regedit.exe", "forfiles.exe",
    "python.exe", "pythonw.exe", "py.exe", "node.exe", "java.exe",
    "javaw.exe", "bash.exe", "wsl.exe",
})


def _assoc_command_exe(command):
    """从 shell 命令串中取出可执行文件路径（与 engine._progid_command_exe
    同口径：支持引号/未加引号、路径含空格，解析失败返回 None）。"""
    if not command:
        return None
    s = str(command).strip()
    if not s:
        return None
    exe = None
    if s.startswith('"'):
        end = s.find('"', 1)
        exe = s[1:end] if end > 0 else s.strip('"')
    else:
        m = re.search(r'^(.*?\.(?:exe|com|bat|cmd|scr|msc))(?=["\s,])', s, re.I)
        if m:
            exe = m.group(1)
    if not exe or not re.search(r'\.(?:exe|com|bat|cmd|scr|msc)$', exe, re.I):
        return None
    try:
        exe = os.path.expandvars(exe).strip().strip('"')
    except Exception:
        pass
    return exe or None


def _assoc_resolve_exe(exe):
    """解析命令里的 exe 到真实存在的绝对路径；不存在返回 None。"""
    if not exe:
        return None
    try:
        p = os.path.expandvars(str(exe)).strip().strip('"')
    except Exception:
        p = str(exe).strip().strip('"')
    if not p:
        return None
    candidates = []
    if os.path.isabs(p):
        candidates.append(p)
        # Program Files 32/64 视图互查
        if "Program Files (x86)" in p:
            candidates.append(p.replace("Program Files (x86)", "Program Files"))
        elif "Program Files" in p:
            candidates.append(p.replace("Program Files", "Program Files (x86)"))
    else:
        base = os.path.basename(p)
        win_dir = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        candidates.extend((
            os.path.join(win_dir, "System32", base),
            os.path.join(win_dir, "SysWOW64", base),
            os.path.join(win_dir, base),
        ))
        for d in (os.environ.get("PATH") or "").split(os.pathsep):
            if d:
                candidates.append(os.path.join(d, base))
    for cand in candidates:
        try:
            if os.path.isfile(cand):
                return os.path.realpath(cand)
        except Exception:
            continue
    return None


def _assoc_is_trusted_exe_path(path):
    """exe 是否位于受信任目录（Program Files / Windows 系统目录）。

    不接受用户可写目录（桌面/下载/AppData/TEMP/任意用户目录/任意盘符工具目录）。
    P1-3 的威胁模型是"同用户低权进程改 userdata，借 TI 写机器级关联"；
    没有数字签名校验时，路径白名单是唯一能稳定阻断该链的判据。"""
    if not path:
        return False
    try:
        norm = os.path.normcase(os.path.abspath(os.path.realpath(path)))
    except Exception:
        norm = os.path.normcase(os.path.abspath(str(path)))
    roots = []
    for env_name in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
                     "SystemRoot", "windir"):
        v = os.environ.get(env_name)
        if v:
            roots.append(v)
    roots.extend((r"C:\Program Files", r"C:\Program Files (x86)", r"C:\Windows"))
    seen = set()
    for r in roots:
        try:
            rn = os.path.normcase(os.path.abspath(os.path.realpath(r)))
        except Exception:
            rn = os.path.normcase(os.path.abspath(str(r)))
        if rn in seen:
            continue
        seen.add(rn)
        if norm == rn or norm.startswith(rn + os.sep):
            return True
    return False


def is_trusted_association_command(command, require_placeholder=True, trusted_publishers=None):
    """校验 TI 将要写回的 shell\\open\\command 是否可信。

    返回 (ok, reason)。要求：
      1) 能解析出 exe，且文件真实存在；
      2) exe 位于 Program Files / Windows 系统目录，或
         Authenticode 签名有效且发布者命中允许列表；
      3) 不是 cmd/powershell/rundll32 等可执行任意代码的解释器（即使有签名）；
      4) 命令包含 %1/%L/%* 等文件参数占位符（防止固定命令植入）。

    P1-3 追加 Authenticode：路径白名单外不再一律拒绝，而是允许
    “签名有效 + Microsoft/显式发布者指纹”的便携版程序。签名只作为
    附加放行条件，不替代路径白名单和解释器拒绝。
    """
    if command is None:
        return False, "命令为空"
    s = str(command).strip()
    if not s:
        return False, "命令为空"
    if len(s) > 2048:
        return False, "命令过长"
    # .exe/.bat/.cmd/.msi 等"文件自身就是执行体"的系统关联命令：
    # exefile/batfile/cmdfile 的 open 命令就是 `"%1" %*`，没有独立的
    # 受信任 exe 路径；按原样执行用户双击的文件，不能按"任意 exe"拒绝。
    if re.fullmatch(r'\s*"?(?:%1|%L)"?\s*(?:%\*|\*)?\s*', s, re.I):
        return True, ""
    if require_placeholder and not re.search(r'%(?:1|l|L|\*|v|V)(?![0-9A-Za-z_])', s):
        return False, "命令缺少 %1 文件参数"
    exe = _assoc_command_exe(s)
    if not exe:
        return False, "无法解析可执行文件"
    resolved = _assoc_resolve_exe(exe)
    if not resolved:
        return False, "可执行文件不存在"
    base = os.path.basename(resolved).lower()
    if base in _ASSOC_BLOCKED_EXE_NAMES:
        return False, f"禁止解释器/宿主程序: {base}"
    if _assoc_is_trusted_exe_path(resolved):
        return True, ""
    # 路径白名单外：只接受有效 Authenticode + 允许的发布者。
    # 非 Windows / WinTrust 不可用时 fail-closed。
    ok, reason, _info = verify_authenticode(resolved, trusted_publishers)
    if ok:
        return True, ""
    return False, "可执行文件不在受信任目录，且未通过签名校验: " + str(reason)[:120]


def _assoc_is_appx_progid(prog_id):
    p = str(prog_id or "").lower()
    return p.startswith("appx") or bool(
        re.match(r"^[a-z0-9_.\-]+_[a-z0-9]{13}!.+$", p))


def _assoc_read_progid_command(prog_id, hkcu_root=None):
    """读取 ProgId 的 open 命令（HKLM + 交互用户 HKCU，最后 HKCR 兜底）。"""
    try:
        hkcu_root = hkcu_root or HKCU
    except Exception:
        hkcu_root = None
    candidates = [(HKLM, "SOFTWARE\\Classes\\" + prog_id + "\\shell\\open\\command")]
    if hkcu_root is not None:
        candidates.append((hkcu_root,
                           "Software\\Classes\\" + prog_id + "\\shell\\open\\command"))
    candidates.append((HKCR, prog_id + "\\shell\\open\\command"))
    for root, path in candidates:
        try:
            with winreg.OpenKey(root, path) as k:
                try:
                    val, _typ = winreg.QueryValueEx(k, "")
                except OSError:
                    continue
            if val:
                return str(val)
        except OSError:
            continue
        except Exception:
            continue
    return None


def is_safe_lock_target_value(target, hkcu_root=None, trusted_publishers=None):
    """校验 locked_defaults / 基准里的 ProgId/路径目标是否可信。

    路径目标：必须是受信任目录下真实存在的 exe，或通过 Authenticode 且
             发布者在允许列表的 exe；命令模板必须带 %1；
    ProgId：必须形态合法，且其 open 命令通过 is_trusted_association_command；
    AppX：没有传统 command，按可用处理。
    返回 (ok, reason)。"""
    if target is None:
        return False, "锁定目标为空"
    t = str(target).strip()
    if not t:
        return False, "锁定目标为空"
    if '"' in t or "\x00" in t or len(t) > 2048:
        return False, "锁定目标包含非法字符"
    if _assoc_is_appx_progid(t):
        return True, ""
    # 绝对路径（含 UNC）
    if re.match(r'^[A-Za-z]:[\\/]', t) or t.startswith("\\\\") or os.path.isabs(t):
        return is_trusted_association_command(
            f'"{t}" "%1"', trusted_publishers=trusted_publishers)
    # Applications\foo.exe / CLSID\{GUID} 是 HKCR 下的 ProgId 形态，不是文件路径
    if (t.lower().startswith("applications\\")
            or t.lower().startswith("clsid\\")):
        return _assoc_validate_progid_target(
            t, hkcu_root, trusted_publishers=trusted_publishers)
    if "\\" in t or "/" in t:
        return False, "锁定目标不是受信任的绝对程序路径"
    if not _is_progid_segment(t):
        return False, "ProgId 形态非法"
    return _assoc_validate_progid_target(
        t, hkcu_root, trusted_publishers=trusted_publishers)


def _assoc_validate_progid_target(prog_id, hkcu_root=None, trusted_publishers=None):
    _is_app_progid = bool(re.match(r'^Applications\\[^\\]+\.exe$', str(prog_id), re.I))
    _is_clsid = bool(re.match(r'^CLSID\\\{[0-9a-f\-]{8,}\}$', str(prog_id), re.I))
    if not (_is_progid_segment(prog_id) or _is_app_progid or _is_clsid):
        return False, "ProgId 形态非法"
    cmd = _assoc_read_progid_command(prog_id, hkcu_root=hkcu_root)
    if not cmd:
        return False, "ProgId 没有可验证的 open 命令"
    return is_trusted_association_command(
        cmd, trusted_publishers=trusted_publishers)


POLL_INTERVAL = 2          # 无事件时的兜底轮询间隔(秒)；实际发现延迟=本轮全量检测耗时+此间隔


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
    'MACHINE_DATA_DIR',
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
    'USERCHOICE_BASE',
    'USERDATA_DIR',
    'USER_DATA_DIR',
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
    'is_safe_lock_target_value',
    'is_trusted_association_command',
    'kernel32',
    'log_event',
    'logger',
    'setup_logger',
    'sign_userdata_file',
    'sign_userdata_bytes',
    'verify_userdata_file',
    'verify_authenticode',
]
