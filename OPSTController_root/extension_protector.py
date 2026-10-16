#!/usr/bin/env python3
# -*- coding: utf-8 -*-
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

# SPDX-License-Identifier: MIT
# Copyright (c) 2026 OPSTcontroller contributors
# 依据 LICENSE 文件（MIT License）分发。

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
from ctypes import wintypes
from tkinter import filedialog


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


# 隐藏窗口的subprocess.run封装（避免弹cmd/powershell黑窗）
_HIDDEN_SI = subprocess.STARTUPINFO()
_HIDDEN_SI.dwFlags |= subprocess.STARTF_USESHOWWINDOW
_HIDDEN_SI.wShowWindow = 0  # SW_HIDE
_CREATE_NO_WINDOW = 0x08000000

def _run(cmd, **kwargs):
    """运行外部命令，完全隐藏窗口"""
    kwargs.setdefault('startupinfo', _HIDDEN_SI)
    kwargs.setdefault('creationflags', _CREATE_NO_WINDOW)
    # text 模式下统一按 UTF-8 + 替换符解码：
    # 中文系统命令输出常为 ANSI/GBK，严格 UTF-8 会在读取线程抛 UnicodeDecodeError。
    # 替换符不影响 ASCII 关键串（如进程名）的匹配。
    if kwargs.get('text', False) and 'encoding' not in kwargs:
        kwargs['encoding'] = 'utf-8'
        kwargs.setdefault('errors', 'replace')
    return subprocess.run(cmd, **kwargs)

def _popen(cmd, **kwargs):
    """Popen封装，隐藏窗口"""
    kwargs.setdefault('startupinfo', _HIDDEN_SI)
    kwargs.setdefault('creationflags', _CREATE_NO_WINDOW)
    return subprocess.Popen(cmd, **kwargs)
from datetime import datetime
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox

# ============================================================
# 配置常量 - 发行版目录结构
#   主程序.exe          (根目录)
#   runtime/            (运行时资源、说明等)
#   userdata/           (基准、配置、日志、历史版本)
# ============================================================
APP_NAME = "OPSTcontroller"
APP_VERSION = "0.8.1"
# 更新检查地址：update.json 结构 {"version":"0.9.0","url":"下载链接","notes":"更新说明"}
# 可在配置文件中用 update_url 字段覆盖
UPDATE_URL = "https://raw.githubusercontent.com/TXZDMM/OPSTController/main/update.json"
MUTEX_NAME = "OPSTcontroller_SingleInstance_Mutex"
EXIT_EVENT_NAME = "OPSTcontroller_Exit_Event"
SHOW_EVENT_NAME = "OPSTcontroller_Show_Window_Event"
AUTOSTART_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
NSUDO_ROOT = ""  # 在 RUNTIME_DIR 计算后赋值，见下方
NSUDO_CANDIDATES = ("NSudoLC.exe", "NSudoLG.exe", "NSudo.exe")

# 判断是否为 PyInstaller 打包环境
if getattr(sys, 'frozen', False):
    APP_DIR = os.path.dirname(sys.executable)
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))

RUNTIME_DIR = os.path.join(APP_DIR, "runtime")
USERDATA_DIR = os.path.join(APP_DIR, "userdata")

# NSudo 提权工具查找根：优先运行时目录，可用环境变量 OPST_NSudo_PATH 覆盖。
# 严禁硬编码个人绝对路径（泄露开发环境信息，且换机即失效）。
NSUDO_ROOT = os.environ.get("OPST_NSudo_PATH", "") or RUNTIME_DIR

# 确保目录存在
os.makedirs(RUNTIME_DIR, exist_ok=True)
os.makedirs(USERDATA_DIR, exist_ok=True)

BASELINE_FILE = os.path.join(USERDATA_DIR, "baseline.json")
HISTORY_DIR = os.path.join(USERDATA_DIR, "baseline_history")
LOG_FILE = os.path.join(USERDATA_DIR, "protector.log")
CONFIG_FILE = os.path.join(USERDATA_DIR, "config.json")
PROGRAM_NAMES_FILE = os.path.join(USERDATA_DIR, "program_names.json")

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

# 注册表根键
HKCR = winreg.HKEY_CLASSES_ROOT
HKCU = winreg.HKEY_CURRENT_USER  # 注意：TI/SYSTEM下会被重映射到当前用户配置单元
HKLM = winreg.HKEY_LOCAL_MACHINE
HKEY_USERS = winreg.HKEY_USERS

# UserChoice 基础路径
USERCHOICE_BASE = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"

# 注册表访问权限 (64位视图)
KEY_ALL_ACCESS_64 = winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_64KEY
KEY_READ_64 = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
KEY_SET_VALUE_64 = winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY

# ============================================================
# ctypes - RegNotifyChangeKeyValue 实时监控
# ============================================================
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

# === ACL/安全描述符相关API ===
class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", DWORD), ("HighPart", ctypes.c_long)]
class _LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", _LUID), ("Attributes", DWORD)]
class _TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", DWORD), ("Privileges", _LUID_AND_ATTRIBUTES * 1)]

_SE_PRIVILEGE_ENABLED = 0x00000002
_TOKEN_ADJUST_PRIVILEGES = 0x0020
_TOKEN_QUERY = 0x0008
_DACL_SECURITY_INFORMATION = 0x00000004
_SACL_SECURITY_INFORMATION = 0x00000008
_KEY_WRITE_DAC = 0x00040000
_KEY_READ_CONTROL = 0x00020000
_ACCESS_SYSTEM_SECURITY = 0x01000000

_OpenProcessToken = advapi32.OpenProcessToken
_OpenProcessToken.restype = BOOL
_OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
_LookupPrivilegeValueW = advapi32.LookupPrivilegeValueW
_LookupPrivilegeValueW.restype = BOOL
_LookupPrivilegeValueW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.POINTER(_LUID)]
_AdjustTokenPrivileges = advapi32.AdjustTokenPrivileges
_AdjustTokenPrivileges.restype = BOOL
_AdjustTokenPrivileges.argtypes = [HANDLE, BOOL, ctypes.POINTER(_TOKEN_PRIVILEGES), DWORD, ctypes.c_void_p, ctypes.c_void_p]
_RegOpenKeyExW = advapi32.RegOpenKeyExW
_RegOpenKeyExW.restype = LONG
_RegOpenKeyExW.argtypes = [HKEY_T, ctypes.c_wchar_p, DWORD, DWORD, ctypes.POINTER(HKEY_T)]
_RegCloseKey = advapi32.RegCloseKey
_RegCloseKey.restype = LONG
_RegCloseKey.argtypes = [HKEY_T]
_ConvertStringSDToSD = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
_ConvertStringSDToSD.restype = BOOL
_ConvertStringSDToSD.argtypes = [ctypes.c_wchar_p, DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_ulong)]
_SetKernelObjectSecurity = advapi32.SetKernelObjectSecurity
_SetKernelObjectSecurity.restype = BOOL
_SetKernelObjectSecurity.argtypes = [HANDLE, DWORD, ctypes.c_void_p]
_LocalFree = kernel32.LocalFree
_LocalFree.restype = ctypes.c_void_p
_LocalFree.argtypes = [ctypes.c_void_p]

# TrustedInstaller SID
_TI_SID = "S-1-5-80-956008885-3418522649-1831038040-1699080151-2041879083"

def _enable_privilege(priv_name):
    """启用当前进程的指定特权。
    返回 True 仅当特权实际启用成功；AdjustTokenPrivileges 返回 TRUE 但
    GetLastError 为 ERROR_NOT_ALL_ASSIGNED（令牌中特权被移除）时视为失败。"""
    try:
        hToken = HANDLE()
        if not _OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_ADJUST_PRIVILEGES | _TOKEN_QUERY, ctypes.byref(hToken)):
            return False
        luid = _LUID()
        if not _LookupPrivilegeValueW(None, priv_name, ctypes.byref(luid)):
            kernel32.CloseHandle(hToken)
            return False
        tp = _TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = _SE_PRIVILEGE_ENABLED
        result = _AdjustTokenPrivileges(hToken, False, ctypes.byref(tp), 0, None, None)
        err = ctypes.get_last_error()
        kernel32.CloseHandle(hToken)
        # 成功 = 返回非0 且 未报告"特权未全部分配"(1300)。
        # 注意：AdjustTokenPrivileges 成功时并不保证把 GetLastError 清零，
        # 因此不能要求 err==0（否则会把成功误判为失败）；1300 才是真实失败信号。
        return result != 0 and err != 1300
    except Exception:
        return False

def set_registry_acl_ctypes(root, sub_key, lock=True):
    """用ctypes直接设置注册表键ACL（不依赖PowerShell）。
    lock=True: 仅SYSTEM/TI可写，拒绝Users/Administrators写入 + System完整性标签
    lock=False: 恢复宽松ACL（允许SYSTEM/BA/BU完全控制）
    返回 (success, message)"""
    # 启用必要特权
    _enable_privilege("SeSecurityPrivilege")
    _enable_privilege("SeRestorePrivilege")
    _enable_privilege("SeTakeOwnershipPrivilege")
    try:
        hKey = HKEY_T()
        access = _KEY_WRITE_DAC | _KEY_READ_CONTROL | _ACCESS_SYSTEM_SECURITY
        ret = _RegOpenKeyExW(root, sub_key, 0, access, ctypes.byref(hKey))
        if ret != 0:
            return False, f"RegOpenKeyEx失败(err={ret})"
        try:
            if lock:
                # SDDL: 允许SYSTEM和TI完全控制，拒绝Users/BA写入，System完整性标签
                sddl = (f"D:(A;;KA;;;SY)(A;;KA;;;{_TI_SID})"
                        f"(D;;SD;;;BU)(D;;SD;;;BA)"
                        f"S:(ML;;NW;;;S-1-16-16384)")
            else:
                # 解锁：允许SYSTEM/BA/BU/TI完全控制，无完整性标签
                sddl = f"D:(A;;KA;;;SY)(A;;KA;;;BA)(A;;KA;;;BU)(A;;KA;;;{_TI_SID})"
            pSD = ctypes.c_void_p()
            sdLen = ctypes.c_ulong()
            if not _ConvertStringSDToSD(sddl, 1, ctypes.byref(pSD), ctypes.byref(sdLen)):
                return False, "SDDL转换失败"
            try:
                sec_info = _DACL_SECURITY_INFORMATION
                if lock:
                    sec_info |= _SACL_SECURITY_INFORMATION
                if not _SetKernelObjectSecurity(hKey, sec_info, pSD):
                    err = ctypes.get_last_error()
                    return False, f"SetSecurity失败(err={err})"
                return True, "OK"
            finally:
                _LocalFree(pSD)
        finally:
            _RegCloseKey(hKey)
    except Exception as e:
        return False, f"异常:{str(e)[:50]}"

def protect_self_process():
    """设置当前进程ACL，防止被任务管理器/普通进程终止。
    仅SYSTEM/TI可终止，拒绝Users/Administrators的终止和挂起权限。

    分级策略（自我保护失效修复，2026-10-04）：
      - 完整模式：SeSecurityPrivilege 可用 → DACL+SACL（含 System 完整性标签）
      - 降级模式：特权被移除/不可用（如 NSudo 受限令牌）→ 仅写 DACL，
        不依赖任何特权，仍拒绝 Users/管理员 的终止/挂起（0x00000A01）。
    返回 (success, message)"""
    try:
        sec_enabled = _enable_privilege("SeSecurityPrivilege")
        _enable_privilege("SeDebugPrivilege")
        # 获取当前进程伪句柄
        hProcess = kernel32.GetCurrentProcess()
        # 完整SDDL: 允许SYSTEM和TI完全控制，拒绝Users/BA终止和挂起，System完整性标签
        # PROCESS_TERMINATE=0x1, PROCESS_SUSPEND_RESUME=0x800, PROCESS_SET_INFORMATION=0x200
        full_sddl = ("D:(A;;KA;;;SY)(A;;KA;;;" + _TI_SID + ")"
                     "(D;;0x00000A01;;;BU)(D;;0x00000A01;;;BA)"
                     "S:(ML;;NW;;;S-1-16-16384)")
        # 降级SDDL: 仅DACL，不写SACL（写SACL需要SeSecurityPrivilege）
        dacl_sddl = ("D:(A;;KA;;;SY)(A;;KA;;;" + _TI_SID + ")"
                     "(D;;0x00000A01;;;BU)(D;;0x00000A01;;;BA)")
        sddl = full_sddl
        sec_info = _DACL_SECURITY_INFORMATION | _SACL_SECURITY_INFORMATION
        mode = "完整保护（DACL+SACL+完整性标签）"
        if not sec_enabled:
            sddl = dacl_sddl
            sec_info = _DACL_SECURITY_INFORMATION
            mode = "降级保护（仅DACL，特权不可用）"
        pSD = ctypes.c_void_p()
        sdLen = ctypes.c_ulong()
        if not _ConvertStringSDToSD(sddl, 1, ctypes.byref(pSD), ctypes.byref(sdLen)):
            return False, "SDDL转换失败"
        try:
            if not _SetKernelObjectSecurity(hProcess, sec_info, pSD):
                err = ctypes.get_last_error()
                # 完整模式失败时自动再试纯DACL（防止SACL写入失败导致整体不生效）
                if sec_info & _SACL_SECURITY_INFORMATION:
                    _LocalFree(pSD)
                    pSD = ctypes.c_void_p()
                    if not _ConvertStringSDToSD(dacl_sddl, 1, ctypes.byref(pSD), ctypes.byref(sdLen)):
                        return False, "SDDL转换失败"
                    if not _SetKernelObjectSecurity(hProcess, _DACL_SECURITY_INFORMATION, pSD):
                        err2 = ctypes.get_last_error()
                        return False, f"SetSecurity失败(err={err2})"
                    return True, "进程保护已启用（降级：DACL拒绝终止，SACL不可用）"
                return False, f"SetSecurity失败(err={err})"
            return True, f"进程保护已启用（{mode}）"
        finally:
            _LocalFree(pSD)
    except Exception as e:
        return False, f"异常:{str(e)[:80]}"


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

# ============================================================
# 日志系统
# ============================================================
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


# ============================================================
# 注册表辅助工具
# ============================================================
ROOT_MAP = {
    "HKCR": HKCR,
    "HKCU": HKCU,
    "HKLM": HKLM,
}
ROOT_NAME_MAP = {v: k for k, v in ROOT_MAP.items()}


def _key_root_name(key):
    """按保护项 key 名推导注册表根名称（key 名是权威，不依赖句柄反查）。
    快照/检测/恢复统一使用：HKCU 在 TI 提权重映射后全局句柄变化，
    ROOT_NAME_MAP 反查（模块加载时缓存旧句柄）会失效导致 root 存成 '?'，
    使 hkcu_ext / userchoice_* / hkcu_command 成为保护盲区（12:15:13 日志
    "HKCU打开命令:root无效(?)" 实锤）。"""
    if key.startswith("hkcr"):
        return "HKCR"
    if key.startswith("hkcu") or key.startswith("userchoice"):
        return "HKCU"
    if key.startswith("hklm"):
        return "HKLM"
    return None


def _get_root(root_name):
    """返回当前有效的注册表根句柄。
    HKCU 必须用全局 HKCU 变量（remap 后指向当前用户配置单元），
    不能用 ROOT_MAP 里模块加载时缓存的原始句柄——TI 进程下 HKEY_CURRENT_USER
    是 SYSTEM 的配置单元，读到的用户关联全是假值。"""
    if root_name == "HKCU":
        return HKCU
    return ROOT_MAP.get(root_name)


def reg_open(root, path, access=KEY_READ_64):
    """打开注册表项，失败返回 None"""
    try:
        return winreg.OpenKey(root, path, 0, access)
    except OSError:
        return None


def reg_read_value(root, path, name=""):
    """读取注册表值，返回 (value, type) 或 (None, None)"""
    key = reg_open(root, path)
    if key is None:
        return None, None
    try:
        val, typ = winreg.QueryValueEx(key, name)
        return val, typ
    except OSError:
        return None, None
    finally:
        winreg.CloseKey(key)


def reg_probe_value(root, path, name=""):
    """读取注册表值并区分三种状态（解决"空值"与"读取失败"混淆）：
    返回 (value, type, present, read_ok)：
      present=True            → 值存在（read_ok 恒为 True）
      present=False, read_ok=True  → 键可访问但该值不存在（正常空，删除语义）
      present=False, read_ok=False → 键无法打开（权限不足/重映射盲区：
                                    检测应跳过避免误报，恢复应警告无法确认）
    普通 reg_read_value 把"键不存在"与"打开失败"都折叠为 (None, None)，
    在基准快照中无法区分"本来就该空"和"读不到"。"""
    try:
        key = winreg.OpenKey(root, path, 0, KEY_READ_64)
    except FileNotFoundError:
        return None, None, False, True
    except OSError:
        return None, None, False, False
    try:
        val, typ = winreg.QueryValueEx(key, name)
        return val, typ, True, True
    except OSError:
        return None, None, False, True
    finally:
        winreg.CloseKey(key)


# ============================================================
# 交互用户只读验证子进程（TI 降权二次检测）
# ============================================================
_VERIFY_THROTTLE = {}        # ext -> 上次派发时间戳（秒）
_VERIFY_THROTTLE_SEC = 3.0   # 同一扩展名 3 秒内不重复派发

def _spawn_interactive_process(cmdline, cwd=None, timeout=10.0):
    """以当前交互登录用户的 token 创建进程（TI/SYSTEM 权限下降权到用户），
    捕获其 stdout。返回 (exitcode, stdout_text)；失败返回 None。
    用途：让"用户视角"的独立进程做只读二次检测——TI 进程读 HKCU 走
    重映射句柄、HKCR 走合并视图，与交互用户实际所见存在视角差异；
    以用户 token 启动的子进程读到的才是用户真正看到的关联状态。"""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        userenv = ctypes.WinDLL("userenv", use_last_error=True)

        class SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("nLength", wintypes.DWORD),
                        ("lpSecurityDescriptor", wintypes.LPVOID),
                        ("bInheritHandle", wintypes.BOOL)]

        class STARTUPINFOW(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR),
                ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
                ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
                ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
                ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
                ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE),
                ("hStdError", wintypes.HANDLE),
            ]

        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                        ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]

        # === 必须显式声明 argtypes/restype ===
        # ctypes 未声明时按默认 c_int（32位）传参，64 位系统上 HANDLE（8字节）
        # 会被高位截断，API 必然失败/崩溃（静态语法检查发现不了，真机才暴露）。
        _PH = ctypes.POINTER(wintypes.HANDLE)
        _PSA = ctypes.POINTER(SECURITY_ATTRIBUTES)
        _PSI = ctypes.POINTER(STARTUPINFOW)
        _PPI = ctypes.POINTER(PROCESS_INFORMATION)
        _PDW = ctypes.POINTER(wintypes.DWORD)

        user32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
        user32.WTSGetActiveConsoleSessionId.argtypes = []
        wtsapi32.WTSQueryUserToken.restype = wintypes.BOOL
        wtsapi32.WTSQueryUserToken.argtypes = [wintypes.DWORD, _PH]
        userenv.CreateEnvironmentBlock.restype = wintypes.BOOL
        userenv.CreateEnvironmentBlock.argtypes = [ctypes.POINTER(wintypes.LPVOID),
                                                   wintypes.HANDLE, wintypes.BOOL]
        userenv.DestroyEnvironmentBlock.restype = wintypes.BOOL
        userenv.DestroyEnvironmentBlock.argtypes = [wintypes.LPVOID]
        kernel32.CreatePipe.restype = wintypes.BOOL
        kernel32.CreatePipe.argtypes = [_PH, _PH, _PSA, wintypes.DWORD]
        kernel32.SetHandleInformation.restype = wintypes.BOOL
        kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.TerminateProcess.restype = wintypes.BOOL
        kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, _PDW]
        kernel32.ReadFile.restype = wintypes.BOOL
        kernel32.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                                      _PDW, wintypes.LPVOID]
        advapi32.CreateProcessAsUserW.restype = wintypes.BOOL
        advapi32.CreateProcessAsUserW.argtypes = [
            wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.LPVOID,
            wintypes.LPVOID, wintypes.BOOL, wintypes.DWORD, wintypes.LPVOID,
            wintypes.LPCWSTR, _PSI, _PPI]

        STARTF_USESTDHANDLES = 0x00000100
        CREATE_UNICODE_ENVIRONMENT = 0x00000400
        CREATE_NO_WINDOW = 0x08000000
        HANDLE_FLAG_INHERIT = 0x1
        WAIT_TIMEOUT = 0x00000102

        # 1) 交互会话 → 用户 token（需 SE_TCB，TI/SYSTEM 具备）
        session_id = user32.WTSGetActiveConsoleSessionId()
        if session_id == 0xFFFFFFFF:
            return None
        h_token = wintypes.HANDLE()
        if not wtsapi32.WTSQueryUserToken(session_id, ctypes.byref(h_token)):
            return None
        # 2) 用户环境块
        env_block = wintypes.LPVOID()
        env_ok = bool(userenv.CreateEnvironmentBlock(ctypes.byref(env_block), h_token, False))
        # 3) 匿名管道（子进程 stdout）
        sa = SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
        sa.bInheritHandle = True
        h_read = wintypes.HANDLE()
        h_write = wintypes.HANDLE()
        if not kernel32.CreatePipe(ctypes.byref(h_read), ctypes.byref(h_write), ctypes.byref(sa), 0):
            kernel32.CloseHandle(h_token)
            if env_ok:
                userenv.DestroyEnvironmentBlock(env_block)
            return None
        kernel32.SetHandleInformation(h_read, HANDLE_FLAG_INHERIT, 0)  # 读端不继承
        si = STARTUPINFOW()
        si.cb = ctypes.sizeof(STARTUPINFOW)
        si.dwFlags = STARTF_USESTDHANDLES
        si.hStdOutput = h_write
        si.hStdError = h_write
        pi = PROCESS_INFORMATION()
        # lpCommandLine 必须传可写 buffer：CreateProcessW 系列（Unicode 版）
        # 允许修改该字符串，ctypes 直接传 Python str 会生成只读 buffer，
        # 可能导致进程创建失败（Access violation）。用 create_unicode_buffer 包装。
        cmd_buf = ctypes.create_unicode_buffer(cmdline)
        ok = advapi32.CreateProcessAsUserW(
            h_token, None, cmd_buf, None, None, True,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            env_block if env_ok else None, cwd, ctypes.byref(si), ctypes.byref(pi))
        kernel32.CloseHandle(h_write)
        if not ok:
            kernel32.CloseHandle(h_read)
            kernel32.CloseHandle(h_token)
            if env_ok:
                userenv.DestroyEnvironmentBlock(env_block)
            return None
        # 4) 等待子进程结束（超时终止）
        wr = kernel32.WaitForSingleObject(pi.hProcess, int(timeout * 1000))
        if wr == WAIT_TIMEOUT:
            kernel32.TerminateProcess(pi.hProcess, 1)
        # 5) 读管道剩余输出
        out = b""
        buf = ctypes.create_string_buffer(8192)
        while True:
            n = wintypes.DWORD(0)
            if not kernel32.ReadFile(h_read, buf, 8192, ctypes.byref(n), None):
                break
            if n.value == 0:
                break
            out += buf.raw[:n.value]
        exit_code = wintypes.DWORD(0)
        kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(exit_code))
        # 6) 清理
        kernel32.CloseHandle(h_read)
        kernel32.CloseHandle(pi.hThread)
        kernel32.CloseHandle(pi.hProcess)
        kernel32.CloseHandle(h_token)
        if env_ok:
            userenv.DestroyEnvironmentBlock(env_block)
        return int(exit_code.value), out.decode("utf-8", "replace").strip()
    except Exception:
        return None


def interactive_verify_ext(ext):
    """派发独立进程（交互用户权限）对扩展名 7 位置做只读二次检测。
    返回 (ok, report)：report 为 dict（key -> {value,type,present,read_ok}）
    或 None（派发失败/超时）。3 秒节流避免持续篡改时高频派发。"""
    global _VERIFY_THROTTLE
    now = time.time()
    if now - _VERIFY_THROTTLE.get(ext, 0) < _VERIFY_THROTTLE_SEC:
        return None
    _VERIFY_THROTTLE[ext] = now
    try:
        exe = sys.executable
        cmd = f'"{exe}" --verify-ext "{ext}"'
        cwd = os.path.dirname(exe) if getattr(sys, "frozen", False) else None
        res = _spawn_interactive_process(cmd, cwd=cwd)
        if not res:
            return None
        code, text = res
        if code != 0 or not text:
            return None
        return True, json.loads(text)
    except Exception:
        return None


def reg_write_value(root, path, name, value, typ):
    """写入注册表值，自动创建键。返回 bool"""
    try:
        key = winreg.CreateKeyEx(root, path, 0, KEY_ALL_ACCESS_64)
        winreg.SetValueEx(key, name, 0, typ, value)
        winreg.CloseKey(key)
        return True
    except OSError as e:
        logger.error(f"写入失败 {ROOT_NAME_MAP.get(root)}\\{path}\\{name}: {e}")
        return False


def reg_delete_value(root, path, name=""):
    """删除注册表值，返回 bool"""
    key = reg_open(root, path, KEY_SET_VALUE_64)
    if key is None:
        return True  # 不存在即已删除
    try:
        winreg.DeleteValue(key, name)
        winreg.CloseKey(key)
        return True
    except OSError:
        try:
            winreg.CloseKey(key)
        except OSError:
            pass
        return False


def read_hkcr_effective(path, name=""):
    """
    HKCR 合并视图读取（返回真实生效值）。
    TI/SYSTEM 下 HKEY_CLASSES_ROOT 只合并 HKLM/SOFTWARE/Classes 与 SYSTEM 自身
    HKCU/Software/Classes，不含交互用户的 HKCU/Software/Classes 覆盖。
    而 Windows 关联解析时用户 HKCU/Software/Classes 优先于 HKLM，因此
    TI 模式下必须手动合并用户覆盖；普通模式 HKCU 即当前用户，直接读 HKCR。
    """
    if HKCU_REMAPPED:
        v, t = reg_read_value(HKCU, "Software\\Classes\\" + path, name)
        if v is not None:
            return v, t
    return reg_read_value(HKCR, path, name)


def reg_delete_key(root, path):
    """删除注册表项，返回 bool。键不存在也视为成功（已删除状态）。"""
    try:
        winreg.DeleteKey(root, path)
        return True
    except FileNotFoundError:
        return True  # 键不存在，即已删除
    except OSError:
        return False


# ============================================================
# 强制刷新系统文件关联缓存
# 修改注册表后必须调用，否则 Windows 可能继续使用缓存的旧关联
# ============================================================
_Shell32 = ctypes.WinDLL('shell32', use_last_error=True)
_SHCNE_ASSOCCHANGED = 0x08000000
_SHCNF_IDLIST = 0x0000
_SHCNF_FLUSH = 0x1000

_last_refresh_time = 0
_REFRESH_DEBOUNCE = 10  # 最小刷新间隔(秒)，避免桌面图标频繁闪烁

def refresh_file_associations(force=False):
    """通知 Windows 刷新文件关联缓存。去抖处理，避免桌面图标频繁闪烁。"""
    global _last_refresh_time
    now = time.time()
    if not force and (now - _last_refresh_time) < _REFRESH_DEBOUNCE:
        return True  # 去抖：跳过本次刷新
    _last_refresh_time = now
    try:
        _Shell32.SHChangeNotify(
            _SHCNE_ASSOCCHANGED,
            _SHCNF_IDLIST | _SHCNF_FLUSH,
            None, None
        )
    except Exception:
        pass
    # 注意：不发送 WM_SETTINGCHANGE 广播，那是环境变量用的，会导致桌面额外刷新
    return True


# ============================================================
# 强制写入注册表值（使用备份/恢复权限绕过 ACL）
# 用于 UserChoice 等被 Windows 保护的注册表键
# ============================================================
_SE_BACKUP = "SeBackupPrivilege"
_SE_RESTORE = "SeRestorePrivilege"
_SE_ENABLED = 0x00000002
_REG_OPTION_BACKUP_RESTORE = 0x00000004
_KEY_ALL_ACCESS = 0xF003F
_TOKEN_ADJUST_PRIVILEGES = 0x0020
_TOKEN_QUERY = 0x0008


class _REG_LUID(ctypes.Structure):
    _fields_ = [("LowPart", ctypes.c_ulong), ("HighPart", ctypes.c_long)]


class _REG_LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", _REG_LUID), ("Attributes", ctypes.c_ulong)]


class _REG_TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", ctypes.c_ulong), ("Privileges", _REG_LUID_AND_ATTRIBUTES * 1)]


_advapi32_reg = ctypes.WinDLL('advapi32', use_last_error=True)
_kernel32_reg = ctypes.WinDLL('kernel32', use_last_error=True)

_RegAdjustTokenPrivileges = _advapi32_reg.AdjustTokenPrivileges
_RegAdjustTokenPrivileges.restype = LONG
_RegAdjustTokenPrivileges.argtypes = [HANDLE, BOOL, ctypes.c_void_p, DWORD, ctypes.c_void_p, ctypes.c_void_p]

_RegLookupPrivilegeValueW = _advapi32_reg.LookupPrivilegeValueW
_RegLookupPrivilegeValueW.restype = BOOL
_RegLookupPrivilegeValueW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.POINTER(_REG_LUID)]

_RegCreateKeyExW = _advapi32_reg.RegCreateKeyExW
_RegCreateKeyExW.restype = LONG
_RegCreateKeyExW.argtypes = [HKEY_T, ctypes.c_wchar_p, DWORD, ctypes.c_wchar_p, DWORD, DWORD,
                             ctypes.c_void_p, ctypes.POINTER(HKEY_T), ctypes.POINTER(DWORD)]

_RegSetValueExW = _advapi32_reg.RegSetValueExW
_RegSetValueExW.restype = LONG
_RegSetValueExW.argtypes = [HKEY_T, ctypes.c_wchar_p, DWORD, DWORD, ctypes.c_void_p, DWORD]

_RegCloseKey = _advapi32_reg.RegCloseKey
_RegCloseKey.restype = LONG
_RegCloseKey.argtypes = [HKEY_T]

_RegGetCurrentProcess = _kernel32_reg.GetCurrentProcess
_RegGetCurrentProcess.restype = HANDLE
_RegGetCurrentProcess.argtypes = []

_RegOpenProcessToken = _advapi32_reg.OpenProcessToken
_RegOpenProcessToken.restype = BOOL
_RegOpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]

_RegCloseHandle = _kernel32_reg.CloseHandle
_RegCloseHandle.restype = BOOL
_RegCloseHandle.argtypes = [HANDLE]


def _enable_privilege_for_reg(priv_name):
    """启用指定权限，返回 bool"""
    hToken = HANDLE()
    if not _RegOpenProcessToken(_RegGetCurrentProcess(), _TOKEN_ADJUST_PRIVILEGES | _TOKEN_QUERY, ctypes.byref(hToken)):
        return False
    luid = _REG_LUID()
    if not _RegLookupPrivilegeValueW(None, priv_name, ctypes.byref(luid)):
        _RegCloseHandle(hToken)
        return False
    tp = _REG_TOKEN_PRIVILEGES()
    tp.PrivilegeCount = 1
    tp.Privileges[0].Luid = luid
    tp.Privileges[0].Attributes = _SE_ENABLED
    result = _RegAdjustTokenPrivileges(hToken, False, ctypes.byref(tp), 0, None, None)
    _RegCloseHandle(hToken)
    return result != 0


def force_write_reg_value(root_hkey, path, name, value, reg_type):
    """
    使用备份/恢复权限强制写入注册表值，绕过 ACL 保护。
    适用于 UserChoice 等被 Windows 保护拒绝普通写入的注册表键。
    返回 bool
    """
    # 启用备份和恢复权限
    if not _enable_privilege_for_reg(_SE_BACKUP):
        return False
    if not _enable_privilege_for_reg(_SE_RESTORE):
        return False

    # 使用 REG_OPTION_BACKUP_RESTORE 打开键（绕过 ACL）
    hKey = HKEY_T()
    disposition = DWORD()
    result = _RegCreateKeyExW(
        root_hkey, path, 0, None,
        _REG_OPTION_BACKUP_RESTORE,
        _KEY_ALL_ACCESS,
        None,
        ctypes.byref(hKey),
        ctypes.byref(disposition)
    )
    if result != 0:
        return False

    try:
        if reg_type in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
            buf = ctypes.create_unicode_buffer(str(value))
            data_size = ctypes.sizeof(buf)
            result = _RegSetValueExW(hKey, name, 0, reg_type, buf, data_size)
        elif reg_type == winreg.REG_DWORD:
            buf = ctypes.c_ulong(int(value))
            result = _RegSetValueExW(hKey, name, 0, reg_type, ctypes.byref(buf), ctypes.sizeof(buf))
        elif reg_type == winreg.REG_BINARY:
            if isinstance(value, str):
                value = value.encode('utf-8')
            buf = (ctypes.c_ubyte * len(value))(*value)
            result = _RegSetValueExW(hKey, name, 0, reg_type, buf, len(value))
        elif reg_type == winreg.REG_MULTI_SZ:
            if isinstance(value, (list, tuple)):
                s = '\x00'.join(str(v) for v in value) + '\x00\x00'
            else:
                s = str(value) + '\x00\x00'
            buf = ctypes.create_unicode_buffer(s)
            data_size = ctypes.sizeof(buf)
            result = _RegSetValueExW(hKey, name, 0, reg_type, buf, data_size)
        else:
            # 未知类型，尝试作为字符串
            buf = ctypes.create_unicode_buffer(str(value))
            data_size = ctypes.sizeof(buf)
            result = _RegSetValueExW(hKey, name, 0, winreg.REG_SZ, buf, data_size)

        return result == 0
    finally:
        _RegCloseKey(hKey)


def reg_enum_subkeys(root, path):
    """枚举子键名列表"""
    key = reg_open(root, path)
    if key is None:
        return []
    result = []
    try:
        i = 0
        while True:
            try:
                result.append(winreg.EnumKey(key, i))
                i += 1
            except OSError:
                break
    finally:
        winreg.CloseKey(key)
    return result


def get_prog_id(ext):
    """获取扩展名当前的 ProgId，优先级 UserChoice > HKCU > HKCR > HKLM"""
    # UserChoice
    val, _ = reg_read_value(HKCU, f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "ProgId")
    if val:
        return val
    # HKCU Classes
    val, _ = reg_read_value(HKCU, f"Software\\Classes\\{ext}", "")
    if val:
        return val
    # HKCR
    val, _ = reg_read_value(HKCR, ext, "")
    if val:
        return val
    # HKLM
    val, _ = reg_read_value(HKLM, f"SOFTWARE\\Classes\\{ext}", "")
    if val:
        return val
    return None


# 已知ProgId模式 → 软件名称映射
_KNOWN_PROGID_MAP = [
    # 网盘/下载
    ("BaiduNetdisk", "百度网盘"),
    ("Thunder", "迅雷"),
    ("Xunlei", "迅雷"),
    ("QQDownload", "QQ旋风"),
    # 视频播放器
    ("PotPlayer", "PotPlayer"),
    ("WMP11", "Windows Media Player"),
    ("QuickTime", "QuickTime"),
    ("VLC", "VLC媒体播放器"),
    ("mpc", "MPC-HC"),
    ("KMPlayer", "KMPlayer"),
    ("GOM", "GOM Player"),
    ("QQPlayer", "QQ影音"),
    ("StormPlayer", "暴风影音"),
    ("Baofeng", "暴风影音"),
    ("XLLiveUD", "迅雷看看"),
    ("iQIYI", "爱奇艺"),
    ("QQLive", "腾讯视频"),
    ("Youku", "优酷"),
    ("MuMu", "MuMu模拟器"),
    # 音乐播放器
    ("foobar", "foobar2000"),
    ("AIMP", "AIMP"),
    ("Winamp", "Winamp"),
    ("iTunes", "iTunes"),
    ("RealPlayer", "RealPlayer"),
    ("QQMusic", "QQ音乐"),
    ("NetEaseMusic", "网易云音乐"),
    ("KuGou", "酷狗音乐"),
    ("KuWo", "酷我音乐"),
    # 文本/代码编辑器
    ("Sublime", "Sublime Text"),
    ("VSCode", "VS Code"),
    ("Code.", "VS Code"),
    ("Notepad", "记事本"),
    ("Notepad++", "Notepad++"),
    ("UltraEdit", "UltraEdit"),
    ("EmEditor", "EmEditor"),
    # 浏览器
    ("Chrome", "Chrome浏览器"),
    ("Firefox", "火狐浏览器"),
    ("MSEdge", "Edge浏览器"),
    ("Opera", "Opera浏览器"),
    ("Brave", "Brave浏览器"),
    ("360se", "360安全浏览器"),
    ("360chrome", "360极速浏览器"),
    ("QQBrowser", "QQ浏览器"),
    ("SogouExplorer", "搜狗浏览器"),
    ("Maxthon", "傲游浏览器"),
    # 压缩软件
    ("7-Zip", "7-Zip"),
    ("WinRAR", "WinRAR"),
    ("HaoZip", "好压"),
    ("Bandizip", "Bandizip"),
    ("360zip", "360压缩"),
    ("2345haozip", "2345好压"),
    ("PeaZip", "PeaZip"),
    # 图片查看/编辑
    ("Photoshop", "Photoshop"),
    ("ACDSee", "ACDSee"),
    ("XnView", "XnView"),
    ("IrfanView", "IrfanView"),
    ("Honeyview", "Honeyview"),
    ("FastStone", "FastStone"),
    ("PhotoViewer", "照片"),
    ("mspaint", "画图"),
    ("Meitu", "美图秀秀"),
    ("Lightroom", "Lightroom"),
    ("Illustrator", "Illustrator"),
    # 办公/PDF
    ("WPS", "WPS Office"),
    ("Word", "Word"),
    ("Excel", "Excel"),
    ("PowerPoint", "PowerPoint"),
    ("Acrobat", "Adobe Acrobat"),
    ("Foxit", "福昕PDF阅读器"),
    ("SumatraPDF", "Sumatra PDF"),
    ("PDFXCview", "PDF-XChange Viewer"),
    # 通讯/办公
    ("QQ", "QQ"),
    ("WeChat", "微信"),
    ("DingTalk", "钉钉"),
    ("WXWork", "企业微信"),
    ("TencentMeeting", "腾讯会议"),
    ("Zoom", "Zoom"),
    ("Feishu", "飞书"),
    # 安全/工具
    ("360safe", "360安全卫士"),
    ("QQPCMgr", "电脑管家"),
    ("Huorong", "火绒安全"),
    ("Everything", "Everything"),
    ("Listary", "Listary"),
]

def _generate_default_program_names():
    """生成默认的500+程序名映射表"""
    names = [
        # ===== 浏览器 (30) =====
        ("Chrome", "Chrome浏览器"), ("Firefox", "火狐浏览器"), ("MSEdge", "Edge浏览器"),
        ("Opera", "Opera浏览器"), ("Brave", "Brave浏览器"), ("360se", "360安全浏览器"),
        ("360chrome", "360极速浏览器"), ("QQBrowser", "QQ浏览器"), ("SogouExplorer", "搜狗浏览器"),
        ("Maxthon", "傲游浏览器"), ("Vivaldi", "Vivaldi浏览器"), ("Yandex", "Yandex浏览器"),
        ("UCWEB", "UC浏览器"), ("LieBao", "猎豹浏览器"), ("BaiduBrowser", "百度浏览器"),
        ("2345Explorer", "2345浏览器"), ("115Browser", "115浏览器"), ("Sunlogin", "向日葵浏览器"),
        ("CentBrowser", "百分浏览器"), ("7Star", "七星浏览器"), ("Chedot", "Chedot浏览器"),
        ("SuperBird", "SuperBird浏览器"), ("Torch", "Torch浏览器"), ("Epic", "Epic浏览器"),
        ("Comodo", "Comodo浏览器"), ("Avant", "Avant浏览器"), ("GreenBrowser", "绿色浏览器"),
        ("Slimjet", "Slimjet浏览器"), ("Iridium", "Iridium浏览器"), ("Waterfox", "Waterfox浏览器"),
        # ===== 视频播放器 (40) =====
        ("PotPlayer", "PotPlayer"), ("VLC", "VLC媒体播放器"), ("mpc", "MPC-HC"),
        ("MPC-HC", "MPC-HC"), ("KMPlayer", "KMPlayer"), ("GOM", "GOM Player"),
        ("QQPlayer", "QQ影音"), ("StormPlayer", "暴风影音"), ("Baofeng", "暴风影音"),
        ("XLLiveUD", "迅雷看看"), ("iQIYI", "爱奇艺"), ("QQLive", "腾讯视频"),
        ("Youku", "优酷"), ("Tudou", "土豆"), ("Letv", "乐视视频"),
        ("PPTV", "PPTV聚力"), ("PPS", "PPS影音"), ("SohuVideo", "搜狐视频"),
        ("BaiduPlayer", "百度影音"), ("RealPlayer", "RealPlayer"), ("QuickTime", "QuickTime"),
        ("WMP11", "Windows Media Player"), ("MediaPlayer", "Windows Media Player"),
        ("PowerDVD", "PowerDVD"), ("WinDVD", "WinDVD"), ("ZoomPlayer", "Zoom Player"),
        ("BSPlayer", "BS.Player"), ("SMPlayer", "SMPlayer"), ("MPV", "mpv播放器"),
        ("DivX", "DivX播放器"), ("CorelWinDVD", "WinDVD"), ("Nero", "Nero播放器"),
        ("ArcSoft", "ArcSoft播放器"), ("Splash", "Splash播放器"), ("5KPlayer", "5KPlayer"),
        ("Daum", "Daum播放器"), ("POT", "PotPlayer"), ("ALLPlayer", "ALLPlayer"),
        ("jetAudio", "jetAudio"), ("MediaMonkey", "MediaMonkey"),
        # ===== 音乐播放器 (35) =====
        ("foobar", "foobar2000"), ("AIMP", "AIMP"), ("Winamp", "Winamp"),
        ("iTunes", "iTunes"), ("QQMusic", "QQ音乐"), ("NetEaseMusic", "网易云音乐"),
        ("KuGou", "酷狗音乐"), ("KuWo", "酷我音乐"), ("BaiduMusic", "百度音乐"),
        ("XiaMi", "虾米音乐"), ("TTPlayer", "千千静听"), ("BeoPlayer", "BeoPlayer"),
        ("MusicBee", "MusicBee"), ("MediaMonkey", "MediaMonkey"), ("Songbird", "Songbird"),
        ("Spotify", "Spotify"), ("AppleMusic", "Apple Music"), ("YouTubeMusic", "YouTube Music"),
        ("AmazonMusic", "Amazon Music"), ("Pandora", "Pandora"), ("Deezer", "Deezer"),
        ("Tidal", "Tidal"), ("SoundCloud", "SoundCloud"), ("Bandcamp", "Bandcamp"),
        ("Audacious", "Audacious"), ("Clementine", "Clementine"), ("Rhythmbox", "Rhythmbox"),
        ("Banshee", "Banshee"), ("Amarok", "Amarok"), ("Exaile", "Exaile"),
        ("Guayadeque", "Guayadeque"), ("QuodLibet", "Quod Libet"), ("Lollypop", "Lollypop"),
        ("GNOMEMusic", "GNOME音乐"), ("Elisa", "Elisa音乐播放器"),
        # ===== 图片查看/编辑 (45) =====
        ("Photoshop", "Photoshop"), ("Lightroom", "Lightroom"), ("Illustrator", "Illustrator"),
        ("ACDSee", "ACDSee"), ("XnView", "XnView"), ("IrfanView", "IrfanView"),
        ("Honeyview", "Honeyview"), ("FastStone", "FastStone"), ("PhotoViewer", "照片"),
        ("mspaint", "画图"), ("Meitu", "美图秀秀"), ("Picasa", "Picasa"),
        ("GooglePhotos", "Google相册"), ("XNViewMP", "XnView MP"), ("Imagine", "Imagine"),
        ("nomacs", "nomacs"), ("qView", "qView"), ("ImageGlass", "ImageGlass"),
        ("JPEGView", "JPEGView"), ("SumatraImage", "Sumatra图像"), ("GIMP", "GIMP"),
        ("PaintNET", "Paint.NET"), ("Krita", "Krita"), ("Inkscape", "Inkscape"),
        ("Affinity", "Affinity系列"), ("CorelDRAW", "CorelDRAW"), ("Canvas", "Canvas"),
        ("PhotoScape", "PhotoScape"), ("Photoscape", "PhotoScape"), ("Pixlr", "Pixlr"),
        ("Fotor", "Fotor"), ("Canva", "Canva"), ("Figma", "Figma"),
        ("Sketch", "Sketch"), ("XD", "Adobe XD"), ("AfterEffects", "After Effects"),
        ("Premiere", "Premiere Pro"), ("DaVinci", "DaVinci Resolve"), ("Vegas", "Vegas Pro"),
        ("Camtasia", "Camtasia"), ("Snagit", "Snagit"), ("Greenshot", "Greenshot"),
        ("ShareX", "ShareX"), ("Flameshot", "Flameshot"), ("Lightshot", "Lightshot"),
        # ===== 办公软件 (40) =====
        ("WPS", "WPS Office"), ("Word", "Word"), ("Excel", "Excel"),
        ("PowerPoint", "PowerPoint"), ("Office", "Microsoft Office"), ("Outlook", "Outlook"),
        ("OneNote", "OneNote"), ("Access", "Access"), ("Publisher", "Publisher"),
        ("Visio", "Visio"), ("Project", "Project"), ("LibreOffice", "LibreOffice"),
        ("OpenOffice", "OpenOffice"), ("OnlyOffice", "ONLYOFFICE"), ("SoftMaker", "SoftMaker Office"),
        ("WordPerfect", "WordPerfect"), ("ThinkFree", "ThinkFree Office"), ("Polaris", "Polaris Office"),
        ("Zoho", "Zoho Office"), ("GoogleDocs", "Google Docs"), ("Evernote", "印象笔记"),
        ("YoudaoNote", "有道云笔记"), ("WizNote", "为知笔记"), ("Leanote", "Leanote"),
        ("Notion", "Notion"), ("Obsidian", "Obsidian"), ("Typora", "Typora"),
        ("MarkText", "MarkText"), ("Zettlr", "Zettlr"), ("Joplin", "Joplin"),
        ("Logseq", "Logseq"), ("Roam", "Roam Research"), ("Workflowy", "Workflowy"),
        ("Dynalist", "Dynalist"), ("Checkvist", "Checkvist"), ("Org-mode", "Org-mode"),
        ("Scrivener", "Scrivener"), ("Ulysses", "Ulysses"), ("iAWriter", "iA Writer"),
        ("Bear", "Bear笔记"),
        # ===== PDF阅读器 (25) =====
        ("Acrobat", "Adobe Acrobat"), ("Foxit", "福昕PDF阅读器"), ("SumatraPDF", "Sumatra PDF"),
        ("PDFXCview", "PDF-XChange Viewer"), ("PDFXEdit", "PDF-XChange Editor"), ("Nitro", "Nitro PDF"),
        ("PDFelement", "PDFelement"), ("PhantomPDF", "福昕 PhantomPDF"), ("PowerPDF", "Power PDF"),
        ("ExpertPDF", "Expert PDF"), ("PDFArchitect", "PDF Architect"), ("Infix", "Infix PDF编辑器"),
        ("MasterPDF", "Master PDF Editor"), ("PDFsam", "PDFsam"), ("PDF24", "PDF24"),
        ("PrimoPDF", "PrimoPDF"), ("doPDF", "doPDF"), ("Bullzip", "Bullzip PDF"),
        ("CutePDF", "CutePDF"), ("novaPDF", "novaPDF"), ("7-PDF", "7-PDF"),
        ("PDFill", "PDFill"), ("FreePDF", "Free PDF Reader"), ("MuPDF", "MuPDF"),
        ("Okular", "Okular"), ("Evince", "Evince"),
        # ===== 压缩软件 (20) =====
        ("7-Zip", "7-Zip"), ("WinRAR", "WinRAR"), ("HaoZip", "好压"),
        ("Bandizip", "Bandizip"), ("360zip", "360压缩"), ("2345haozip", "2345好压"),
        ("PeaZip", "PeaZip"), ("WinZip", "WinZip"), ("IZArc", "IZArc"),
        ("Ashampoo", "Ashampoo ZIP"), ("PowerArchiver", "PowerArchiver"), ("WinAce", "WinAce"),
        ("ALZip", "ALZip"), ("UniversalExtractor", "Universal Extractor"), ("7z", "7-Zip"),
        ("rar", "WinRAR"), ("zip", "压缩文件"), ("tar", "tar归档"),
        ("gzip", "gzip压缩"), ("bzip2", "bzip2压缩"),
        # ===== 网盘/下载 (25) =====
        ("BaiduNetdisk", "百度网盘"), ("Thunder", "迅雷"), ("Xunlei", "迅雷"),
        ("QQDownload", "QQ旋风"), ("IDM", "IDM下载器"), ("FreeDownloadManager", "FDM下载器"),
        ("uTorrent", "uTorrent"), ("BitTorrent", "BitTorrent"), ("qBittorrent", "qBittorrent"),
        ("Transmission", "Transmission"), ("Deluge", "Deluge"), ("Vuze", "Vuze"),
        ("aria2", "aria2"), ("Motrix", "Motrix"), ("Persepolis", "Persepolis"),
        ("Xdown", "Xdown"), ("PDown", "PDown"), ("EagleGet", "EagleGet"),
        ("FlashGet", "快车"), ("Orbit", "Orbit下载器"), ("GetRight", "GetRight"),
        ("InternetDownloadManager", "IDM"), ("JDownloader", "JDownloader"), ("FreeRapid", "FreeRapid"),
        ("Mipony", "Mipony"),
        # ===== 通讯软件 (30) =====
        ("QQ", "QQ"), ("WeChat", "微信"), ("DingTalk", "钉钉"),
        ("WXWork", "企业微信"), ("TencentMeeting", "腾讯会议"), ("Zoom", "Zoom"),
        ("Feishu", "飞书"), ("Lark", "Lark"), ("Skype", "Skype"),
        ("Teams", "Microsoft Teams"), ("Slack", "Slack"), ("Discord", "Discord"),
        ("Telegram", "Telegram"), ("WhatsApp", "WhatsApp"), ("Line", "Line"),
        ("Viber", "Viber"), ("KakaoTalk", "KakaoTalk"), ("WeCom", "企业微信"),
        ("TIM", "TIM"), ("QQInternational", "QQ国际版"), ("WeChatWork", "企业微信"),
        ("Aliwangwang", "阿里旺旺"), ("Wangwang", "旺旺"), ("DingTalkLite", "钉钉Lite"),
        ("ZoomMeeting", "Zoom会议"), ("CiscoWebex", "Webex"), ("GoToMeeting", "GoToMeeting"),
        ("BlueJeans", "BlueJeans"), ("Join.me", "Join.me"), ("Whereby", "Whereby"),
        # ===== 安全软件 (30) =====
        ("360safe", "360安全卫士"), ("QQPCMgr", "电脑管家"), ("Huorong", "火绒安全"),
        ("Kaspersky", "卡巴斯基"), ("Avast", "Avast"), ("AVG", "AVG杀毒"),
        ("Norton", "诺顿"), ("McAfee", "迈克菲"), ("Bitdefender", "Bitdefender"),
        ("ESET", "ESET NOD32"), ("Malwarebytes", "Malwarebytes"), ("Spybot", "Spybot"),
        ("AdwCleaner", "AdwCleaner"), ("Ccleaner", "CCleaner"), ("Defender", "Windows Defender"),
        ("WindowsDefender", "Windows Defender"), ("360sd", "360杀毒"), ("360Total", "360Total"),
        ("BaiduAn", "百度杀毒"), ("Kingsoft", "金山毒霸"), ("Duba", "金山毒霸"),
        ("Rising", "瑞星杀毒"), ("Jiangmin", "江民杀毒"), ("Virus", "杀毒软件"),
        ("ClamWin", "ClamWin"), ("ComodoAV", "Comodo杀毒"), ("Panda", "熊猫杀毒"),
        ("F-Secure", "F-Secure"), ("TrendMicro", "趋势科技"), ("Sophos", "Sophos"),
        # ===== 开发工具 (50) =====
        ("VSCode", "VS Code"), ("Code.", "VS Code"), ("VisualStudio", "Visual Studio"),
        ("IntelliJ", "IntelliJ IDEA"), ("PyCharm", "PyCharm"), ("WebStorm", "WebStorm"),
        ("CLion", "CLion"), ("GoLand", "GoLand"), ("Rider", "Rider"),
        ("PhpStorm", "PhpStorm"), ("RubyMine", "RubyMine"), ("AppCode", "AppCode"),
        ("DataGrip", "DataGrip"), ("AndroidStudio", "Android Studio"), ("Eclipse", "Eclipse"),
        ("NetBeans", "NetBeans"), ("Sublime", "Sublime Text"), ("Notepad++", "Notepad++"),
        ("Notepad", "记事本"), ("UltraEdit", "UltraEdit"), ("EmEditor", "EmEditor"),
        ("Vim", "Vim"), ("Neovim", "Neovim"), ("Emacs", "Emacs"),
        ("Atom", "Atom"), ("Brackets", "Brackets"), ("CodeBlocks", "Code::Blocks"),
        ("Dev-C++", "Dev-C++"), ("CodeLite", "CodeLite"), ("Geany", "Geany"),
        ("Kate", "Kate"), ("KDevelop", "KDevelop"), ("Anjuta", "Anjuta"),
        ("Xcode", "Xcode"), ("Swift", "Swift"), ("Cocoa", "Cocoa"),
        ("Unity", "Unity"), ("Unreal", "虚幻引擎"), ("Godot", "Godot引擎"),
        ("GameMaker", "GameMaker"), ("Construct", "Construct"), ("RPGMaker", "RPG Maker"),
        ("RenPy", "Ren'Py"), ("Twine", "Twine"), ("Ink", "Ink"),
        ("Git", "Git"), ("GitHub", "GitHub Desktop"), ("GitKraken", "GitKraken"),
        ("Sourcetree", "Sourcetree"), ("TortoiseGit", "TortoiseGit"), ("TortoiseSVN", "TortoiseSVN"),
        # ===== 系统工具 (40) =====
        ("Everything", "Everything"), ("Listary", "Listary"), ("Wox", "Wox"),
        ("PowerToys", "PowerToys"), ("Launchy", "Launchy"), ("Keypirinha", "Keypirinha"),
        ("utools", "uTools"), ("Quicker", "Quicker"), ("Snipaste", "Snipaste"),
        ("Ditto", "Ditto"), ("CopyQ", "CopyQ"), ("ClipX", "ClipX"),
        ("1Clipboard", "1Clipboard"), ("ClipboardFusion", "ClipboardFusion"), ("ArsClip", "ArsClip"),
        ("Revo", "Revo Uninstaller"), ("Geek", "Geek Uninstaller"), ("IObit", "IObit Uninstaller"),
        ("AshampooUninstaller", "Ashampoo卸载"), ("TotalUninstall", "Total Uninstall"), ("YourUninstaller", "Your Uninstaller"),
        ("CCleaner", "CCleaner"), ("BleachBit", "BleachBit"), ("CleanMaster", "清理大师"),
        ("WiseCare", "Wise Care 365"), ("AdvancedSystemCare", "Advanced SystemCare"), ("TuneUp", "TuneUp Utilities"),
        ("Glary", "Glary Utilities"), ("WinOptimizer", "WinOptimizer"), ("SystemMechanic", "System Mechanic"),
        ("ProcessExplorer", "Process Explorer"), ("ProcessHacker", "Process Hacker"), ("SystemInformer", "System Informer"),
        ("TaskManager", "任务管理器"), ("ResourceMonitor", "资源监视器"), ("PerformanceMonitor", "性能监视器"),
        ("Autoruns", "Autoruns"), ("ProcessMonitor", "Process Monitor"), ("Regmon", "Regmon"),
        ("Filemon", "Filemon"), ("TCPView", "TCPView"),
        # ===== 游戏平台 (20) =====
        ("Steam", "Steam"), ("EpicGames", "Epic Games"), ("Origin", "Origin"),
        ("Uplay", "Uplay"), ("GOG", "GOG Galaxy"), ("Battle.net", "战网"),
        ("WeGame", "WeGame"), ("TGP", "TGP"), ("QQGame", "QQ游戏"),
        ("GameForWindows", "Games for Windows"), ("Rockstar", "Rockstar Games Launcher"), ("Bethesda", "Bethesda.net"),
        ("Paradox", "Paradox Launcher"), ("Ankama", "Ankama Launcher"), ("Glyph", "Glyph"),
        ("RiotClient", "Riot客户端"), ("Valorant", "Valorant"), ("LeagueClient", "英雄联盟"),
        ("CrossFire", "穿越火线"), ("DNF", "地下城与勇士"),
        # ===== 虚拟机/远程 (20) =====
        ("VMware", "VMware"), ("VirtualBox", "VirtualBox"), ("Hyper-V", "Hyper-V"),
        ("Parallels", "Parallels"), ("QEMU", "QEMU"), ("KVM", "KVM"),
        ("Xen", "Xen"), ("Docker", "Docker"), ("Podman", "Podman"),
        ("WSL", "WSL"), ("TeamViewer", "TeamViewer"), ("AnyDesk", "AnyDesk"),
        ("向日葵", "向日葵远程"), ("Sunlogin", "向日葵远程"), ("ToDesk", "ToDesk"),
        ("RustDesk", "RustDesk"), ("ChromeRemote", "Chrome远程桌面"), ("RemoteDesktop", "远程桌面"),
        ("mstsc", "远程桌面"), ("VNC", "VNC"),
        # ===== 其他常用 (30) =====
        ("MuMu", "MuMu模拟器"), ("BlueStacks", "蓝叠模拟器"), ("Nox", "夜神模拟器"),
        ("LDPlayer", "雷电模拟器"), ("MEmu", "逍遥模拟器"), ("Droid4X", "海马玩模拟器"),
        ("iTools", "iTools"), ("PP助手", "PP助手"), ("爱思助手", "爱思助手"),
        ("XY助手", "XY苹果助手"), ("同步推", "同步推"), ("快用", "快用苹果助手"),
        ("Calibre", "Calibre电子书"), ("Kindle", "Kindle"), ("AdobeDigital", "Adobe Digital Editions"),
        ("FBReader", "FBReader"), ("SumatraEpub", "Sumatra电子书"), ("Icecream", "Icecream电子书"),
        ("Stellarium", "Stellarium"), ("GoogleEarth", "Google地球"), ("NASA", "NASA应用"),
        ("HandBrake", "HandBrake"), ("FormatFactory", "格式工厂"), ("XMediaRecode", "XMedia Recode"),
        ("Freemake", "Freemake视频转换器"), ("AnyVideo", "Any Video Converter"), ("WinX", "WinX视频转换器"),
        ("Movavi", "Movavi视频转换器"), ("Aiseesoft", "Aiseesoft"), ("Wondershare", "万兴"),
        # ===== 短视频/内容平台 (30) =====
        ("BiliBili", "哔哩哔哩"), ("哔哩哔哩", "哔哩哔哩"), ("bilibili", "哔哩哔哩"),
        ("JianYing", "剪映"), ("CapCut", "剪映国际版"), ("剪映", "剪映"),
        ("Douyin", "抖音"), ("TikTok", "抖音国际版"), ("抖音", "抖音"),
        ("Kwai", "快手"), ("快手", "快手"), ("XiguaVideo", "西瓜视频"), ("西瓜视频", "西瓜视频"),
        ("Toutiao", "今日头条"), ("今日头条", "今日头条"), ("Weibo", "微博"), ("微博", "微博"),
        ("Xiaohongshu", "小红书"), ("RedNote", "小红书"), ("小红书", "小红书"),
        ("Zhihu", "知乎"), ("知乎", "知乎"), ("MangoTV", "芒果TV"), ("芒果TV", "芒果TV"),
        ("Sohu", "搜狐"), ("NeteaseVideo", "网易视频"), ("163", "网易"),
        ("Quark", "夸克浏览器"), ("夸克", "夸克"), ("UCBrowser", "UC浏览器"),
        # ===== 网盘/云文档补充 (20) =====
        ("AliyunDrive", "阿里云盘"), ("aDrive", "阿里云盘"), ("阿里云盘", "阿里云盘"),
        ("TianyiCloud", "天翼云盘"), ("天翼云盘", "天翼云盘"), ("115", "115网盘"),
        ("115Pan", "115网盘"), ("QuarkPan", "夸克网盘"), ("123Pan", "123云盘"),
        ("123Yun", "123云盘"), ("TencentDocs", "腾讯文档"), ("腾讯文档", "腾讯文档"),
        ("Shimo", "石墨文档"), ("石墨文档", "石墨文档"), ("Youdao", "有道"),
        ("有道", "有道"), ("YoudaoDict", "有道词典"), ("NeteaseMail", "网易邮箱"),
        ("MailMaster", "网易邮箱大师"), ("Foxmail", "Foxmail"),
        # ===== Adobe 全家桶 (60) =====
        ("Photoshop", "Adobe Photoshop"), ("PhotoshopCC", "Adobe Photoshop"), ("Ps", "Photoshop"),
        ("Illustrator", "Adobe Illustrator"), ("Ai", "Illustrator"), ("InDesign", "Adobe InDesign"),
        ("Premiere", "Adobe Premiere"), ("PremierePro", "Adobe Premiere Pro"), ("Pr", "Premiere Pro"),
        ("AfterEffects", "Adobe After Effects"), ("AfterFX", "After Effects"), ("Ae", "After Effects"),
        ("Lightroom", "Adobe Lightroom"), ("LightroomClassic", "Lightroom Classic"), ("Lr", "Lightroom"),
        ("CameraRaw", "Camera Raw"), ("Bridge", "Adobe Bridge"), ("Audition", "Adobe Audition"),
        ("Animate", "Adobe Animate"), ("Flash", "Adobe Flash Player"), ("Dreamweaver", "Dreamweaver"),
        ("Acrobat", "Adobe Acrobat"), ("AcrobatReader", "Adobe Acrobat Reader"), ("AcroRd32", "Adobe Reader"),
        ("InCopy", "Adobe InCopy"), ("Substance", "Adobe Substance"), ("Dimension", "Adobe Dimension"),
        ("Fresco", "Adobe Fresco"), ("PremiereRush", "Adobe Premiere Rush"), ("XD", "Adobe XD"),
        ("Firefly", "Adobe Firefly"), ("CharacterAnimator", "Character Animator"), ("MediaEncoder", "Media Encoder"),
        ("Prelude", "Adobe Prelude"), ("SpeedGrade", "Adobe SpeedGrade"), ("MediaServer", "Adobe Media Server"),
        ("AdobeUpdate", "Adobe 更新"), ("CreativeCloud", "Adobe Creative Cloud"), ("AdobeCreativeCloud", "Adobe Creative Cloud"),
        ("AdobeAIR", "Adobe AIR"), ("Shockwave", "Shockwave Player"), ("AdobeFlashPlayer", "Flash Player"),
        ("AdobeReaderDC", "Acrobat Reader DC"), ("PhotoshopElements", "Photoshop Elements"), ("PremiereElements", "Premiere Elements"),
        ("AuditionCC", "Audition CC"), ("AnimateCC", "Animate CC"), ("Fuse", "Adobe Fuse"),
        ("Spark", "Adobe Spark"), ("Aero", "Adobe Aero"), ("Capture", "Adobe Capture"),
        ("Scout", "Adobe Scout"), ("ExtendScript", "ExtendScript"), ("ExtensionManager", "Adobe Extension Manager"),
        ("DownloadManager", "Adobe Download Manager"), ("ApplicationManager", "Adobe Application Manager"),
        ("CSS", "Adobe CSS"), ("AdobeDigitalPublishing", "Digital Publishing"), ("Behance", "Behance"),
        # ===== Microsoft 全家桶 (70) =====
        ("WinWord", "Microsoft Word"), ("Word.Application", "Microsoft Word"), ("WordPad", "写字板"),
        ("Excel.Application", "Microsoft Excel"), ("Excel", "Microsoft Excel"), ("PowerPoint.Application", "PowerPoint"),
        ("PowerPoint", "Microsoft PowerPoint"), ("Outlook.Application", "Microsoft Outlook"), ("Outlook", "Outlook"),
        ("OneNote", "OneNote"), ("OneNote.Application", "OneNote"), ("Access.Application", "Microsoft Access"),
        ("Access", "Microsoft Access"), ("Publisher.Application", "Microsoft Publisher"), ("Publisher", "Publisher"),
        ("Visio.Application", "Microsoft Visio"), ("Visio", "Microsoft Visio"), ("Project.Application", "Microsoft Project"),
        ("MSProject", "Microsoft Project"), ("Lync", "Skype for Business"), ("SkypeForBusiness", "Skype for Business"),
        ("Teams", "Microsoft Teams"), ("MS-Teams", "Microsoft Teams"), ("OfficeClickToRun", "Office Click-to-Run"),
        ("OICE", "Office"), ("MSOffice", "Microsoft Office"), ("Office16", "Microsoft Office 2016"),
        ("Wordpad", "写字板"), ("WindowsMediaPlayer", "Windows Media Player"), ("wmplayer", "Windows Media Player"),
        ("MSPaint", "画图"), ("mspaint", "画图"), ("Paint3D", "画图3D"),
        ("MicrosoftEdge", "Microsoft Edge"), ("msedge", "Microsoft Edge"), ("EdgeView2", "Edge"),
        ("InternetExplorer", "Internet Explorer"), ("iexplore", "Internet Explorer"), ("IEXPLORE", "Internet Explorer"),
        ("WindowsExplorer", "资源管理器"), ("explorer", "资源管理器"), ("FileExplorer", "文件资源管理器"),
        ("WinRAR", "WinRAR"), ("7-Zip", "7-Zip"), ("7zFM", "7-Zip"),
        ("NotepadApplication", "记事本"), ("NotePad", "记事本"), ("WindowsTerminal", "Windows Terminal"),
        ("PowerShell", "PowerShell"), ("powershell", "PowerShell"), ("Cmd", "命令提示符"),
        ("cmd", "命令提示符"), ("ControlPanel", "控制面板"), ("MSConfig", "系统配置"),
        ("Regedit", "注册表编辑器"), ("regedit", "注册表编辑器"), ("TaskManager", "任务管理器"),
        ("Taskmgr", "任务管理器"), ("Calc", "计算器"), ("Calculator", "计算器"),
        ("SnippingTool", "截图工具"), ("截图工具", "截图工具"), ("Clipchamp", "Clipchamp"),
        ("WindowsPhotos", "照片"), ("Microsoft.Photos", "照片"), ("WindowsCamera", "相机"),
        ("Groove", "Groove音乐"), ("WindowsMail", "邮件"), ("MicrosoftToDo", "微软待办"),
        ("StickyNotes", "便笺"), ("WindowsMaps", "地图"), ("Solitaire", "纸牌"),
        # ===== JetBrains 全家桶 (30) =====
        ("IntelliJ", "IntelliJ IDEA"), ("IntelliJIDEA", "IntelliJ IDEA"), ("IDEA", "IntelliJ IDEA"),
        ("PyCharm", "PyCharm"), ("pycharm", "PyCharm"), ("WebStorm", "WebStorm"),
        ("PhpStorm", "PhpStorm"), ("GoLand", "GoLand"), ("RubyMine", "RubyMine"),
        ("CLion", "CLion"), ("DataGrip", "DataGrip"), ("Rider", "Rider"),
        ("AppCode", "AppCode"), ("ReSharper", "ReSharper"), ("dotCover", "dotCover"),
        ("dotTrace", "dotTrace"), ("dotMemory", "dotMemory"), ("TeamCity", "TeamCity"),
        ("YouTrack", "YouTrack"), ("Space", "JetBrains Space"), ("Fleet", "JetBrains Fleet"),
        ("Aqua", "JetBrains Aqua"), ("Gateway", "JetBrains Gateway"), ("JetBrainsToolbox", "JetBrains Toolbox"),
        ("Toolbox", "JetBrains Toolbox"), ("androidstudio", "Android Studio"), ("AndroidStudio", "Android Studio"),
        ("Xcode", "Xcode"), ("xcode", "Xcode"), ("SwiftPlaygrounds", "Swift Playgrounds"),
        # ===== Google 应用 (40) =====
        ("GoogleChrome", "Google Chrome"), ("chrome", "Google Chrome"), ("Chrome", "Google Chrome"),
        ("GoogleDrive", "Google Drive"), ("GDrive", "Google Drive"), ("GooglePhotos", "Google 相册"),
        ("GoogleDocs", "Google Docs"), ("GoogleSheets", "Google Sheets"), ("GoogleSlides", "Google Slides"),
        ("GoogleMeet", "Google Meet"), ("GoogleCalendar", "Google 日历"), ("GoogleMaps", "Google 地图"),
        ("GoogleEarthPro", "Google 地球"), ("GoogleTranslate", "Google 翻译"), ("GoogleKeep", "Google Keep"),
        ("GooglePlayGames", "Google Play Games"), ("GoogleUpdate", "Google 更新"), ("GoogleUpdater", "Google 更新"),
        ("GoogleDriveFileStream", "Google Drive 桌面版"), ("GoogleBackupAndSync", "Google 备份与同步"),
        ("GoogleJapaneseInput", "谷歌日文输入法"), ("GooglePinyin", "谷歌拼音"), ("GoogleJapaneseIME", "谷歌日文输入法"),
        ("GoogleHangouts", "Hangouts"), ("Gmail", "Gmail"), ("Youtube", "YouTube"),
        ("YouTube", "YouTube"), ("GoogleChromeEnterprise", "Chrome 企业版"), ("GoogleEarthPlugin", "Google Earth 插件"),
        ("AndroidFileTransfer", "Android 文件传输"), ("GoogleFusionTables", "Fusion Tables"),
        ("GoogleAppLauncher", "Google 应用启动器"), ("GoogleDriveSync", "Google Drive 同步"),
        ("GoogleVoice", "Google Voice"), ("GoogleContacts", "Google 通讯录"), ("GoogleTasks", "Google Tasks"),
        ("GoogleMessages", "Google Messages"), ("GoogleClassroom", "Google Classroom"), ("GoogleJamboard", "Google Jamboard"),
        # ===== Apple 应用 (35) =====
        ("iTunes", "iTunes"), ("AppleMusic", "Apple Music"), ("AppleTV", "Apple TV"),
        ("iCloud", "iCloud"), ("iCloudDrive", "iCloud 云盘"), ("iCloudPhotos", "iCloud 照片"),
        ("iCloudBackup", "iCloud 备份"), ("iCloudMail", "iCloud 邮件"), ("iCloudKeychain", "iCloud 钥匙串"),
        ("iBooks", "iBooks"), ("AppleBooks", "Apple Books"), ("GarageBand", "GarageBand"),
        ("LogicPro", "Logic Pro"), ("FinalCut", "Final Cut Pro"), ("FinalCutPro", "Final Cut Pro"),
        ("Motion", "Apple Motion"), ("Compressor", "Apple Compressor"), ("MainStage", "MainStage"),
        ("Safari", "Safari"), ("safari", "Safari"), ("iMovie", "iMovie"),
        ("Pages", "Apple Pages"), ("Numbers", "Apple Numbers"), ("Keynote", "Apple Keynote"),
        ("AppleConfigurator", "Apple Configurator"), ("AppleSoftwareUpdate", "Apple 软件更新"), ("AppleMobileDevice", "Apple 移动设备"),
        ("Bonjour", "Bonjour"), ("iTunesHelper", "iTunes 助手"), ("AirPort", "AirPort"),
        ("QuickTimePlayer", "QuickTime Player"), ("Photos", "Apple 照片"), ("Mail", "Apple 邮件"),
        ("Calendar", "Apple 日历"), ("Notes", "Apple 备忘录"),
        # ===== 数据库/服务器工具 (50) =====
        ("MySQL", "MySQL"), ("mysql", "MySQL"), ("MySQLWorkbench", "MySQL Workbench"),
        ("MariaDB", "MariaDB"), ("PostgreSQL", "PostgreSQL"), ("pgAdmin", "pgAdmin"),
        ("SQLServer", "Microsoft SQL Server"), ("MSSQL", "SQL Server"), ("SqlServerManagement", "SSMS"),
        ("SQLite", "SQLite"), ("SQLiteStudio", "SQLiteStudio"), ("DBBrowser", "DB Browser for SQLite"),
        ("Oracle", "Oracle"), ("OracleDatabase", "Oracle 数据库"), ("SQLDeveloper", "Oracle SQL Developer"),
        ("MongoDB", "MongoDB"), ("mongodb", "MongoDB"), ("MongoCompass", "MongoDB Compass"),
        ("Redis", "Redis"), ("redis", "Redis"), ("Memcached", "Memcached"),
        ("Cassandra", "Cassandra"), ("ElasticSearch", "Elasticsearch"), ("Kibana", "Kibana"),
        ("ClickHouse", "ClickHouse"), ("InfluxDB", "InfluxDB"), ("Neo4j", "Neo4j"),
        ("Firebird", "Firebird"), ("H2Database", "H2"), ("Derby", "Apache Derby"),
        ("Nginx", "Nginx"), ("nginx", "Nginx"), ("Apache", "Apache HTTP Server"),
        ("httpd", "Apache"), ("IIS", "Internet Information Services"), ("Tomcat", "Apache Tomcat"),
        ("Jetty", "Jetty"), ("WildFly", "WildFly"), ("Node", "Node.js"),
        ("nodejs", "Node.js"), ("DockerDesktop", "Docker Desktop"), ("Kubernetes", "Kubernetes"),
        ("kubectl", "kubectl"), ("Minikube", "Minikube"), ("Vagrant", "Vagrant"),
        ("Postman", "Postman"), ("postman", "Postman"), ("Insomnia", "Insomnia"),
        ("Navicat", "Navicat"), ("navicat", "Navicat"), ("DBeaver", "DBeaver"),
        # ===== 开发工具 (80) =====
        ("Git", "Git"), ("git", "Git"), ("GitHubDesktop", "GitHub Desktop"),
        ("GitHub", "GitHub"), ("GitLab", "GitLab"), ("GitKraken", "GitKraken"),
        ("SourceTree", "SourceTree"), ("TortoiseGit", "TortoiseGit"), ("TortoiseSVN", "TortoiseSVN"),
        ("SVN", "Subversion"), ("Subversion", "Subversion"), ("Mercurial", "Mercurial"),
        ("Fork", "Fork"), ("Sourcetree", "SourceTree"), ("Gitee", "Gitee"), ("码云", "Gitee"),
        ("VisualStudio", "Visual Studio"), ("VisualStudioCode", "Visual Studio Code"), ("vscode", "VS Code"),
        ("VSCodium", "VSCodium"), ("Codeblocks", "Code::Blocks"), ("CodeBlocks", "Code::Blocks"),
        ("Eclipse", "Eclipse"), ("eclipse", "Eclipse"), ("NetBeans", "NetBeans"),
        ("Dev-Cpp", "Dev-C++"), ("DevCpp", "Dev-C++"), ("CodeLite", "CodeLite"),
        ("QtCreator", "Qt Creator"), ("qtcreator", "Qt Creator"), ("Qt", "Qt"),
        ("CMake", "CMake"), ("cmake", "CMake"), ("Make", "GNU Make"),
        ("GCC", "GCC"), ("MinGW", "MinGW"), ("MSYS2", "MSYS2"),
        ("Cygwin", "Cygwin"), ("WSL2", "WSL"), ("WSL", "WSL"),
        ("Python", "Python"), ("python", "Python"), ("Anaconda", "Anaconda"),
        ("conda", "Conda"), ("Miniconda", "Miniconda"), ("Jupyter", "Jupyter"),
        ("jupyter", "Jupyter"), ("Spyder", "Spyder"), ("RStudio", "RStudio"),
        ("R-Studio", "R"), ("RProject", "R"), ("Matlab", "MATLAB"),
        ("MATLAB", "MATLAB"), ("Octave", "GNU Octave"), ("Scilab", "Scilab"),
        ("Wolfram", "Wolfram Mathematica"), ("Mathematica", "Mathematica"), ("Maple", "Maple"),
        ("Stata", "Stata"), ("SPSS", "IBM SPSS"), ("spss", "SPSS"),
        ("SAS", "SAS"), ("Minitab", "Minitab"), ("OriginLab", "Origin"),
        ("origin", "Origin"), ("Gnuplot", "gnuplot"), ("GraphPad", "GraphPad Prism"),
        ("LaTeX", "LaTeX"), ("TeXworks", "TeXworks"), ("TexStudio", "TeXstudio"),
        ("MiKTeX", "MiKTeX"), ("TeXLive", "TeX Live"), ("Proteus", "Proteus"),
        ("Keil", "Keil"), ("KeilMDK", "Keil MDK"), ("IAR", "IAR Embedded Workbench"),
        ("Altium", "Altium Designer"), ("AltiumDesigner", "Altium Designer"), ("KiCad", "KiCad"),
        ("EasyEDA", "立创EDA"), ("立创EDA", "立创EDA"), ("LTspice", "LTspice"),
        ("Multisim", "Multisim"), ("LabVIEW", "LabVIEW"), ("HBuilder", "HBuilder"),
        ("HBuilderX", "HBuilderX"), ("微信开发者工具", "微信开发者工具"), ("wechatdevtools", "微信开发者工具"),
        ("NetSupport", "NetSupport"), ("BeyondCompare", "Beyond Compare"), ("BeyondCompare4", "Beyond Compare"),
        ("WinMerge", "WinMerge"), ("Meld", "Meld"), ("diff", "Diff"),
        # ===== 浏览器/网络 (60) =====
        ("Firefox", "Mozilla Firefox"), ("firefox", "Mozilla Firefox"), ("MozillaFirefox", "Mozilla Firefox"),
        ("Waterfox", "Waterfox"), ("Palemoon", "Pale Moon"), ("PaleMoon", "Pale Moon"),
        ("Opera", "Opera"), ("opera", "Opera"), ("OperaGX", "Opera GX"),
        ("Vivaldi", "Vivaldi"), ("Brave", "Brave"), ("brave", "Brave"),
        ("TorBrowser", "Tor Browser"), ("Tor", "Tor"), ("Maxthon", "傲游浏览器"),
        ("傲游", "傲游浏览器"), ("SogouExplorer", "搜狗浏览器"), ("搜狗浏览器", "搜狗浏览器"),
        ("QQBrowser", "QQ浏览器"), ("QQ浏览器", "QQ浏览器"), ("TencentBrowser", "QQ浏览器"),
        ("360Chrome", "360安全浏览器"), ("360安全浏览器", "360安全浏览器"), ("360SE", "360安全浏览器"),
        ("360", "360"), ("LBBROWSER", "猎豹浏览器"), ("猎豹", "猎豹浏览器"),
        ("Cheetah", "猎豹浏览器"), ("Liebao", "猎豹浏览器"), ("2345Explorer", "2345加速浏览器"),
        ("2345", "2345"), ("115Browser", "115浏览器"), ("XBrowser", "X浏览器"),
        ("Via", "Via浏览器"), ("YandexBrowser", "Yandex 浏览器"), ("Yandex", "Yandex"),
        ("SamsungInternet", "三星浏览器"), ("DuckDuckGo", "DuckDuckGo"), ("Whale", "Whale 浏览器"),
        ("CentBrowser", "CentBrowser"), ("ChromePlus", "ChromePlus"), ("SRWareIron", "Iron"),
        ("ComodoDragon", "Comodo Dragon"), ("AvastSecureBrowser", "Avast Secure Browser"),
        ("AVGBrowser", "AVG Browser"), ("AVG", "AVG"), ("NortonSecure", "Norton Secure"),
        ("FirefoxDeveloper", "Firefox Developer Edition"), ("FirefoxNightly", "Firefox Nightly"),
        ("FirefoxESR", "Firefox ESR"), ("ChromeCanary", "Chrome Canary"), ("ChromeDev", "Chrome Dev"),
        ("ChromeBeta", "Chrome Beta"), ("EdgeCanary", "Edge Canary"), ("EdgeBeta", "Edge Beta"),
        ("Flock", "Flock"), ("RockMelt", "RockMelt"), ("SeaMonkey", "SeaMonkey"),
        ("Konqueror", "Konqueror"), ("Lynx", "Lynx"), ("Epiphany", "Epiphany"),
        ("NetCaptor", "NetCaptor"), ("GreenBrowser", "GreenBrowser"), ("360极速浏览器", "360极速浏览器"),
        ("360ChromeX", "360极速浏览器X"), ("搜狗高速浏览器", "搜狗高速浏览器"), ("QQ浏览器极速版", "QQ浏览器"),
        # ===== 输入法 (40) =====
        ("SogouPinyin", "搜狗输入法"), ("搜狗拼音", "搜狗输入法"), ("SogouInput", "搜狗输入法"),
        ("搜狗五笔", "搜狗五笔"), ("SgInput", "搜狗输入法"), ("QQPinyin", "QQ拼音输入法"),
        ("QQ输入法", "QQ输入法"), ("QQWubi", "QQ五笔"), ("QQ五笔", "QQ五笔"),
        ("BaiduPinyin", "百度输入法"), ("百度输入法", "百度输入法"), ("BaiduIme", "百度输入法"),
        ("BaiduType", "百度输入法"), ("MicrosoftPinyin", "微软拼音"), ("微软拼音", "微软拼音"),
        ("MicrosoftWubi", "微软五笔"), ("微软五笔", "微软五笔"), ("iFlyIME", "讯飞输入法"),
        ("讯飞输入法", "讯飞输入法"), ("讯飞语音", "讯飞语音"), ("iFlytek", "科大讯飞"),
        ("手心输入法", "手心输入法"), ("ShouXin", "手心输入法"), ("XunfeiIME", "讯飞输入法"),
        ("华宇拼音", "华宇拼音"), ("紫光输入法", "紫光输入法"), ("unispim", "紫光输入法"),
        ("GooglePinyinInput", "谷歌拼音"), ("谷歌拼音", "谷歌拼音"), ("谷歌输入法", "谷歌输入法"),
        ("BingInput", "必应输入法"), ("必应输入法", "必应输入法"), ("Rime", "小狼毫输入法"),
        ("小狼毫", "小狼毫输入法"), ("Weasel", "小狼毫"), ("QQWubiInput", "QQ五笔"),
        ("速成输入法", "速成输入法"), ("仓颉输入法", "仓颉输入法"), ("郑码输入法", "郑码"),
        ("五笔输入法", "五笔输入法"), ("极点五笔", "极点五笔"), ("万能五笔", "万能五笔"),
        # ===== 安全/杀毒 (70) =====
        ("360Safe", "360安全卫士"), ("360安全卫士", "360安全卫士"), ("360", "360安全卫士"),
        ("360Tray", "360安全卫士"), ("360sd", "360杀毒"), ("360杀毒", "360杀毒"),
        ("360TotalSecurity", "360国际版"), ("360InternetSecurity", "360国际版"),
        ("QQPCMgr", "腾讯电脑管家"), ("腾讯电脑管家", "腾讯电脑管家"), ("电脑管家", "腾讯电脑管家"),
        ("QQPCMgrSetup", "腾讯电脑管家"), ("Huorong", "火绒安全"), ("火绒", "火绒安全"),
        ("HipsTray", "火绒安全"), ("火绒剑", "火绒剑"), ("Wsys", "火绒"),
        ("Kaspersky", "卡巴斯基"), ("卡巴斯基", "卡巴斯基"), ("KIS", "卡巴斯基"),
        ("KasperskyAntiVirus", "卡巴斯基反病毒"), ("avast", "Avast"), ("Avast", "Avast"),
        ("AvastAntivirus", "Avast"), ("AVG", "AVG"), ("avgtray", "AVG"),
        ("Norton", "诺顿"), ("诺顿", "诺顿"), ("NortonSecurity", "Norton Security"),
        ("Symantec", "赛门铁克"), ("赛门铁克", "赛门铁克"), ("NIS", "Norton Internet Security"),
        ("McAfee", "迈克菲"), ("迈克菲", "迈克菲"), ("McAfeeAntivirus", "McAfee"),
        ("ESET", "ESET"), ("ESETNOD32", "ESET NOD32"), ("NOD32", "NOD32"),
        ("Bitdefender", "比特梵德"), ("BitDefender", "Bitdefender"), ("GData", "G Data"),
        ("Avira", "小红伞"), ("小红伞", "小红伞"), ("AviraAntivirus", "Avira"),
        ("TrendMicro", "趋势科技"), ("趋势科技", "趋势科技"), ("Panda", "熊猫卫士"),
        ("PandaAntivirus", "Panda"), ("F-Secure", "F-Secure"), ("FSecure", "F-Secure"),
        ("Malwarebytes", "Malwarebytes"), ("malwarebytes", "Malwarebytes"), ("Webroot", "Webroot"),
        ("Comodo", "Comodo"), ("ComodoInternetSecurity", "Comodo"), ("Defender", "Windows Defender"),
        ("WindowsDefender", "Windows Defender"), ("MpCmdRun", "Windows Defender"), ("DefenderUI", "Defender"),
        ("ZoneAlarm", "ZoneAlarm"), ("Spybot", "Spybot"), ("AdAware", "Ad-Aware"),
        ("SuperAntiSpyware", "SuperAntiSpyware"), ("HijackThis", "HijackThis"), ("CCleaner", "CCleaner"),
        ("ccleaner", "CCleaner"), ("Piriform", "Piriform"), ("GlaryUtilities", "Glary Utilities"),
        ("WiseCleaner", "Wise 清理"), ("Wise", "Wise"), ("DismPlus", "Dism++"),
        ("DISMPlus", "Dism++"), ("Dism", "Dism"), ("NTLite", "NTLite"),
        ("MSMG", "MSMG Toolkit"), ("Hiren", "Hiren's BootCD"),
        # ===== 压缩工具 (35) =====
        ("BandiZip", "Bandizip"), ("Bandizip", "Bandizip"), ("360压缩", "360压缩"),
        ("360zip", "360压缩"), ("好压", "好压"), ("2345好压", "好压"),
        ("HaoZip", "好压"), ("快压", "快压"), ("KuaiZip", "快压"),
        ("快解压", "快解压"), ("WinZip", "WinZip"), ("winzip", "WinZip"),
        ("PeaZip", "PeaZip"), ("peazip", "PeaZip"), ("IZArc", "IZArc"),
        ("7z", "7-Zip"), ("ZIP", "ZIP"), ("WinMount", "WinMount"),
        ("DaemonTools", "Daemon Tools"), ("DaemonToolsLite", "Daemon Tools Lite"), ("Alcohol", "Alcohol 120%"),
        ("UltraISO", "UltraISO"), ("ultraiso", "UltraISO"), ("PowerISO", "PowerISO"),
        ("PowerIso", "PowerISO"), ("MagicISO", "MagicISO"), ("AnyToISO", "AnyToISO"),
        ("ISOBurner", "ISO Burner"), ("ImgBurn", "ImgBurn"), ("InfraRecorder", "InfraRecorder"),
        ("Nero", "Nero"), ("nero", "Nero"), ("Ashampoo", "Ashampoo"),
        ("WinCDEmu", "WinCDEmu"), ("VirtualCloneDrive", "Virtual CloneDrive"),
        # ===== 音视频播放 (60) =====
        ("MPC-HC", "MPC-HC"), ("mpc-hc", "MPC-HC"), ("MPC-BE", "MPC-BE"),
        ("mpc-be", "MPC-BE"), ("PotPlayerMini", "PotPlayer"), ("SMPlayer", "SMPlayer"),
        ("KMPlayer64", "KMPlayer"), ("KMPlayer32", "KMPlayer"), ("DaumPotPlayer", "PotPlayer"),
        ("HoneyView", "HoneyView"), ("XnView", "XnView"), ("IrfanView", "IrfanView"),
        ("ACDSee", "ACDSee"), ("acdsee", "ACDSee"), ("ACDSeePhotoStudio", "ACDSee"),
        ("FastStone", "FastStone Image Viewer"), ("FastStoneViewer", "FastStone"), ("Honeycam", "Honeycam"),
        ("Bandicam", "Bandicam"), ("bandicam", "Bandicam"), ("OBS", "OBS Studio"),
        ("OBSStudio", "OBS Studio"), ("obs", "OBS"), ("ScreenRecorder", "屏幕录制"),
        ("XSplit", "XSplit"), ("Dxtory", "Dxtory"), ("Fraps", "Fraps"),
        ("fraps", "Fraps"), ("VLCPlayer", "VLC"), ("Videolan", "VideoLAN"),
        ("Kodi", "Kodi"), ("kodi", "Kodi"), ("Plex", "Plex"),
        ("Emby", "Emby"), ("Jellyfin", "Jellyfin"), ("PowerDVD", "PowerDVD"),
        ("TotalMedia", "TotalMedia"), ("WinDVD", "WinDVD"), ("GOMPlayer", "GOM Player"),
        ("GOM", "GOM Player"), ("Shotcut", "Shotcut"), ("shotcut", "Shotcut"),
        ("OpenShot", "OpenShot"), ("openshot", "OpenShot"), ("DaVinciResolve", "DaVinci Resolve"),
        ("DaVinci", "达芬奇"), ("Resolve", "达芬奇"), ("HitFilm", "HitFilm"),
        ("Lightworks", "Lightworks"), ("Blender", "Blender"), ("blender", "Blender"),
        ("Cinema4D", "Cinema 4D"), ("C4D", "Cinema 4D"), ("Maya", "Autodesk Maya"),
        ("3dsMax", "3ds Max"), ("3DSMAX", "3ds Max"), ("Autodesk", "Autodesk"),
        ("SketchUp", "SketchUp"), ("sketchup", "SketchUp"), ("ZBrush", "ZBrush"),
        ("Rhino", "Rhino"), ("Rhino3D", "Rhino"), ("SolidWorks", "SolidWorks"),
        # ===== 音频制作/播放 (50) =====
        ("Audacity", "Audacity"), ("audacity", "Audacity"), ("Audition", "Adobe Audition"),
        ("FLStudio", "FL Studio"), ("FLStudio20", "FL Studio"), ("Cubase", "Cubase"),
        ("Nuendo", "Nuendo"), ("ProTools", "Pro Tools"), ("Protools", "Pro Tools"),
        ("LogicProX", "Logic Pro X"), ("Ableton", "Ableton Live"), ("AbletonLive", "Ableton Live"),
        ("Reason", "Reason"), ("StudioOne", "Studio One"), ("StudioOne5", "Studio One"),
        ("Cakewalk", "Cakewalk"), ("Sonar", "Sonar"), ("Bitwig", "Bitwig Studio"),
        ("Reaper", "REAPER"), ("reaper", "REAPER"), ("Musescore", "MuseScore"),
        ("MuseScore", "MuseScore"), ("LMMS", "LMMS"), ("GarageBandWin", "GarageBand"),
        ("CoolEdit", "Cool Edit Pro"), ("CoolEditPro", "Cool Edit Pro"), ("GoldWave", "GoldWave"),
        ("Goldwave", "GoldWave"), ("WavePad", "WavePad"), ("SoundForge", "Sound Forge"),
        ("Vegas", "Vegas Pro"), ("VegasPro", "Vegas Pro"), ("Camtasia", "Camtasia"),
        ("camtasia", "Camtasia"), ("Snagit", "Snagit"), ("snagit", "Snagit"),
        ("Bandicam", "Bandicam"), ("AudacityPortable", "Audacity"), ("NeroWaveEditor", "Nero WaveEditor"),
        ("WaveLab", "WaveLab"), ("RX", "iZotope RX"), ("Ozone", "iZotope Ozone"),
        ("iZotope", "iZotope"), ("Melodyne", "Melodyne"), ("AutoTune", "Auto-Tune"),
        ("Vocaloid", "Vocaloid"), ("UTAU", "UTAU"), ("CeVIO", "CeVIO"),
        ("Synthesia", "Synthesia"), ("PianoTeq", "PianoTeq"), ("Podium", "Podium"),
        # ===== 图片处理/设计 (70) =====
        ("美图秀秀", "美图秀秀"), ("Meitu", "美图秀秀"), ("MeituXiuXiu", "美图秀秀"),
        ("美图看看", "美图看看"), ("美拍", "美拍"), ("美图秀秀批处理", "美图秀秀"),
        ("光影魔术手", "光影魔术手"), ("NeoImaging", "光影魔术手"), ("可牛影像", "可牛影像"),
        ("Kenuo", "可牛影像"), ("美图相机", "美图相机"), ("美颜相机", "美颜相机"),
        ("轻颜相机", "轻颜相机"), ("醒图", "醒图"), ("醒图App", "醒图"),
        ("Snapseed", "Snapseed"), ("snapseed", "Snapseed"), ("VSCO", "VSCO"),
        ("vsco", "VSCO"), ("PicsArt", "PicsArt"), ("picsart", "PicsArt"),
        ("Canva", "Canva"), ("canva", "Canva"), ("Figma", "Figma"),
        ("figma", "Figma"), ("Sketch", "Sketch"), ("Affinity", "Affinity"),
        ("AffinityPhoto", "Affinity Photo"), ("AffinityDesigner", "Affinity Designer"), ("AffinityPublisher", "Affinity Publisher"),
        ("CorelDRAW", "CorelDRAW"), ("CorelDraw", "CorelDRAW"), ("coreldraw", "CorelDRAW"),
        ("CorelPainter", "Corel Painter"), ("CorelPaintShop", "PaintShop Pro"), ("PhotoImpact", "PhotoImpact"),
        ("GIMP", "GIMP"), ("gimp", "GIMP"), ("Inkscape", "Inkscape"),
        ("inkscape", "Inkscape"), ("Krita", "Krita"), ("krita", "Krita"),
        ("Paint.NET", "Paint.NET"), ("PaintDotNet", "Paint.NET"), ("paint.net", "Paint.NET"),
        ("Photopea", "Photopea"), ("Pixelmator", "Pixelmator"), ("PixelmatorPro", "Pixelmator Pro"),
        ("Darktable", "darktable"), ("darktable", "darktable"), ("RawTherapee", "RawTherapee"),
        ("digiKam", "digiKam"), ("Luminar", "Luminar"), ("LuminarAI", "Luminar AI"),
        ("ON1", "ON1 Photo"), ("DxO", "DxO PhotoLab"), ("DxOPhotolab", "DxO PhotoLab"),
        ("CaptureOne", "Capture One"), ("CaptureOnePro", "Capture One"), ("NikonNX", "Nikon NX"),
        ("CanonDPP", "Canon Digital Photo Professional"), ("SonyImaging", "Sony Imaging"),
        ("Picasa", "Picasa"), ("picasa", "Picasa"), ("HelloFoto", "HelloFoto"),
        ("秒剪", "秒剪"), ("Lens", "Lens"), ("Thumbnails", "Thumbnails"),
        # ===== 办公效率 (60) =====
        ("WPS", "WPS Office"), ("wps", "WPS Office"), ("WPSOffice", "WPS Office"),
        ("WPS表格", "WPS表格"), ("WPS文字", "WPS文字"), ("WPS演示", "WPS演示"),
        ("WPSPDF", "WPS PDF"), ("金山文档", "金山文档"), ("金山办公", "金山办公"),
        ("Kingsoft", "金山"), ("KingsoftOffice", "金山办公"), ("ET", "WPS表格"),
        ("XLSX", "WPS表格"), ("PDFXEdit", "PDF-XChange Editor"), ("PDFXChange", "PDF-XChange"),
        ("PDFCreator", "PDFCreator"), ("PDFFactory", "PDFfactory"), ("Foxit", "福昕PDF"),
        ("FoxitReader", "福昕阅读器"), ("福昕", "福昕"), ("福昕阅读器", "福昕阅读器"),
        ("福昕PDF编辑器", "福昕PDF编辑器"), ("SumatraPDF", "SumatraPDF"), ("sumatrapdf", "SumatraPDF"),
        ("PDFelement", "万兴PDF"), ("万兴PDF", "万兴PDF"), ("WondersharePDF", "万兴PDF"),
        ("NitroPDF", "Nitro PDF"), ("NitroPro", "Nitro Pro"), ("SodaPDF", "Soda PDF"),
        ("Bluebeam", "Bluebeam Revu"), ("PDF24", "PDF24"), ("PDF24Creator", "PDF24 Creator"),
        ("AdobeAcrobatDC", "Acrobat DC"), ("EasyPDF", "EasyPDF"), ("PDFShuffler", "PDF Shuffler"),
        ("Notion", "Notion"), ("notion", "Notion"), ("Obsidian", "Obsidian"),
        ("obsidian", "Obsidian"), ("Typora", "Typora"), ("typora", "Typora"),
        ("MarkdownPad", "MarkdownPad"), ("MarkText", "Mark Text"), ("Joplin", "Joplin"),
        ("joplin", "Joplin"), ("RoamResearch", "Roam Research"), ("Logseq", "Logseq"),
        ("语雀", "语雀"), ("Yuque", "语雀"), ("飞书", "飞书"),
        ("Feishu", "飞书"), ("Lark", "Lark"), ("钉钉", "钉钉"),
        ("DingTalk", "钉钉"), ("dingtalk", "钉钉"), ("企业微信", "企业微信"),
        ("WeCom", "企业微信"), ("Wework", "企业微信"), ("TIM", "TIM"),
        ("tim", "TIM"), ("Slack", "Slack"), ("slack", "Slack"),
        ("Discord", "Discord"), ("discord", "Discord"), ("Telegram", "Telegram"),
        ("telegram", "Telegram"), ("Signal", "Signal"), ("WhatsApp", "WhatsApp"),
        # ===== 下载工具 (40) =====
        ("IDMan", "Internet Download Manager"), ("IDM", "Internet Download Manager"),
        ("InternetDownloadManager", "Internet Download Manager"), ("迅雷下载", "迅雷"),
        ("迅雷看看", "迅雷看看"), ("旋风下载", "QQ旋风"), ("QQDownload", "QQ旋风"),
        ("ThunderNetwork", "迅雷"), ("Xunlei7", "迅雷7"), ("Xunlei8", "迅雷8"),
        ("ThunderMini", "迅雷精简版"), ("迅雷极速版", "迅雷极速版"), ("高速下载", "迅雷"),
        ("FDM", "Free Download Manager"), ("FreeDownloadManager", "Free Download Manager"),
        ("EagleGet", "EagleGet"), ("OrbitDownloader", "Orbit"), ("Orbit", "Orbit"),
        ("NetTransport", "网络传送带"), ("FlashGet", "快车"), ("快车", "快车"),
        ("Jijian", "极简下载"), ("Persepolis", "Persepolis"), ("aria2", "aria2"),
        ("Aria2", "aria2"), ("Motrix", "Motrix"), ("motrix", "Motrix"),
        ("uGet", "uGet"), ("XDM", "Xtreme Download Manager"), ("XtremeDownload", "Xtreme Download Manager"),
        ("JDownloader", "JDownloader"), ("jdownloader", "JDownloader"), ("BitComet", "BitComet"),
        ("bitcomet", "BitComet"), ("qBittorrent", "qBittorrent"), ("qbittorrent", "qBittorrent"),
        ("uTorrent", "uTorrent"), ("utorrent", "uTorrent"), ("Transmission", "Transmission"),
        ("transmission", "Transmission"), ("Deluge", "Deluge"), ("Tixati", "Tixati"),
        ("FDM5", "Free Download Manager"), ("觅影", "觅影下载器"),
        # ===== 社交/即时通讯 (45) =====
        ("WeChat", "微信"), ("wechat", "微信"), ("Weixin", "微信"),
        ("微信", "微信"), ("WeChatWork", "企业微信"), ("QQ", "QQ"),
        ("qq", "QQ"), ("QQProtect", "QQ安全防护"), ("QQExternal", "QQ"),
        ("腾讯QQ", "QQ"), ("轻聊版QQ", "QQ轻聊版"), ("TIM2", "TIM"),
        ("MSN", "MSN"), ("msn", "MSN"), ("Skype", "Skype"),
        ("skype", "Skype"), ("SkypeForWindows", "Skype"), ("ICQ", "ICQ"),
        ("icq", "ICQ"), ("YahooMessenger", "雅虎通"), ("雅虎通", "雅虎通"),
        ("AIM", "AIM"), ("飞信", "飞信"), ("Fetion", "飞信"),
        ("飞鸽传书", "飞鸽传书"), ("Feige", "飞鸽传书"), ("YY语音", "YY语音"),
        ("YY", "YY"), ("多玩YY", "YY"), ("TT语音", "TT语音"),
        ("TT语音平台", "TT语音"), ("歪歪语音", "YY语音"), ("映客", "映客直播"),
        ("花椒直播", "花椒直播"), ("一直播", "一直播"), ("斗鱼", "斗鱼直播"),
        ("Douyu", "斗鱼"), ("虎牙", "虎牙直播"), ("Huya", "虎牙"),
        ("B站直播", "哔哩哔哩直播"), ("战旗TV", "战旗"), ("熊猫TV", "熊猫直播"),
        ("龙珠直播", "龙珠直播"), ("触手TV", "触手直播"), ("KK直播", "KK直播"),
        ("陌陌", "陌陌"), ("Momo", "陌陌"), ("Soul", "Soul"),
        ("soul", "Soul"), ("探探", "探探"), ("积目", "积目"),
        # ===== 电商/购物 (45) =====
        ("淘宝", "淘宝"), ("Taobao", "淘宝"), ("天猫", "天猫"),
        ("Tmall", "天猫"), ("京东", "京东"), ("JD", "京东"),
        ("Jingdong", "京东"), ("拼多多", "拼多多"), ("Pinduoduo", "拼多多"),
        ("PDD", "拼多多"), ("唯品会", "唯品会"), ("Vipshop", "唯品会"),
        ("苏宁易购", "苏宁易购"), ("Suning", "苏宁"), ("国美", "国美"),
        ("国美在线", "国美在线"), ("闲鱼", "闲鱼"), ("Xianyu", "闲鱼"),
        ("转转", "转转"), ("孔夫子旧书网", "孔夫子"), ("当当", "当当"),
        ("dangdang", "当当"), ("1号店", "1号店"), ("Yihaodian", "1号店"),
        ("网易严选", "网易严选"), ("严选", "网易严选"), ("网易考拉", "网易考拉"),
        ("考拉海购", "考拉海购"), ("蘑菇街", "蘑菇街"), ("美丽说", "美丽说"),
        ("聚美优品", "聚美优品"), ("小红书购物", "小红书"), ("什么值得买", "什么值得买"),
        ("smzdm", "什么值得买"), ("值得买", "什么值得买"), ("Shopee", "Shopee"),
        ("Lazada", "Lazada"), ("Amazon", "亚马逊"), ("AmazonShopping", "亚马逊"),
        ("eBay", "eBay"), ("ebay", "eBay"), ("Wish", "Wish"),
        ("AliExpress", "速卖通"), ("速卖通", "速卖通"), ("跨境通", "跨境通"),
        # ===== 金融/证券/银行 (50) =====
        ("支付宝", "支付宝"), ("Alipay", "支付宝"), ("支付宝安全控件", "支付宝"),
        ("微信支付", "微信支付"), ("招商银行", "招商银行"), ("招行", "招商银行"),
        ("CMB", "招商银行"), ("工商银行", "工商银行"), ("ICBC", "工商银行"),
        ("中国银行", "中国银行"), ("BOC", "中国银行"), ("建设银行", "建设银行"),
        ("CCB", "建设银行"), ("农业银行", "农业银行"), ("ABC", "农业银行"),
        ("交通银行", "交通银行"), ("Bocom", "交通银行"), ("邮储银行", "邮储银行"),
        ("民生银行", "民生银行"), ("浦发银行", "浦发银行"), ("兴业银行", "兴业银行"),
        ("中信银行", "中信银行"), ("光大银行", "光大银行"), ("平安银行", "平安银行"),
        ("同花顺", "同花顺"), ("THS", "同花顺"), ("东方财富", "东方财富"),
        ("Eastmoney", "东方财富"), ("大智慧", "大智慧"), ("GWDX", "大智慧"),
        ("通达信", "通达信"), ("Tdx", "通达信"), ("华泰证券", "华泰证券"),
        ("广发证券", "广发证券"), ("国泰君安", "国泰君安"), ("海通证券", "海通证券"),
        ("招商证券", "招商证券"), ("银河证券", "银河证券"), ("申万宏源", "申万宏源"),
        ("中信证券", "中信证券"), ("中金公司", "中金公司"), ("富途牛牛", "富途牛牛"),
        ("Futu", "富途牛牛"), ("老虎证券", "老虎证券"), ("雪球", "雪球"),
        ("Xueqiu", "雪球"), ("蛋卷基金", "蛋卷基金"), ("天天基金", "天天基金"),
        ("蚂蚁财富", "蚂蚁财富"), ("京东金融", "京东金融"), ("度小满", "度小满金融"),
        # ===== 教育/学习 (55) =====
        ("网易有道词典", "有道词典"), ("有道翻译", "有道翻译"), ("有道云笔记", "有道云笔记"),
        ("百度翻译", "百度翻译"), ("百度文库", "百度文库"), ("百度网盘", "百度网盘"),
        ("金山词霸", "金山词霸"), ("PowerWord", "金山词霸"), ("必应词典", "必应词典"),
        ("欧路词典", "欧路词典"), ("Eudic", "欧路词典"), ("Mdict", "Mdict"),
        ("GoldenDict", "GoldenDict"), ("Anki", "Anki"), ("anki", "Anki"),
        ("Quizlet", "Quizlet"), ("Coursera", "Coursera"), ("edX", "edX"),
        ("Udemy", "Udemy"), ("Duolingo", "多邻国"), ("多邻国", "多邻国"),
        ("百词斩", "百词斩"), ("扇贝单词", "扇贝单词"), ("墨墨背单词", "墨墨背单词"),
        ("不背单词", "不背单词"), ("知米背单词", "知米背单词"), ("沪江", "沪江"),
        ("学而思", "学而思"), ("作业帮", "作业帮"), ("猿辅导", "猿辅导"),
        ("掌门1对1", "掌门1对1"), ("VIPKID", "VIPKID"), ("流利说", "英语流利说"),
        ("英语流利说", "英语流利说"), ("可可英语", "可可英语"), ("喜马拉雅", "喜马拉雅"),
        ("Ximalaya", "喜马拉雅"), ("蜻蜓FM", "蜻蜓FM"), ("荔枝FM", "荔枝FM"),
        ("得到", "得到"), ("知乎大学", "知乎"), ("中国大学MOOC", "中国大学MOOC"),
        ("学堂在线", "学堂在线"), ("知网", "知网"), ("CNKI", "知网"),
        ("万方数据", "万方数据"), ("维普", "维普"), ("中国知网", "知网"),
        ("谷歌学术", "谷歌学术"), ("GoogleScholar", "谷歌学术"), ("Zotero", "Zotero"),
        ("zotero", "Zotero"), ("EndNote", "EndNote"), ("endnote", "EndNote"),
        ("NoteExpress", "NoteExpress"), ("Mendeley", "Mendeley"),
        # ===== 出行/地图/生活 (45) =====
        ("高德地图", "高德地图"), ("Amap", "高德地图"), ("AutoNavi", "高德地图"),
        ("百度地图", "百度地图"), ("BaiduMap", "百度地图"), ("腾讯地图", "腾讯地图"),
        ("TencentMap", "腾讯地图"), ("GoogleMap", "谷歌地图"), ("滴滴出行", "滴滴出行"),
        ("Didi", "滴滴出行"), ("DiDi", "滴滴出行"), ("滴滴司机", "滴滴司机"),
        ("曹操出行", "曹操出行"), ("T3出行", "T3出行"), ("首汽约车", "首汽约车"),
        ("哈啰出行", "哈啰出行"), ("哈啰单车", "哈啰单车"), ("青桔单车", "青桔单车"),
        ("美团", "美团"), ("Meituan", "美团"), ("美团外卖", "美团外卖"),
        ("饿了么", "饿了么"), ("Eleme", "饿了么"), ("口碑", "口碑"),
        ("大众点评", "大众点评"), ("Dianping", "大众点评"), ("携程旅行", "携程旅行"),
        ("Ctrip", "携程"), ("去哪儿", "去哪儿"), ("Qunar", "去哪儿"),
        ("飞猪", "飞猪"), ("Fliggy", "飞猪"), ("同程旅行", "同程旅行"),
        ("途牛", "途牛"), ("马蜂窝", "马蜂窝"), ("Airbnb", "Airbnb"),
        ("Booking", "Booking.com"), ("12306", "铁路12306"), ("铁路12306", "铁路12306"),
        ("智行火车票", "智行火车票"), ("航旅纵横", "航旅纵横"), ("航班管家", "航班管家"),
        ("顺丰速运", "顺丰速运"), ("SF", "顺丰"), ("圆通", "圆通快递"),
        ("中通快递", "中通快递"), ("韵达", "韵达快递"), ("菜鸟裹裹", "菜鸟裹裹"),
        # ===== 系统工具/优化 (60) =====
        ("CCleaner", "CCleaner"), ("IObit", "IObit"), ("AdvancedSystemCare", "Advanced SystemCare"),
        ("ASC", "Advanced SystemCare"), ("IObitUninstaller", "IObit Uninstaller"), ("Uninstaller", "卸载工具"),
        ("RevoUninstaller", "Revo Uninstaller"), ("GeekUninstaller", "Geek Uninstaller"),
        ("geek", "Geek"), ("TotalUninstaller", "Total Uninstaller"), ("YourUninstaller", "Your Uninstaller"),
        ("魔方优化大师", "魔方优化大师"), ("魔方", "魔方优化大师"), ("优化大师", "Windows优化大师"),
        ("Windows优化大师", "Windows优化大师"), ("鲁大师", "鲁大师"), ("Ludashi", "鲁大师"),
        ("大师", "鲁大师"), ("驱动精灵", "驱动精灵"), ("DriverGenius", "驱动精灵"),
        ("驱动人生", "驱动人生"), ("DriverLife", "驱动人生"), ("驱动总裁", "驱动总裁"),
        ("360驱动大师", "360驱动大师"), ("驱动大师", "驱动大师"), ("腾讯驱动", "腾讯电脑管家驱动"),
        ("显卡驱动", "显卡驱动"), ("NVIDIA", "NVIDIA"), ("nvidia", "NVIDIA"),
        ("NVIDIA控制面板", "NVIDIA控制面板"), ("GeForce", "GeForce Experience"), ("GeForceExperience", "GeForce Experience"),
        ("AMD", "AMD"), ("amd", "AMD"), ("AMDSoftware", "AMD Software"),
        ("Adrenalin", "AMD Adrenalin"), ("IntelGraphics", "Intel 显卡"), ("Intel", "Intel"),
        ("intel", "Intel"), ("IntelDriver", "Intel 驱动"), ("Razer", "雷蛇"),
        ("RazerSynapse", "雷蛇驱动"), ("罗技", "罗技"), ("Logitech", "Logitech"),
        ("LogitechGHub", "罗技 G HUB"), ("罗技驱动", "罗技"), ("赛睿", "赛睿"),
        ("SteelSeries", "SteelSeries"), ("海盗船", "海盗船"), ("Corsair", "Corsair"),
        ("外星人", "外星人"), ("Alienware", "Alienware"), ("华硕", "华硕"),
        ("ASUS", "华硕"), ("微星", "微星"), ("MSI", "MSI"),
        ("技嘉", "技嘉"), ("Gigabyte", "技嘉"), ("七彩虹", "七彩虹"),
        ("影驰", "影驰"), ("索泰", "索泰"), ("映泰", "映泰"),
        ("铭瑄", "铭瑄"), ("昂达", "昂达"), ("精粤", "精粤"),
        # ===== 硬件检测/监控 (35) =====
        ("HWiNFO", "HWiNFO"), ("hwinfo", "HWiNFO"), ("CPU-Z", "CPU-Z"),
        ("cpuz", "CPU-Z"), ("CPUZ", "CPU-Z"), ("GPU-Z", "GPU-Z"),
        ("gpuz", "GPU-Z"), ("GPUZ", "GPU-Z"), ("AIDA64", "AIDA64"),
        ("aida64", "AIDA64"), ("EVEREST", "EVEREST"), ("Everest", "EVEREST"),
        ("CoreTemp", "Core Temp"), ("CoreTemp64", "Core Temp"), ("HWMonitor", "HWMonitor"),
        ("hwmonitor", "HWMonitor"), ("OpenHardwareMonitor", "OpenHardwareMonitor"), ("Speccy", "Speccy"),
        ("speccy", "Speccy"), ("CrystalDiskInfo", "CrystalDiskInfo"), ("CrystalDiskMark", "CrystalDiskMark"),
        ("CrystalDisk", "CrystalDisk"), ("SSD-Z", "SSD-Z"), ("DiskGenius", "DiskGenius"),
        ("diskgenius", "DiskGenius"), ("傲梅分区助手", "傲梅分区助手"), ("AOMEI", "傲梅"),
        ("AOMEIPartition", "傲梅分区助手"), ("分区助手", "分区助手"), ("MiniTool", "MiniTool"),
        ("MiniToolPartition", "MiniTool 分区"), ("EaseUS", "易我"), ("易我分区大师", "易我分区大师"),
        ("WizTree", "WizTree"), ("TreeSize", "TreeSize"), ("SpaceSniffer", "SpaceSniffer"),
        ("WinDirStat", "WinDirStat"), ("FolderSize", "FolderSize"), ("BeyondCompare", "Beyond Compare"),
        # ===== 网络工具/代理 (45) =====
        ("Wireshark", "Wireshark"), ("wireshark", "Wireshark"), ("Ethereal", "Ethereal"),
        ("Fiddler", "Fiddler"), ("fiddler", "Fiddler"), ("Charles", "Charles"),
        ("charles", "Charles"), ("BurpSuite", "Burp Suite"), ("burp", "Burp Suite"),
        ("Nmap", "Nmap"), ("nmap", "Nmap"), ("Zenmap", "Zenmap"),
        ("Netcat", "Netcat"), ("nc", "Netcat"), ("Tcpdump", "tcpdump"),
        ("tcpdump", "tcpdump"), ("Ping", "Ping"), ("ping", "Ping"),
        ("Traceroute", "Traceroute"), ("tracert", "Tracert"), ("Netstat", "Netstat"),
        ("netstat", "Netstat"), ("ipconfig", "Ipconfig"), ("Nslookup", "Nslookup"),
        ("nslookup", "Nslookup"), ("Speedtest", "Speedtest"), ("SpeedtestByOokla", "Speedtest"),
        ("Ookla", "Speedtest"), ("iperf", "iperf"), ("Iperf", "iperf"),
        ("MTR", "MTR"), ("WinMTR", "WinMTR"), ("PuTTY", "PuTTY"),
        ("putty", "PuTTY"), ("KiTTY", "KiTTY"), ("SecureCRT", "SecureCRT"),
        ("SecureFX", "SecureFX"), ("Xshell", "Xshell"), ("xshell", "Xshell"),
        ("Xftp", "Xftp"), ("xftp", "Xftp"), ("FinalShell", "FinalShell"),
        ("finalshell", "FinalShell"), ("MobaXterm", "MobaXterm"), ("mobaxterm", "MobaXterm"),
        ("Termius", "Termius"), ("Bitvise", "Bitvise SSH"), ("WinSCP", "WinSCP"),
        ("winscp", "WinSCP"), ("FileZilla", "FileZilla"), ("filezilla", "FileZilla"),
        ("Clash", "Clash"), ("clash", "Clash"), ("ClashForWindows", "Clash for Windows"),
        ("V2Ray", "V2Ray"), ("v2ray", "V2Ray"), ("v2rayN", "v2rayN"),
        ("Shadowsocks", "Shadowsocks"), ("shadowsocks", "Shadowsocks"), ("SSR", "ShadowsocksR"),
        # ===== 游戏 (70) =====
        ("原神", "原神"), ("Genshin", "原神"), ("GenshinImpact", "原神"),
        ("崩坏3", "崩坏3"), ("崩坏星穹铁道", "崩坏星穹铁道"), ("星穹铁道", "崩坏星穹铁道"),
        ("HonkaiStarRail", "崩坏星穹铁道"), ("崩坏学园2", "崩坏学园2"), ("绝区零", "绝区零"),
        ("ZenlessZoneZero", "绝区零"), ("王者荣耀", "王者荣耀"), ("HonorOfKings", "王者荣耀"),
        ("和平精英", "和平精英"), ("PUBG", "绝地求生"), ("绝地求生", "绝地求生"),
        ("PUBGM", "和平精英"), ("英雄联盟", "英雄联盟"), ("LOL", "英雄联盟"),
        ("LeagueOfLegends", "英雄联盟"), ("云顶之弈", "云顶之弈"), ("TFT", "云顶之弈"),
        ("穿越火线", "穿越火线"), ("CF", "穿越火线"), ("CSGO", "CS:GO"),
        ("CS2", "CS2"), ("反恐精英", "反恐精英"), ("DOTA2", "DOTA2"),
        ("Dota2", "DOTA2"), ("刀塔2", "DOTA2"), ("守望先锋", "守望先锋"),
        ("Overwatch", "守望先锋"), ("炉石传说", "炉石传说"), ("Hearthstone", "炉石传说"),
        ("魔兽世界", "魔兽世界"), ("WorldOfWarcraft", "魔兽世界"), ("WOW", "魔兽世界"),
        ("星际争霸", "星际争霸"), ("StarCraft", "星际争霸"), ("暗黑破坏神", "暗黑破坏神"),
        ("Diablo", "暗黑破坏神"), ("暗黑4", "暗黑破坏神4"), ("使命召唤", "使命召唤"),
        ("CallOfDuty", "使命召唤"), ("COD", "使命召唤"), ("战地", "战地"),
        ("Battlefield", "战地"), ("APEX", "Apex英雄"), ("ApexLegends", "Apex英雄"),
        ("Apex英雄", "Apex英雄"), ("永劫无间", "永劫无间"), ("Naraka", "永劫无间"),
        ("金铲铲之战", "金铲铲之战"), ("金铲铲", "金铲铲之战"), ("三国杀", "三国杀"),
        ("三国志", "三国志"), ("真三国无双", "真三国无双"), ("仙剑奇侠传", "仙剑奇侠传"),
        ("轩辕剑", "轩辕剑"), ("古剑奇谭", "古剑奇谭"), ("剑网3", "剑网3"),
        ("天涯明月刀", "天涯明月刀"), ("天刀", "天涯明月刀"), ("逆水寒", "逆水寒"),
        ("梦幻西游", "梦幻西游"), ("梦幻", "梦幻西游"), ("大话西游", "大话西游"),
        ("问道", "问道"), ("征途", "征途"), ("传奇", "传奇"),
        ("热血传奇", "热血传奇"), ("传奇世界", "传奇世界"), ("奇迹MU", "奇迹MU"),
        ("诛仙", "诛仙"), ("完美世界", "完美世界"), ("天龙八部", "天龙八部"),
        ("龙之谷", "龙之谷"), ("地下城", "地下城与勇士"), ("DNF地下城", "地下城与勇士"),
        ("QQ飞车", "QQ飞车"), ("飞车", "QQ飞车"), ("QQ炫舞", "QQ炫舞"),
        ("炫舞", "QQ炫舞"), ("QQ堂", "QQ堂"), ("泡泡堂", "泡泡堂"),
        ("跑跑卡丁车", "跑跑卡丁车"), ("卡丁车", "跑跑卡丁车"), ("实况足球", "实况足球"),
        ("FIFA", "FIFA"), ("NBA2K", "NBA 2K"), ("NBA2KOnline", "NBA2KOL"),
        ("极品飞车", "极品飞车"), ("NeedForSpeed", "极品飞车"), ("GTA", "GTA"),
        ("GrandTheftAuto", "GTA"), ("荒野大镖客", "荒野大镖客"), ("RedDead", "荒野大镖客"),
        ("赛博朋克2077", "赛博朋克2077"), ("Cyberpunk", "赛博朋克2077"), ("艾尔登法环", "艾尔登法环"),
        ("EldenRing", "艾尔登法环"), ("塞尔达", "塞尔达传说"), ("超级玛丽", "超级玛丽"),
        ("魂斗罗", "魂斗罗"), ("街霸", "街头霸王"), ("拳皇", "拳皇"),
        ("拳皇97", "拳皇97"), ("模拟人生", "模拟人生"), ("Sims", "模拟人生"),
        ("我的世界", "我的世界"), ("Minecraft", "我的世界"), ("MC", "我的世界"),
        # ===== 视频会议/直播 (35) =====
        ("腾讯会议", "腾讯会议"), ("TencentMeeting", "腾讯会议"), ("Wemeet", "腾讯会议"),
        ("Zoom", "Zoom"), ("zoom", "Zoom"), ("ZoomMeeting", "Zoom"),
        ("钉钉会议", "钉钉会议"), ("飞书会议", "飞书会议"), ("企业微信会议", "企业微信会议"),
        ("Webex", "Webex"), ("CiscoWebex", "Webex"), ("WebexMeetings", "Webex"),
        ("GoToMeeting", "GoToMeeting"), ("GotoMeeting", "GoToMeeting"), ("JoinMe", "join.me"),
        ("AnyMeeting", "AnyMeeting"), ("BlueJeans", "BlueJeans"), ("Lifesize", "Lifesize"),
        ("StarLeaf", "StarLeaf"), ("华为云会议", "华为云会议"), ("华为Welink", "华为 Welink"),
        ("Welink", "华为 Welink"), ("小鱼易连", "小鱼易连"), ("好视通", "好视通"),
        ("随锐瞩目", "瞩目"), ("瞩目", "瞩目"), ("会畅", "会畅云会议"),
        ("全时云会议", "全时云会议"), ("中目", "中目"), ("微吼", "微吼直播"),
        ("微吼直播", "微吼"), ("保利威", "保利威"), ("目睹", "目睹直播"),
        ("B站直播姬", "哔哩哔哩直播姬"), ("直播姬", "直播姬"), ("OBS直播", "OBS Studio"),
        # ===== 其他工具/杂项 (60) =====
        ("Everything", "Everything"), ("everything", "Everything"), ("Listary", "Listary"),
        ("listary", "Listary"), ("Wox", "Wox"), ("wox", "Wox"),
        ("uTools", "uTools"), ("utools", "uTools"), ("火柴", "火柴"),
        ("火柴启动器", "火柴"), ("Quicker", "Quicker"), ("quicker", "Quicker"),
        ("火萤酱", "火萤酱"), ("CLaunch", "CLaunch"), ("Rolan", "Rolan"),
        ("TranslucentTB", "TranslucentTB"), ("TaskbarX", "TaskbarX"), ("Start11", "Start11"),
        ("StartAllBack", "StartAllBack"), ("StartAllBackX", "StartAllBack"), ("OpenShell", "Open-Shell"),
        ("ClassicShell", "Classic Shell"), ("Rainmeter", "Rainmeter"), ("rainmeter", "Rainmeter"),
        ("WallpaperEngine", "Wallpaper Engine"), ("Wallpaper", "Wallpaper Engine"), ("LiveWallpaper", "动态壁纸"),
        ("动态壁纸", "动态壁纸"), ("ScreenSaver", "屏幕保护"), ("iScreen", "iScreen截图"),
        ("Snipaste", "Snipaste"), ("snipaste", "Snipaste"), ("PixPin", "PixPin"),
        ("pixpin", "PixPin"), ("FSCapture", "FastStone Capture"), ("FSC", "FastStone Capture"),
        ("WeChatCapture", "微信截图"), ("QQ截图", "QQ截图"), ("ScreenToGif", "ScreenToGif"),
        ("screentogif", "ScreenToGif"), ("GifCam", "GifCam"), ("LICEcap", "LICEcap"),
        ("licecap", "LICEcap"), ("Ocam", "oCam"), ("ocam", "oCam"),
        ("Bandicam", "Bandicam"), ("EV录屏", "EV录屏"), ("EVcapture", "EV录屏"),
        ("爱剪辑", "爱剪辑"), ("快剪辑", "快剪辑"), ("会声会影", "会声会影"),
        ("CorelVideoStudio", "会声会影"), ("VegasPro", "Vegas Pro"), ("绘声绘影", "会声会影"),
        ("剪映专业版", "剪映专业版"), ("必剪", "必剪"), ("Bcut", "必剪"),
        ("秒剪", "秒剪"), ("万兴喵影", "万兴喵影"), ("喵影工厂", "万兴喵影"),
        ("蜜蜂剪辑", "蜜蜂剪辑"), ("PinnacleStudio", "Pinnacle Studio"), ("CyberLink", "讯连科技"),
        ("PowerDirector", "威力导演"), ("威力导演", "威力导演"), ("VideoStudio", "会声会影"),
        # ===== 专业软件 (60) =====
        ("ANSYS", "ANSYS"), ("ansys", "ANSYS"), ("AnsysWorkbench", "ANSYS Workbench"),
        ("COMSOL", "COMSOL"), ("comsol", "COMSOL"), ("Abaqus", "Abaqus"),
        ("abaqus", "Abaqus"), ("LS-DYNA", "LS-DYNA"), ("LSDYNA", "LS-DYNA"),
        ("HyperMesh", "HyperMesh"), ("Altair", "Altair"), ("Adams", "Adams"),
        ("Simulink", "Simulink"), ("simulink", "Simulink"), ("SimulinkModel", "Simulink"),
        ("CATIA", "CATIA"), ("catia", "CATIA"), ("SolidEdge", "Solid Edge"),
        ("Creo", "PTC Creo"), ("creo", "PTC Creo"), ("ProENGINEER", "Pro/ENGINEER"),
        ("ProE", "Pro/ENGINEER"), ("UG", "UG NX"), ("NX", "UG NX"),
        ("Unigraphics", "UG NX"), ("Inventor", "Autodesk Inventor"), ("autodesk inventor", "Autodesk Inventor"),
        ("Fusion360", "Fusion 360"), ("Fusion360App", "Fusion 360"), ("AutoCAD", "AutoCAD"),
        ("autocad", "AutoCAD"), ("AutoCADLT", "AutoCAD LT"), ("Cadence", "Cadence"),
        ("CadenceOrCAD", "OrCAD"), ("OrCAD", "OrCAD"), ("PADS", "PADS"),
        ("Allegro", "Allegro"), ("PCB", "PCB设计"), ("Gerber", "Gerber"),
        ("FreeCAD", "FreeCAD"), ("freecad", "FreeCAD"), ("LibreCAD", "LibreCAD"),
        ("OpenSCAD", "OpenSCAD"), ("TinkerCAD", "Tinkercad"), ("Blender3D", "Blender"),
        ("Houdini", "Houdini"), ("houdini", "Houdini"), ("Nuke", "Nuke"),
        ("nuke", "Nuke"), ("FusionStudio", "Blackmagic Fusion"), ("Blackmagic", "Blackmagic"),
        ("DaVinciResolveStudio", "DaVinci Resolve Studio"), ("ResolveStudio", "达芬奇"),
        ("V-Ray", "V-Ray"), ("VRay", "V-Ray"), ("Corona", "Corona Renderer"),
        ("Octane", "OctaneRender"), ("Lumion", "Lumion"), ("lumion", "Lumion"),
        ("Enscape", "Enscape"), ("enscape", "Enscape"), ("Twinmotion", "Twinmotion"),
        ("TwinmotionApp", "Twinmotion"), ("Rhino7", "Rhino 7"), ("Grasshopper", "Grasshopper"),
        # ===== 云盘/同步/备份 (40) =====
        ("OneDrive", "OneDrive"), ("onedrive", "OneDrive"), ("OneDriveSetup", "OneDrive"),
        ("Dropbox", "Dropbox"), ("dropbox", "Dropbox"), ("DropboxSync", "Dropbox"),
        ("Mega", "MEGA"), ("mega", "MEGA"), ("MEGAcloud", "MEGA"),
        ("Box", "Box"), ("box", "Box"), ("BoxSync", "Box Sync"),
        ("pCloud", "pCloud"), ("pcloud", "pCloud"), ("Sync", "Sync.com"),
        ("Tresorit", "Tresorit"), ("SpiderOak", "SpiderOak"), ("Nextcloud", "Nextcloud"),
        ("nextcloud", "Nextcloud"), ("ownCloud", "ownCloud"), ("Seafile", "Seafile"),
        ("seafile", "Seafile"), ("坚果云", "坚果云"), ("Nutstore", "坚果云"),
        ("奶牛快传", "奶牛快传"), ("奶牛云", "奶牛快传"), ("文叔叔", "文叔叔"),
        ("蓝奏云", "蓝奏云"), ("蓝奏", "蓝奏云"), ("Lanzou", "蓝奏云"),
        ("城通网盘", "城通网盘"), ("城通", "城通网盘"), ("亿方云", "亿方云"),
        ("比特云", "比特云"), ("360云盘", "360云盘"), ("360云", "360云盘"),
        ("腾讯微云", "腾讯微云"), ("微云", "腾讯微云"), ("Weiyun", "腾讯微云"),
        ("百度企业网盘", "百度企业网盘"), ("如流", "如流"), ("金山快盘", "金山快盘"),
        ("快盘", "金山快盘"), ("DropboxPaper", "Dropbox Paper"),
        # ===== 游戏模拟器 (30) =====
        ("RetroArch", "RetroArch"), ("retroarch", "RetroArch"), ("Dolphin", "Dolphin模拟器"),
        ("dolphin", "Dolphin模拟器"), ("PCSX2", "PCSX2"), ("pcsx2", "PCSX2"),
        ("PPSSPP", "PPSSPP"), ("ppsspp", "PPSSPP"), ("Citra", "Citra"),
        ("citra", "Citra"), ("Cemu", "Cemu"), ("cemu", "Cemu"),
        ("Yuzu", "Yuzu"), ("yuzu", "Yuzu"), ("Ryujinx", "Ryujinx"),
        ("ryujinx", "Ryujinx"), ("Xenia", "Xenia"), ("xenia", "Xenia"),
        ("RPCS3", "RPCS3"), ("rpcs3", "RPCS3"), ("MAME", "MAME"),
        ("mame", "MAME"), ("ePSXe", "ePSXe"), ("epsxe", "ePSXe"),
        ("VBA", "VisualBoyAdvance"), ("VisualBoyAdvance", "VisualBoyAdvance"), ("mGBA", "mGBA"),
        ("mgba", "mGBA"), ("NoGBA", "No$GBA"), ("Project64", "Project64"),
        # ===== 办公套件其他 (30) =====
        ("LibreOffice", "LibreOffice"), ("libreoffice", "LibreOffice"), ("LibreOfficeWriter", "LibreOffice Writer"),
        ("LibreOfficeCalc", "LibreOffice Calc"), ("LibreOfficeImpress", "LibreOffice Impress"), ("OpenOffice", "Apache OpenOffice"),
        ("openoffice", "OpenOffice"), ("StarOffice", "StarOffice"), ("SoftMaker", "SoftMaker Office"),
        ("SoftMakerOffice", "SoftMaker Office"), ("FreeOffice", "FreeOffice"), ("OnlyOffice", "ONLYOFFICE"),
        ("ONLYOFFICE", "ONLYOFFICE"), ("onlyoffice", "ONLYOFFICE"), ("永中Office", "永中Office"),
        ("永中", "永中Office"), ("水中Office", "水中Office"), ("RedOffice", "RedOffice"),
        ("中标普华", "中标普华"), ("中标Office", "中标Office"), ("金山WPS国际版", "WPS国际版"),
        ("WPS国际版", "WPS国际版"), ("PolarisOffice", "Polaris Office"), ("HancomOffice", "Hancom Office"),
        ("Hancom", "Hancom"), ("ThinkFree", "ThinkFree Office"), ("Roxio", "Roxio"),
        ("Zoho", "Zoho"), ("zoho", "Zoho"), ("ZohoDocs", "Zoho Docs"),
        # ===== 其他/备份软件 (40) =====
        ("EaseUSData", "易我数据恢复"), ("Recuva", "Recuva"), ("recuva", "Recuva"),
        ("DiskDigger", "DiskDigger"), ("PhotoRec", "PhotoRec"), ("TestDisk", "TestDisk"),
        ("testdisk", "TestDisk"), ("R-Studio", "R-Studio"), ("RStudioData", "R-Studio"),
        ("DMDE", "DMDE"), ("dmde", "DMDE"), ("WinHex", "WinHex"),
        ("winhex", "WinHex"), ("HxD", "HxD"), ("hxd", "HxD"),
        ("UltraEdit64", "UltraEdit"), ("Notepad3", "Notepad3"), ("notepad3", "Notepad3"),
        ("Notepad2", "Notepad2"), ("notepad2", "Notepad2"), ("CudaText", "CudaText"),
        ("cudatext", "CudaText"), ("Vim", "Vim"), ("vim", "Vim"),
        ("GVim", "GVim"), ("gvim", "GVim"), ("Neovim", "Neovim"),
        ("neovim", "Neovim"), ("Emacs", "Emacs"), ("emacs", "Emacs"),
        ("Spacemacs", "Spacemacs"), ("DoomEmacs", "Doom Emacs"), ("VSCodiumPortable", "VSCodium"),
        ("TinyTask", "TinyTask"), ("AutoHotkey", "AutoHotkey"), ("autohotkey", "AutoHotkey"),
        ("AHK", "AutoHotkey"), ("AutoIt", "AutoIt"), ("autoit", "AutoIt"),
        ("PythonPortable", "Python"), ("WinPython", "WinPython"), ("PyCharmPortable", "PyCharm"),
        ("NirCmd", "NirCmd"), ("nircmd", "NirCmd"), ("NirSoft", "NirSoft"),
        # ===== 系统增强/优化补充 (40) =====
        ("RAMMap", "RAMMap"), ("VMMap", "VMMap"), ("ProcessExplorer", "Process Explorer"),
        ("ProcessExplorer64", "Process Explorer"), ("procexp", "Process Explorer"), ("Handle", "Handle"),
        ("handle", "Handle"), ("Procmon", "Process Monitor"), ("procmon", "Process Monitor"),
        ("Autoruns64", "Autoruns"), ("TaskManagerDeLuxe", "Task Manager DeLuxe"), ("ProcessLasso", "Process Lasso"),
        ("processlasso", "Process Lasso"), ("SystemMechanic", "System Mechanic"), ("iObitAdvanced", "IObit Advanced"),
        ("DriverBooster", "Driver Booster"), ("driverbooster", "Driver Booster"), ("SmartDefrag", "Smart Defrag"),
        ("smartdefrag", "Smart Defrag"), ("IObitMalware", "IObit Malware Fighter"), ("MalwareFighter", "IObit Malware Fighter"),
        ("Glarysoft", "Glarysoft"), ("GlaryUtilities", "Glary Utilities"), ("Auslogics", "Auslogics"),
        ("AuslogicsDisk", "Auslogics Disk Defrag"), ("AuslogicsBoostSpeed", "Auslogics BoostSpeed"), ("AshampooWinOptimizer", "Ashampoo WinOptimizer"),
        ("TuneUp", "TuneUp Utilities"), ("TuneUpUtilities", "TuneUp Utilities"), ("AVGPC", "AVG PC TuneUp"),
        ("PCTuneUp", "PC TuneUp"), ("NortonUtilities", "Norton Utilities"), ("CCEnhancer", "CCEnhancer"),
        ("WinUtilities", "WinUtilities"), ("SystemCare", "Advanced SystemCare"), ("StartupDelayer", "Startup Delayer"),
        ("StartupManager", "启动项管理"), ("BootRacer", "BootRacer"), ("Soluto", "Soluto"),
        ("ShutUp10", "ShutUp10"), ("O&OShutUp10", "O&O ShutUp10"), ("WPD", "WPD"),
        ("PrivacyEraser", "Privacy Eraser"), ("BleachBit", "BleachBit"), ("bleachbit", "BleachBit"),
        # ===== 开发者工具/脚本 (40) =====
        ("NppExec", "NppExec"), ("PythonWin", "Python Win"), ("IDLE", "IDLE"),
        ("idle", "IDLE"), ("Thonny", "Thonny"), ("thonny", "Thonny"),
        ("MuEditor", "Mu Editor"), ("mu", "Mu Editor"), ("WingIDE", "Wing IDE"),
        ("wingide", "Wing IDE"), ("EricPython", "Eric"), ("PyDev", "PyDev"),
        ("VimGtk", "GVim"), ("SublimeMerge", "Sublime Merge"), ("SublimeText", "Sublime Text"),
        ("sublime_text", "Sublime Text"), ("Atom", "Atom"), ("atom", "Atom"),
        ("AtomEditor", "Atom"), ("Brackets", "Brackets"), ("brackets", "Brackets"),
        ("LiteIDE", "LiteIDE"), ("LiteIDE", "LiteIDE"), ("GoIDE", "Go IDE"),
        ("Zed", "Zed"), ("zed", "Zed"), ("Lapce", "Lapce"),
        ("lapce", "Lapce"), ("CodeEdit", "CodeEdit"), ("BBEdit", "BBEdit"),
        ("TextMate", "TextMate"), ("Coda", "Coda"), ("KomodoEdit", "Komodo Edit"),
        ("komodo", "Komodo"), ("Geany", "Geany"), ("geany", "Geany"),
        ("SciTE", "SciTE"), ("scite", "SciTE"), ("NotepadPlusPlus", "Notepad++"),
        ("NotepadPlus", "Notepad++"), ("notepad_plus", "Notepad++"), ("npp", "Notepad++"),
        ("JEdit", "jEdit"), ("jedit", "jEdit"), ("gedit", "gedit"),
        ("gedit", "gedit"), ("KWrite", "KWrite"), ("Kate", "Kate"),
        ("kate", "Kate"), ("TextEditor", "文本编辑器"), ("VimText", "Vim"),
        # ===== 补充 (55) =====
        ("SuperCopier", "SuperCopier"), ("TeraCopy", "TeraCopy"), ("teracopy", "TeraCopy"),
        ("FastCopy", "FastCopy"), ("fastcopy", "FastCopy"), ("CopyHandler", "复制增强"),
        ("TotalCommander", "Total Commander"), ("TotalCmd", "Total Commander"), ("totalcmd", "Total Commander"),
        ("DoubleCommander", "Double Commander"), ("doublecmd", "Double Commander"), ("MultiCommander", "Multi Commander"),
        ("FreeCommander", "FreeCommander"), ("Xplorer2", "xplorer²"), ("XYplorer", "XYplorer"),
        ("xyplorer", "XYplorer"), ("Q-Dir", "Q-Dir"), ("Qdir", "Q-Dir"),
        ("Files", "Files"), ("FilesApp", "Files"), ("OneCommander", "One Commander"),
        ("onecommander", "One Commander"), ("Clover", "Clover资源管理器"), ("CloverExplorer", "Clover"),
        ("QTTabBar", "QTTabBar"), ("qttabbar", "QTTabBar"), ("ExplorerPatcher", "ExplorerPatcher"),
        ("explorerpatcher", "ExplorerPatcher"), ("Translucent", "TranslucentTB"), ("StartIsBack", "StartIsBack"),
        ("startisback", "StartIsBack"), ("StartMenu8", "Start Menu 8"), ("7Stacks", "7Stacks"),
        ("Fences", "Fences"), ("fences", "Fences"), ("DeskGo", "腾讯桌面整理"),
        ("桌面整理", "腾讯桌面整理"), ("腾讯桌面", "腾讯桌面整理"), ("Moo0", "Moo0文件粉碎"),
        ("文件粉碎", "文件粉碎"), ("Eraser", "Eraser"), ("eraser", "Eraser"),
        ("SecureDelete", "安全删除"), ("CCleanerPortable", "CCleaner"), ("KCleaner", "KCleaner"),
        ("DiskCleanup", "磁盘清理"), ("cleanmgr", "磁盘清理"), ("StorageSense", "存储感知"),
        ("PiriformDefraggler", "Defraggler"), ("Defraggler", "Defraggler"), ("MyDefrag", "MyDefrag"),
        ("DefragglerPortable", "Defraggler"), ("UltraDefrag", "UltraDefrag"), ("IObitDefrag", "IObit 磁盘碎片整理"),
        ("Vopt", "Vopt"), ("Contig", "Contig"), ("AuslogicsDefrag", "Auslogics Defrag"),
        ("Clonezilla", "Clonezilla"), ("clonezilla", "Clonezilla"), ("Acronis", "Acronis"),
        ("AcronisTrueImage", "Acronis True Image"), ("Macrium", "Macrium Reflect"), ("MacriumReflect", "Macrium Reflect"),
        ("AOMEIBackupper", "傲梅轻松备份"), ("轻松备份", "傲梅轻松备份"), ("TodoBackup", "EaseUS Todo Backup"),
    ]
    return names


def load_program_names():
    """从配置文件加载程序名映射，合并到内置映射表"""
    global _KNOWN_PROGID_MAP
    # 先加载内置默认
    builtin = _generate_default_program_names()
    # 尝试加载配置文件
    try:
        if os.path.exists(PROGRAM_NAMES_FILE):
            with open(PROGRAM_NAMES_FILE, 'r', encoding='utf-8') as f:
                user_names = json.load(f)
            if isinstance(user_names, list):
                builtin.extend(user_names)
        else:
            # 首次运行，生成默认配置文件
            try:
                with open(PROGRAM_NAMES_FILE, 'w', encoding='utf-8') as f:
                    json.dump(builtin, f, ensure_ascii=False, indent=2)
            except Exception:
                pass
    except Exception:
        pass
    _KNOWN_PROGID_MAP = builtin
    return len(builtin)


# 启动时加载程序名
load_program_names()


_KNOWN_PROGID_MAP_SORTED = None


def _get_sorted_map():
    """返回按 keyword 长度降序缓存的识别映射（长名优先，避免重复排序）"""
    global _KNOWN_PROGID_MAP_SORTED
    if _KNOWN_PROGID_MAP_SORTED is None:
        _KNOWN_PROGID_MAP_SORTED = sorted(_KNOWN_PROGID_MAP,
                                          key=lambda kv: len(kv[0]), reverse=True)
    return _KNOWN_PROGID_MAP_SORTED


def _kw_boundary(pid_lower, kw):
    """短 keyword（≤3字符）匹配要求字符边界，避免误配。
    例："pps" 不得命中 "windowsapps"（前有字母 'a'）。"""
    idx = pid_lower.find(kw)
    while idx != -1:
        before = pid_lower[idx - 1] if idx > 0 else ""
        after = pid_lower[idx + len(kw)] if idx + len(kw) < len(pid_lower) else ""
        if (not before or not before.isalnum()) and (not after or not after.isalnum()):
            return True
        idx = pid_lower.find(kw, idx + 1)
    return False


def identify_tamperer(prog_id):
    """根据ProgId识别疑似篡改者/关联软件。
    AppX类型从注册表查应用名，已知软件直接匹配。
    返回 (名称, 可信度: 'high'/'medium'/'low')"""
    if not prog_id:
        return None, "low"
    pid_lower = prog_id.lower()
    # AppX类型（Windows商店应用）
    if pid_lower.startswith("appx"):
        try:
            # 从注册表查应用名
            for root, base in [(HKCR, prog_id), (HKCU, f"Software\\Classes\\{prog_id}")]:
                app_name, _ = reg_read_value(root, f"{base}\\Application", "ApplicationName")
                if app_name:
                    return _appx_friendly_name(app_name), "high"
                aumid, _ = reg_read_value(root, f"{base}\\Application", "AppUserModelID")
                if aumid:
                    fam = aumid.split("!")[0]
                    fam_name = _appx_friendly_name(fam)
                    if fam_name != fam:
                        return fam_name, "medium"
                    return f"商店应用({fam})", "medium"
            # 动态 AppX ProgId（如 AppX43hn...）无类注册，注册表查不到；
            # 用 Shell 的 AssocQueryString 查友好应用名（对 UWP 返回包显示名，如"照片"）
            fname = assoc_friendly_name(prog_id)
            if fname:
                return fname, "medium"
            return "Windows商店应用", "low"
        except Exception:
            return "Windows商店应用", "low"
    # 已知软件匹配：长 keyword 优先（更具体），短 keyword 需字符边界，
    # 避免 "PPS" 误配 "windowsapps"、短名误配其他路径片段
    for keyword, name in _get_sorted_map():
        kw = keyword.lower()
        if len(kw) <= 3:
            if _kw_boundary(pid_lower, kw):
                return name, "high"
        elif kw in pid_lower:
            return name, "high"
    # 从注册表查ProgId的友好名称
    try:
        if HKCU_REMAPPED:
            friendly, _ = read_hkcr_effective(prog_id, "")
        else:
            friendly, _ = reg_read_value(HKCR, prog_id, "")
        if friendly and len(friendly) < 60:
            return friendly, "medium"
    except Exception:
        pass
    return prog_id, "low"


# Windows 商店应用（AppX/UWP）包族名 → 中文友好名
_APPX_KNOWN = {
    "microsoft.windows.photos": "照片",
    "microsoft.windows.photos_8wekyb3d8bbwe": "照片",
    "microsoft.windows.calculator": "计算器",
    "microsoft.windows.notepad": "记事本",
    "microsoft.paint": "画图",
    "microsoft.zunevideo": "电影和电视",
    "microsoft.windows.camera": "相机",
    "microsoft.windows.terminal": "终端",
    "microsoft.windows.terminal_8wekyb3d8bbwe": "终端",
    "microsoft.windowsterminal": "终端",
    "microsoft.windowsterminal_8wekyb3d8bbwe": "终端",
    "microsoft.store": "Microsoft Store",
    "microsoft.windowsstore": "Microsoft Store",
    "microsoft.screen_sketch": "截图工具",
    "microsoft.windows.mediaplayer": "Windows 媒体播放器",
    "microsoft.windowsmaps": "地图",
    "microsoft.bingweather": "天气",
    "microsoft.windowscommunicationsapps": "邮件",
    "microsoft.windowsalarms": "闹钟和时钟",
    "microsoft.windows.clock": "时钟",
    "microsoft.windows.clock_8wekyb3d8bbwe": "时钟",
    "microsoft.microsoftedge": "Microsoft Edge",
    "microsoft.windows.reader": "阅读器",
    "microsoft.windows.powershell": "PowerShell",
    "microsoft.windows.powershell_8wekyb3d8bbwe": "PowerShell",
    "microsoft.windowsdefender": "Windows 安全中心",
    "microsoft.windowsdefender_8wekyb3d8bbwe": "Windows 安全中心",
    "microsoft.windows.voice_recorder": "录音机",
    "microsoft.windows.voice_recorder_8wekyb3d8bbwe": "录音机",
    "microsoft.windows.mixedreality": "混合现实门户",
    "microsoft.windows.people": "人脉",
    "microsoft.windows.skype": "Skype",
    "microsoft.windows.xbox": "Xbox",
    "microsoft.windows.mobile_mouse": "鼠标",
    "microsoft.windows.holographic": "混合现实门户",
    "microsoft.office.oneget": "Office",
    "microsoft.office": "Office",
    "microsoft.office.desktop": "Office",
    "microsoft.onedrive": "OneDrive",
    "microsoft.onedrivesync": "OneDrive",
    "microsoft.onenote": "OneNote",
    "microsoft.windows.tododo": "待办事项",
    "microsoft.windows.tododo_8wekyb3d8bbwe": "待办事项",
    "microsoft.windows.feedbackhub": "反馈中心",
    "microsoft.windows.feedbackhub_8wekyb3d8bbwe": "反馈中心",
    "microsoft.windows.gethelp": "获取帮助",
    "microsoft.windows.getstarted": "提示",
    "microsoft.windows.spotlight": "聚焦",
    "microsoft.windows.sechealthui": "Windows 安全中心",
    "microsoft.windows.sechealthui_8wekyb3d8bbwe": "Windows 安全中心",
    "microsoft.windowsapps": "WindowsApps",
    "microsoft.windows.fileexplorer": "文件资源管理器",
    "microsoft.windows.fileexplorer_8wekyb3d8bbwe": "文件资源管理器",
    "microsoft.windows.shell_experience_host": "系统体验",
    "microsoft.bingnews": "新闻",
    "microsoft.bing": "Bing",
    "microsoft.skypeapp": "Skype",
    "microsoft.teamsworkload": "Teams",
    "microsoft.teams": "Teams",
    "microsoft.windows.search": "搜索",
    "microsoft.windows.immersivecontrolpanel": "设置",
    "microsoft.zunemusic": "媒体播放器",
    "microsoft.windows.mediaplayer_8wekyb3d8bbwe": "Windows 媒体播放器",
}


def _appx_friendly_name(raw):
    """将 AppX 的 ApplicationName / 包族名转成中文友好名。
    输入形如 '@{Microsoft.Windows.Photos_8wekyb3d8bbwe!AppxManifest.xml}' 或
    'Microsoft.Windows.Photos_8wekyb3d8bbwe' 或 'Microsoft.Windows.Photos'，
    返回如 '照片'；无法识别时返回去除花括号/路径修饰后的原始包族名。"""
    try:
        import re
        s = str(raw)
        # 去 ms-resource URI 尾部
        if "?ms-resource://" in s:
            s = s.split("?ms-resource://", 1)[0]
        elif s.startswith("ms-resource://"):
            s = s.split("//", 1)[1].split("/", 1)[0]
        # 去 @{...!Resource} 壳
        m = re.search(r"@\{(.+?)(?:!.*)?\}", s)
        if m:
            s = m.group(1)
        else:
            m = re.search(r"@\{(.+?)\}", s)
            if m:
                s = m.group(1)
        # 兜底：无闭合花括号的 @{... 前缀（注册表截断串）
        s = re.sub(r"^@\{", "", s)
        # 去版本壳（_11.2606.19.0_x64 版本+架构段 + 尾部包短ID/长ID：_8wekyb3d8bbwe 或 _<13+字母数字>）
        s2 = re.sub(r"_\d[\d.]*_(?:x\d+|amd64|arm64)", "", s.strip(), flags=re.IGNORECASE)
        s2 = re.sub(r"_+[A-Za-z0-9]{10,}$", "", s2, flags=re.IGNORECASE)
        s2 = s2.rstrip("_").strip()
        if not s2:
            return s.strip()
        low = s2.lower()
        if low in _APPX_KNOWN:
            return _APPX_KNOWN[low]
        # 包族名尾段可读化（Microsoft.Windows.Photos → Photos）
        tail = s2.split(".")[-1]
        if tail and tail.lower() != s2.lower() and len(tail) > 2:
            return f"{s2} (商店应用)"
        return s2
    except Exception:
        return str(raw)


def assoc_friendly_name(prog_id):
    """用 Shell API AssocQueryString 查 ProgId 的友好应用名。
    对动态 AppX ProgId（无类注册）返回包显示名（如"照片"）；
    失败返回 None。"""
    try:
        import ctypes
        from ctypes import wintypes
        _shlwapi = ctypes.WinDLL("shlwapi")
        _AQ = _shlwapi.AssocQueryStringW
        _AQ.argtypes = [
            wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR,
            wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        _AQ.restype = ctypes.HRESULT
        buf = ctypes.create_unicode_buffer(512)
        length = wintypes.DWORD(512)  # 每次调用新建，避免 API 改写后长度被复用
        # ASSOCF_NONE=0, ASSOCSTR_FRIENDLYAPPNAME=4
        if _AQ(0, 4, prog_id, None, buf, ctypes.byref(length)) == 0:
            name = buf.value.strip()
            if name:
                return _appx_friendly_name(name)
        return None
    except Exception:
        return None


def get_extension_paths(ext, prog_id=None):
    """
    获取扩展名对应的保护项路径定义。
    统一维护 3 个扩展名键 + 2 个 UserChoice 键 + 2 个 command 键，
    额外保留 HKLM command 作为补充验证位置，不影响主保护逻辑。
    """
    if prog_id is None:
        prog_id = get_prog_id(ext)

    paths = {
        "hkcr_ext": (HKCR, ext, ""),
        "hkcu_ext": (HKCU, f"Software\\Classes\\{ext}", ""),
        "hklm_ext": (HKLM, f"SOFTWARE\\Classes\\{ext}", ""),
        "userchoice_progid": (HKCU, f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "ProgId"),
        "userchoice_hash": (HKCU, f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "Hash"),
    }
    if prog_id:
        paths["hkcr_command"] = (HKCR, f"{prog_id}\\shell\\open\\command", "")
        paths["hkcu_command"] = (HKCU, f"Software\\Classes\\{prog_id}\\shell\\open\\command", "")
        paths["hklm_command"] = (HKLM, f"SOFTWARE\\Classes\\{prog_id}\\shell\\open\\command", "")
    return paths


def _is_valid_prog_name(val):
    """程序白名单输入校验：必须像真实进程名（含字母、无路径分隔符）。
    市面逻辑：白名单从程序选择器添加，手动输入仅作补充且必须可识别。
    输入"1"、单字符、含路径分隔符等一律拒绝。"""
    v = (val or "").strip()
    if not v:
        return False, "程序名不能为空"
    if len(v) < 2:
        return False, f"「{v}」过短，请输入完整进程名（如 notepad.exe）"
    if re.search(r"[\\/:*?\"<>|]", v):
        return False, f"「{v}」包含非法字符，请输入进程名而非路径"
    if not re.search(r"[A-Za-z\u4e00-\u9fff]", v):
        return False, f"「{v}」不是有效程序名，请用「从程序/进程选择」挑选"
    return True, ""


def _normalize_ext_input(raw):
    """扩展名白名单输入规范化 + 校验：统一带点、去通配符、必须含字母。
    返回 (ok, 规范值或错误信息)。"""
    v = (raw or "").strip().lower().replace("*", "")
    v = v.lstrip(".")
    if not v:
        return False, "扩展名不能为空"
    if not re.fullmatch(r"[a-z0-9]{1,12}", v):
        return False, f"「{raw}」不是有效扩展名（字母/数字，最长12位）"
    if not re.search(r"[a-z]", v):
        return False, f"「{raw}」无效：扩展名需包含字母（如 .7z、.jpg）"
    return True, "." + v


def _human_change_text(ext, mismatches, tamperer_name=None):
    """生成「[谁]将[什么]从[什么]更改成了[什么]」人类可读更改描述。
    用于日志尾部与弹窗标题，替代原始注册表键值对（用户无法直接读懂）。
    中括号用 []（用户指定），不用【】。"""
    def _fmt(v):
        if v is None or v == "":
            return None
        n, _ = identify_tamperer(v)
        return n or str(v)
    if not mismatches:
        return f"{ext} 被更改"
    key, bl_val, cur_val, _ = mismatches[0]
    if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext"):
        what = f"{ext} 的默认打开方式"
    elif str(key).endswith("_command"):
        what = f"{ext} 的打开命令"
    else:
        what = f"{ext} 的相关设置"
    # "从"：优先基准值；基准该位置无记录时回退其他不一致项的基准值；
    # 全部无记录 → 显示"系统默认"（避免"无"误导，如 .json 用户感知默认记事本）
    frm = _fmt(bl_val)
    if frm is None:
        for _, bv, _, _ in mismatches[1:]:
            frm = _fmt(bv)
            if frm:
                break
    if frm is None:
        frm = "系统默认"
    who = tamperer_name or _fmt(cur_val) or "未知程序"
    to = _fmt(cur_val)
    if to is None:
        to = "无"
    return f"[{who}]将[{what}]从[{frm}]更改成了[{to}]"


def progid_to_path(prog_id):
    """从 ProgId 读取关联程序的 exe 路径（解析 shell\\open\\command 命令）。
    返回空串表示无法定位可执行文件。"""
    if not prog_id:
        return ""
    for root, base in [(HKCR, prog_id), (HKCU, f"Software\\Classes\\{prog_id}")]:
        try:
            cmd, _ = reg_read_value(root, f"{base}\\shell\\open\\command", "")
            if not cmd:
                cmd, _ = reg_read_value(root, f"{base}\\shell\\open\\command", "DelegateExecute")
            if cmd:
                m = re.match(r'^\s*"([^"]+\.exe)"', cmd, re.I)
                if not m:
                    m = re.match(r'^\s*([^\s"]+\.exe)', cmd, re.I)
                if m:
                    return m.group(1)
        except Exception:
            continue
    return ""


def _lock_target_to_progid(target):
    """把锁定目标转换为可写注册表的 ProgId 串：
    - 已是 ProgId（如 WMP11.AssocFile.M4A）→ 原样返回
    - 是程序路径（如 C:\\Apps\\foo.exe）→ 返回 Applications\\foo.exe（Windows 应用关联格式）
    - 无法识别 → 原样返回"""
    if not target:
        return target
    t = str(target)
    if (t.lower().endswith((".exe", ".bat", ".cmd", ".lnk"))
            and (os.path.sep in t or t.count("/"))):
        return r"Applications\%s" % os.path.basename(t)
    return t


# 不支持锁定的扩展名（系统/可执行/脚本类：锁定默认打开方式无意义或存在风险）
LOCK_UNLOCKABLE_EXTS = frozenset({
    ".sys", ".dll", ".exe", ".lnk", ".com", ".bat", ".cmd",
    ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".jse", ".wsf", ".wsh",
    ".msc", ".ocx", ".msi", ".inf", ".reg", ".scr", ".pif", ".cpl",
    ".drv", ".fon", ".mod", ".o", ".obj", ".lib",
})


def snapshot_extension(ext):
    """
    对单个扩展名拍摄保护项快照。
    保护项必须稳定、可比对，command 位置在无 ProgId 时保留为 None，
    不再使用错误的默认 ProgId 伪造路径。
    """
    prog_id = get_prog_id(ext)
    paths = get_extension_paths(ext, prog_id)
    snap = {}
    for key, (root, path, name) in paths.items():
        if root is HKCR and HKCU_REMAPPED:
            # TI 下 HKCR 不含用户 HKCU\Software\Classes 覆盖；必须与
            # check_extension 的合并视图（read_hkcr_effective）口径一致，
            # 否则快照 hkcr_ext 只记 HKLM 部分、检测却比对合并视图，
            # 用户级覆盖的扩展名会被误报为"被篡改"
            val, typ = read_hkcr_effective(path, name)
            present = val is not None
            read_ok = True
        else:
            # probe：区分"值存在 / 键在但无值 / 读取失败(盲区)"三种状态，
            # 快照显式记录 present 与 read_ok，避免空值与读取失败混淆
            val, typ, present, read_ok = reg_probe_value(root, path, name)
        snap[key] = {
            "root": _key_root_name(key) or ROOT_NAME_MAP.get(root, "?"),
            "path": path,
            "name": name,
            "value": val,
            "type": typ,
            "present": present,
            "read_ok": read_ok,
            "prog_id": prog_id if key in ("hkcr_command", "hkcu_command", "hklm_command") else None,
        }

    # 只有在真正拿不到 ProgId 时，保留空命令项，避免伪造错误路径造成误判
    for key in ("hkcr_command", "hkcu_command", "hklm_command"):
        if key not in snap:
            snap[key] = {
                "root": "HKCR" if key == "hkcr_command" else "HKCU" if key == "hkcu_command" else "HKLM",
                "path": "",
                "name": "",
                "value": None,
                "type": None,
                "present": False,
                "read_ok": True,
                "prog_id": None,
            }
    return snap


def enumerate_all_extensions():
    r"""
    扫描注册表中所有扩展名（以.开头的子键）。
    从 HKCR、HKCU\Software\Classes、HKLM\SOFTWARE\Classes 合并去重。
    统一转小写——Windows注册表不区分大小写，避免.M2T和.m2t被当作两个扩展名。
    """
    exts = set()
    # HKCR
    for sk in reg_enum_subkeys(HKCR, ""):
        if sk.startswith("."):
            exts.add(sk.lower())
    # HKCU
    for sk in reg_enum_subkeys(HKCU, "Software\\Classes"):
        if sk.startswith("."):
            exts.add(sk.lower())
    # HKLM
    for sk in reg_enum_subkeys(HKLM, "SOFTWARE\\Classes"):
        if sk.startswith("."):
            exts.add(sk.lower())
    # FileExts (UserChoice 存在的扩展名)
    for sk in reg_enum_subkeys(HKCU, USERCHOICE_BASE):
        if sk.startswith("."):
            exts.add(sk.lower())
    return sorted(exts)


# ============================================================
# HKCU 重映射（TI/SYSTEM下指向当前登录用户配置单元）
# ============================================================
class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", ctypes.c_uint32)]

class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


def get_interactive_user_sid():
    """获取当前控制台登录用户的SID字符串。
    使用WTSQuerySessionInformation取用户名+域名，再LookupAccountName转SID，
    不需要SE_TCB_NAME特权（WTSQueryUserToken需要）。
    失败时回退到枚举HKEY_USERS查找用户SID。"""
    sid = _get_sid_via_wts()
    if sid:
        return sid
    # 回退：枚举HKEY_USERS
    return _find_user_sid_by_enumeration()


def _get_sid_via_wts():
    """通过WTS API获取用户SID"""
    try:
        kernel32.WTSGetActiveConsoleSessionId.restype = ctypes.c_ulong
        session_id = kernel32.WTSGetActiveConsoleSessionId()
        if session_id == 0xFFFFFFFF:
            return None
        wtsapi32 = ctypes.WinDLL('wtsapi32', use_last_error=True)
        WTS_CURRENT_SERVER_HANDLE = 0
        WTSUserName = 5
        WTSDomainName = 7
        wtsapi32.WTSQuerySessionInformationW.restype = ctypes.c_int
        wtsapi32.WTSQuerySessionInformationW.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_ulong)]
        wtsapi32.WTSFreeMemory.restype = None
        wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
        ppBuffer = ctypes.c_void_p()
        pBytes = ctypes.c_ulong()
        # 获取用户名
        if not wtsapi32.WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, WTSUserName, ctypes.byref(ppBuffer), ctypes.byref(pBytes)):
            return None
        username = ctypes.wstring_at(ppBuffer.value) if ppBuffer.value else ""
        wtsapi32.WTSFreeMemory(ppBuffer)
        # 获取域名
        if not wtsapi32.WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, WTSDomainName, ctypes.byref(ppBuffer), ctypes.byref(pBytes)):
            domain = ""
        else:
            domain = ctypes.wstring_at(ppBuffer.value) if ppBuffer.value else ""
            wtsapi32.WTSFreeMemory(ppBuffer)
        if not username:
            return None
        # LookupAccountName 转 SID
        advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
        sid_size = ctypes.c_ulong(256)
        sid = ctypes.create_string_buffer(sid_size.value)
        ref_domain_size = ctypes.c_ulong(256)
        ref_domain = ctypes.create_unicode_buffer(ref_domain_size.value)
        use = ctypes.c_ulong()
        if not advapi32.LookupAccountNameW(domain if domain else None, username, sid, ctypes.byref(sid_size), ref_domain, ctypes.byref(ref_domain_size), ctypes.byref(use)):
            # 重试 with correct sizes
            sid = ctypes.create_string_buffer(sid_size.value)
            ref_domain = ctypes.create_unicode_buffer(ref_domain_size.value)
            if not advapi32.LookupAccountNameW(domain if domain else None, username, sid, ctypes.byref(sid_size), ref_domain, ctypes.byref(ref_domain_size), ctypes.byref(use)):
                return None
        # ConvertSidToStringSid
        advapi32.ConvertSidToStringSidW.restype = ctypes.c_int
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
        sid_str = ctypes.c_wchar_p()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(sid_str)):
            return None
        result = sid_str.value
        kernel32.LocalFree(sid_str)
        return result
    except Exception as e:
        logger.error(f"get_interactive_user_sid异常: {e}")
        return None


def _find_user_sid_by_enumeration():
    """备用：枚举HKEY_USERS查找当前登录用户的SID。
    排除 .DEFAULT、S-1-5-18(SYSTEM)、S-1-5-19/20(服务账号)、*_Classes。"""
    try:
        import winreg
        excluded = {".DEFAULT", "S-1-5-18", "S-1-5-19", "S-1-5-20"}
        with winreg.OpenKey(winreg.HKEY_USERS, "") as hku:
            i = 0
            while True:
                try:
                    subkey = winreg.EnumKey(hku, i)
                    i += 1
                    if subkey in excluded or subkey.endswith("_Classes"):
                        continue
                    if subkey.startswith("S-1-5-21-"):
                        # 验证：该SID下有Volatile Environment\USERNAME
                        try:
                            with winreg.OpenKey(hku, f"{subkey}\\Volatile Environment") as ve:
                                username, _ = winreg.QueryValueEx(ve, "USERNAME")
                                if username:
                                    logger.info(f"枚举HKEY_USERS找到用户: {username} -> {subkey}")
                                    return subkey
                        except OSError:
                            continue
                except OSError:
                    break
    except Exception as e:
        logger.error(f"_find_user_sid_by_enumeration异常: {e}")
    return None


HKCU_REMAPPED = False  # 全局标记：HKCU是否已成功重映射到用户配置单元

def remap_hkcu_to_interactive_user():
    """当以SYSTEM/TI运行时，将全局HKCU重映射到当前登录用户的配置单元。
    这是修复'TI下检测不全/保护失效'的核心：SYSTEM的HKCU指向.DEFAULT，
    而非当前登录用户，导致用户扩展名/UserChoice全部读不到。"""
    global HKCU, HKCU_REMAPPED
    sid = get_interactive_user_sid()
    if not sid:
        log_event("SYSTEM", "HKCU重映射", "失败", "无法获取交互式用户SID(WTS+枚举均失败)")
        return False
    try:
        user_hive = winreg.OpenKey(HKEY_USERS, sid, 0, KEY_ALL_ACCESS_64)
        # 验证：读取用户的Volatile Environment确认是正确的用户配置单元
        try:
            val, _ = reg_read_value(user_hive, "Volatile Environment", "USERNAME")
            verify_user = val or "未知"
        except Exception:
            verify_user = "未知"
        HKCU = user_hive
        # 更新ROOT_MAP/ROOT_NAME_MAP，否则snapshot_extension中ROOT_NAME_MAP[root]会KeyError
        ROOT_MAP["HKCU"] = int(user_hive)
        ROOT_NAME_MAP.clear()
        ROOT_NAME_MAP.update({v: k for k, v in ROOT_MAP.items()})
        # 验证枚举是否正常
        test_count = len(reg_enum_subkeys(HKCU, "Software\\Classes"))
        # 验证UserChoice路径可读取
        uc_count = len(reg_enum_subkeys(HKCU, USERCHOICE_BASE))
        if test_count < 100:
            log_event("SYSTEM", "HKCU重映射", "警告", f"用户={verify_user}, SID={sid}, HKCU\\Classes仅{test_count}个扩展名(可能映射错误), UserChoice下{uc_count}项")
        else:
            log_event("SYSTEM", "HKCU重映射", "成功", f"用户={verify_user}, SID={sid}, HKCU\\Classes扩展名数={test_count}, UserChoice项数={uc_count}")
        HKCU_REMAPPED = True
        remap_hkcu_to_interactive_user._last_sid = sid
        return True
    except OSError as e:
        log_event("SYSTEM", "HKCU重映射", "失败", str(e))
        return False


# ============================================================
# 基准管理器 (含5版本历史)
# ============================================================
class BaselineManager:
    def __init__(self):
        self.baseline = {}
        self.config = {}
        self._lock = threading.Lock()
        self._ensure_dirs()
        self.load()
    def _ensure_dirs(self):
        os.makedirs(HISTORY_DIR, exist_ok=True)

    def load(self):
        with self._lock:
            if os.path.exists(BASELINE_FILE):
                try:
                    with open(BASELINE_FILE, 'r', encoding='utf-8') as f:
                        self.baseline = json.load(f)
                except (json.JSONDecodeError, OSError) as e:
                    logger.error(f"加载基准失败: {e}")
                    self.baseline = {}
            if os.path.exists(CONFIG_FILE):
                try:
                    with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                        self.config = json.load(f)
                except (json.JSONDecodeError, OSError) as e:
                    self.config = {}
            # 初始化默认白名单配置
            if "whitelist_exts" not in self.config:
                self.config["whitelist_exts"] = []
            if "whitelist_programs" not in self.config:
                # 默认添加安全软件到白名单程序
                self.config["whitelist_programs"] = [
                    "火绒安全", "360安全卫士", "360杀毒", "卡巴斯基",
                    "电脑管家", "Windows Defender", "金山毒霸", "瑞星杀毒"
                ]
                try:
                    with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
                        json.dump(self.config, f, ensure_ascii=False, indent=2)
                except Exception:
                    pass

    def save(self):
        with self._lock:
            try:
                with open(BASELINE_FILE, 'w', encoding='utf-8') as f:
                    json.dump(self.baseline, f, ensure_ascii=False, indent=2)
            except OSError as e:
                logger.error(f"保存基准失败: {e}")

    def save_config(self):
        with self._lock:
            try:
                with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
                    json.dump(self.config, f, ensure_ascii=False, indent=2)
            except OSError as e:
                logger.error(f"保存配置失败: {e}")

    def is_initialized(self):
        return bool(self.baseline) and self.config.get("initialized", False)

    def create_baseline(self, mode="current", progress_cb=None):
        """
        创建全扩展名基准。
        mode: "current" = 以目前方式为基准; "default" = 以默认方式为基准
        progress_cb: 可选回调函数(当前索引, 总数)用于进度显示
        """
        if mode == "default":
            # 默认方式：清除所有 UserChoice，让系统回退到 HKLM 默认关联
            self._clear_all_user_choice()
            time.sleep(0.5)  # 等待系统刷新

        exts = enumerate_all_extensions()
        total = len(exts)
        new_baseline = {}
        errors = 0
        for i, ext in enumerate(exts):
            try:
                new_baseline[ext] = snapshot_extension(ext)
            except Exception as e:
                errors += 1
                logger.error(f"快照扩展名 {ext} 失败: {e}")
            if progress_cb and (i % 50 == 0 or i == total - 1):
                try:
                    progress_cb(i + 1, total)
                except Exception:
                    pass

        # 保存历史版本
        self._push_history()

        with self._lock:
            self.baseline = new_baseline
        self.save()
        self.config["initialized"] = True
        self.config["baseline_mode"] = mode
        self.config["baseline_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.config["extension_count"] = len(new_baseline)
        self.save_config()
        # 基准重建后重新落实单扩展名锁定：删除UserChoice + HKCR默认=锁定应用，
        # 使锁定不受"以目前方式为基准"重建影响
        self._reapply_locked_defaults()
        log_event("ALL", "创建基准", "成功", f"模式={mode}, 扩展名数={len(new_baseline)}, 错误={errors}")
        return len(new_baseline)

    def _reapply_locked_defaults(self):
        """基准创建/重建后重新落实单扩展名锁定（锁定优先于基准）"""
        locked = self.config.get("locked_defaults", {}) or {}
        if not locked:
            return
        ok = 0
        for ext, progid in locked.items():
            try:
                force_delete_userchoice(ext)
                with winreg.CreateKeyEx(HKCR, ext, 0, KEY_SET_VALUE_64) as k:
                    winreg.SetValueEx(k, None, 0, winreg.REG_SZ, progid)
                try:
                    self.update_extension(ext, reason="锁定重落实")  # 同步基准为锁定态
                except Exception:
                    pass
                ok += 1
            except Exception:
                continue
        if ok:
            log_event("LOCK", "重建基准后重新锁定", "成功", f"{ok}/{len(locked)}个扩展名")

    def _clear_all_user_choice(self):
        """清除所有 UserChoice 键（用于默认模式）"""
        exts = reg_enum_subkeys(HKCU, USERCHOICE_BASE)
        count = 0
        for ext in exts:
            if ext.startswith("."):
                uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
                # 删除 Hash 和 ProgId
                reg_delete_value(HKCU, uc_path, "Hash")
                reg_delete_value(HKCU, uc_path, "ProgId")
                # 删除 UserChoice 项
                reg_delete_key(HKCU, uc_path)
                count += 1
        log_event("ALL", "清除UserChoice", "成功", f"清除{count}个")
        return count

    def _push_history(self):
        """将当前基准推入历史，保留最近5个版本"""
        if not os.path.exists(BASELINE_FILE):
            return
        try:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            hist_file = os.path.join(HISTORY_DIR, f"baseline_{ts}.json")
            shutil.copy2(BASELINE_FILE, hist_file)
            # 只保留最近 N 个（从配置读取，默认MAX_HISTORY_VERSIONS）
            max_ver = self.config.get("history_versions", MAX_HISTORY_VERSIONS)
            hist_files = sorted(
                [f for f in os.listdir(HISTORY_DIR) if f.startswith("baseline_") and f.endswith(".json")],
                reverse=True
            )
            for old in hist_files[max_ver:]:
                try:
                    os.remove(os.path.join(HISTORY_DIR, old))
                except OSError:
                    pass
        except OSError as e:
            logger.error(f"历史版本保存失败: {e}")

    def list_history(self):
        """列出历史版本"""
        if not os.path.exists(HISTORY_DIR):
            return []
        files = sorted(
            [f for f in os.listdir(HISTORY_DIR) if f.startswith("baseline_") and f.endswith(".json")],
            reverse=True
        )
        return files

    def restore_history(self, filename):
        """从历史版本恢复基准"""
        path = os.path.join(HISTORY_DIR, filename)
        if not os.path.exists(path):
            return False
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            self._push_history()
            with self._lock:
                self.baseline = data
            self.save()
            log_event("ALL", "恢复历史基准", "成功", filename)
            return True
        except (json.JSONDecodeError, OSError) as e:
            log_event("ALL", "恢复历史基准", "失败", str(e))
            return False

    def update_extension(self, ext, reason="用户单次同意"):
        """
        更新单个扩展名的基准（用户单次同意或锁定同步等场景调用）。
        同时推入历史版本。
        """
        self._push_history()
        with self._lock:
            self.baseline[ext] = snapshot_extension(ext)
        self.save()
        log_event(ext, "更新基准", "成功", reason)
        return True

    def update_selected_extensions(self, ext_list):
        """批量更新选中扩展名的基准（对比选择后调用）"""
        self._push_history()
        count = 0
        with self._lock:
            for ext in ext_list:
                try:
                    self.baseline[ext] = snapshot_extension(ext)
                    count += 1
                except Exception:
                    pass
        self.save()
        log_event("SYSTEM", "批量更新基准", "成功", f"更新{count}/{len(ext_list)}个扩展名")
        return count

    def clear_userchoice(self, ext):
        """
        将基准中该扩展名的 UserChoice 项设为 None。
        因 Windows 保护 UserChoice 拒绝写入，删除键后需同步更新基准，
        避免后续扫描重复检测"缺失"。
        """
        changed = False
        with self._lock:
            if ext in self.baseline:
                for key in ("userchoice_progid", "userchoice_hash"):
                    if key in self.baseline[ext]:
                        if self.baseline[ext][key].get("value") is not None:
                            self.baseline[ext][key]["value"] = None
                            self.baseline[ext][key]["type"] = None
                            changed = True
        if changed:
            self.save()
            log_event(ext, "UserChoice", "基准已清除", "Windows保护拒绝写入,删除键后同步基准")
        return changed

    def get_protected_extensions(self):
        with self._lock:
            return list(self.baseline.keys())

    def get_baseline_item(self, ext, key):
        with self._lock:
            return self.baseline.get(ext, {}).get(key)


# ============================================================
# 更改历史记录管理器
# ============================================================
class ChangeHistoryManager:
    """记录所有扩展名关联更改，支持回看和当前状态检测"""
    MAX_RECORDS = 500

    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.history_file = os.path.join(data_dir, "change_history.json")
        self.records = []
        self.audit_level = "normal"
        self._load()

    def set_audit_level(self, level):
        if level in ("minimal", "normal", "detailed", "full"):
            self.audit_level = level

    def _load(self):
        try:
            if os.path.exists(self.history_file):
                with open(self.history_file, "r", encoding="utf-8") as f:
                    self.records = json.load(f)
        except Exception:
            self.records = []

    def _save(self):
        try:
            if len(self.records) > self.MAX_RECORDS:
                self.records = self.records[-self.MAX_RECORDS:]
            with open(self.history_file, "w", encoding="utf-8") as f:
                json.dump(self.records, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _normalize_source(self, source=None):
        if not source:
            return {
                "process_name": "unknown",
                "process_path": "",
                "command_line": "",
                "digital_signature": "unknown",
                "parent_process": "",
                "parent_path": "",
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "registry_path": "",
                "old_value": "",
                "new_value": "",
            }
        data = {
            "process_name": source.get("process_name") or "unknown",
            "process_path": source.get("process_path") or "",
            "command_line": source.get("command_line") or "",
            "digital_signature": source.get("digital_signature") or "unknown",
            "parent_process": source.get("parent_process") or "",
            "parent_path": source.get("parent_path") or "",
            "timestamp": source.get("timestamp") or time.strftime("%Y-%m-%d %H:%M:%S"),
            "registry_path": source.get("registry_path") or "",
            "old_value": source.get("old_value") or "",
            "new_value": source.get("new_value") or "",
        }
        return data

    def add_record(self, ext, tamperer, changes, action, result, source=None, audit_level=None):
        """添加一条更改记录
        action: auto_blocked / user_consent / detected_only
        result: success / fail / partial
        source: 进程/注册表来源追踪信息
        """
        src = self._normalize_source(source)
        level = self.audit_level
        # 根据记录级别裁剪source信息
        if level == "minimal":
            src = {"process_name": src.get("process_name", "unknown")}
        elif level == "normal":
            src = {k: src.get(k) for k in ("process_name", "process_path", "timestamp")}
        elif level == "detailed":
            src = {k: src.get(k) for k in ("process_name", "process_path", "command_line", "parent_process", "timestamp")}
        # full: 保留全部
        record = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ext": ext,
            "tamperer": tamperer or "未知",
            "changes": changes,
            "action": action,
            "result": result,
            "audit_level": level,
            "source": src,
        }
        self.records.append(record)
        self._save()

    def get_records(self, ext=None, limit=100):
        """获取更改记录，可按扩展名筛选"""
        if ext:
            filtered = [r for r in self.records if r["ext"] == ext]
        else:
            filtered = self.records
        return filtered[-limit:]

    def export_records(self, path):
        """导出审计日志为 JSON 文件"""
        payload = {
            "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "records": self.records,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        return True

    def clear(self):
        self.records = []
        self._save()


# ============================================================
# 更改检测与恢复引擎
# ============================================================
class ProtectionEngine:
    ITEM_LABELS = {
        "hkcr_ext": "HKCR扩展名关联",
        "hkcu_ext": "HKCU扩展名关联",
        "hklm_ext": "HKLM扩展名关联",
        "userchoice_progid": "UserChoice ProgId",
        "userchoice_hash": "UserChoice Hash",
        "hkcr_command": "HKCR打开命令",
        "hkcu_command": "HKCU打开命令",
        "new_progid_command": "新ProgId植入命令",
    }

    # 关联扩展名映射：更改一个时可能同时更改其他（共享同一文件类型）
    RELATED_EXTS = {
        ".jpg": [".jpeg", ".jpe", ".jfif"],
        ".jpeg": [".jpg", ".jpe", ".jfif"],
        ".jpe": [".jpg", ".jpeg", ".jfif"],
        ".jfif": [".jpg", ".jpeg", ".jpe"],
        ".htm": [".html"],
        ".html": [".htm"],
        ".mpg": [".mpeg", ".mpe"],
        ".mpeg": [".mpg", ".mpe"],
        ".mpe": [".mpg", ".mpeg"],
        ".tif": [".tiff"],
        ".tiff": [".tif"],
        ".3gp": [".3g2", ".3gpp", ".3gp2"],
        ".3g2": [".3gp", ".3gpp", ".3gp2"],
        ".3gpp": [".3gp", ".3g2", ".3gp2"],
        ".3gp2": [".3gp", ".3g2", ".3gpp"],
        ".m4a": [".m4b", ".m4p", ".m4r"],
        ".m4b": [".m4a", ".m4p", ".m4r"],
        ".m4p": [".m4a", ".m4b", ".m4r"],
        ".ogg": [".oga", ".ogv", ".ogx", ".ogm"],
        ".oga": [".ogg", ".ogv", ".ogx", ".ogm"],
        ".ogv": [".ogg", ".oga", ".ogx", ".ogm"],
        ".ts": [".m2ts", ".m2t", ".mts", ".tts"],
        ".m2ts": [".ts", ".m2t", ".mts", ".tts"],
        ".m2t": [".ts", ".m2ts", ".mts", ".tts"],
        ".mts": [".ts", ".m2ts", ".m2t", ".tts"],
        ".avi": [".divx"],
        ".divx": [".avi"],
        ".flv": [".f4v"],
        ".f4v": [".flv"],
        ".svg": [".svgz"],
        ".svgz": [".svg"],
        ".wav": [".wave"],
        ".wave": [".wav"],
        ".mov": [".movie"],
        ".movie": [".mov"],
        ".bmp": [".dib"],
        ".dib": [".bmp"],
        ".txt": [".text"],
        ".text": [".txt"],
    }

    @classmethod
    def get_related_exts(cls, ext):
        """获取关联扩展名列表（含自身）"""
        ext = ext.lower()
        related = set(cls.RELATED_EXTS.get(ext, []))
        related.add(ext)
        return related

    def __init__(self, baseline_mgr):
        self.baseline = baseline_mgr
        self._lock = threading.Lock()
        self.paused = False
        self.allowed_this_cycle = set()  # 本周期用户同意的扩展名
        self.cooldown = {}  # ext -> timestamp, 冷却期内静默恢复不弹窗
        self._uc_fail_count = {}  # ext -> UserChoice恢复连续失败次数
        self.UC_FAIL_THRESHOLD = 3  # 连续失败次数阈值，超过则判定Hash过期

    def is_in_cooldown(self, ext):
        """检查扩展名是否在冷却期内"""
        ts = self.cooldown.get(ext)
        if ts and (time.time() - ts) < COOLDOWN_SECONDS:
            return True
        return False

    def set_cooldown(self, ext):
        """设置扩展名冷却时间"""
        self.cooldown[ext] = time.time()

    def clear_cooldown(self, ext):
        """清除扩展名冷却时间（用户同意时调用）"""
        self.cooldown.pop(ext, None)

    def record_uc_failure(self, ext):
        """记录 UserChoice 恢复失败，返回是否达到阈值（Hash过期判定）"""
        self._uc_fail_count[ext] = self._uc_fail_count.get(ext, 0) + 1
        return self._uc_fail_count[ext] >= self.UC_FAIL_THRESHOLD

    def reset_uc_failure(self, ext):
        """重置 UserChoice 恢复失败计数（恢复成功时调用）"""
        self._uc_fail_count.pop(ext, None)

    def handle_uc_hash_expiry(self, ext):
        """
        UserChoice Hash 过期降级恢复（无 Hash 恢复）：
        Windows 会校验并删除无效 Hash 的 UserChoice 键，此时恢复 UserChoice
        永远不可能成功（Hash 算法随系统版本变化）。降级策略保证打开方式可控：
        1) 写 HKCR\\.ext 默认值 = 基准 ext（TI 下=HKLM 部分），并删除用户
           HKCU\\Software\\Classes\\.ext 默认值覆盖，让 HKCR 默认真实生效
        2) OpenWithProgids 加入基准 ProgId（保持"打开方式"可选列表完整）
        3) 删除 UserChoice 键（如有残留，避免半失效状态）
        4) 基准 UserChoice 置 None（接受无 UserChoice 状态）
        返回 True 表示已处理。
        """
        with self._lock:
            bl = self.baseline.baseline.get(ext)
            if not bl:
                return False
            # 1) 无 Hash 恢复：HKCR ext 默认 = 基准值
            bl_ext = bl.get("hkcr_ext", {})
            bl_ext_val = bl_ext.get("value")
            if bl_ext_val:
                try:
                    reg_write_value(HKCR, ext, "", bl_ext_val,
                                    bl_ext.get("type", winreg.REG_SZ))
                except Exception:
                    pass
                # TI 下 HKCR 不含用户 HKCU\\Software\\Classes 覆盖：
                # 删除用户级默认值覆盖，让 HKCR 默认真实生效
                try:
                    reg_delete_value(HKCU, "Software\\Classes\\" + ext, "")
                except Exception:
                    pass
            # 2) OpenWithProgids 补基准 ProgId（保持"打开方式"可选列表）
            bl_prog = None
            for k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext"):
                it = bl.get(k)
                if it and it.get("value"):
                    bl_prog = it["value"]
                    break
            if bl_prog:
                try:
                    reg_write_value(HKCU, f"Software\\Classes\\{ext}\\OpenWithProgids",
                                    bl_prog, "", winreg.REG_SZ)
                except Exception:
                    pass
            # 3) 删除 UserChoice 键（如有残留）
            try:
                force_delete_userchoice(ext)
            except Exception:
                pass
            # 4) 基准 UserChoice 置 None（接受无 UserChoice 状态）
            changed = False
            for key in ("userchoice_progid", "userchoice_hash"):
                item = bl.get(key)
                if item and item.get("value") is not None:
                    item["value"] = None
                    item["type"] = None
                    changed = True
            if changed:
                self.baseline.save()
                log_event(ext, "UserChoice", "Hash过期降级",
                          f"无Hash恢复: HKCR默认={bl_ext_val} OpenWith={bl_prog}")
        # 确保 HKCR/.ext 默认值正确（系统回退关联）
        hkcr_val = read_hkcr_effective(ext, "")[0]
        if hkcr_val:
            log_event(ext, "关联", "回退", f"使用HKCR默认:{hkcr_val}")
        self.reset_uc_failure(ext)
        return True

    def check_extension(self, ext):
        """
        检查单个扩展名是否被更改。
        保护逻辑采用统一的“基准快照 vs 当前注册表值”比较；
        对 UserChoice / command 采取更稳妥的豁免规则，避免 Windows 自动重建、
        Hash 重计算等导致的误报，同时补充检测“新 ProgId command”。
        """
        bl = self.baseline.baseline.get(ext)
        if not bl:
            return []

        bl_uc_progid = bl.get("userchoice_progid", {}).get("value")
        bl_uc_hash = bl.get("userchoice_hash", {}).get("value")
        uc_baseline_none = (bl_uc_progid is None and bl_uc_hash is None)

        hkcr_default = read_hkcr_effective(ext, "")[0]
        uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
        cur_uc_progid = reg_read_value(HKCU, uc_path, "ProgId")[0]
        cur_uc_hash = reg_read_value(HKCU, uc_path, "Hash")[0]
        uc_is_system_default = (
            uc_baseline_none and cur_uc_progid is not None
            and hkcr_default is not None and cur_uc_progid == hkcr_default
        )

        mismatches = []
        cur_uc_progid_for_hash = reg_read_value(HKCU, uc_path, "ProgId")[0]
        uc_progid_matches = (cur_uc_progid_for_hash == bl_uc_progid)

        # 用快照遍历，避免并发(主线程update_extension等)修改bl时
        # 抛 "dictionary changed size during iteration"
        for key, bl_item in list(bl.items()):
            if key == "new_progid_command" or not isinstance(bl_item, dict):
                continue

            if not bl_item.get("read_ok", True):
                # 快照时该位置读取失败（权限不足/重映射盲区，root='?' 或 read_ok=False），
                # 基准值本身不可信：跳过检测，避免把"读不到"误报为"被篡改"
                continue

            if uc_is_system_default and key in ("userchoice_progid", "userchoice_hash"):
                continue

            if key == "userchoice_hash" and uc_progid_matches and bl_uc_progid is not None:
                continue

            root_name = bl_item.get("root")
            if key in ("userchoice_progid", "userchoice_hash"):
                # UserChoice 路径固定；基线键不存在时 root='?'，此前会被整体跳过，
                # 导致"从无到有"的 UserChoice 篡改永远检测不到。这里固定读取。
                uc_path_fixed = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
                uc_name = "ProgId" if key == "userchoice_progid" else "Hash"
                cur_val, cur_type = reg_read_value(HKCU, uc_path_fixed, uc_name)
            else:
                if root_name is None:
                    continue
                root = _get_root(str(root_name))
                if root is None:
                    # 兼容旧快照 root='?'（HKCU 位置）：按 key 名推导根，
                    # 否则 hkcu_ext/hkcu_command 等用户级位置永远不检测
                    root = _get_root(_key_root_name(key))
                    if root is None:
                        continue
                path = bl_item.get("path", "")
                if not path:
                    continue
                name = bl_item.get("name", "")
                if str(root_name) == "HKCR" and HKCU_REMAPPED:
                    # TI 下 HKCR 不含用户 HKCU\Software\Classes 覆盖，用合并视图
                    cur_val, cur_type = read_hkcr_effective(path, name)
                else:
                    cur_val, cur_type = reg_read_value(root, path, name)

            if key == "userchoice_progid" and cur_val is None and cur_uc_progid is not None:
                cur_val = cur_uc_progid
                cur_type = 1
            elif key == "userchoice_hash" and cur_val is None and cur_uc_hash is not None:
                cur_val = cur_uc_hash
                cur_type = 1

            bl_val = bl_item.get("value")
            bl_type = bl_item.get("type")
            if cur_val is None:
                # UserChoice 键丢失必须报不一致：基准有 UserChoice 值而键当前不存在，
                # 说明恢复流程"删除→重建"后键未建回、或写入的 Hash 被 Windows 校验删除、
                # 或键被外部删除。若此处跳过，恢复会被"假验证通过"掩盖——实际关联已
                # 回退系统默认，用户看到"恢复/同意不生效"。其他键当前无值视为
                # 软件卸载等正常状态，不报，避免卸载误报死循环。
                if key in ("userchoice_progid", "userchoice_hash") and bl_val is not None:
                    mismatches.append((key, bl_val, None, None))
                continue
            if not self._values_equal(bl_val, cur_val, bl_type, cur_type):
                mismatches.append((key, bl_val, cur_val, cur_type))

        bl_prog_id = None
        for key in ("userchoice_progid", "hkcu_ext", "hkcr_ext", "hklm_ext"):
            item = bl.get(key)
            if item and item.get("value"):
                bl_prog_id = item["value"]
                break

        cur_prog_id = get_prog_id(ext)
        if cur_prog_id and bl_prog_id and cur_prog_id != bl_prog_id:
            for root_name, reg_path in (
                ("HKCU", f"Software\\Classes\\{cur_prog_id}\\shell\\open\\command"),
                ("HKCR", f"{cur_prog_id}\\shell\\open\\command"),
                ("HKLM", f"SOFTWARE\\Classes\\{cur_prog_id}\\shell\\open\\command"),
            ):
                root = _get_root(root_name)
                if root is None:
                    continue
                if root_name == "HKCR" and HKCU_REMAPPED:
                    cmd_val, _ = read_hkcr_effective(reg_path, "")
                else:
                    cmd_val, _ = reg_read_value(root, reg_path, "")
                if cmd_val is not None:
                    mismatches.append(("new_progid_command", f"(基准:{bl_prog_id})",
                                       f"{root_name} {cur_prog_id} -> {cmd_val}", None))

        return mismatches

    def _values_equal(self, v1, v2, t1, t2):
        """比较两个注册表值是否相等"""
        if v1 is None and v2 is None:
            return True
        if v1 is None or v2 is None:
            return False
        # 字符串比较（忽略末尾空字符差异）
        if isinstance(v1, str) and isinstance(v2, str):
            return v1.rstrip('\x00') == v2.rstrip('\x00')
        return v1 == v2

    def recover_extension(self, ext, mismatches):
        """
        恢复单个扩展名到基准值。
        UserChoice 采用“删除键→重建→恢复 ProgId”的稳妥方案，
        command 位置优先恢复到基准值；如果基准为空则删除当前值，
        这样可以避免伪造路径、空项误判和重复恢复循环。
        返回 (success_count, fail_count, details)
        """
        # 单扩展名锁定优先（强锁定语义）：锁定表中的扩展名走专用恢复，
        # 恢复目标为 locked_defaults 中的锁定应用，而非基准值（锁定不受基准重建影响）
        try:
            _locked = (self.baseline.config or {}).get("locked_defaults", {}) or {}
        except Exception:
            _locked = {}
        lock_progid = _locked.get(ext)
        if lock_progid:
            return self._recover_locked(ext, lock_progid)

        bl = self.baseline.baseline.get(ext)
        if not bl:
            return 0, len(mismatches), ["基准不存在"]

        success = 0
        fail = 0
        details = []
        userchoice_recovered = False
        uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"

        # === 按链验收：恢复必须覆盖基准全部保护位置，而非仅 mismatches ===
        # check_extension 对"基准有值而当前键缺失"的非 UserChoice 位置采取豁免
        # （视为软件卸载/正常状态），这些位置的丢失不会进入 mismatches；若只恢复
        # mismatches，ProgId 被改（如 qwe→ewq）时 command 等位置可能漏恢复——
        # 用户看到"已恢复"但打开关联实际缺失（恢复/同意不生效的另一来源）。
        # 因此：当 mismatches 含任何 ProgId 载体位置（userchoice_progid /
        # hkcr_ext / hkcu_ext / hklm_ext）时，强制补齐恢复全部 command 位置；
        # 卸载场景（无 ProgId 载体变化）仍走豁免，不复活已卸载关联。
        has_progid_change = any(
            k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext")
            for k, _, _, _ in mismatches)
        recover_set = {m[0] for m in mismatches}
        if has_progid_change:
            # ProgId 载体被改：补齐 ext 3 位置 + command 3 位置。
            # ext 位置必须一起恢复：UserChoice 恢复若被 Windows 拒绝（Hash 无效）
            # 会删除 UserChoice 键回退到 ext 默认，若 ext 未恢复则回退到被篡改值。
            recover_set.update(("hkcr_ext", "hkcu_ext", "hklm_ext",
                                "hkcr_command", "hkcu_command", "hklm_command"))

        _RECOVER_ORDER = {
            "hkcr_ext": 0, "hkcu_ext": 1, "hklm_ext": 2,
            "userchoice_progid": 3, "userchoice_hash": 4,
            "hkcr_command": 5, "hkcu_command": 6, "hklm_command": 7,
        }
        for key in sorted(recover_set, key=lambda k: _RECOVER_ORDER.get(k, 9)):
            if key == "new_progid_command":
                details.append("新ProgId命令:已随ProgId恢复失效")
                continue

            if key in ("userchoice_progid", "userchoice_hash"):
                if not userchoice_recovered:
                    userchoice_recovered = True
                    bl_progid = bl.get("userchoice_progid", {})
                    bl_hash = bl.get("userchoice_hash", {})
                    if not (bl_progid.get("read_ok", True) and bl_hash.get("read_ok", True)):
                        # 基准 UserChoice 读取失败（盲区）：不能盲目写入可能错误的基准值
                        fail += 2
                        details.append("UserChoice:基准读取失败(盲区)，无法确认基准值，跳过恢复")
                        continue
                    has_progid = bl_progid.get("value") is not None
                    has_hash = bl_hash.get("value") is not None

                    if not has_progid and not has_hash:
                        del_ok, del_method = force_delete_userchoice(ext)
                        if del_ok:
                            success += 2
                            details.append(f"UserChoice:已删除({del_method})")
                        else:
                            fail += 2
                            details.append(f"UserChoice:删除失败({del_method})")
                    else:
                        uc_ok = True
                        uc_parts = []
                        # 先写后删（减少中间态暴露）：直接打开/创建 UserChoice 键写入
                        # ProgId + 重算 Hash 并读回验证；仅当 Windows 校验拒绝（Hash
                        # 无效被删键）时才删除键回退 ext 默认。（原实现先删键再重建，
                        # 删除瞬间系统回退 ext 默认——可能是被篡改值，短暂暴露）
                        try:
                            kh = winreg.CreateKeyEx(HKCU, uc_path, 0, KEY_ALL_ACCESS_64)
                            if has_progid:
                                winreg.SetValueEx(kh, "ProgId", 0, bl_progid["type"], bl_progid["value"])
                                uc_parts.append("ProgId已恢复")
                            # Hash 必须以当前时间戳重算：写回基准旧 Hash 会被 Windows 校验删除
                            # （UserChoice Hash 与 ext+SID+ProgId+FILETIME+UserExperience 绑定）
                            new_hash = None
                            if has_progid and bl_progid.get("value"):
                                new_hash = compute_userchoice_hash(ext, bl_progid["value"])
                            if new_hash:
                                winreg.SetValueEx(kh, "Hash", 0, winreg.REG_SZ, new_hash)
                                uc_parts.append("Hash已重算")
                            elif has_hash and bl_hash.get("value") is not None:
                                winreg.SetValueEx(kh, "Hash", 0, bl_hash["type"], bl_hash["value"])
                                uc_parts.append("Hash已恢复(旧值,可能被系统重置)")
                            winreg.CloseKey(kh)
                            # 写入后立即读回验证：Windows 校验 UserChoice Hash 无效时
                            # 会删除整个键或 Hash 值——写入"成功"但实际未生效（12:15:13
                            # 实锤：ProgId已恢复/Hash已重算 但验证失败、键随后被删）。
                            # 检测到未生效 → 删除键回退 ext 默认（ext 位置已随
                            # has_progid_change 加入 recover_set 恢复为基准）。
                            try:
                                v_progid, _ = reg_read_value(HKCU, uc_path, "ProgId")
                                v_hash, _ = reg_read_value(HKCU, uc_path, "Hash")
                                if has_progid and (v_progid != bl_progid["value"] or not v_hash):
                                    raise OSError("UserChoice写入被Windows校验拒绝(Hash无效)")
                            except OSError:
                                uc_ok = False
                                uc_parts.append("写入被拒,键已删除回退HKCR")
                                try:
                                    force_delete_userchoice(ext)
                                except Exception:
                                    pass
                        except OSError as e:
                            uc_ok = False
                            uc_parts.append(f"写入失败:{e}")

                        if uc_ok:
                            success += 2
                            details.append(f"UserChoice:{'/'.join(uc_parts) if uc_parts else 'OK'}")
                        else:
                            fail += 2
                            details.append(f"UserChoice:{'/'.join(uc_parts) if uc_parts else '失败'}")
                # === FileExts 残留清理 ===
                # UserChoice 删除/写回后，Windows 双击解析会回退到
                # FileExts\<ext>\OpenWithList 的 MRU（最近使用记录，如 NOTEPAD.EXE）
                # 或 OpenWithProgids 残留条目（如 json_auto_file），导致
                # "注册表已恢复一致、深层扫描无异常，但双击仍打开篡改程序"
                # （10-16 实锤：恢复后 FileExts\.json\OpenWithList 仍有
                #  NOTEPAD.EXE + OPSTcontroller.exe，双击=记事本）。
                try:
                    _fe_base = f"{USERCHOICE_BASE}\\{ext}"
                    _cleaned_fe = []
                    if reg_delete_key(HKCU, _fe_base + "\\OpenWithList"):
                        _cleaned_fe.append("OpenWithList已清")
                    if reg_delete_key(HKCU, _fe_base + "\\OpenWithProgids"):
                        _cleaned_fe.append("OpenWithProgids已清")
                    if _cleaned_fe:
                        details.append("FileExts:" + "/".join(_cleaned_fe))
                except Exception as e:
                    details.append(f"FileExts:清理失败({e})")
                continue

            bl_item = bl.get(key)
            if not isinstance(bl_item, dict):
                fail += 1
                details.append(f"{key}:基准项缺失")
                continue

            if not bl_item.get("read_ok", True):
                # 快照时该位置读取失败（权限/重映射盲区）：不知道基准值应是什么，
                # 不能盲目写入（可能覆盖真实状态），跳过并明确警告
                fail += 1
                details.append(f"{self.ITEM_LABELS.get(key, key)}:基准读取失败(盲区)，无法确认基准值，跳过恢复")
                continue

            root_name = bl_item.get("root") or "?"
            root = _get_root(str(root_name))
            if root is None:
                # 兼容旧快照 root='?'（HKCU 位置）：按 key 名推导
                root = _get_root(_key_root_name(key))
                if root is None:
                    fail += 1
                    details.append(f"{self.ITEM_LABELS.get(key, key)}:root无效({root_name})")
                    continue

            path = bl_item.get("path", "")
            name = bl_item.get("name", "")
            target_val = bl_item.get("value")
            target_type = bl_item.get("type")
            if not path:
                details.append(f"{self.ITEM_LABELS.get(key, key)}:无效路径，跳过恢复")
                continue

            if target_val is None and target_type is None:
                del_ok = reg_delete_value(root, path, name)
                extra_del = ""
                if del_ok and str(root_name) == "HKCR" and HKCU_REMAPPED:
                    if reg_delete_value(HKCU, "Software\\Classes\\" + path, name):
                        extra_del = "(含用户HKCU)"
                if del_ok:
                    success += 1
                    details.append(f"{self.ITEM_LABELS.get(key, key)}:已删除{extra_del}")
                else:
                    fail += 1
                    details.append(f"{self.ITEM_LABELS.get(key, key)}:删除失败")
            else:
                write_ok = reg_write_value(root, path, name, target_val, target_type)
                extra_note = ""
                if write_ok and str(root_name) == "HKCR" and HKCU_REMAPPED:
                    # TI 下 HKCR 不含用户 HKCU\Software\Classes 覆盖；
                    # 同步写/删用户 HKCU 保证恢复值真实生效
                    user_path = "Software\\Classes\\" + path
                    if reg_write_value(HKCU, user_path, name, target_val, target_type):
                        extra_note = "(含用户HKCU)"
                if write_ok:
                    success += 1
                    details.append(f"{self.ITEM_LABELS.get(key, key)}:已恢复{extra_note}")
                else:
                    fail += 1
                    details.append(f"{self.ITEM_LABELS.get(key, key)}:恢复失败(权限不足?)")

        # === 残留 ProgId 清理 ===
        # 恢复后若当前 ProgId 仍与基准不一致（如 qwe→ewq 场景下 ewq 的
        # shell\open\command 键残留），删除残留 command 键，保证验收口径
        # "7 个位置全部恢复为基准所记录"。
        try:
            bl_progid_for_clean = None
            for k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext"):
                item = bl.get(k)
                if item and item.get("value"):
                    bl_progid_for_clean = item["value"]
                    break
            cur_progid_after = get_prog_id(ext)
            if (cur_progid_after and bl_progid_for_clean
                    and str(cur_progid_after).lower() != str(bl_progid_for_clean).lower()):
                for root_name, reg_path in (
                    ("HKCR", f"{cur_progid_after}\\shell\\open\\command"),
                    ("HKCU", f"Software\\Classes\\{cur_progid_after}\\shell\\open\\command"),
                    ("HKLM", f"SOFTWARE\\Classes\\{cur_progid_after}\\shell\\open\\command"),
                ):
                    root = _get_root(root_name)
                    if root is None:
                        continue
                    try:
                        if reg_delete_value(root, reg_path, ""):
                            success += 1
                            details.append(f"残留ProgId命令:已删除({root_name})")
                        else:
                            fail += 1
                            details.append(f"残留ProgId命令:删除失败({root_name})")
                    except Exception:
                        pass
        except Exception:
            pass

        return success, fail, details

    def _recover_locked(self, ext, lock_progid):
        """锁定扩展名专用恢复（强锁定语义，恢复目标=锁定应用而非基准值）：
        1) 删除 UserChoice（其 Hash 与锁定 ProgId 不匹配会失效，删除后系统回退到 HKCR 默认）
        2) HKCR\\ext 默认值 = 锁定应用（无 Hash 限制，资源管理器无 UserChoice 时回退到此）
        3) OpenWithProgids 加入锁定应用（保持可选打开列表完整）
        4) 同步基准为该扩展名当前态，保证后续验证与监控口径一致
        返回 (success_count, fail_count, details)
        """
        # 0) 锁定目标兼容：支持直接程序路径（C:\\Apps\\foo.exe），
        #    转换为 Applications\\foo.exe 并确保其 shell\\open\\command 指向该程序
        raw_target = lock_progid
        progid_target = _lock_target_to_progid(lock_progid)
        if progid_target != raw_target:
            try:
                app_cmd = rf"Applications\{os.path.basename(raw_target)}\shell\open\command"
                with winreg.CreateKeyEx(HKCR, app_cmd, 0, KEY_SET_VALUE_64) as k:
                    winreg.SetValueEx(k, None, 0, winreg.REG_SZ,
                                      f'"{raw_target}" "%1"')
                with winreg.CreateKeyEx(HKCU, f"Software\\Classes\\{app_cmd}", 0, KEY_SET_VALUE_64) as k:
                    winreg.SetValueEx(k, None, 0, winreg.REG_SZ,
                                      f'"{raw_target}" "%1"')
            except OSError as e:
                logger.warning(f"锁定 {ext} 注册 Applications 命令失败: {e}")
        lock_progid = progid_target
        success = 0
        fail = 0
        details = []
        # 1) 删除 UserChoice（其 Hash 与锁定 ProgId 不匹配会失效，删除后系统回退到 HKCR 默认）
        #    AppX 动态 ProgId 特例：若锁定目标就是当前 UserChoice 的 ProgId（如将 .png
        #    锁定为照片应用），UserChoice 本身即有效激活项，删除反而可能使动态 AppX
        #    ProgId 在无 UserChoice 时无法激活，故保留 UserChoice（锁定=保持现状）。
        skip_del_uc = False
        if str(lock_progid).lower().startswith("appx"):
            try:
                cur_uc = reg_read_value(
                    HKCU, f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "ProgId")[0]
                if cur_uc and str(cur_uc).lower() == str(lock_progid).lower():
                    skip_del_uc = True
            except Exception:
                pass
        try:
            if skip_del_uc:
                success += 1
                details.append("UserChoice:保留(与锁定目标一致)")
            else:
                del_ok, del_method = force_delete_userchoice(ext)
                if del_ok:
                    success += 1
                    details.append(f"UserChoice:已删除({del_method})")
                else:
                    fail += 1
                    details.append(f"UserChoice:删除失败({del_method})")
        except Exception as e:
            fail += 1
            details.append(f"UserChoice:异常({e})")
        # 2) HKCR\ext 默认值 = 锁定应用
        try:
            with winreg.CreateKeyEx(HKCR, ext, 0, KEY_SET_VALUE_64) as k:
                winreg.SetValueEx(k, None, 0, winreg.REG_SZ, lock_progid)
            success += 1
            details.append("HKCR默认:已设为锁定应用")
        except OSError as e:
            fail += 1
            details.append(f"HKCR默认:写入失败({e})")
        # 2b) 用户级覆盖 HKCU\Software\Classes\ext 默认值 = 锁定应用
        #     （普通令牌程序篡改关联时通常经 HKCU\Software\Classes 覆盖生效，
        #      仅写 HKCR 会被用户级覆盖遮蔽，必须同步修正该覆盖键）
        try:
            uc_cls = f"Software\\Classes\\{ext}"
            with winreg.CreateKeyEx(HKCU, uc_cls, 0, KEY_SET_VALUE_64) as k:
                winreg.SetValueEx(k, None, 0, winreg.REG_SZ, lock_progid)
            success += 1
            details.append("HKCU覆盖:已设为锁定应用")
        except OSError as e:
            fail += 1
            details.append(f"HKCU覆盖:写入失败({e})")
        # 2c) 清理用户级覆盖残留的 shell\open\command（避免锁定应用被旧命令绕过）
        def _del_tree(root, path):
            try:
                k = winreg.OpenKey(root, path, 0, KEY_SET_VALUE_64)
                try:
                    subkeys = []
                    i = 0
                    while True:
                        try:
                            subkeys.append(winreg.EnumKey(k, i))
                            i += 1
                        except OSError:
                            break
                    for sk in subkeys:
                        _del_tree(root, f"{path}\\{sk}")
                finally:
                    winreg.CloseKey(k)
                winreg.DeleteKey(root, path)
                return True
            except OSError:
                return False
        try:
            uc_cmd = f"Software\\Classes\\{ext}\\shell"
            if _del_tree(HKCU, uc_cmd):
                details.append("HKCU命令:已清理残留")
            else:
                details.append("HKCU命令:无残留")
        except Exception:
            pass
        # 3) OpenWithProgids 加入锁定应用（非关键，失败不影响主恢复）
        try:
            owp = f"{ext}\\OpenWithProgids"
            with winreg.CreateKeyEx(HKCR, owp, 0, KEY_SET_VALUE_64) as k:
                winreg.SetValueEx(k, lock_progid, 0, winreg.REG_SZ, "")
            success += 1
            details.append("OpenWithProgids:已加入锁定应用")
        except OSError as e:
            logger.warning(f"锁定恢复: {ext} OpenWithProgids 写入失败: {e}")
            details.append(f"OpenWithProgids:写入失败({e})")
        # 4) 同步基准为该扩展名当前态（无UserChoice + HKCR=锁定），验证与监控口径一致
        try:
            self.baseline.update_extension(ext, reason="锁定同步")
            details.append("基准:已同步锁定态")
        except Exception as e:
            details.append(f"基准:同步失败({e})")
        return success, fail, details

    def scan_all(self):
        """
        全量扫描所有受保护扩展名。
        返回 dict: ext -> mismatches list
        """
        results = {}
        exts = self.baseline.get_protected_extensions()
        for ext in exts:
            mismatches = self.check_extension(ext)
            if mismatches:
                results[ext] = mismatches
        return results

    def deep_scan(self):
        """
        深层扫描：遍历注册表，检测基准外的新增扩展名关联篡改，
        以及基准内扩展名的不一致性。
        返回 (inconsistencies, new_extensions)
        """
        inconsistencies = self.scan_all()

        # 检测是否有新出现的扩展名不在基准中（可能被恶意软件注册）
        current_exts = set(enumerate_all_extensions())
        baseline_exts = set(self.baseline.get_protected_extensions())
        new_exts = current_exts - baseline_exts

        # 过滤：只报告有 UserChoice 或 open command 的新扩展名（可能是篡改）
        suspicious_new = []
        for ext in new_exts:
            has_uc = reg_read_value(HKCU, f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "ProgId")[0] is not None
            prog_id = get_prog_id(ext)
            has_cmd = False
            if prog_id:
                if HKCU_REMAPPED:
                    has_cmd = read_hkcr_effective(f"{prog_id}\\shell\\open\\command", "")[0] is not None
                else:
                    has_cmd = reg_read_value(HKCR, f"{prog_id}\\shell\\open\\command", "")[0] is not None
            if has_uc or has_cmd:
                suspicious_new.append(ext)

        # 额外补充：扫描无效关联/缺失项，避免“看起来正常但实际关联已损坏”的隐藏问题
        invalid_pairs = self.scan_invalid_associations()
        for ext, reason in invalid_pairs:
            if ext not in inconsistencies:
                inconsistencies[ext] = [("invalid_association", None, reason, None)]
        return inconsistencies, suspicious_new

    def scan_invalid_associations(self, ext=None):
        """扫描无效关联、缺失键和破损命令项。返回 [(ext, reason), ...]"""
        issues = []
        targets = [ext] if ext else self.baseline.get_protected_extensions()
        for ext_name in targets:
            bl = self.baseline.baseline.get(ext_name, {})
            if not bl:
                continue
            # 缺失项：基准存在，但当前键已不存在（快照遍历防并发修改）
            for key, item in list(bl.items()):
                if not isinstance(item, dict):
                    continue
                path = item.get("path")
                if not path:
                    continue
                root_name = item.get("root")
                if root_name is None:
                    continue
                root = _get_root(str(root_name))
                if root is None:
                    continue
                name = item.get("name", "")
                value = item.get("value")
                cur_val, _ = reg_read_value(root, path, name)
                if cur_val is None:
                    # 当前键值不存在（对应软件未安装/已卸载）= 正常状态，不视为缺失
                    continue
            # 无效关联：UserChoice ProgId 指向不存在的 ProgId 或命令键空值
            # （软件卸载/未安装的残留键视为正常状态，不报无效关联——
            #  用户原则：当前没有实际关联=正常；只有“关联被改成其他程序”才算异常）
            continue
        return issues


# ============================================================
# 右下角通知 (更改通知 + 单次同意 + 15秒默认阻止)
# ============================================================
class NotificationToast:
    """右下角滑出通知，非模态，超时后默认阻止。
    三个操作按钮：单次同意 / 关闭弹窗1分钟 / 永久关闭"""
    TOAST_WIDTH = 440
    TOAST_HEIGHT = 300
    MARGIN = 50  # 离屏幕底部距离，调高让弹窗位置更高
    GAP = 10

    def __init__(self, parent, ext, mismatches, recover_result, on_consent, on_close,
                 on_pause_min, on_forever, on_show_main, y_offset=0, x_offset=0,
                 timeout=None, tamperer_name=None, ask_first=False):
        self.ext = ext
        self.mismatches = mismatches
        self.recover_result = recover_result
        self.ask_first = ask_first
        self.on_consent = on_consent
        self.on_close = on_close
        self.on_pause_min = on_pause_min
        self.on_forever = on_forever
        self.on_show_main = on_show_main
        self.y_offset = y_offset
        self.x_offset = x_offset
        self.timeout = timeout if timeout and timeout > 0 else NOTIFY_TIMEOUT
        self.remaining = self.timeout
        self._closed = False
        self.close_reason = None  # "consent" / "timeout" / "close" / "pause_min" / "forever"
        self.tamperer_name = tamperer_name
        self._build_ui(parent)

    def _build_ui(self, parent):
        self.win = tk.Toplevel(parent)
        self.win.overrideredirect(True)  # 无边框
        self.win.attributes("-topmost", True)
        self.win.attributes("-alpha", 0.92)  # 整体透明
        self.win.configure(bg="#2c3e50")

        # 计算右下角位置（堆叠时每个向左上偏移）
        sw = self.win.winfo_screenwidth()
        sh = self.win.winfo_screenheight()
        self.target_y = sh - self.TOAST_HEIGHT - self.MARGIN - self.y_offset
        x = sw - self.TOAST_WIDTH - self.MARGIN - self.x_offset
        # 初始位置在屏幕外（下方），用于滑入动画
        self.win.geometry(f"{self.TOAST_WIDTH}x{self.TOAST_HEIGHT}+{x}+{sh}")

        # 顶部红色警示线（起吸引作用）
        top_bar = tk.Frame(self.win, bg="#e74c3c", height=5)
        top_bar.pack(fill="x")
        top_bar.pack_propagate(False)

        # 内容区（深灰透明感）
        content = tk.Frame(self.win, bg="#34495e")
        content.pack(fill="both", expand=True, padx=14, pady=(10, 6))

        # 标题行：谁改了什么（长文本自动换行）
        title_frame = tk.Frame(content, bg="#34495e")
        title_frame.pack(fill="x")
        try:
            title_text = _human_change_text(self.ext, self.mismatches, self.tamperer_name)
        except Exception:
            title_text = f"[{self.tamperer_name}] 更改了 {self.ext}" if self.tamperer_name else f"{self.ext} 被更改"
        tk.Label(title_frame, text=title_text,
                 font=("微软雅黑", 11, "bold"), fg="#ecf0f1",
                 bg="#34495e", anchor="w", justify="left", wraplength=390
                 ).pack(side="left")
        self.timer_label = tk.Label(title_frame, text=f"{self.remaining}秒后默认阻止",
                                     font=("微软雅黑", 8), fg="#95a5a6", bg="#34495e")
        self.timer_label.pack(side="right")

        # 更改详情：具体改了什么（最多2项，避免按钮被挤出）
        detail_parts = []
        for key, bl_val, cur_val, _ in self.mismatches[:2]:
            label = ProtectionEngine.ITEM_LABELS.get(key, key)
            detail_parts.append(f"{label}: {bl_val}→{cur_val}")
        detail_text = "；".join(detail_parts)
        if len(self.mismatches) > 2:
            detail_text += f" 等{len(self.mismatches)}项"
        tk.Label(content, text=detail_text,
                 font=("微软雅黑", 8), fg="#bdc3c7", bg="#34495e",
                 anchor="w", wraplength=400, justify="left").pack(fill="x", pady=(6, 0))

        # 操作 + 结果（先询问模式：尚未恢复，等待用户决定）
        success, fail, details = self.recover_result
        if self.ask_first:
            action_text = "操作：待处理"
            result_text = "同意=接受此次更改；超时将自动恢复"
            result_color = "#f39c12"
        elif fail == 0:
            action_text = "操作：已恢复"
            result_text = "成功"
            result_color = "#2ecc71"
        else:
            action_text = "操作：已恢复"
            result_text = f"失败({success}成功/{fail}失败)"
            result_color = "#e67e22"
        result_frame = tk.Frame(content, bg="#34495e")
        result_frame.pack(fill="x", pady=(8, 0))
        tk.Label(result_frame, text=action_text,
                 font=("微软雅黑", 9), fg="#ecf0f1", bg="#34495e").pack(side="left")
        tk.Label(result_frame, text=f"  结果：{result_text}",
                 font=("微软雅黑", 10, "bold"), fg=result_color, bg="#34495e").pack(side="left")

        # 按钮区：单次同意 / 关闭弹窗1分钟 / 永久关闭
        # 不设固定宽度：按钮按文字自适应（文字多自动向左/右伸展），保持一行
        bottom = tk.Frame(content, bg="#34495e")
        bottom.pack(fill="x", pady=(10, 0))

        btn_row1 = tk.Frame(bottom, bg="#34495e")
        btn_row1.pack(fill="x")
        self.consent_btn = tk.Button(btn_row1, text="单次同意",
                                      font=("微软雅黑", 9, "bold"),
                                      command=self._on_consent, relief="flat",
                                      bg="#27ae60", fg="white", activebackground="#2ecc71",
                                      activeforeground="white", cursor="hand2",
                                      padx=14, pady=5)
        self.consent_btn.pack(side="left", padx=(0, 8))

        self.pause_min_btn = tk.Button(btn_row1, text="关闭弹窗1分钟",
                                        font=("微软雅黑", 9),
                                        command=self._on_pause_min, relief="flat",
                                        bg="#f39c12", fg="white", activebackground="#f5b041",
                                        activeforeground="white", cursor="hand2",
                                        padx=14, pady=5)
        self.pause_min_btn.pack(side="left", padx=(0, 8))

        self.forever_btn = tk.Button(btn_row1, text="永久关闭",
                                      font=("微软雅黑", 9),
                                      command=self._on_forever, relief="flat",
                                      bg="#7f8c8d", fg="white", activebackground="#95a5a6",
                                      activeforeground="white", cursor="hand2",
                                      padx=14, pady=5)
        self.forever_btn.pack(side="left")

        # 不显眼的「打开主程序」按钮（小字灰底，靠右侧）
        self.show_main_btn = tk.Button(btn_row1, text="打开主程序",
                                       font=("微软雅黑", 8),
                                       command=self._on_show_main, relief="flat",
                                       bg="#5d6d7e", fg="#bdc3c7", activebackground="#5d6d7e",
                                       activeforeground="#ecf0f1", cursor="hand2",
                                       padx=8, pady=3)
        self.show_main_btn.pack(side="right")

        # 提示行（按钮含义，自动换行避免超宽裁切）
        tk.Label(bottom, text="单次同意=允许这次更改；关闭1分钟=暂停提醒1分钟；永久关闭=该扩展名永久忽略",
                 font=("微软雅黑", 7), fg="#7f8c8d", bg="#34495e",
                 anchor="w", justify="left", wraplength=400).pack(fill="x", pady=(6, 0))

        # 倒计时进度条（底部细线）
        self.progress = tk.Frame(self.win, bg="#e74c3c", height=2)
        self.progress.pack(fill="x", side="bottom")
        self.progress_width = self.TOAST_WIDTH

        # 高度自适应：按内容实际需求高度调整，消灭底部大片空白
        # （内容全部 pack 后计算，最小 170px 保证按钮区完整，最大 420px 防超屏）
        try:
            self.win.update_idletasks()
            self.TOAST_HEIGHT = max(self.win.winfo_reqheight(), 170)
            if self.TOAST_HEIGHT > 420:
                self.TOAST_HEIGHT = 420
        except Exception:
            pass
        # 高度可能已变化，重新计算目标位置，并重置初始位置到屏幕外供滑入
        sh = self.win.winfo_screenheight()
        sw = self.win.winfo_screenwidth()
        self.target_y = sh - self.TOAST_HEIGHT - self.MARGIN - self.y_offset
        x = sw - self.TOAST_WIDTH - self.MARGIN - self.x_offset
        self.win.geometry(f"{self.TOAST_WIDTH}x{self.TOAST_HEIGHT}+{x}+{sh}")

        # 滑入动画
        self._slide_in()
        # 确保窗口完全渲染后再启动倒计时
        try:
            self.win.update()
        except Exception:
            pass
        # 延迟启动倒计时，确保窗口已显示
        self.win.after(100, self._tick)

    def _slide_in(self):
        """从下方滑入到目标位置"""
        try:
            geo = self.win.geometry()
            cur_y = int(geo.split("+")[2])
            if cur_y > self.target_y:
                new_y = max(self.target_y, cur_y - 30)
                x = geo.split("+")[1]
                self.win.geometry(f"{self.TOAST_WIDTH}x{self.TOAST_HEIGHT}+{x}+{new_y}")
                self.win.after(10, self._slide_in)
            else:
                # 滑入完成后设置焦点，确保按钮可点击
                try:
                    self.win.focus_force()
                    self.consent_btn.focus_set()
                except Exception:
                    pass
        except tk.TclError:
            pass

    def _tick(self):
        if self._closed:
            return
        try:
            if self.remaining <= 0:
                self._on_timeout()
                return
            self.timer_label.config(text=f"{self.remaining}秒后默认阻止")
            # 更新进度条宽度
            ratio = self.remaining / self.timeout
            new_w = max(1, int(self.TOAST_WIDTH * ratio))
            self.progress.config(width=new_w)
            self.remaining -= 1
        except Exception:
            pass
        self.win.after(1000, self._tick)

    def _on_consent(self):
        if self._closed:
            return
        self._closed = True
        self.close_reason = "consent"
        try:
            self.on_consent(self.ext)
        except Exception:
            pass
        self._close()

    def _on_pause_min(self):
        """关闭弹窗1分钟：暂停弹窗提醒1分钟，期间静默阻止"""
        if self._closed:
            return
        self._closed = True
        self.close_reason = "pause_min"
        try:
            if self.on_pause_min:
                self.on_pause_min(self.ext)
        except Exception:
            pass
        self._close()

    def _on_forever(self):
        """永久关闭：该扩展名永久忽略，不再弹窗与阻止"""
        if self._closed:
            return
        self._closed = True
        self.close_reason = "forever"
        try:
            if self.on_forever:
                self.on_forever(self.ext)
        except Exception:
            pass
        self._close()

    def _on_show_main(self):
        """点击打开主程序：显示主窗口，不关闭通知"""
        try:
            if self.on_show_main:
                self.on_show_main()
        except Exception:
            pass

    def _on_timeout(self):
        if self._closed:
            return
        self._closed = True
        self.close_reason = "timeout"
        self._close()

    def _on_close_btn(self):
        """用户点击关闭弹窗：等同超时自动阻止"""
        if self._closed:
            return
        self._closed = True
        self.close_reason = "timeout"
        self._close()

    def _close(self):
        """滑出并销毁"""
        try:
            self.win.destroy()
        except tk.TclError:
            pass
        self.on_close(self)


class BatchNotificationToast:
    """批量篡改通知：同一进程短时间内篡改多个扩展名时合并显示"""
    TOAST_WIDTH = 400
    TOAST_HEIGHT = 260
    MARGIN = 50

    def __init__(self, parent, tamperer_name, items, on_block_all, on_allow_all, on_view_onebyone, on_pause, on_close, on_show_main=None):
        self.tamperer_name = tamperer_name
        self.items = items
        self.on_block_all = on_block_all
        self.on_allow_all = on_allow_all
        self.on_view_onebyone = on_view_onebyone
        self.on_pause = on_pause
        self.on_close = on_close
        self.on_show_main = on_show_main
        self.remaining = 60
        self._closed = False
        self._build_ui(parent)

    def _build_ui(self, parent):
        self.win = tk.Toplevel(parent)
        self.win.overrideredirect(True)
        self.win.attributes("-topmost", True)
        self.win.attributes("-alpha", 0.92)
        self.win.configure(bg="#2c3e50")
        sw = self.win.winfo_screenwidth()
        sh = self.win.winfo_screenheight()
        x = sw - self.TOAST_WIDTH - self.MARGIN
        self.target_y = sh - self.TOAST_HEIGHT - self.MARGIN
        self.win.geometry(f"{self.TOAST_WIDTH}x{self.TOAST_HEIGHT}+{x}+{sh}")
        # 顶部红色警示线
        tk.Frame(self.win, bg="#e74c3c", height=5).pack(fill="x")
        content = tk.Frame(self.win, bg="#34495e")
        content.pack(fill="both", expand=True, padx=14, pady=(10, 6))
        title_frame = tk.Frame(content, bg="#34495e")
        title_frame.pack(fill="x")
        name = self.tamperer_name if self.tamperer_name else "未知程序"
        tk.Label(title_frame, text="检测到批量更改", font=("微软雅黑", 12, "bold"), fg="#ecf0f1", bg="#34495e").pack(side="left")
        self.timer_label = tk.Label(title_frame, text=f"{self.remaining}秒后全部阻止", font=("微软雅黑", 8), fg="#95a5a6", bg="#34495e")
        self.timer_label.pack(side="right")
        tk.Label(content, text=f"程序：{name}", font=("微软雅黑", 10), fg="#ecf0f1", bg="#34495e", anchor="w").pack(fill="x", pady=(8, 0))
        tk.Label(content, text=f"正在更改 {len(self.items)} 个文件的默认打开方式：", font=("微软雅黑", 9), fg="#bdc3c7", bg="#34495e", anchor="w").pack(fill="x", pady=(4, 6))
        list_frame = tk.Frame(content, bg="#2c3e50", height=60)
        list_frame.pack(fill="x")
        list_frame.pack_propagate(False)
        ext_text = tk.Text(list_frame, font=("微软雅黑", 9), bg="#2c3e50", fg="#ecf0f1", wrap="word", height=3, bd=0, padx=8, pady=4)
        ext_text.pack(fill="both", expand=True)
        exts = [item[0] for item in self.items]
        ext_text.insert("end", "  ".join(exts))
        ext_text.config(state="disabled")
        btn_frame = tk.Frame(content, bg="#34495e")
        btn_frame.pack(fill="x", pady=(10, 0))
        # 按钮不设固定宽度：按文字自适应（长文本自动伸展，避免截断/堆高）
        tk.Button(btn_frame, text="全部阻止", font=("微软雅黑", 9, "bold"), bg="#e74c3c", fg="white", relief="flat", cursor="hand2", padx=12, pady=4, command=self._on_block_all).pack(side="left", padx=2)
        tk.Button(btn_frame, text="全部允许", font=("微软雅黑", 9), bg="#27ae60", fg="white", relief="flat", cursor="hand2", padx=12, pady=4, command=self._on_allow_all).pack(side="left", padx=2)
        tk.Button(btn_frame, text="逐个查看", font=("微软雅黑", 9), bg="#3498db", fg="white", relief="flat", cursor="hand2", padx=12, pady=4, command=self._on_view_onebyone).pack(side="left", padx=2)
        btn_frame2 = tk.Frame(content, bg="#34495e")
        btn_frame2.pack(fill="x", pady=(6, 0))
        tk.Button(btn_frame2, text="暂停弹窗5分钟", font=("微软雅黑", 8), bg="#7f8c8d", fg="white", relief="flat", cursor="hand2", padx=10, pady=3, command=self._on_pause).pack(side="left", padx=2)
        tk.Button(btn_frame2, text="关闭", font=("微软雅黑", 8), bg="#95a5a6", fg="white", relief="flat", cursor="hand2", padx=10, pady=3, command=self._on_close_btn).pack(side="right", padx=2)
        # 不显眼的「打开主程序」按钮（小字灰底，居中）
        tk.Button(btn_frame2, text="打开主程序", font=("微软雅黑", 8), bg="#5d6d7e", fg="#bdc3c7", relief="flat", cursor="hand2", padx=8, pady=3, command=self._on_show_main).pack(side="right", padx=(0, 10))
        self.progress = tk.Frame(self.win, bg="#e74c3c", height=2)
        self.progress.pack(fill="x", side="bottom")

        # 高度自适应：按内容实际需求高度调整，消灭底部大片空白
        # （内容全部 pack 后计算，最小 170px 保证按钮区完整，最大 420px 防超屏）
        try:
            self.win.update_idletasks()
            self.TOAST_HEIGHT = max(self.win.winfo_reqheight(), 170)
            if self.TOAST_HEIGHT > 420:
                self.TOAST_HEIGHT = 420
        except Exception:
            pass
        # 高度可能已变化，重新计算目标位置，并重置初始位置到屏幕外供滑入
        sh = self.win.winfo_screenheight()
        sw = self.win.winfo_screenwidth()
        self.target_y = sh - self.TOAST_HEIGHT - self.MARGIN
        x = sw - self.TOAST_WIDTH - self.MARGIN
        self.win.geometry(f"{self.TOAST_WIDTH}x{self.TOAST_HEIGHT}+{x}+{sh}")

        self._slide_in()
        try:
            self.win.update()
        except Exception:
            pass
        self.win.after(100, self._tick)

    def _slide_in(self):
        try:
            geo = self.win.geometry()
            cur_y = int(geo.split("+")[2])
            if cur_y > self.target_y:
                new_y = max(self.target_y, cur_y - 30)
                x = geo.split("+")[1]
                self.win.geometry(f"{self.TOAST_WIDTH}x{self.TOAST_HEIGHT}+{x}+{new_y}")
                self.win.after(10, self._slide_in)
        except Exception:
            pass

    def _tick(self):
        if self._closed:
            return
        self.remaining -= 1
        if self.remaining <= 0:
            self._on_block_all()
            return
        self.timer_label.config(text=f"{self.remaining}秒后全部阻止")
        self.win.after(1000, self._tick)

    def _on_block_all(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except Exception:
            pass
        self.on_block_all(self.tamperer_name, self.items)

    def _on_allow_all(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except Exception:
            pass
        self.on_allow_all(self.tamperer_name, self.items)

    def _on_view_onebyone(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except Exception:
            pass
        self.on_view_onebyone(self.tamperer_name, self.items)

    def _on_pause(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except Exception:
            pass
        self.on_pause()

    def _on_close_btn(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except Exception:
            pass
        self.on_close(self.tamperer_name, self.items)

    def _on_show_main(self):
        """打开主程序（不关闭通知）"""
        try:
            if self.on_show_main:
                self.on_show_main()
        except Exception:
            pass

    def move_up(self, delta_y, delta_x=0):
        """通知关闭时，上方通知对角线上移（上+左）"""
        if self._closed:
            return
        try:
            geo = self.win.geometry()
            parts = geo.split("+")
            cur_y = int(parts[2])
            cur_x = int(parts[1])
            new_y = cur_y - delta_y
            new_x = cur_x - delta_x
            self.win.geometry(f"{parts[0]}+{new_x}+{new_y}")
            self.target_y -= delta_y
        except (tk.TclError, IndexError):
            pass

    def move_right(self, delta_x):
        """通知关闭时，右侧通知右移填补空位"""
        if self._closed:
            return
        try:
            geo = self.win.geometry()
            parts = geo.split("+")
            cur_x = int(parts[1])
            new_x = cur_x + delta_x
            self.win.geometry(f"{parts[0]}+{new_x}+{parts[2]}")
        except (tk.TclError, IndexError):
            pass


# ============================================================
# 首次运行 - 基准校准对话框
# ============================================================
class SetupDialog:
    def __init__(self, parent, on_complete):
        self.on_complete = on_complete
        self.choice = None
        self._build_ui(parent)

    def _build_ui(self, parent):
        self.win = tk.Toplevel(parent)
        self.win.title(f"{APP_NAME} - 首次运行校准")
        self.win.geometry("520x440")
        self.win.resizable(False, False)
        self.win.attributes("-topmost", True)

        self.win.update_idletasks()
        x = (self.win.winfo_screenwidth() - 520) // 2
        y = (self.win.winfo_screenheight() - 440) // 2
        self.win.geometry(f"520x440+{x}+{y}")

        tk.Label(self.win, text=f"欢迎使用 {APP_NAME}",
                 font=("微软雅黑", 16, "bold")).pack(pady=(20, 5))
        tk.Label(self.win, text="请选择基准校准方式：",
                 font=("微软雅黑", 11)).pack(pady=(0, 15))

        # 选项1
        frame1 = tk.Frame(self.win, bd=1, relief="solid", padx=15, pady=12)
        frame1.pack(fill="x", padx=30, pady=5)
        tk.Label(frame1, text="① 以目前方式为基准",
                 font=("微软雅黑", 12, "bold"), fg="#2980b9").pack(anchor="w")
        tk.Label(frame1, text="将当前所有扩展名的打开方式作为保护基准。\n适合当前关联设置已是你想要的状态。",
                 font=("微软雅黑", 9), fg="#555", justify="left").pack(anchor="w", pady=(3, 0))
        tk.Button(frame1, text="选择此方式", font=("微软雅黑", 10),
                  bg="#3498db", fg="white", width=15,
                  command=lambda: self._choose("current")).pack(pady=(8, 0))

        # 选项2
        frame2 = tk.Frame(self.win, bd=1, relief="solid", padx=15, pady=12)
        frame2.pack(fill="x", padx=30, pady=5)
        tk.Label(frame2, text="② 以默认方式为基准",
                 font=("微软雅黑", 12, "bold"), fg="#27ae60").pack(anchor="w")
        tk.Label(frame2, text="清除所有用户自定义关联，以系统默认关联作为保护基准。\n可下载预置默认基准包导入，或直接以系统默认创建。",
                 font=("微软雅黑", 9), fg="#555", justify="left").pack(anchor="w", pady=(3, 0))
        tk.Button(frame2, text="选择此方式", font=("微软雅黑", 10),
                  bg="#27ae60", fg="white", width=15,
                  command=lambda: self._choose("default")).pack(pady=(8, 0))

        tk.Label(self.win, text="基准创建后可随时在主界面更新。基准保留5个历史版本。",
                 font=("微软雅黑", 8), fg="#999").pack(pady=(15, 0))

        self.win.grab_set()
        self.win.focus_force()

    def _choose(self, mode):
        if mode == "default":
            # 直接弹出子对话框：导入基准文件 or 系统默认创建。
            # 不打开第三方下载页——默认基准可通过"以系统默认创建"或导入自有 .json 生成。
            sub = DefaultOptionDialog(self.win)
            result = sub.show()
            if result is None:
                return  # 用户取消，不关闭主对话框
            self.choice = result  # "import" 或 "default"
        else:
            self.choice = mode
        self.win.destroy()

    def show(self):
        self.win.wait_window()
        return self.choice


class DefaultOptionDialog:
    """选择'以默认方式'后的子对话框：导入基准文件 or 系统默认创建"""
    def __init__(self, parent):
        self.result = None
        self.win = tk.Toplevel(parent)
        self.win.title("默认基准 - 选择方式")
        self.win.geometry("420x280")
        self.win.resizable(False, False)
        self.win.attributes("-topmost", True)
        self.win.transient(parent)
        self.win.grab_set()

        self.win.update_idletasks()
        x = (self.win.winfo_screenwidth() - 420) // 2
        y = (self.win.winfo_screenheight() - 280) // 2
        self.win.geometry(f"420x280+{x}+{y}")

        tk.Label(self.win, text="选择默认基准的获取方式",
                 font=("微软雅黑", 13, "bold")).pack(pady=(20, 3))
        tk.Label(self.win, text="可导入已有的 .json 基准文件，或直接以系统默认关联创建",
                 font=("微软雅黑", 9), fg="#666").pack(pady=(0, 10))

        # 选项A：导入文件
        fa = tk.Frame(self.win, bd=1, relief="solid", padx=12, pady=8)
        fa.pack(fill="x", padx=25, pady=4)
        tk.Label(fa, text="A. 导入已下载的基准文件",
                 font=("微软雅黑", 10, "bold"), fg="#2980b9").pack(anchor="w")
        tk.Label(fa, text="选择下载好的 .json 基准文件导入",
                 font=("微软雅黑", 8), fg="#555").pack(anchor="w")
        tk.Button(fa, text="选择文件导入", font=("微软雅黑", 9),
                  width=14, command=lambda: self._pick("import")).pack(pady=(5, 0))

        # 选项B：系统默认
        fb = tk.Frame(self.win, bd=1, relief="solid", padx=12, pady=8)
        fb.pack(fill="x", padx=25, pady=4)
        tk.Label(fb, text="B. 直接以系统默认创建基准",
                 font=("微软雅黑", 10, "bold"), fg="#27ae60").pack(anchor="w")
        tk.Label(fb, text="清除UserChoice，以HKLM系统默认关联为基准",
                 font=("微软雅黑", 8), fg="#555").pack(anchor="w")
        tk.Button(fb, text="使用系统默认", font=("微软雅黑", 9),
                  width=14, command=lambda: self._pick("default")).pack(pady=(5, 0))

    def _pick(self, result):
        self.result = result
        self.win.destroy()

    def show(self):
        self.win.wait_window()
        return self.result


# ============================================================
# 监控线程
# ============================================================
class MonitorThread(threading.Thread):
    GRACE_PERIOD_SECONDS = 10  # 启动后宽限期：只检测不恢复，给用户备份机会

    def __init__(self, engine, baseline_mgr, popup_callback, log_callback, root=None, process_enforcer=None):
        super().__init__(daemon=True)
        self.engine = engine
        self.baseline = baseline_mgr
        self.popup_callback = popup_callback
        self.log_callback = log_callback
        self.root = root
        self.app = popup_callback.__self__ if hasattr(popup_callback, "__self__") else None  # MainWindow 实例引用
        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        # #4 事件驱动监控：预初始化（通知线程启动失败时主循环退化为纯轮询）
        self._reg_change_evt = threading.Event()
        self._notify_stop = threading.Event()
        self._notify_threads = []
        self._last_deep_scan = time.time()
        self._last_hkcu_check = 0
        self._grace_until = time.time() + self.GRACE_PERIOD_SECONDS
        self._grace_logged = False
        self._grace_logged_exts = set()  # 宽限期已报过的扩展名，避免每2秒重复刷屏
        self._handling_exts = set()  # 正在处理的扩展名（关联检测防递归）
        # 持续篡改追踪 + 进程打击
        self.persistent_tracker = PersistentTracker()
        if process_enforcer is not None:
            # 与设置页黑名单管理共享同一实例，避免双份黑名单互不同步
            self.process_enforcer = process_enforcer
        else:
            blacklist_path = os.path.join(USERDATA_DIR, "process_blacklist.json")
            history_path = os.path.join(USERDATA_DIR, "process_blacklist_history.json")
            self.process_enforcer = ProcessEnforcer(blacklist_path, history_path)
        self._persistent_mode = False  # 是否处于持续篡改模式（缩短轮询间隔）
        self._persistent_cooldown_until = 0  # 持续模式冷却到期时间（解锁后保持30秒高速轮询）
        self._last_unlock_check = 0
        self._last_hunt_check = 0
        self._last_lock_stats_log = 0
        self._notify_extra_seconds = 0  # 批量篡改触发后弹窗额外时长（秒）
        self.last_cycle_ts = time.time()  # 监控周期心跳：主线程看门狗据此检测监控线程是否卡死/死亡
        # 程序自身写入吸收：恢复/写回会触发注册表通知→再次被检测为"更改"，
        # 且 UWP 动态 ProgId 会被系统归一成新 ProgId、Hash 必然重算——
        # 若不做吸收，同一篡改会在恢复后反复弹窗（"我就改了一次，弹这么多"）。
        # _self_write_until: ext -> 程序写入后的吸收窗口到期时间
        # _absorbed: ext -> (time, mismatch签名)，恢复被系统归一后的已接受状态（值再变才清除）
        self._self_write_until = {}
        self._absorbed = {}

    def mark_self_write(self, ext, seconds=30):
        """标记程序自身刚写入过该扩展名：写入会触发注册表通知，且系统可能随后
        归一 UWP 动态 ProgId / 重算 Hash。30 秒吸收窗口内检测到"不一致"且值未再
        变化时视为程序写入后果，静默吸收（不弹窗、不恢复、不累计篡改计数）。"""
        try:
            self._self_write_until[ext] = time.time() + seconds
        except Exception:
            pass

    @staticmethod
    def _mismatch_signature(mismatches):
        """将不一致列表压缩为稳定签名（key+基准值+当前值），用于吸收状态比对"""
        try:
            return tuple(sorted((k, str(b), str(c)) for k, b, c, _ in mismatches))
        except Exception:
            return None

    def _verify_hkcu_mapping(self):
        """运行时验证HKCU是否正确映射到用户配置单元，失败则自动重映射。
        TI/SYSTEM下HKCU可能因配置单元卸载/重连而失效，导致保护静默失效。"""
        global HKCU, HKCU_REMAPPED
        if not HKCU_REMAPPED:
            return  # 非TI模式不需要重映射
        try:
            # 验证：读取用户Volatile Environment的USERNAME
            val, _ = reg_read_value(HKCU, "Volatile Environment", "USERNAME")
            if val and len(val) > 0:
                return  # 映射正常
        except Exception:
            pass
        # 映射失效，尝试重映射
        self.log_callback("警告：HKCU映射失效，正在重新映射...", "warn")
        if remap_hkcu_to_interactive_user():
            self.log_callback("HKCU重新映射成功", "success")
        else:
            self.log_callback("HKCU重新映射失败，保护可能失效", "error")

    def stop(self):
        self._stop_event.set()
        # #4 事件驱动监控：同时停止注册表通知线程（同步阻塞会被 0.1s 间隔打断退出）
        try:
            self._notify_stop.set()
            self._reg_change_evt.set()
        except Exception:
            pass

    def pause(self):
        self._pause_event.set()

    def resume(self):
        self._pause_event.clear()

    def _start_reg_notify(self):
        """#4 事件驱动监控：RegNotifyChangeKeyValue 实时监控关联关键子树，
        变化时唤醒主循环立即扫描，替代纯 2 秒轮询（降低篡改检测延迟与
        全量扫描开销）。监控根：
          HKCU/Software/Classes（用户级 ext 关联）
          HKCU/.../Explorer/FileExts（UserChoice ProgId/Hash）
          HKLM/SOFTWARE/Classes（系统级关联）
        任一子树变化 -> self._reg_change_evt.set() -> 主循环提前醒来扫描。"""
        try:
            self._notify_stop = threading.Event()
            self._reg_change_evt = threading.Event()
            self._notify_threads = []
            roots = [
                (HKCU, "Software\\Classes"),
                (HKCU, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts"),
                (HKLM, "SOFTWARE\\Classes"),
            ]
            for _root, _sub in roots:
                try:
                    _t = threading.Thread(target=self._reg_notify_worker,
                                          args=(_root, _sub), daemon=True)
                    _t.start()
                    self._notify_threads.append(_t)
                except Exception:
                    continue
        except Exception:
            pass

    def _reg_notify_worker(self, root, sub):
        """单个子树的阻塞式注册表通知循环：键变化 → 设置唤醒事件"""
        while not self._notify_stop.is_set():
            try:
                hkey = winreg.CreateKeyEx(root, sub, 0, winreg.KEY_READ | KEY_NOTIFY)
            except Exception:
                # 子树不可打开（无此键/权限不足）：等待后重试，不崩溃
                self._notify_stop.wait(3)
                continue
            try:
                # 同步阻塞直到子树变化（同步模式比异步事件句柄可靠）
                ret = _RegNotifyChangeKeyValue(int(hkey), True, REG_NOTIFY_FILTER, None, False)
                if ret != 0:
                    self._notify_stop.wait(0.5)
                    continue
            finally:
                try:
                    winreg.CloseKey(hkey)
                except Exception:
                    pass
            if self._notify_stop.is_set():
                break
            # 通知到变化：唤醒主循环；稍等防忙循环（变化密集时主循环自行节流）
            self._reg_change_evt.set()
            self._notify_stop.wait(0.1)

    def run(self):
        logger.info("监控线程启动")
        # #4 事件驱动监控：启动注册表通知线程（失败自动退化为纯轮询）
        try:
            self._start_reg_notify()
        except Exception:
            pass
        while not self._stop_event.is_set():
            self.last_cycle_ts = time.time()  # 心跳：每轮周期更新
            mode = self.baseline.config.get("operation_mode", "normal")
            if mode == "paused":
                self._pause_event.set()
            elif mode in ("quiet", "game", "demo", "silent"):
                self._pause_event.clear()
            if self._pause_event.is_set():
                time.sleep(1)
                continue

            try:
                self._monitor_cycle()
            except Exception as e:
                logger.error(f"监控周期异常: {e}", exc_info=True)

            # 定期深层扫描（异常不能杀死监控线程：捕获并记录，继续下一轮）
            if time.time() - self._last_deep_scan >= DEEP_SCAN_INTERVAL:
                try:
                    self._deep_scan_cycle()
                except Exception as e:
                    logger.error(f"周期深层扫描异常: {e}", exc_info=True)
                    log_event("SYSTEM", "深层扫描", "异常", str(e)[:200])
                    self.log_callback(f"周期深层扫描异常: {e}", "error")
                self._last_deep_scan = time.time()

            # 自动解锁检查（每5秒，锁定期间更频繁检查）
            if time.time() - self._last_unlock_check >= 5:
                self._auto_unlock_check()
                self._last_unlock_check = time.time()

            # 定期猎杀黑名单进程（每10秒）
            if time.time() - self._last_hunt_check >= 10:
                self._hunt_blacklisted()
                self._last_hunt_check = time.time()

            # 持续篡改模式或高频观察期：缩短轮询间隔到0.5秒
            need_fast = self._persistent_mode or self.persistent_tracker.has_high_freq_exts()
            interval = 0.5 if need_fast else POLL_INTERVAL
            if need_fast:
                # 快速模式：纯轮询（持续篡改对抗需要密集采样）
                time.sleep(interval)
            elif self._notify_threads:
                # 事件驱动：注册表变化立即唤醒（RegNotifyChangeKeyValue 实时通知），
                # 无变化时按 POLL_INTERVAL 兜底轮询（防通知线程异常漏报）。
                # 事件风暴节流：变化后至少再等 0.3s 合并连续写入，避免
                # 持续篡改对抗/程序自身恢复写注册表时触发扫描风暴
                self._reg_change_evt.wait(interval)
                if self._reg_change_evt.is_set():
                    self._reg_change_evt.clear()
                    time.sleep(0.3)
            else:
                # 通知线程未启动（如 HKCR 权限异常）：退化为纯轮询
                time.sleep(interval)

        # 退出时解锁所有锁定的键
        self._unlock_all()
        logger.info("监控线程停止")

    def _auto_unlock_check(self):
        """检查并自动解锁到期的锁定键"""
        locked_before = len(self.persistent_tracker.get_locked_exts())
        to_unlock = self.persistent_tracker.check_auto_unlock()
        if to_unlock:
            self.log_callback(f"[自动解锁] {len(to_unlock)} 个扩展名锁定到期，正在解锁...", "info")
            log_event("SYSTEM", "自动解锁", "开始", f"{len(to_unlock)}个: {', '.join(to_unlock[:5])}")
        for ext in to_unlock:
            bl = self.engine.baseline.baseline.get(ext, {})
            prog_id = _get_prog_id_from_baseline(bl)
            ok_cnt, total, dets = unlock_all_protected_keys(ext, prog_id)
            status = f"{ok_cnt}/{total}位置" if ok_cnt > 0 else f"失败({dets})"
            self.log_callback(f"  {ext} 全位置解锁{status}，进入10秒高频观察期", "info")
            log_event(ext, "全位置解锁", "自动", status)
        # 如果没有锁定的键了，进入持续模式冷却（30秒后确认无篡改再关闭）
        if not self.persistent_tracker.get_locked_exts():
            if self._persistent_mode and self._persistent_cooldown_until == 0:
                self._persistent_cooldown_until = time.time() + 30
                self.log_callback("持续篡改防护进入冷却期（30秒无篡改后解除）", "info")
            elif self._persistent_mode and time.time() >= self._persistent_cooldown_until:
                self._persistent_mode = False
                self._persistent_cooldown_until = 0
                self.log_callback("持续篡改防护模式已解除", "info")
        else:
            # 还有锁定的键，重置冷却
            self._persistent_cooldown_until = 0
            if locked_before > 0:
                remaining = len(self.persistent_tracker.get_locked_exts())
                log_event("SYSTEM", "锁定巡检", "继续", f"剩余{remaining}个锁定中")

    def _unlock_all(self):
        """退出时解锁所有锁定的键（全部7个位置）"""
        for ext in self.persistent_tracker.get_locked_exts():
            try:
                bl = self.engine.baseline.baseline.get(ext, {})
                prog_id = _get_prog_id_from_baseline(bl)
                unlock_all_protected_keys(ext, prog_id)
            except Exception:
                pass

    def _hunt_blacklisted(self):
        """定期猎杀黑名单进程：找到正在运行的黑名单进程，强终止后拉出黑名单"""
        try:
            blacklist = self.process_enforcer.get_blacklist()
            if not blacklist:
                return  # 黑名单为空，跳过
            self.log_callback(f"[黑名单轮询] 开始猎杀，当前黑名单 {len(blacklist)} 项", "info")
            log_event("PROCESS", "猎杀轮询", "开始", f"黑名单={len(blacklist)}项")
            results = self.process_enforcer.hunt_blacklisted_processes()
            if not results:
                self.log_callback("[黑名单轮询] 未发现运行中的黑名单进程", "info")
                log_event("PROCESS", "猎杀轮询", "无目标", "")
            for name, terminated, method, is_red in results:
                red_tag = "[红名单]" if is_red else ""
                if terminated:
                    self.log_callback(f"[黑名单轮询] 已终止: {name} ({method}){red_tag}", "warn")
                    log_event("PROCESS", "强终止", "成功", f"{name} via {method}{red_tag}")
                else:
                    self.log_callback(f"[黑名单轮询] 终止失败: {name} ({method}){red_tag}", "error")
                    log_event("PROCESS", "强终止", "失败", f"{name} via {method}{red_tag}")
        except Exception as e:
            logger.error(f"猎杀黑名单异常: {e}")
            self.log_callback(f"[黑名单轮询] 异常: {e}", "error")

    def _monitor_cycle(self):
        """常规监控周期：检查所有受保护扩展名"""
        # 每30秒验证一次HKCU映射（TI下可能失效）
        if time.time() - self._last_hkcu_check >= 30:
            self._verify_hkcu_mapping()
            self._last_hkcu_check = time.time()

        # 宽限期：只检测不恢复，给用户备份当前状态的机会
        in_grace = time.time() < self._grace_until
        if in_grace and not self._grace_logged:
            self._grace_logged = True
            remaining = int(self._grace_until - time.time())
            self.log_callback(f"启动宽限期{remaining}秒：仅检测不恢复，如需以当前状态为基准请点击\"备份当前\"")

        exts = self.baseline.get_protected_extensions()
        locked_count = 0
        checked_count = 0
        for ext in exts:
            if self._stop_event.is_set():
                return
            # 锁定中的扩展名：仍需检测（锁定可能不完全成功，如UserChoice键没锁住）
            # 检测到更改则静默恢复，不弹窗
            is_locked = self.persistent_tracker.is_locked(ext)
            if is_locked:
                locked_count += 1
            checked_count += 1
            mismatches = self.engine.check_extension(ext)
            if mismatches:
                # 程序自身写入吸收：恢复/写回后系统归一 UWP 动态 ProgId、重算 Hash，
                # 检测结果与基准仍不一致。只要"不一致签名"未再变化，即视为程序写入
                # 的后果而非新篡改——静默吸收，避免"改一次弹多次"的恢复循环。
                try:
                    _sig = self._mismatch_signature(mismatches)
                    _abs = self._absorbed.get(ext)
                    if _sig is not None and _abs is not None and _abs[1] == _sig:
                        # 值未再变化：仍是程序恢复/系统归一后的已接受状态
                        continue
                    if time.time() < self._self_write_until.get(ext, 0):
                        # 程序刚写入（吸收窗口内）：吸收当前签名，不弹窗不恢复
                        if _sig is not None:
                            self._absorbed[ext] = (time.time(), _sig)
                        continue
                except Exception:
                    pass
                if in_grace:
                    # 宽限期：只日志记录，不恢复，每个扩展名只报一次
                    if ext not in self._grace_logged_exts:
                        self._grace_logged_exts.add(ext)
                        detail_parts = []
                        new_progid = None
                        for key, bl_val, cur_val, _ in mismatches[:3]:
                            label = ProtectionEngine.ITEM_LABELS.get(key, key)
                            detail_parts.append(f"{label}({bl_val}->{cur_val})")
                            if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and cur_val:
                                new_progid = cur_val
                        tamperer = ""
                        if new_progid:
                            name, _ = identify_tamperer(new_progid)
                            if name:
                                tamperer = f" [{name}]"
                        self.log_callback(f"[宽限期] {ext} 检测到不一致: {'; '.join(detail_parts)}{tamperer}（未恢复）")
                elif is_locked:
                    # 锁定中检测到更改：说明锁定不完全生效，静默恢复
                    s, f, dets, verified = self._recover_with_verify(ext, mismatches, max_retries=3)
                    if verified:
                        log_event(ext, "恢复", "成功", "锁定中静默恢复(已验证)")
                    else:
                        log_event(ext, "恢复", "失败", f"锁定中恢复未通过: {';'.join(dets) if dets else '未知'}")
                elif self.app is not None and getattr(self.app, "_pending_ask", None) is not None and ext in self.app._pending_ask:
                    # ask_first 弹窗正在等待用户决定：跳过本轮处理（不累积持续篡改计数、
                    # 不静默恢复），避免用户在点"单次同意"前被误判持续篡改并锁定
                    pass
                else:
                    self._handle_change(ext, mismatches)

        # 每10秒输出一次锁定状态统计
        if locked_count > 0 and time.time() - self._last_lock_stats_log >= 10:
            self._last_lock_stats_log = time.time()
            # list() 快照：锁定巡检/恢复流程可能并发修改 _unlocked_exts，
            # 直接迭代会抛 RuntimeError: dictionary changed size during iteration
            high_freq = [e for e in list(self.persistent_tracker._unlocked_exts)
                         if self.persistent_tracker.is_in_high_freq(e)]
            self.log_callback(f"[防护状态] 锁定中:{locked_count} 高频观察:{len(high_freq)} 已检测:{checked_count}", "info")
            log_event("SYSTEM", "防护状态", "统计", f"locked={locked_count}, highfreq={len(high_freq)}, checked={checked_count}")

    def _deep_scan_cycle(self):
        """深层扫描周期"""
        # 手动深层扫描运行中则跳过本轮周期扫描，避免并行重复扫描拖慢系统
        if self.app is not None and getattr(self.app, "_deep_scan_running", False):
            return
        in_grace = time.time() < self._grace_until
        self.log_callback("开始深层扫描...")
        inconsistencies, new_exts = self.engine.deep_scan()
        if inconsistencies:
            # 分离真实篡改和无效关联/缺失项报告
            real_tamper = {}
            report_only = {}
            for ext, mismatches in inconsistencies.items():
                if all(m[0] == "invalid_association" for m in mismatches):
                    report_only[ext] = mismatches
                else:
                    real_tamper[ext] = mismatches
            if report_only:
                self.log_callback(f"深层扫描发现 {len(report_only)} 个无效关联/缺失项（仅报告，不自动恢复，可手动深层扫描查看详情）")
            if real_tamper:
                self.log_callback(f"深层扫描发现 {len(real_tamper)} 个扩展名不一致")
                for ext, mismatches in real_tamper.items():
                    if in_grace:
                        self.log_callback(f"[宽限期] {ext}: {len(mismatches)}项不一致（未恢复）")
                    else:
                        self._handle_change(ext, mismatches)
        if new_exts:
            self.log_callback(f"深层扫描发现 {len(new_exts)} 个可疑新扩展名: {', '.join(new_exts[:10])}")
            for ext in new_exts:
                # 对新扩展名创建基准（纳入保护）
                self.baseline.update_extension(ext)
                self.log_callback(f"已将新扩展名 {ext} 纳入保护")
        if not inconsistencies and not new_exts:
            self.log_callback("深层扫描完成，未发现异常")

    def _recover_with_verify(self, ext, mismatches, max_retries=3):
        """
        执行恢复并多次验证。在0.3s/1.5s/3s三个时间点回读，
        任何一次发现被重写则重试。最多重试 max_retries 次。
        返回 (success, fail, details, verified)
        """
        total_success = 0
        total_fail = 0
        all_details = []
        verified = False
        verify_points = [0.3, 1.5, 3.0]  # 秒

        for attempt in range(max_retries):
            s, f, dets = self.engine.recover_extension(ext, mismatches)
            total_success = s
            total_fail = f
            all_details = dets

            # 刷新系统关联缓存
            refresh_file_associations()

            # 多次时间点验证
            all_passed = True
            for i, wait_sec in enumerate(verify_points):
                time.sleep(wait_sec)
                remaining = self.engine.check_extension(ext)
                # new_progid_command 是伴随合成项（ProgId 恢复后自然失效），
                # 不参与验证判定，避免系统默认程序(如照片AppX)对抗时无限重试刷屏
                remaining_real = [m for m in remaining if m[0] != "new_progid_command"]
                if remaining_real:
                    all_passed = False
                    mismatches = remaining  # 用最新不一致列表重试
                    if attempt < max_retries - 1:
                        log_event(ext, "恢复", f"重试{attempt+1}",
                                  f"{wait_sec}s后仍有{len(remaining_real)}项不一致")
                    break  # 跳出验证循环，进入重试

            if all_passed:
                verified = True
                break

        # === 独立进程二次检测（交互用户视角终验）===
        # TI 下读 HKCU 为重映射句柄、HKCR 为合并视图，与用户实际所见存在
        # 视角差异。派发一个以交互用户 token 运行的只读子进程（--verify-ext）
        # 重新读取 7 位置，确认"恢复"在用户视角真实生效。
        # 失败/超时不阻断主流程（已有本进程读回验证兜底），仅记录证据。
        try:
            _vok, _vrep = interactive_verify_ext(ext)
            if _vrep and isinstance(_vrep, dict):
                _vitems = _vrep.get("items", {})
                _vuc = _vitems.get("userchoice_progid", {}) or {}
                _vuc_v = _vuc.get("value")
                _vuc_ok = _vuc.get("read_ok", True)
                _vexp = None
                if verified:
                    _vbl0 = self.engine.baseline.baseline.get(ext, {}) or {}
                    _vexp = (_vbl0.get("userchoice_progid", {}) or {}).get("value")
                _vverdict = "通过" if (_vuc_ok and _vexp is not None and _vuc_v == _vexp) else "未通过"
                if _vexp is None and _vuc_v is None and _vuc_ok:
                    _vverdict = "通过(均无UserChoice)"
                log_event(ext, "恢复", "二次检测",
                          f"用户视角UserChoice={_vuc_v} 期望={_vexp} 结果={_vverdict}")
            else:
                log_event(ext, "恢复", "二次检测",
                          "独立进程派发失败/超时(已由本地读回验证兜底)")
        except Exception:
            pass

        # 程序自身写入标记：恢复写注册表会触发通知→再次被检测为"更改"。
        # 标记吸收窗口，_monitor_cycle 对未再变化的同一签名静默吸收，
        # 消除"恢复→系统归一→又弹窗→又恢复"的循环（UWP 动态 ProgId / Hash 重算）。
        try:
            self.mark_self_write(ext)
        except Exception:
            pass

        return total_success, total_fail, all_details, verified

    def _handle_change(self, ext, mismatches):
        """处理检测到的更改：持续篡改判定 → 冷却判断 → 恢复+验证 → 锁定/进程打击 → 通知"""
        # 跳过纯invalid_association（无效关联/缺失项，仅报告，不自动恢复/锁定）
        if mismatches and all(m[0] == "invalid_association" for m in mismatches):
            return
        # 单扩展名锁定优先：锁定表中的扩展名静默强制恢复为锁定应用（不弹窗、不累积持续篡改）
        try:
            _locked = (self.engine.baseline.config or {}).get("locked_defaults", {}) or {}
        except Exception:
            _locked = {}
        if ext in _locked:
            lock_target = _locked[ext]
            s, f, dets, verified = self._recover_with_verify(ext, mismatches)
            if verified:
                log_event(ext, "恢复", "成功", f"锁定强制恢复(锁定目标={lock_target})")
                self.log_callback(f"{ext} 已按锁定目标强制恢复: {lock_target}（锁定中，不弹窗）")
            else:
                log_event(ext, "恢复", "失败", f"锁定恢复未通过: {';'.join(dets) if dets else '未知'}")
                self.log_callback(f"{ext} 锁定强制恢复未通过: {'; '.join(dets) if dets else '未知'}", "warn")
            return
        # 检查是否本周期已同意
        if ext in self.engine.allowed_this_cycle:
            return

        # 关联检测：更改一个扩展名时，检查关联扩展名（如jpg↔jpeg）是否也被更改
        if ext not in self._handling_exts:
            self._handling_exts.add(ext)
            try:
                related_exts = ProtectionEngine.get_related_exts(ext)
                for rel_ext in related_exts:
                    if rel_ext != ext and rel_ext not in self._handling_exts and rel_ext not in self.engine.allowed_this_cycle:
                        rel_mismatches = self.engine.check_extension(rel_ext)
                        if rel_mismatches:
                            self.log_callback(f"[关联检测] {rel_ext} 也被更改，同步处理", "info")
                            self._handle_change(rel_ext, rel_mismatches)
            finally:
                self._handling_exts.discard(ext)

        # === 持续篡改严格判定 ===
        # 先记录之前是否已在持续模式（区分"刚判定"和"已持续"）
        was_persistent = self.persistent_tracker.is_persistent(ext)
        is_persistent, is_batch, cur_progid = self.persistent_tracker.record_change(ext, mismatches)

        # 已在持续模式中的扩展名（之前就是）：静默恢复，不重复触发批量检测/弹窗
        if was_persistent:
            s, f, dets, verified = self._recover_with_verify(ext, mismatches, max_retries=5)
            if verified:
                log_event(ext, "恢复", "成功", "持续模式静默恢复(已验证)")
            else:
                log_event(ext, "恢复", "失败", "持续模式恢复验证未通过")
                enforce_progid = None if (cur_progid and cur_progid.startswith("__")) else cur_progid
                results = self.process_enforcer.enforce(enforce_progid, action="freeze")
                for name, action, ok_action, reason in results:
                    self.log_callback(f"  升级打击: {name} {action}({'成功' if ok_action else '失败'})", "warn")
            return  # 持续模式不弹窗

        # 批量篡改：同一ProgId改多个扩展名 → 强终止进程 + 锁定所有相关扩展名 + 持续模式
        if is_batch and cur_progid:
            batch_exts = self.persistent_tracker.get_batch_exts(cur_progid)
            # 检查用户是否同意过其中任意一个扩展名
            any_allowed = any(e in self.engine.allowed_this_cycle for e in batch_exts)
            if any_allowed:
                self.log_callback(f"批量篡改: {cur_progid} 篡改{len(batch_exts)}个扩展名，但用户已同意其中之一，跳过强制锁定", "info")
                log_event("ALL", "批量篡改", "跳过", f"用户已同意, 分组={cur_progid}")
                # 用户已同意，对所有相关扩展名标记为已同意，跳过本次处理
                for e in batch_exts:
                    self.engine.allowed_this_cycle.add(e)
                return
            else:
                self._persistent_mode = True
                level = self.persistent_tracker.get_lock_level(ext)
                # 虚拟分组ID转友好名称
                batch_label = cur_progid
                if cur_progid == "__open_command_deleted__":
                    batch_label = "打开命令被批量删除"
                elif cur_progid == "__ext_progid_deleted__":
                    batch_label = "扩展名关联被批量删除"
                elif cur_progid.startswith("__"):
                    batch_label = "批量篡改(无ProgId)"
                tamperer = ""
                name = None
                if not cur_progid.startswith("__"):
                    name, _ = identify_tamperer(cur_progid)
                    if name:
                        tamperer = f" [{name}]"
                self.log_callback(f"⚠ 检测到批量篡改：{tamperer}一次修改了 {len(batch_exts)} 个扩展名的打开方式（第{level}级防护），已升级防护", "warn")
                log_event("ALL", "批量篡改", "检测到", f"分组={cur_progid}, 扩展名数={len(batch_exts)}, BH{level}" + (f" 篡改者={name}" if name else ""))
                # 进程打击：虚拟分组ID不用于匹配进程，只打击黑名单
                enforce_progid = None if cur_progid.startswith("__") else cur_progid
                results = self.process_enforcer.enforce(enforce_progid, action="untrusted")
                for name, action, ok, reason in results:
                    status = "成功" if ok else "失败"
                    self.log_callback(f"  进程打击: {name} {action}{status}({reason})", "warn")
                    log_event("PROCESS", action, status, f"{name}({reason})")
                # 冻结进程（如果没开persistent_no_kill）
                if not self.baseline.config.get("persistent_no_kill", False):
                    results2 = self.process_enforcer.enforce(enforce_progid, action="freeze")
                    for name, action, ok, reason in results2:
                        status = "成功" if ok else "失败"
                        self.log_callback(f"  进程冻结: {name} {status}({reason})", "warn")
                # 强锁定所有被该ProgId篡改过的扩展名（ACL+System完整性标签）
                lock_count = 0
                for e in batch_exts:
                    self.persistent_tracker.force_persistent(e)
                    if self.persistent_tracker.should_lock(e):
                        # 获取基准中的ProgId用于锁定command键
                        bl = self.engine.baseline.baseline.get(e, {})
                        prog_id = _get_prog_id_from_baseline(bl)
                        ok_cnt, total, dets = lock_all_protected_keys(e, prog_id)
                        if ok_cnt > 0:
                            lock_count += 1
                            self.persistent_tracker.mark_locked(e)
                        log_event(e, "全位置强锁定", f"{ok_cnt}/{total}", f"批量篡改触发, {dets}")
                self.log_callback(f"  批量全位置强锁定: {lock_count}/{len(batch_exts)} 个扩展名(7个位置均锁定)", "info")
                # 弹窗时长+8秒
                self._notify_extra_seconds = 8
                return  # 批量篡改已处理，不继续弹窗

        # 单扩展名持续篡改：先恢复，再锁定注册表键 + 进程打击，静默不弹窗
        # 高频观察期内再次篡改：立即重新锁定（无需再积累3次）
        in_high_freq = self.persistent_tracker.is_in_high_freq(ext)
        if (is_persistent or in_high_freq) and self.persistent_tracker.should_lock(ext):
            self._persistent_mode = True
            level = self.persistent_tracker.get_lock_level(ext)
            reason = "高频观察期内再次篡改" if in_high_freq else "持续篡改"
            tamperer = ""
            name = None
            if cur_progid and not cur_progid.startswith("__"):
                name, _ = identify_tamperer(cur_progid)
                if name:
                    tamperer = f" [{name}]"
            self.log_callback(f"⚠ {ext} 被反复修改（{reason}{tamperer}），已触发第{level}级防护并临时锁定——如属你的正常操作，请点「停止保护」调整后再「备份当前基准」", "warn")
            log_event(ext, "持续篡改", "检测到", f"BH{level}({reason})" + (f" 篡改者={name}" if name else ""))
            # 先恢复被篡改的值
            s, f, dets, verified = self._recover_with_verify(ext, mismatches, max_retries=3)
            if verified:
                log_event(ext, "恢复", "成功", "持续篡改恢复(已验证)")
            else:
                log_event(ext, "恢复", "失败", f"持续篡改恢复未通过: {';'.join(dets) if dets else '未知'}")
            # 强锁定全部7个位置（ACL+System完整性标签）+ 关联扩展名
            bl = self.engine.baseline.baseline.get(ext, {})
            prog_id = _get_prog_id_from_baseline(bl)
            ok_cnt, total, dets = lock_all_protected_keys(ext, prog_id)
            # 关联锁定：jpg↔jpeg等
            related_exts = ProtectionEngine.get_related_exts(ext)
            rel_locked = []
            for rel_ext in related_exts:
                if rel_ext != ext and rel_ext in self.engine.baseline.baseline:
                    rel_bl = self.engine.baseline.baseline.get(rel_ext, {})
                    rel_prog = _get_prog_id_from_baseline(rel_bl)
                    r_ok, r_total, _ = lock_all_protected_keys(rel_ext, rel_prog)
                    if r_ok > 0:
                        self.persistent_tracker.mark_locked(rel_ext)
                        rel_locked.append(f"{rel_ext}({r_ok}/{r_total})")
            lock_status = f"{ok_cnt}/{total}位置" if ok_cnt > 0 else f"失败({dets})"
            rel_info = f" 关联锁定: {', '.join(rel_locked)}" if rel_locked else ""
            self.log_callback(f"  {ext} 全位置强锁定{lock_status}{rel_info}（已临时锁定该扩展名的打开方式，防止继续被改；「异常修复」可解除）", "info")
            log_event(ext, "全位置强锁定", lock_status + rel_info, dets)
            self.persistent_tracker.mark_locked(ext)
            # 进程打击：Untrusted降权（虚拟分组ID不用于匹配进程）
            enforce_progid = None if (cur_progid and cur_progid.startswith("__")) else cur_progid
            results = self.process_enforcer.enforce(enforce_progid, action="untrusted")
            for name, action, ok_action, reason in results:
                status = "成功" if ok_action else "失败"
                self.log_callback(f"  进程打击: {name} {action}{status}({reason})", "warn")
            return  # 持续篡改静默处理，不弹窗

        # 冷却期内：静默恢复+验证，不弹窗
        if self.engine.is_in_cooldown(ext):
            s, f, dets, verified = self._recover_with_verify(ext, mismatches)
            only_uc = all(k in ("userchoice_progid", "userchoice_hash") for k, _, _, _ in mismatches)
            if verified:
                self.engine.reset_uc_failure(ext)
                log_event(ext, "恢复", "成功", "冷却期静默恢复(已验证)")
            elif only_uc and self.engine.record_uc_failure(ext):
                self.engine.handle_uc_hash_expiry(ext)
                log_event(ext, "恢复", "Hash过期", "冷却期内检测到Hash过期,已回退到系统默认")
                self.log_callback(f"{ext} UserChoice Hash 已过期，已自动回退到系统默认关联")
            else:
                self.engine.clear_cooldown(ext)
                if f == 0:
                    log_event(ext, "恢复", "失败", "冷却期验证未通过,已解除冷却")
                else:
                    log_event(ext, "恢复", "失败", f"冷却期:{';'.join(dets)},已解除冷却")
            return

        # 记录更改细节
        detail_parts = []
        new_progid = None
        for key, bl_val, cur_val, _ in mismatches:
            label = ProtectionEngine.ITEM_LABELS.get(key, key)
            detail_parts.append(f"{label}({bl_val}->{cur_val})")
            if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and cur_val:
                new_progid = cur_val
        detail_str = "; ".join(detail_parts)
        # 篡改者识别
        tamperer = ""
        name = None
        if new_progid:
            name, conf = identify_tamperer(new_progid)
            if name:
                tamperer = f" [{name}]"
        log_event(ext, "更改", "检测到", detail_str + (f" 篡改者={name}" if name else ""))
        human_txt = _human_change_text(ext, mismatches, name)
        self.log_callback(f"检测到 {ext} 被更改: {detail_str}{tamperer} |{human_txt}")

        # === 先询问后恢复（ask_first）===
        # 普通单次更改：不立即恢复，先弹窗让用户决定。
        # 用户点"单次同意"→更新基准(新值生效)；弹窗超时/关闭/暂停→自动恢复基准。
        # 解决"用户手动改默认应用(如3D画图)被秒级恢复"的感知问题。
        try:
            _show_popup_cfg = self.baseline.config.get("show_popup", True)
        except Exception:
            _show_popup_cfg = True
        if _show_popup_cfg:
            extra = self._notify_extra_seconds
            if extra > 0:
                self._notify_extra_seconds = 0  # 消费一次
            if self.root:
                self.root.after(0, lambda: self.popup_callback(ext, mismatches, (0, 0, []), extra, True))
            else:
                self.popup_callback(ext, mismatches, (0, 0, []), extra, True)
            return

        # 弹窗已关闭（show_popup=False）：仍走原逻辑，先恢复再记录
        s, f, dets, verified = self._recover_with_verify(ext, mismatches)
        recover_result = (s, f, dets)

        # 检查是否仅 UserChoice 项不一致（可能是 Hash 过期被 Windows 删除）
        only_uc = all(k in ("userchoice_progid", "userchoice_hash") for k, _, _, _ in mismatches)

        if verified:
            self.engine.reset_uc_failure(ext)
            log_event(ext, "恢复", "成功", "默认保护基准(已验证)")
            self.log_callback(f"{ext} 已恢复到基准（已验证）")
            self.engine.set_cooldown(ext)
        elif only_uc and self.engine.record_uc_failure(ext):
            self.engine.handle_uc_hash_expiry(ext)
            log_event(ext, "恢复", "Hash过期", "UserChoice Hash已过期,自动回退到HKCR系统默认关联")
            self.log_callback(f"{ext} UserChoice Hash 已过期，已自动回退到系统默认关联（建议手动重新设置默认程序后更新基准）")
            self.engine.set_cooldown(ext)
        elif f == 0:
            log_event(ext, "恢复", "成功", "默认保护基准(验证未通过,可能被持续篡改)")
            self.log_callback(f"{ext} 已恢复但验证未通过，可能被持续篡改")
        else:
            log_event(ext, "恢复", "失败", f"成功{s}/失败{f}:{';'.join(dets)}")
            self.log_callback(f"{ext} 恢复部分失败: {'; '.join(dets)}")

        # 右下角通知（必须在主线程中执行，Tkinter非线程安全）
        extra = self._notify_extra_seconds
        if extra > 0:
            self._notify_extra_seconds = 0  # 消费一次
        if self.root:
            self.root.after(0, lambda: self.popup_callback(ext, mismatches, recover_result, extra))
        else:
            self.popup_callback(ext, mismatches, recover_result, extra)


# ============================================================
# 注册表ACL强锁定 —— 拒绝Users/Administrators写入，只允许SYSTEM/TI
# ============================================================
def _get_sid_string(sid_string):
    """将SID字符串转为PSID"""
    advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    psid = ctypes.c_void_p()
    advapi32.ConvertStringSidToSidW(sid_string, ctypes.byref(psid))
    return psid

def _get_uc_registry_path(ext):
    """获取UserChoice键的正确PowerShell注册表路径。
    TI/SYSTEM下HKCU被重映射到HKEY_USERS\\<SID>，PowerShell的HKCU:指向SYSTEM的.DEFAULT，
    必须用完整路径才能操作正确的键。"""
    uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
    if HKCU_REMAPPED:
        sid = getattr(remap_hkcu_to_interactive_user, '_last_sid', None)
        if sid:
            return f"Registry::HKEY_USERS\\{sid}\\{uc_path}"
    return f"HKCU:\\{uc_path}"

def _md5_bcrypt(data_bytes):
    """用 Windows bcrypt.dll 计算 MD5（16 字节）。失败返回 None。"""
    try:
        bcrypt = ctypes.WinDLL('bcrypt.dll', use_last_error=True)
        alg = ctypes.c_void_p()
        if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(alg), ctypes.c_wchar_p("MD5"), None, 0) != 0:
            return None
        try:
            hash_len = ctypes.c_ulong(16)
            hash_buf = ctypes.create_string_buffer(16)
            data_len = ctypes.c_ulong(len(data_bytes))
            if bcrypt.BCryptHash(alg, None, 0, data_bytes, data_len, hash_buf, hash_len) != 0:
                return None
            return hash_buf.raw
        finally:
            bcrypt.BCryptCloseAlgorithmProvider(alg, 0)
    except Exception:
        return None


def _uc_wordswap(v):
    return ((v >> 16) | (v << 16)) & 0xFFFFFFFF


def _compute_userchoice_hash_core(ext, sid, progid, ft_100ns):
    """UserChoice Hash 核心算法（Mozilla WindowsUserChoice.cpp 移植，经社区逆向验证）。

    输入字符串（全小写）：
      ext + sid + progid + "%08lx"(FILETIME高32位) + "%08lx"(FILETIME低32位)
      + "User Choice set via Windows User Experience {D18B6DD5-6124-4341-9318-804003BAFA0B}"
    编码 utf16le（含 null 终止符）→ MD5 → CS64 置乱 → 8 字节 → Base64。

    注意：不是 SHA256。写回旧 Hash/错误算法会被 Windows 校验删除整个 UserChoice 键，
    导致保护"看起来没用"（双击仍打开被篡改后的程序）。
    """
    try:
        if not ext or not sid or not progid:
            return None
        user_exp = "User Choice set via Windows User Experience {D18B6DD5-6124-4341-9318-804003BAFA0B}"
        dw_high = (ft_100ns >> 32) & 0xFFFFFFFF
        dw_low = ft_100ns & 0xFFFFFFFF
        s = f"{ext}{sid}{progid}{dw_high:08x}{dw_low:08x}{user_exp}".lower()
        data = s.encode("utf-16le") + b"\x00\x00"
        byte_count = len(data)
        block_count = byte_count // 8
        if block_count == 0:
            return None
        md5 = _md5_bcrypt(data)
        if not md5:
            return None
        import struct
        md5dw = struct.unpack("<4I", md5)
        c0s = (
            (md5dw[0] | 1, 0xCF98B111, 0x87085B9F, 0x12CEB96D, 0x257E1D83),
            (md5dw[1] | 1, 0xA27416F5, 0xD38396FF, 0x7C932B89, 0xBFA49F69),
        )
        c1s = (
            (md5dw[0] | 1, 0xEF0569FB, 0x689B6B9F, 0x79F8A395, 0xC3EFEA97),
            (md5dw[1] | 1, 0xC31713DB, 0xDDCD1F0F, 0x59C3AF2D, 0x35BD1EC9),
        )
        h0 = h1 = h0_acc = h1_acc = 0
        for i in range(block_count):
            for j in range(2):
                off = (i * 2 + j) * 4
                inp = struct.unpack_from("<I", data, off)[0]
                c0 = c0s[j]
                c1 = c1s[j]
                h0 = (h0 + inp) & 0xFFFFFFFF
                h0 = (_uc_wordswap(h0) * c0[0]) & 0xFFFFFFFF
                h0 = (_uc_wordswap(h0) * c0[1]) & 0xFFFFFFFF
                h0 = (_uc_wordswap(h0) * c0[2]) & 0xFFFFFFFF
                h0 = (_uc_wordswap(h0) * c0[3]) & 0xFFFFFFFF
                h0 = (_uc_wordswap(h0) * c0[4]) & 0xFFFFFFFF
                h0_acc = (h0_acc + h0) & 0xFFFFFFFF
                h1 = (h1 + inp) & 0xFFFFFFFF
                h1 = (_uc_wordswap(h1) * c1[1] + h1 * c1[0]) & 0xFFFFFFFF
                h1 = ((h1 >> 16) * c1[2] + h1 * c1[3]) & 0xFFFFFFFF
                h1 = (_uc_wordswap(h1) * c1[4] + h1) & 0xFFFFFFFF
                h1_acc = (h1_acc + h1) & 0xFFFFFFFF
        out = struct.pack("<II", h0 ^ h1, h0_acc ^ h1_acc)
        return base64.b64encode(out).decode()
    except Exception:
        return None


def _now_uc_filetime():
    """当前 UTC 时间转 FILETIME 100ns（秒级清零：wSecond=0/wMilliseconds=0）。
    必须用 UTC：UserChoice 的 Hash 校验基于 UTC FILETIME（1601-01-01T00:00:00Z 起算），
    若用本地时间（如 UTC+8），算出的 Hash 与 Windows 校验值差 8 小时 → 被判定无效
    → 整个 UserChoice 键被删除 → 恢复/同意"不生效"（12:15:13 实锤）。
    返回 (ft_high, ft_low) 32 位对。"""
    try:
        import datetime as _dt
        now = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None, microsecond=0, second=0)
        delta = now - _dt.datetime(1601, 1, 1)
        ft100 = int(delta.total_seconds() * 10_000_000)
        return (ft100 >> 32) & 0xFFFFFFFF, ft100 & 0xFFFFFFFF, ft100
    except Exception:
        return None, None, None


def compute_userchoice_hash(ext, progid):
    """重新计算 UserChoice Hash（FveHash 算法，Mozilla 移植版）。

    Windows 的 UserChoice 校验：Hash = Base64(CS64(MD5(UTF16LE(
    ext + SID + ProgId + FILETIME(秒清零) + UserExperience字符串)))).
    恢复时若写回基准中的旧 Hash 或采用错误算法，Windows 会将其视为无效并
    删除整个 UserChoice 键（导致保护"看起来没用"）。
    写入时必须用当前时间戳重算。返回新 Hash 字符串；失败返回 None。
    """
    try:
        if not progid:
            return None
        guid = None
        sid = get_interactive_user_sid()
        if not sid:
            return None
        high, low, ft100 = _now_uc_filetime()
        if ft100 is None:
            return None
        return _compute_userchoice_hash_core(ext, sid, progid, ft100)
    except Exception:
        return None


def force_delete_userchoice(ext):
    """强制删除UserChoice键，尝试10种方法。返回 (success, method)"""
    uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
    reg_path = _get_uc_registry_path(ext)
    # 先检查键是否存在，不存在则无需删除，直接成功
    try:
        kh = winreg.OpenKey(HKCU, uc_path, 0, KEY_READ_64)
        winreg.CloseKey(kh)
    except OSError:
        return True, "键已不存在(无需删除)"
    # 方法1: winreg DeleteKey
    try:
        winreg.DeleteKey(HKCU, uc_path)
        return True, "winreg.DeleteKey"
    except OSError:
        pass
    # 方法2: 用KEY_ALL_ACCESS打开后RegDeleteTree
    try:
        kh = winreg.OpenKey(HKCU, uc_path, 0, KEY_ALL_ACCESS_64)
        winreg.DeleteKey(kh, "")
        winreg.CloseKey(kh)
        return True, "OpenKey+Delete"
    except OSError:
        pass
    # 方法3: PowerShell Remove-Item
    try:
        r = _run(['powershell', '-NoProfile', '-Command',
                           f'Remove-Item -Path "{reg_path}" -Recurse -Force -ErrorAction Stop; Write-Output "OK"'],
                           capture_output=True, text=True, timeout=8)
        if "OK" in r.stdout:
            return True, "PowerShell Remove-Item"
    except Exception:
        pass
    # 方法4: reg.exe delete
    try:
        full_path = f"HKEY_USERS\\{getattr(remap_hkcu_to_interactive_user, '_last_sid', '')}\\{uc_path}" if HKCU_REMAPPED else f"HKCU\\{uc_path}"
        r = _run(['reg', 'delete', full_path, '/f'],
                           capture_output=True, text=True, timeout=8)
        if r.returncode == 0:
            return True, "reg.exe delete"
    except Exception:
        pass
    # 方法5: PowerShell 先TakeOwnership再删除
    try:
        ps = f'''
$path = "{reg_path}"
if (Test-Path $path) {{
    $acl = Get-Acl -Path $path
    $acl.SetAccessRuleProtection($false, $true)
    Set-Acl -Path $path -AclObject $acl
    Remove-Item -Path $path -Recurse -Force -ErrorAction Stop
    Write-Output "OK"
}}
'''
        r = _run(['powershell', '-NoProfile', '-Command', ps],
                           capture_output=True, text=True, timeout=8)
        if "OK" in r.stdout:
            return True, "重置ACL+Remove"
    except Exception:
        pass
    # 方法6: PowerShell Takeown + icacls + del
    try:
        ps2 = f'''
$path = "{reg_path}"
if (Test-Path $path) {{
    takeown /F $path /A /R /D Y 2>$null | Out-Null
    icacls $path /grant "Administrators:F" /T /C 2>$null | Out-Null
    Remove-Item -Path $path -Recurse -Force -ErrorAction Stop
    Write-Output "OK"
}}
'''
        r = _run(['powershell', '-NoProfile', '-Command', ps2],
                           capture_output=True, text=True, timeout=10)
        if "OK" in r.stdout:
            return True, "takeown+icacls+del"
    except Exception:
        pass
    # 方法7: 用winreg删除子键后再删自身
    try:
        with winreg.OpenKey(HKCU, uc_path, 0, KEY_ALL_ACCESS_64) as kh:
            try:
                i = 0
                while True:
                    sub = winreg.EnumKey(kh, i)
                    winreg.DeleteKey(kh, sub)
                    i += 1
            except OSError:
                pass
        winreg.DeleteKey(HKCU, uc_path)
        return True, "枚举子键+删除"
    except OSError:
        pass
    # 方法8: PowerShell [Microsoft.Win32.Registry]::DeleteKey
    try:
        sid = getattr(remap_hkcu_to_interactive_user, '_last_sid', '')
        net_path = f"HKEY_USERS\\{sid}\\{uc_path}" if HKCU_REMAPPED else f"HKEY_CURRENT_USER\\{uc_path}"
        ps3 = f'[Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree("{net_path}", $true); Write-Output "OK"'
        # 注意：用RegistryKey.DeleteSubKeyTree
        ps3 = f'''
$key = [Microsoft.Win32.Registry]::Users.OpenSubKey("{sid}\\{uc_path}", $true)
if ($key) {{ $key.DeleteSubKeyTree("UserChoice", $true); $key.Close(); Write-Output "OK" }}
'''
        r = _run(['powershell', '-NoProfile', '-Command', ps3],
                           capture_output=True, text=True, timeout=8)
        if "OK" in r.stdout:
            return True, ".NET Registry.DeleteSubKeyTree"
    except Exception:
        pass
    # 方法9: 等待500ms后重试winreg（可能是短暂锁）
    try:
        time.sleep(0.5)
        winreg.DeleteKey(HKCU, uc_path)
        return True, "延迟重试winreg"
    except OSError:
        pass
    # 方法10: 最后手段 - PowerShell Set-ItemProperty清空值（不删除键，只清空）
    try:
        ps4 = f'''
$path = "{reg_path}"
if (Test-Path $path) {{
    Remove-ItemProperty -Path $path -Name "ProgId" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $path -Name "Hash" -ErrorAction SilentlyContinue
    Write-Output "OK"
}}
'''
        r = _run(['powershell', '-NoProfile', '-Command', ps4],
                           capture_output=True, text=True, timeout=8)
        if "OK" in r.stdout:
            return True, "清空值(未删键)"
    except Exception:
        pass
    return False, "10种方法均失败"


def lock_userchoice_key(ext):
    """锁定UserChoice注册表键：拒绝Users和Administrators写入，但保留SYSTEM/TI完全控制。
    返回 (success, message)"""
    reg_path = _get_uc_registry_path(ext)
    try:
        ps_cmd = f'''
$ErrorActionPreference = "Stop"
$path = "{reg_path}"
if (Test-Path $path) {{
    $acl = Get-Acl -Path $path
    $acl.SetAccessRuleProtection($true, $false)
    # 移除现有的Users/Administrators/Everyone规则
    $rules = @($acl.Access | Where-Object {{ $_.IdentityReference -match "Users|Administrators|Everyone" }})
    foreach ($r in $rules) {{ $acl.RemoveAccessRule($r) | Out-Null }}
    # 关键：给SYSTEM和TrustedInstaller完全控制（我们自己要能写入/删除）
    $allowSystem = New-Object System.Security.AccessControl.RegistryAccessRule(
        "NT AUTHORITY\\SYSTEM", "FullControl", "ContainerInherit", "None", "Allow")
    $acl.AddAccessRule($allowSystem)
    $allowTI = New-Object System.Security.AccessControl.RegistryAccessRule(
        "NT SERVICE\\TrustedInstaller", "FullControl", "ContainerInherit", "None", "Allow")
    $acl.AddAccessRule($allowTI)
    # 拒绝Users和Administrators写入
    $denyUsers = New-Object System.Security.AccessControl.RegistryAccessRule(
        "BUILTIN\\Users", "SetValue,CreateSubKey,Delete,WriteKey", "ContainerInherit", "None", "Deny")
    $acl.AddAccessRule($denyUsers)
    $denyAdmins = New-Object System.Security.AccessControl.RegistryAccessRule(
        "BUILTIN\\Administrators", "SetValue,CreateSubKey,Delete,WriteKey", "ContainerInherit", "None", "Deny")
    $acl.AddAccessRule($denyAdmins)
    Set-Acl -Path $path -AclObject $acl
    Write-Output "OK"
}} else {{
    Write-Output "NOT_FOUND"
}}
'''
        result = _run(['powershell', '-NoProfile', '-Command', ps_cmd],
                                capture_output=True, text=True, timeout=10)
        output = result.stdout.strip()
        if "OK" in output:
            return True, "已锁定(SYSTEM/TI保留权限)"
        elif "NOT_FOUND" in output:
            return False, "键不存在"
        else:
            return False, f"PowerShell错误: {result.stderr.strip()[:100]}"
    except Exception as e:
        return False, str(e)

def unlock_userchoice_key(ext):
    """解锁UserChoice注册表键，恢复正常权限。多方法尝试。返回 (success, message)"""
    reg_path = _get_uc_registry_path(ext)
    methods = []
    # 方法1: PowerShell Set-Acl 移除Deny规则 + 清除完整性标签
    try:
        ps_cmd = f'''
$ErrorActionPreference = "Stop"
$path = "{reg_path}"
if (Test-Path $path) {{
    $acl = Get-Acl -Path $path
    $acl.SetAccessRuleProtection($false, $true)
    $rules = @($acl.Access | Where-Object {{ $_.AccessControlType -eq "Deny" }})
    foreach ($r in $rules) {{ $acl.RemoveAccessRule($r) | Out-Null }}
    Set-Acl -Path $path -AclObject $acl
    # 清除SACL中的完整性标签（Mandatory Label）
    $sd = Get-Acl -Path $path
    $sddl = $sd.Sddl
    if ($sddl -match "S:\\(ML;[^)]+\\)") {{
        $sddl = $sddl -replace "S:\\(ML;[^)]+\\)", ""
        if ($sddl -match "S:\\(\\s*\\)") {{ $sddl = $sddl -replace "S:\\(\\s*\\)", "" }}
        $sd2 = New-Object System.Security.AccessControl.RegistrySecurity
        $sd2.SetSecurityDescriptorSddlForm($sddl)
        Set-Acl -Path $path -AclObject $sd2
    }}
    Write-Output "OK"
}} else {{
    Write-Output "NOT_FOUND"
}}
'''
        result = _run(['powershell', '-NoProfile', '-Command', ps_cmd],
                                capture_output=True, text=True, timeout=10)
        if "OK" in result.stdout:
            return True, "PowerShell解锁"
        methods.append(f"PS:{result.stderr.strip()[:50] if result.stderr else 'no OK'}")
    except Exception as e:
        methods.append(f"PS异常:{str(e)[:50]}")
    # 方法2: PowerShell 重置继承+清空所有规则
    try:
        ps_cmd2 = f'''
$path = "{reg_path}"
if (Test-Path $path) {{
    $acl = Get-Acl -Path $path
    $acl.SetAccessRuleProtection($false, $false)
    Set-Acl -Path $path -AclObject $acl
    Write-Output "OK2"
}}
'''
        result2 = _run(['powershell', '-NoProfile', '-Command', ps_cmd2],
                                 capture_output=True, text=True, timeout=10)
        if "OK2" in result2.stdout:
            return True, "重置继承解锁"
        methods.append(f"PS2:{result2.stderr.strip()[:50] if result2.stderr else 'no OK'}")
    except Exception as e:
        methods.append(f"PS2异常:{str(e)[:50]}")
    return False, ";".join(methods) if methods else "未知失败"


# ============================================================
# 强防护模块 —— MIC完整性隔离 + 进程降权 + 进程冻结
# ============================================================

# 完整性级别SID
_INTEGRITY_SIDS = {
    "untrusted": "S-1-16-0",
    "low": "S-1-16-4096",
    "medium": "S-1-16-8192",
    "high": "S-1-16-12288",
    "system": "S-1-16-16384",
}
_TOKEN_INTEGRITY_LEVEL = 25  # TOKEN_INFORMATION_CLASS
_SE_GROUP_INTEGRITY = 0x00000020
_PROCESS_QUERY_INFORMATION = 0x0400
_TOKEN_ADJUST_DEFAULT = 0x0080
_TOKEN_QUERY = 0x0008


class _TOKEN_MANDATORY_LABEL(ctypes.Structure):
    _fields_ = [("Label", _SID_AND_ATTRIBUTES)]


def _get_sid_ptr(sid_string):
    """将SID字符串转换为PSID，返回(指针, 需释放的内存)"""
    sid_ptr = ctypes.c_void_p()
    if not ctypes.windll.advapi32.ConvertStringSidToSidW(ctypes.c_wchar_p(sid_string), ctypes.byref(sid_ptr)):
        return None, None
    return sid_ptr, sid_ptr


def lower_process_integrity(pid, level="untrusted"):
    """将目标进程的完整性级别降为指定级别（默认Untrusted）。
    Untrusted进程几乎无法写任何系统资源。
    返回 (success, message)"""
    sid_str = _INTEGRITY_SIDS.get(level)
    if not sid_str:
        return False, f"未知级别: {level}"
    hProcess = ctypes.windll.kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION, False, pid)
    if not hProcess:
        return False, f"OpenProcess失败: {ctypes.get_last_error()}"
    try:
        hToken = ctypes.c_void_p()
        if not ctypes.windll.advapi32.OpenProcessToken(hProcess, _TOKEN_ADJUST_DEFAULT | _TOKEN_QUERY, ctypes.byref(hToken)):
            return False, f"OpenProcessToken失败: {ctypes.get_last_error()}"
        try:
            sid_ptr, _ = _get_sid_ptr(sid_str)
            if not sid_ptr:
                return False, "ConvertStringSidToSid失败"
            tml = _TOKEN_MANDATORY_LABEL()
            tml.Label.Sid = sid_ptr
            tml.Label.Attributes = _SE_GROUP_INTEGRITY
            ret = ctypes.windll.advapi32.SetTokenInformation(
                hToken, _TOKEN_INTEGRITY_LEVEL, ctypes.byref(tml), ctypes.sizeof(tml))
            ctypes.windll.kernel32.LocalFree(sid_ptr)
            if ret:
                return True, f"已降为{level}完整性"
            else:
                return False, f"SetTokenInformation失败: {ctypes.get_last_error()}"
        finally:
            ctypes.windll.kernel32.CloseHandle(hToken)
    finally:
        ctypes.windll.kernel32.CloseHandle(hProcess)


def suspend_process(pid):
    """挂起进程所有线程（NtSuspendProcess）。进程活着但完全冻结。
    返回 (success, message)"""
    hProcess = ctypes.windll.kernel32.OpenProcess(0x0001 | 0x0002, False, pid)  # PROCESS_TERMINATE|PROCESS_SUSPEND_RESUME
    if not hProcess:
        return False, f"OpenProcess失败: {ctypes.get_last_error()}"
    try:
        nt_status = ctypes.windll.ntdll.NtSuspendProcess(hProcess)
        if nt_status == 0:
            return True, "进程已冻结(所有线程挂起)"
        else:
            return False, f"NtSuspendProcess失败: 0x{nt_status:08X}"
    finally:
        ctypes.windll.kernel32.CloseHandle(hProcess)


def resume_process(pid):
    """恢复被挂起的进程。返回 (success, message)"""
    hProcess = ctypes.windll.kernel32.OpenProcess(0x0001 | 0x0002, False, pid)
    if not hProcess:
        return False, f"OpenProcess失败: {ctypes.get_last_error()}"
    try:
        nt_status = ctypes.windll.ntdll.NtResumeProcess(hProcess)
        if nt_status == 0:
            return True, "进程已恢复"
        else:
            return False, f"NtResumeProcess失败: 0x{nt_status:08X}"
    finally:
        ctypes.windll.kernel32.CloseHandle(hProcess)


def set_registry_integrity_label(reg_path, level="system"):
    """给注册表键设置完整性标签（SACL中的SYSTEM_MANDATORY_LABEL_ACE）。
    level: untrusted/low/medium/high/system
    Medium及以下进程无法写入更高完整性的键。
    返回 (success, message)"""
    sid_str = _INTEGRITY_SIDS.get(level)
    if not sid_str:
        return False, f"未知级别: {level}"
    # 用PowerShell设置（最可靠）
    ps_cmd = rf'''
$ErrorActionPreference = "Stop"
$path = "{reg_path}"
if (Test-Path $path) {{
    $acl = Get-Acl -Path $path -Audit
    $sid = New-Object System.Security.Principal.SecurityIdentifier("{sid_str}")
    $rule = New-Object System.Security.AccessControl.RegistryAuditRule(
        $sid, "ChangePermissions", "ContainerInherit", "None", "Success")
    try {{ $acl.RemoveAuditRule($rule) | Out-Null }} catch {{}}
    # 设置完整性标签需要直接操作SDDL
    $sd = Get-Acl -Path $path
    $sddl = $sd.Sddl
    # 替换或添加SACL中的完整性标签
    if ($sddl -match "S:\(ML;[^)]+\)") {{
        $sddl = $sddl -replace "S:\(ML;[^)]+\)", "S:(ML;;NW;;;{0})" -f $sid.Value
    }} else {{
        if ($sddl -match "S:") {{
            $sddl = $sddl -replace "S:", "S:(ML;;NW;;;{0})" -f $sid.Value
        }} else {{
            $sddl = $sddl + "S:(ML;;NW;;;{0})" -f $sid.Value
        }}
    }}
    $sd2 = New-Object System.Security.AccessControl.RegistrySecurity
    $sd2.SetSecurityDescriptorSddlForm($sddl)
    Set-Acl -Path $path -AclObject $sd2
    Write-Output "OK"
}} else {{
    Write-Output "NOT_FOUND"
}}
'''
    try:
        result = _run(['powershell', '-NoProfile', '-Command', ps_cmd],
                                capture_output=True, text=True, timeout=10)
        if "OK" in result.stdout:
            return True, f"完整性标签已设为{level}"
        elif "NOT_FOUND" in result.stdout:
            return False, "键不存在"
        else:
            return False, f"PS错误: {result.stderr.strip()[:100]}"
    except Exception as e:
        return False, str(e)


def lock_userchoice_strong(ext):
    """强锁定：ACL仅SYSTEM/TI + System完整性标签。
    返回 (success, message)"""
    reg_path = _get_uc_registry_path(ext)
    # 第一步：ACL强锁定
    ok1, msg1 = lock_userchoice_key(ext)
    # 第二步：设置System完整性标签
    ok2, msg2 = set_registry_integrity_label(reg_path, "system")
    if ok1 and ok2:
        return True, "强锁定(ACL+System完整性)"
    elif ok1:
        return True, f"ACL锁定成功, 完整性标签失败({msg2})"
    elif ok2:
        return True, f"完整性标签成功, ACL锁定失败({msg1})"
    else:
        return False, f"均失败: {msg1}; {msg2}"


def _get_all_protected_reg_paths(ext, prog_id=None):
    """获取扩展名保护位置的注册表键路径（PowerShell格式）。
    返回 [(key_name, reg_path), ...]

    注意：不再包含 .ext 根键（HKCR 的 .ext / HKCU Software Classes 的 .ext /
    HKLM SOFTWARE Classes 的 .ext）的 ACL 锁定——锁定 .ext 根键会拒绝
    其下一切子键写入（OpenWithProgids / OpenWithList），导致合法安装
    程序设置文件关联时 "创建注册表项时出错 / 错误5 / 拒绝访问"
    （10-16 实锤）。.ext 根键位置的防篡改由监控检测+自动恢复保证，
    与杀软"拦截+恢复"逻辑一致；ACL 强锁仅保留 UserChoice 与 command
    位置（安装程序不写这两处，误伤面小）。"""
    if prog_id is None:
        prog_id = get_prog_id(ext)
    paths = []
    # UserChoice键（含ProgId和Hash）
    paths.append(("userchoice", _get_uc_registry_path(ext)))
    # 5. HKCR\{ProgId}\shell\open\command + HKCU + HKLM（HKCR是合并视图，三个物理路径都锁）
    if prog_id:
        paths.append(("hkcr_command", f"Registry::HKEY_CLASSES_ROOT\\{prog_id}\\shell\\open\\command"))
        # 6. HKCU\Software\Classes\{ProgId}\shell\open\command
        if HKCU_REMAPPED:
            sid = getattr(remap_hkcu_to_interactive_user, '_last_sid', None)
            if sid:
                paths.append(("hkcu_command", f"Registry::HKEY_USERS\\{sid}\\Software\\Classes\\{prog_id}\\shell\\open\\command"))
            else:
                paths.append(("hkcu_command", f"HKCU:\\Software\\Classes\\{prog_id}\\shell\\open\\command"))
        else:
            paths.append(("hkcu_command", f"HKCU:\\Software\\Classes\\{prog_id}\\shell\\open\\command"))
        # 7. HKLM\SOFTWARE\Classes\{ProgId}\shell\open\command（HKCR合并视图的另一物理路径）
        paths.append(("hklm_command", f"Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\{prog_id}\\shell\\open\\command"))
    return paths


def _get_prog_id_from_baseline(bl):
    """从基准中获取ProgId，检查所有4个可能的位置（hkcr/hkcu/hklm/userchoice）。
    优先级：userchoice > hkcu > hkcr > hklm（与get_prog_id一致）"""
    if not bl:
        return None
    for key in ("userchoice_progid", "hkcu_ext", "hkcr_ext", "hklm_ext"):
        val = bl.get(key, {}).get("value")
        if val:
            return val
    return None


def _parse_ps_reg_path(ps_path):
    """将PowerShell注册表路径解析为 (root_handle, sub_key) 用于ctypes操作。
    支持 Registry::HKEY_xxx/path 和 HKxx:/path 格式"""
    import winreg
    ps_path = ps_path.strip()
    if ps_path.startswith("Registry::"):
        rest = ps_path[len("Registry::"):]
        if rest.startswith("HKEY_CLASSES_ROOT\\"):
            return winreg.HKEY_CLASSES_ROOT, rest[len("HKEY_CLASSES_ROOT\\"):]
        elif rest.startswith("HKEY_CURRENT_USER\\"):
            return HKCU, rest[len("HKEY_CURRENT_USER\\"):]
        elif rest.startswith("HKEY_LOCAL_MACHINE\\"):
            return winreg.HKEY_LOCAL_MACHINE, rest[len("HKEY_LOCAL_MACHINE\\"):]
        elif rest.startswith("HKEY_USERS\\"):
            return winreg.HKEY_USERS, rest[len("HKEY_USERS\\"):]
    elif ps_path.startswith("HKCU:\\"):
        return HKCU, ps_path[len("HKCU:\\"):]
    elif ps_path.startswith("HKLM:\\"):
        return winreg.HKEY_LOCAL_MACHINE, ps_path[len("HKLM:\\"):]
    elif ps_path.startswith("HKCR:\\"):
        return winreg.HKEY_CLASSES_ROOT, ps_path[len("HKCR:\\"):]
    return None, None


def lock_all_protected_keys(ext, prog_id=None):
    """强锁定扩展名所有7个保护位置（ACL仅SYSTEM/TI + System完整性标签）。
    使用ctypes直接设置ACL，不依赖PowerShell。
    返回 (success_count, total, details)"""
    paths = _get_all_protected_reg_paths(ext, prog_id)
    success = 0
    details = []
    for key_name, reg_path in paths:
        root, sub_key = _parse_ps_reg_path(reg_path)
        if root is None:
            details.append(f"{key_name}:PATH_PARSE_FAIL")
            continue
        ok, msg = set_registry_acl_ctypes(root, sub_key, lock=True)
        if ok:
            success += 1
            details.append(f"{key_name}:OK")
        else:
            details.append(f"{key_name}:{msg[:40]}")
    return success, len(paths), "; ".join(details)



def unlock_all_protected_keys(ext, prog_id=None):
    """解锁扩展名所有7个保护位置（清除ACL限制+完整性标签）。
    使用ctypes直接设置ACL。
    返回 (success_count, total, details)"""
    paths = _get_all_protected_reg_paths(ext, prog_id)
    success = 0
    details = []
    for key_name, reg_path in paths:
        root, sub_key = _parse_ps_reg_path(reg_path)
        if root is None:
            details.append(f"{key_name}:PATH_PARSE_FAIL")
            continue
        ok, msg = set_registry_acl_ctypes(root, sub_key, lock=False)
        if ok:
            success += 1
            details.append(f"{key_name}:OK")
        else:
            details.append(f"{key_name}:{msg[:40]}")
    return success, len(paths), "; ".join(details)



# ============================================================
# 持续篡改追踪器 —— 严格判定
# ============================================================
class PersistentTracker:
    """严格追踪持续篡改：
    - 同一扩展名20秒内被改到非基准值≥3次 → 单扩展名持续篡改
    - 同一ProgId在60秒内篡改≥5个不同扩展名 → 批量篡改
    - 判定后立即锁定注册表键 + 静默恢复 + 进程打击
    """
    SINGLE_WINDOW = 20      # 单扩展名判定窗口(秒)
    SINGLE_THRESHOLD = 2    # 单扩展名阈值（2次触发持续篡改）
    BATCH_WINDOW = 60       # 批量篡改判定窗口(秒)
    BATCH_THRESHOLD = 8     # 批量篡改扩展名数阈值（8个即触发）
    LOCK_DURATION_1 = 60    # 第1-2次锁定时长(秒)，延长避免频繁解锁
    LOCK_DURATION_2 = 300   # 第3次及以后锁定时长(秒)，5分钟
    HIGH_FREQ_DURATION = 20  # 解锁后高频观察期(秒)，延长

    def __init__(self):
        self._ext_history = {}   # ext -> [(timestamp, progid), ...]
        self._progid_history = {}  # progid -> [(timestamp, ext), ...]
        self._locked_exts = {}   # ext -> lock_until_time
        self._unlocked_exts = {}  # ext -> unlock_time (刚解锁，高频观察)
        self._persistent_exts = set()  # 已判定持续篡改的扩展名
        self._batch_progids = set()    # 已判定批量篡改的ProgId
        self._lock_count = {}    # ext -> 累计锁定次数

    def record_change(self, ext, mismatches):
        """记录一次更改，返回 (is_persistent, is_batch, progid)
        progid可能为真实ProgId，或虚拟分组ID（如__open_command_deleted__）"""
        now = time.time()
        # 过滤"无效关联/命令缺失"类检测项：属于关联完整性报告，不算篡改。
        # 若不过滤，单个软件的命令缺失会在多扩展名间级联，被误判为"批量篡改"并锁键。
        mismatches = [m for m in mismatches if m[0] != "invalid_association"]
        if not mismatches:
            return False, False, None
        # 提取当前被改到的ProgId
        cur_progid = None
        for key, bl_val, cur_val, _ in mismatches:
            if key == "userchoice_progid" and cur_val:
                cur_progid = cur_val
                break
        if not cur_progid:
            for key, bl_val, cur_val, _ in mismatches:
                if key in ("hkcu_ext", "hkcr_ext") and cur_val:
                    cur_progid = cur_val
                    break
        # 无ProgId时，按篡改类型生成虚拟分组ID（支持批量检测）
        if not cur_progid:
            for key, bl_val, cur_val, _ in mismatches:
                if key in ("hkcr_command", "hkcu_command") and not cur_val:
                    cur_progid = "__open_command_deleted__"
                    break
                if key in ("hkcr_ext", "hkcu_ext", "hklm_ext") and not cur_val:
                    cur_progid = "__ext_progid_deleted__"
                    break
            if not cur_progid:
                # 其他无ProgId篡改，用第一个mismatch的key作为分组
                if mismatches:
                    cur_progid = f"__{mismatches[0][0]}_changed__"

        # 记录单扩展名历史
        if ext not in self._ext_history:
            self._ext_history[ext] = []
        self._ext_history[ext].append((now, cur_progid))
        # 清理过期记录
        self._ext_history[ext] = [(t, p) for t, p in self._ext_history[ext]
                                   if now - t <= self.SINGLE_WINDOW]

        # 记录ProgId/分组历史
        if cur_progid:
            if cur_progid not in self._progid_history:
                self._progid_history[cur_progid] = []
            self._progid_history[cur_progid].append((now, ext))
            self._progid_history[cur_progid] = [(t, e) for t, e in self._progid_history[cur_progid]
                                                 if now - t <= self.BATCH_WINDOW]

        # 严格判定1：单扩展名持续篡改
        is_persistent = len(self._ext_history[ext]) >= self.SINGLE_THRESHOLD
        if is_persistent:
            self._persistent_exts.add(ext)

        # 严格判定2：批量篡改（同一ProgId/分组改多个扩展名）
        is_batch = False
        if cur_progid:
            unique_exts = set(e for _, e in self._progid_history.get(cur_progid, []))
            if len(unique_exts) >= self.BATCH_THRESHOLD:
                is_batch = True
                self._batch_progids.add(cur_progid)

        return is_persistent, is_batch, cur_progid

    def is_persistent(self, ext):
        return ext in self._persistent_exts

    def clear_ext_history(self, ext):
        """用户同意后清除该扩展名的篡改历史，避免同意后立即触发持续篡改"""
        if ext in self._ext_history:
            del self._ext_history[ext]
        self._persistent_exts.discard(ext)
        # 同时从_progid_history中移除该扩展名的记录
        for progid, records in list(self._progid_history.items()):
            self._progid_history[progid] = [(t, e) for t, e in records if e != ext]
            if not self._progid_history[progid]:
                del self._progid_history[progid]

    def force_persistent(self, ext):
        """强制标记为持续篡改（批量篡改时使用，无需积累3次）"""
        self._persistent_exts.add(ext)

    def clear_locked(self, ext):
        """用户同意后：完全解除锁定状态与持续篡改标记。
        注册表ACL键的解锁由调用方执行（unlock_all_protected_keys）。"""
        self._locked_exts.pop(ext, None)
        self._lock_count.pop(ext, None)
        self._persistent_exts.discard(ext)
        self._unlocked_exts.pop(ext, None)  # 退出高频观察
        self._ext_history.pop(ext, None)

    def get_batch_exts(self, progid):
        """返回被某ProgId篡改过的所有扩展名（去重）"""
        if not progid:
            return []
        return list(set(e for _, e in self._progid_history.get(progid, [])))

    def should_lock(self, ext):
        """是否应该锁定该扩展名的注册表键（未锁定或旧锁已过期）"""
        if ext not in self._persistent_exts:
            return False
        lock_until = self._locked_exts.get(ext)
        if lock_until is None:
            return True  # 从未锁定过
        return time.time() >= lock_until  # 旧锁已过期，可以重新锁定

    def mark_locked(self, ext):
        """标记为已锁定，根据锁定次数决定时长（第1-2次25秒，第3次起60秒）"""
        count = self._lock_count.get(ext, 0)
        self._lock_count[ext] = count + 1
        duration = self.LOCK_DURATION_2 if count >= 2 else self.LOCK_DURATION_1
        self._locked_exts[ext] = time.time() + duration

    def get_lock_level(self, ext):
        """返回保护强度级别（基于锁定次数，反映实际采取的措施）：
        count=0 → BH3（首次锁定: ACL+System完整性标签）
        count=1 → BH4（第二次: +进程降为Untrusted）
        count>=2 → BH5（第三次+: +NtSuspendProcess全冻结）"""
        count = self._lock_count.get(ext, 0)
        if count >= 2:
            return 5
        elif count >= 1:
            return 4
        else:
            return 3

    def is_locked(self, ext):
        """检查是否在锁定期内"""
        lock_until = self._locked_exts.get(ext)
        if lock_until is None:
            return False
        if time.time() >= lock_until:
            return False
        return True

    def is_in_high_freq(self, ext):
        """检查是否在刚解锁的高频观察期内"""
        unlock_time = self._unlocked_exts.get(ext)
        if unlock_time is None:
            return False
        if time.time() - unlock_time > self.HIGH_FREQ_DURATION:
            del self._unlocked_exts[ext]
            return False
        return True

    def has_high_freq_exts(self):
        """是否有扩展名处于高频观察期"""
        now = time.time()
        for ext, t in list(self._unlocked_exts.items()):
            if now - t <= self.HIGH_FREQ_DURATION:
                return True
        return False

    def check_auto_unlock(self):
        """检查到期的锁定键，返回需要解锁的扩展名列表"""
        now = time.time()
        to_unlock = []
        for ext, lock_until in list(self._locked_exts.items()):
            if now >= lock_until:
                to_unlock.append(ext)
                del self._locked_exts[ext]
                self._persistent_exts.discard(ext)
                self._unlocked_exts[ext] = now  # 进入高频观察期
        return to_unlock

    def get_locked_exts(self):
        return [ext for ext in self._locked_exts if self.is_locked(ext)]

    def get_batch_progids(self):
        return list(self._batch_progids)


# ============================================================
# 进程打击器 —— 检测嫌疑进程并降权/挂起/强终止/拉黑/红名单
# ============================================================
class ProcessEnforcer:
    """检测篡改关联的嫌疑进程，进行降权、挂起、强终止、拉黑。
    策略：
    - 不做宽泛关键词匹配（避免误杀正常软件）
    - 根据被篡改的ProgId精准提取软件名，只匹配直接相关进程
    - 黑名单进程（用户确认/多次关联）→ 强终止
    - 同一进程被关联≥3次篡改 → 拉入黑名单
    - 黑名单进程再次出现 → 多方式强终止，终止后拉出黑名单（记录历史）
    - 同一进程被拉黑超过10次 → 标记红名单（暂不执行，仅记录）
    """
    # ProgId关键词映射：ProgId片段 -> 进程路径关键词（精准匹配，不误杀）
    PROGID_KEYWORD_MAP = {
        "baidunetdisk": "baidunetdisk",
        "baidunetdiskimageviewer": "baidunetdisk",
        "vscode": "vscode",
        "potplayer": "potplayer",
        "xmp": "xmp",
        "thunder": "thunder",
        "qqplayer": "qqplayer",
        "kmplayer": "kmplayer",
        "gom": "gom",
        "vlc": "vlc",
        "mumu": "mumu",
        "nox": "nox",
        "bluestacks": "bluestacks",
        "msedge": "msedge",
        "chrome": "chrome",
        "firefox": "firefox",
    }
    REDLIST_THRESHOLD = 10  # 拉黑超过此次数 → 红名单

    def __init__(self, blacklist_file=None, history_file=None):
        self._blacklist = set()       # 当前黑名单（进程路径）
        self._redlist = set()         # 红名单（永久标记，暂不执行）
        self._blacklist_history = {}  # 进程路径 -> 累计被拉黑次数
        self._suspect_count = {}      # 进程路径 -> 关联篡改次数
        # #1 进程打击默认降级：非黑名单进程（仅ProgId关联/可疑）不执行
        # 冻结/强终止等高强度动作，默认只降权（untrusted），避免误伤正常程序。
        # 黑名单进程（用户确认或多次关联自动拉黑）仍按原动作执行。
        # 设置页「进程打击强度」可切回 strict（原行为）。
        self._strike_level = "gentle"
        self._blacklist_file = blacklist_file
        self._history_file = history_file or (blacklist_file.replace(".json", "_history.json") if blacklist_file else None)
        # 加载黑名单
        if blacklist_file and os.path.exists(blacklist_file):
            try:
                with open(blacklist_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        self._blacklist = set(data.get("blacklist", []))
                        self._redlist = set(data.get("redlist", []))
                    else:
                        self._blacklist = set(data)
            except Exception:
                pass
        # 加载历史
        if self._history_file and os.path.exists(self._history_file):
            try:
                with open(self._history_file, 'r', encoding='utf-8') as f:
                    self._blacklist_history = json.load(f)
            except Exception:
                pass

    def _save(self):
        """保存黑名单+红名单+历史"""
        if self._blacklist_file:
            try:
                with open(self._blacklist_file, 'w', encoding='utf-8') as f:
                    json.dump({"blacklist": list(self._blacklist),
                               "redlist": list(self._redlist)}, f, ensure_ascii=False, indent=2)
            except Exception:
                pass
        if self._history_file:
            try:
                with open(self._history_file, 'w', encoding='utf-8') as f:
                    json.dump(self._blacklist_history, f, ensure_ascii=False, indent=2)
            except Exception:
                pass

    def enumerate_processes(self):
        """枚举所有进程，返回 [(pid, name, path, create_time), ...]"""
        procs = []
        try:
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            psapi = ctypes.WinDLL('psapi', use_last_error=True)

            class PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", ctypes.c_wchar * 260),
                ]

            snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
            if snapshot == -1:
                return procs
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            if kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
                while True:
                    pid = entry.th32ProcessID
                    name = entry.szExeFile
                    path = ""
                    try:
                        hproc = kernel32.OpenProcess(0x0400 | 0x0010, False, pid)
                        if hproc:
                            buf = ctypes.create_unicode_buffer(260)
                            size = wintypes.DWORD(260)
                            if psapi.GetModuleFileNameExW(hproc, None, buf, ctypes.byref(size)):
                                path = buf.value
                            kernel32.CloseHandle(hproc)
                    except Exception:
                        pass
                    procs.append((pid, name, path, 0))
                    if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                        break
            kernel32.CloseHandle(snapshot)
        except Exception:
            pass
        return procs

    def _progid_to_keywords(self, progid):
        """从ProgId提取可能的进程路径关键词。返回关键词列表。"""
        if not progid:
            return []
        progid_lower = progid.lower()
        keywords = set()
        # 精确映射
        for progid_key, path_key in self.PROGID_KEYWORD_MAP.items():
            if progid_key in progid_lower:
                keywords.add(path_key)
        # 启发式：ProgId通常是 "软件名.扩展名" 格式，取点号前的部分
        if "." in progid:
            prefix = progid.split(".")[0].lower()
            # 去掉常见后缀
            for suffix in ("associations", "file", "document", "image", "audio", "video"):
                if prefix.endswith(suffix):
                    prefix = prefix[:-len(suffix)]
            if len(prefix) >= 3:
                keywords.add(prefix)
        return list(keywords)

    def find_suspects(self, progid=None):
        """找出嫌疑进程：
        1. 黑名单中的进程（用户确认的）
        2. 与被篡改ProgId直接相关的进程（精准匹配，不误杀）
        不做宽泛关键词匹配。返回 [(pid, name, path, reason), ...]
        """
        suspects = []
        procs = self.enumerate_processes()
        # 从ProgId提取关键词
        progid_keywords = self._progid_to_keywords(progid) if progid else []

        for pid, name, path, _ in procs:
            name_lower = name.lower()
            path_lower = path.lower()
            # 黑名单进程：始终打击
            if path in self._blacklist or name_lower in self._blacklist:
                suspects.append((pid, name, path, "黑名单"))
                continue
            # 只有传入了progid且能提取到关键词时才匹配
            if progid_keywords:
                for kw in progid_keywords:
                    if kw in path_lower or kw in name_lower:
                        suspects.append((pid, name, path, f"ProgId关联({kw})"))
                        break
        return suspects

    def record_suspect(self, path):
        """记录嫌疑进程关联篡改次数，达到阈值拉黑。返回 (newly_blacklisted, is_redlist)"""
        if not path:
            return False, False
        self._suspect_count[path] = self._suspect_count.get(path, 0) + 1
        newly = False
        is_red = False
        if self._suspect_count[path] >= 3 and path not in self._blacklist:
            self._blacklist.add(path)
            newly = True
            # 记录拉黑历史
            self._blacklist_history[path] = self._blacklist_history.get(path, 0) + 1
            if self._blacklist_history[path] >= self.REDLIST_THRESHOLD:
                self._redlist.add(path)
                is_red = True
            self._save()
        return newly, is_red

    def lower_priority(self, pid):
        try:
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            hproc = kernel32.OpenProcess(0x0200, False, pid)
            if hproc:
                kernel32.SetPriorityClass(hproc, 0x00000040)
                kernel32.CloseHandle(hproc)
                return True
        except Exception:
            pass
        return False

    def suspend_process(self, pid):
        try:
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            ntdll = ctypes.WinDLL('ntdll', use_last_error=True)
            hproc = kernel32.OpenProcess(0x0002, False, pid)
            if hproc:
                ntdll.NtSuspendProcess(hproc)
                kernel32.CloseHandle(hproc)
                return True
        except Exception:
            pass
        return False

    def terminate_process(self, pid):
        try:
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            hproc = kernel32.OpenProcess(0x0001, False, pid)
            if hproc:
                kernel32.TerminateProcess(hproc, 1)
                kernel32.CloseHandle(hproc)
                return True
        except Exception:
            pass
        return False

    def terminate_with_extreme_prejudice(self, pid, name=""):
        """多方式强终止进程：ctypes → taskkill → wmic → 再次确认。
        返回 (terminated, method)"""
        # 方法1: ctypes TerminateProcess
        if self.terminate_process(pid):
            time.sleep(0.3)
            if not self._is_process_alive(pid):
                return True, "TerminateProcess"
        # 方法2: taskkill /F /PID
        try:
            _run(['taskkill', '/F', '/PID', str(pid), '/T'],
                           capture_output=True, timeout=5)
            time.sleep(0.3)
            if not self._is_process_alive(pid):
                return True, "taskkill"
        except Exception:
            pass
        # 方法3: wmic process delete
        try:
            _run(['wmic', 'process', 'where', f'ProcessId={pid}', 'delete'],
                           capture_output=True, timeout=5)
            time.sleep(0.3)
            if not self._is_process_alive(pid):
                return True, "wmic"
        except Exception:
            pass
        # 方法4: PowerShell Stop-Process
        try:
            _run(['powershell', '-NoProfile', '-Command',
                           f'Stop-Process -Id {pid} -Force -ErrorAction SilentlyContinue'],
                           capture_output=True, timeout=5)
            time.sleep(0.3)
            if not self._is_process_alive(pid):
                return True, "PowerShell"
        except Exception:
            pass
        return False, "全部失败"

    def _is_process_alive(self, pid):
        """检查进程是否还在运行（用WaitForSingleObject判断，OpenProcess对已终止进程也会成功）"""
        try:
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            hproc = kernel32.OpenProcess(0x1000, False, pid)  # SYNCHRONIZE
            if hproc:
                # WAIT_OBJECT_0=0 表示进程已终止，WAIT_TIMEOUT=258 表示仍在运行
                ret = kernel32.WaitForSingleObject(hproc, 0)
                kernel32.CloseHandle(hproc)
                return ret == 258  # 258=WAIT_TIMEOUT → 还活着
        except Exception:
            pass
        return False

    def hunt_blacklisted_processes(self):
        """猎杀黑名单进程：找到正在运行的黑名单进程，强终止后拉出黑名单。
        返回 [(name, terminated, method, is_redlist), ...]"""
        results = []
        procs = self.enumerate_processes()
        for pid, name, path, _ in procs:
            name_lower = name.lower()
            is_blacklisted = path in self._blacklist or name_lower in self._blacklist
            if not is_blacklisted:
                continue
            # 跳过系统关键进程
            if name_lower in ("system", "registry", "smss.exe", "csrss.exe",
                              "wininit.exe", "services.exe", "lsass.exe",
                              "svchost.exe", "explorer.exe"):
                continue
            # 强终止
            terminated, method = self.terminate_with_extreme_prejudice(pid, name)
            is_red = path in self._redlist or name_lower in self._redlist
            if terminated:
                # 终止成功，从当前黑名单移除（进程已结束），历史保留
                self._blacklist.discard(path)
                self._blacklist.discard(name_lower)
                self._save()
            results.append((name, terminated, method, is_red))
        return results

    def enforce(self, progid=None, action="lower"):
        """对嫌疑进程执行打击。action: lower/suspend/terminate/untrusted/freeze
        untrusted=降为Untrusted完整性, freeze=NtSuspendProcess全冻结
        返回 处理的进程列表"""
        # 先猎杀黑名单进程
        hunt_results = self.hunt_blacklisted_processes()
        results = [(n, "强终止", ok, f"{m}{'[红名单]' if red else ''}")
                   for n, ok, m, red in hunt_results]

        suspects = self.find_suspects(progid)
        for pid, name, path, reason in suspects:
            if name.lower() in ("system", "registry", "smss.exe", "csrss.exe",
                                "wininit.exe", "services.exe", "lsass.exe",
                                "svchost.exe", "explorer.exe"):
                continue
            newly_blacklisted, is_red = self.record_suspect(path)
            # #1 进程打击默认降级：非黑名单进程（仅ProgId关联/可疑）的高强度
            # 动作（挂起/强终止/全冻结）自动降级为 Untrusted 降权，避免误杀
            # 正常程序；黑名单进程（用户确认/多次关联自动拉黑）仍按原动作执行。
            effective_action = action
            if (self._strike_level != "strict"
                    and action in ("terminate", "suspend", "freeze")
                    and path not in self._blacklist
                    and name.lower() not in self._blacklist):
                effective_action = "untrusted"
                degraded = True
            else:
                degraded = False
            if effective_action == "lower":
                ok = self.lower_priority(pid)
                results.append((name, "降权", ok, reason))
            elif effective_action == "suspend":
                ok = self.suspend_process(pid)
                results.append((name, "挂起", ok, reason))
            elif effective_action == "terminate":
                ok = self.terminate_process(pid)
                results.append((name, "终止", ok, reason))
            elif effective_action == "untrusted":
                ok, msg = lower_process_integrity(pid, "untrusted")
                _tag = "（原动作已降级为降权）" if degraded else ""
                results.append((name, "Untrusted降权", ok, f"{reason}({msg}){_tag}"))
            elif effective_action == "freeze":
                ok, msg = suspend_process(pid)
                results.append((name, "全冻结", ok, f"{reason}({msg})"))
            if newly_blacklisted:
                red_tag = "[红名单]" if is_red else ""
                results.append((name, f"已拉黑{red_tag}", True, reason))
        return results

    def get_blacklist(self):
        return list(self._blacklist)

    def get_redlist(self):
        return list(self._redlist)


# ============================================================
# 主窗口
# ============================================================
class MainWindow:
    def __init__(self, ti_elevated=False, ti_status="未知", privilege_failure_detail=None, start_minimized=False):
        self.root = tk.Tk()
        self.root.title(f"{APP_NAME} v{APP_VERSION}")
        self.root.geometry("780x560")
        self.root.minsize(700, 500)
        self.start_minimized = start_minimized  # -m/--minimized/--background：纯后台运行
        self._lock_unlockable_exts = LOCK_UNLOCKABLE_EXTS
        self.baseline_mgr = BaselineManager()
        self.change_history = ChangeHistoryManager(USERDATA_DIR)
        self.change_history.set_audit_level(self.baseline_mgr.config.get("audit_level", "normal"))
        self.engine = ProtectionEngine(self.baseline_mgr)
        self.monitor = None
        self.active_toasts = []  # 当前活动的通知列表
        self._popup_queue = []   # 单个模式下的弹窗队列：[(ext, mismatches, recover_result, extra_timeout, ask_first), ...]
        self._popup_queue_active = False  # 队列是否正在处理（有弹窗显示中）
        self._popup_last_reason = None    # 上一个弹窗关闭原因："consent"/"timeout"
        self._popup_timeout_reset_after = None  # 2s短超时恢复到正常配置的计时器
        self._pending_ask = set()  # 先询问模式：正在等待用户决定的扩展名集合（防重复弹窗）
        self._popup_count = {}  # ext -> 连续弹窗未同意次数（弹窗骚扰上限）
        self.POPUP_LIMIT = 5  # 同扩展名连续弹窗（用户均未同意）达此值后自动转静默阻止
        self._deep_scan_running = False  # 手动深层扫描运行中标志（防并行重复扫描）
        self.ti_elevated = ti_elevated  # TrustedInstaller 提权状态
        self.ti_status = ti_status
        self.privilege_failure_detail = privilege_failure_detail
        self.exit_event = create_exit_event()  # 跨进程退出信号事件
        # 启动时重置退出事件：清除上一次 --stop 遗留的 signaled 状态，
        # 否则新实例看门狗线程一启动就收到旧信号立即退出
        try:
            _ResetEvent(self.exit_event)
        except Exception:
            pass
        self.show_event = create_show_event()  # 跨进程显示窗口信号事件
        self._exiting = False
        # 看门狗（无响应监测）
        self._heartbeat_time = time.time()
        self._watchdog_thread = None
        self._watchdog_stop = threading.Event()
        self._process_protected = False
        # 批量弹窗合并
        self._batch_queue = {}  # tamperer -> [(ext, mismatches, recover_result), ...]
        self._batch_timer = None
        self._batch_popup_active = False
        self._popup_paused_until = 0  # 暂停弹窗直到的时间戳
        self._global_lock_mode = False  # 全局锁定模式
        # 共享进程打击器：监控线程与设置页黑名单管理共用同一实例（同一黑名单文件）
        try:
            _bl_p = os.path.join(USERDATA_DIR, "process_blacklist.json")
            _hist_p = os.path.join(USERDATA_DIR, "process_blacklist_history.json")
            self.process_enforcer = ProcessEnforcer(_bl_p, _hist_p)
            # #1 进程打击强度从配置同步（默认 gentle：非黑名单进程只降权不强杀）
            try:
                _strike_lvl = (self.baseline_mgr.config or {}).get("process_strike_level", "gentle")
                self.process_enforcer._strike_level = _strike_lvl if _strike_lvl in ("gentle", "strict") else "gentle"
            except Exception:
                pass
        except Exception:
            self.process_enforcer = None
        self._build_ui()
        # 关闭按钮改为后台常驻，不退出
        self.root.protocol("WM_DELETE_WINDOW", self._hide_to_background)
        self._init_app()
        # -m/--minimized/--background：开机自启动场景，纯后台运行（隐藏窗口，
        # 不出现在任务栏，不打扰用户；需唤出时再次运行本程序即可显示窗口）
        if self.start_minimized:
            try:
                self.root.withdraw()
            except Exception:
                pass
        # 启动退出信号检查（每500ms检查一次）
        self._check_exit_event()
        # 线程退出看门狗：不依赖 tk 主循环。
        # TI/SYSTEM 提权实例可能无 UI 主循环（after 回调不执行），
        # 退出信号只能由独立线程轮询处理，否则 --stop 后进程卡死。
        try:
            threading.Thread(target=self._exit_watch_thread, daemon=True).start()
        except Exception:
            pass

    def _exit_watch_thread(self):
        """独立线程轮询退出信号（线程安全退出，不依赖 tk mainloop）"""
        while True:
            try:
                if self._exiting:
                    return
                if check_exit_event(self.exit_event):
                    self._append_log("收到退出信号(看门狗线程)，正在关闭...", "warn")
                    self._threadsafe_exit()
                    return
                # 显示窗口信号（第二实例双击/运行时唤出时触发）。
                # TI 实例若缺少 tk after 主循环，_check_exit_event 不执行，
                # 由本线程兜底用 Win32 直接显示窗口
                if self.show_event and check_exit_event(self.show_event):
                    self._show_main_window_win32()
            except Exception:
                pass
            time.sleep(0.5)

    def _show_main_window_win32(self):
        """线程内用 Win32 直接显示主窗口（不依赖 tk mainloop / 跨线程安全）"""
        try:
            hwnd = self.root.winfo_id()
            if not hwnd:
                return
            _user32 = ctypes.WinDLL("user32", use_last_error=True)
            _user32.ShowWindow.restype = ctypes.c_int
            _user32.SetForegroundWindow.restype = ctypes.c_int
            _user32.ShowWindow(hwnd, 5)  # SW_SHOW
            _user32.SetForegroundWindow(hwnd)
        except Exception:
            pass

    def _threadsafe_exit(self):
        """线程安全的强制退出：停监控→解锁→保存→立即退出进程。
        仅在无 tk 主循环或主循环卡死时由看门狗线程调用。
        不做长清理/长等待（监控线程退出路径自带 _unlock_all；
        _MEI 残留由下次启动的延迟清扫线程处理），避免退出卡死。"""
        try:
            if self.monitor is not None and self.monitor.is_alive():
                try:
                    self.monitor.stop()
                except Exception:
                    pass
                # 显式解锁：stop() 只置位事件，run 循环可能仍在 sleep，
                # 若不立即解锁则 os._exit 抢先导致注册表 Deny ACL 残留，
                # 下次启动扩展名会被锁死（stress 实测 40/40 注入被拒）
                try:
                    self.monitor._unlock_all()
                except Exception:
                    pass
        except Exception:
            pass
        try:
            self.baseline_mgr.save_config()
        except Exception:
            pass
        try:
            if self.exit_event:
                _CloseHandle(self.exit_event)
            if self.show_event:
                _CloseHandle(self.show_event)
        except Exception:
            pass
        self._exiting = True
        # 不依赖 tk 主循环：短暂等待监控线程收尾后立即退出，
        # 跳过 PyInstaller bootloader 清理（防 _MEI 弹窗）
        try:
            time.sleep(1.0)
        except Exception:
            pass
        try:
            _final_exit(0)
        except Exception:
            pass

    def _minimize_to_taskbar(self):
        """最小化到任务栏（后台常驻，托盘图标仍在）"""
        try:
            self.root.deiconify()
            self.root.iconify()
        except Exception:
            pass

    def _build_ui(self):
        """主窗口 UI：Win11 设置深色风格（顶部标题栏 + 左侧导航 + 右侧内容页）"""
        # ===== 深色主题（Win11 设置深色近似）=====
        self.C = {
            "bg": "#202020",           # 窗口/页面背景
            "nav": "#1B1B1B",          # 左侧导航背景
            "nav_sel": "#323232",      # 导航选中项背景
            "nav_hover": "#2A2A2A",    # 导航悬停背景
            "card": "#2B2B2B",         # 卡片背景
            "card_border": "#3A3A3A",  # 卡片边框
            "btn": "#454545",          # 按钮背景
            "btn_hover": "#4F4F4F",    # 按钮悬停
            "text": "#FFFFFF",         # 主文字
            "text2": "#B8B8B8",        # 次级文字
            "text3": "#7A7A7A",        # 弱文字
            "accent": "#4CC2FF",       # 强调色
            "accent_hover": "#6ECEFF",
            "success": "#6CCB5F",
            "warn": "#FCE100",
            "error": "#FF99A4",
            "info": "#4CC2FF",
            "line": "#2E2E2E",         # 分隔线
        }
        self._setup_ttk_style()
        self.root.configure(bg=self.C["bg"])
        # 大窗口（接近全局）：TI 会话下 state("zoomed") 会导致窗口/弹窗不可见，
        # 改用大尺寸默认窗口，用户可自行最大化
        self.root.geometry("1280x800")
        self.root.minsize(840, 560)

        # ===== 顶部标题栏 =====
        header = tk.Frame(self.root, bg=self.C["bg"], height=52)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Frame(header, bg=self.C["line"], height=1).pack(side="bottom", fill="x")
        tk.Label(header, text=f"{APP_NAME}  v{APP_VERSION}",
                 font=("微软雅黑", 13, "bold"), fg=self.C["text"],
                 bg=self.C["bg"]).pack(side="left", padx=20)
        self.priv_label = tk.Label(header, text=f"权限：{self.ti_status if self.ti_status else '未知'}",
                                   font=("微软雅黑", 9),
                                   fg=self.C["warn"], bg=self.C["bg"])
        self.priv_label.pack(side="right", padx=20)

        # ===== 主体：左侧导航 + 右侧内容 =====
        main = tk.Frame(self.root, bg=self.C["bg"])
        main.pack(fill="both", expand=True)

        # --- 左侧导航 ---
        nav = tk.Frame(main, bg=self.C["nav"], width=212)
        nav.pack(side="left", fill="y")
        nav.pack_propagate(False)
        tk.Frame(nav, bg=self.C["line"], width=1).pack(side="right", fill="y")

        self._nav_buttons = {}
        self._nav_sel = None
        # 导航：状态 / 扩展名·默认应用 / 防护记录 / 异常修复 / 设置·配置与备份 / 关于
        # （默认应用与配置备份已分别并入扩展名页、设置页；日志页从设置页进入）
        for key, text in [("home", "状态"), ("exts", "扩展名·默认应用"),
                          ("history", "防护记录"), ("tools", "异常修复"),
                          ("settings", "设置·配置与备份"), ("about", "关于")]:
            item = self._make_nav_item(nav, key, text)
            item.pack(fill="x", padx=8, pady=2)

        nav_bottom = tk.Frame(nav, bg=self.C["nav"])
        nav_bottom.pack(side="bottom", fill="x", pady=14)
        tk.Label(nav_bottom, text="关闭窗口 = 后台常驻",
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["nav"],
                 anchor="w", padx=16).pack(fill="x")
        tk.Label(nav_bottom, text="完全退出：设置页底部「完全退出程序」按钮",
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["nav"],
                 anchor="w", padx=16).pack(fill="x")

        # --- 右侧页面容器 ---
        content = tk.Frame(main, bg=self.C["bg"])
        content.pack(side="left", fill="both", expand=True)
        self._pages = {}
        # 滚轮交互状态：默认滚整页；单击可滚动小项后才滚动小项自身
        self._wheel_active = set()
        self._all_wheel_items = set()
        self._scroll_canvases = []
        self._scroll_bound = False
        self._build_page_home(content)
        # 扩展名页（上：锁定框）内嵌默认应用（下）
        _exts_body = self._build_page_exts(content)
        try:
            self._build_page_defapps(_exts_body, embed=True)
        except Exception:
            pass
        self._build_page_history(content)
        self._build_page_tools(content)
        self._build_page_log(content)
        # 设置页内嵌配置与备份
        _settings_body = self._build_page_settings(content)
        try:
            self._build_page_config(_settings_body, embed=True)
        except Exception:
            pass
        self._build_page_about(content)
        # 所有页面构建完成后，统一收集可滚动小项并绑定“单击激活”滚轮逻辑
        # （延迟收集：小项控件在 _mk_scroll_container 之后才创建）
        for _name, _page in self._pages.items():
            for _w in self._collect_wheel_items(_page):
                self._all_wheel_items.add(_w)
                self._bind_wheel_item(_w)
        # 页面切换：仅 pack 选中页（多个 expand 会纵向均分而非叠层，tkraise 无法独占内容区）
        self._select_nav("home")

        # ===== 底部状态栏 =====
        statusbar = tk.Frame(self.root, bg=self.C["nav"], height=32)
        statusbar.pack(fill="x")
        statusbar.pack_propagate(False)
        tk.Frame(statusbar, bg=self.C["line"], height=1).pack(side="top", fill="x")
        self.bottom_label = tk.Label(statusbar, text="基准模式: - | 基准时间: -",
                                     font=("微软雅黑", 9), fg=self.C["text3"],
                                     bg=self.C["nav"], anchor="w")
        self.bottom_label.pack(side="left", padx=16)
        self.ext_count_label = tk.Label(statusbar, text="保护扩展名：0",
                                        font=("微软雅黑", 9), fg=self.C["text2"],
                                        bg=self.C["nav"])
        self.ext_count_label.pack(side="right", padx=16)

        # 窗口缩放适配：设置页小尺寸按钮（文字→「过小」→隐藏）
        self.root.bind("<Configure>", lambda e: self._apply_small_adapt(self.root.winfo_width()))

    # ---------- UI 基础组件 ----------
    def _setup_ttk_style(self):
        """配置 ttk 深色风格（滚动条等）"""
        try:
            style = ttk.Style(self.root)
            style.theme_use("clam")
            style.configure("Vertical.TScrollbar", background=self.C["btn"],
                            troughcolor=self.C["bg"], bordercolor=self.C["bg"],
                            arrowcolor=self.C["text2"], lightcolor=self.C["btn"],
                            darkcolor=self.C["btn"])
        except Exception:
            pass

    def _make_nav_item(self, parent, key, text):
        """创建左侧导航项（悬停/选中态 + 左侧强调条）"""
        frame = tk.Frame(parent, bg=self.C["nav"], height=40, cursor="hand2")
        frame.pack_propagate(False)
        accent = tk.Frame(frame, bg=self.C["nav"], width=3)
        accent.pack(side="left", fill="y")
        label = tk.Label(frame, text=text, font=("微软雅黑", 10),
                         fg=self.C["text2"], bg=self.C["nav"], anchor="w")
        label.pack(side="left", fill="x", expand=True, padx=(12, 8))

        def _on_enter(_e):
            if self._nav_sel != key:
                for w in (frame, label):
                    w.configure(bg=self.C["nav_hover"])
        def _on_leave(_e):
            if self._nav_sel != key:
                for w in (frame, label):
                    w.configure(bg=self.C["nav"])
        def _on_click(_e):
            self._select_nav(key)
        frame.bind("<Button-1>", _on_click)
        label.bind("<Button-1>", _on_click)
        frame.bind("<Enter>", _on_enter)
        frame.bind("<Leave>", _on_leave)
        label.bind("<Enter>", _on_enter)
        label.bind("<Leave>", _on_leave)
        self._nav_buttons[key] = (frame, accent, label)
        return frame

    def _select_nav(self, key):
        """切换导航页"""
        if key not in self._pages:
            return
        self._nav_sel = key
        for k, (frame, accent, label) in self._nav_buttons.items():
            sel = (k == key)
            frame.configure(bg=self.C["nav_sel"] if sel else self.C["nav"])
            accent.configure(bg=self.C["accent"] if sel else self.C["nav"])
            label.configure(bg=self.C["nav_sel"] if sel else self.C["nav"],
                            fg=self.C["text"] if sel else self.C["text2"],
                            font=("微软雅黑", 10, "bold") if sel else ("微软雅黑", 10))
        for name, page in self._pages.items():
            if name == key:
                page.pack(fill="both", expand=True)
            else:
                page.pack_forget()
        # 切换页面后清空小项滚轮激活，恢复“滚轮滚整页”
        self._wheel_active.clear()
        if key == "exts":
            self._refresh_ext_page()
        if key == "settings":
            # 切到设置页时强制重排基准按钮（覆盖容器未映射/事件未触发的场景）
            rf = getattr(self, "_settings_flow_refresh", None)
            if rf:
                try:
                    self.root.after_idle(rf)
                except Exception:
                    pass
        # 页面切换后强制刷新所有滚动容器的滚动区域（覆盖 Configure 事件未触发的场景）
        for c in getattr(self, "_scroll_canvases", []):
            try:
                if c.winfo_ismapped():
                    c._sync_scroll()
            except Exception:
                pass

    def _set_selfprotect_label(self, ok, msg):
        """更新状态页的进程自我保护显示"""
        try:
            color = self.C["success"] if ok else self.C["error"]
            prefix = "进程自我保护：已启用" if ok else "进程自我保护：未生效"
            self._selfprotect_label.config(text=f"{prefix}\n{msg}", fg=color)
        except Exception:
            pass

    def _reenable_selfprotect(self):
        """重新启用进程自我保护（状态页按钮）"""
        if not self.ti_elevated:
            self._append_log("当前未提权，进程自我保护不可用（需 TI/SYSTEM 权限运行）", "warn")
            self._set_selfprotect_label(False, "未提权，不可用")
            return
        try:
            ok, msg = protect_self_process()
            if ok:
                self._process_protected = True
                self._append_log("进程自我保护已重新启用", "success")
                self._set_selfprotect_label(True, msg)
            else:
                self._process_protected = False
                self._append_log(f"进程自我保护启用失败: {msg}", "warn")
                self._set_selfprotect_label(False, msg)
        except Exception as e:
            self._append_log(f"进程自我保护启用异常: {e}", "error")
            self._set_selfprotect_label(False, str(e))

    def _mk_card(self, parent, title=None, desc=None):
        """创建深色卡片，返回 (card_frame, body_frame)"""
        card = tk.Frame(parent, bg=self.C["card"],
                        highlightbackground=self.C["card_border"],
                        highlightthickness=1, bd=0)
        if title:
            tk.Label(card, text=title, font=("微软雅黑", 11, "bold"),
                     fg=self.C["text"], bg=self.C["card"], anchor="w"
                     ).pack(fill="x", padx=16, pady=(12, 2))
        if desc:
            tk.Label(card, text=desc, font=("微软雅黑", 9), fg=self.C["text3"],
                     bg=self.C["card"], anchor="w", justify="left"
                     ).pack(fill="x", padx=16, pady=(0, 4))
        body = tk.Frame(card, bg=self.C["card"])
        body.pack(fill="x", padx=16, pady=(2, 14))
        card.pack(fill="x", pady=(0, 12))  # 卡片必须 pack 进父容器，否则内容不可见
        return card, body

    def _mk_button(self, parent, text, command, kind="default", width=None, height=1, small_adapt=False):
        """创建 Win11 风格按钮（悬停变色）"""
        if kind == "primary":
            bg, hover, fg = self.C["accent"], self.C["accent_hover"], "#0B2B44"
        elif kind == "danger":
            bg, hover, fg = "#D84A3B", "#F0604F", "#FFFFFF"
        elif kind == "success":
            bg, hover, fg = "#3C8A3F", "#4CA34F", "#FFFFFF"
        else:
            bg, hover, fg = self.C["btn"], self.C["btn_hover"], self.C["text"]
        btn = tk.Button(parent, text=text, command=command, font=("微软雅黑", 9),
                        bg=bg, fg=fg, activebackground=hover, activeforeground=fg,
                        relief="flat", bd=0, highlightthickness=0, cursor="hand2",
                        width=width, height=height, padx=14, pady=5)
        btn.bind("<Enter>", lambda _e: btn.configure(bg=hover))
        btn.bind("<Leave>", lambda _e: btn.configure(bg=bg))
        # 小尺寸适配注册（设置页按钮）：窗口缩小时文字变「过小」，再缩小直接隐藏
        if small_adapt:
            btn._orig_text = text
            btn._orig_width = width
            btn._kind = kind
            if not hasattr(self, "_settings_buttons"):
                self._settings_buttons = []
            self._settings_buttons.append(btn)
        return btn

    def _apply_small_adapt(self, root_width):
        """窗口过小提示（浮层通知）：仅当窗口宽度小于阈值时，在设置页顶部
        以浮层（place）显示一条醒目通知，不占用布局空间、不隐藏任何设置项；
        窗口恢复后自动消失。"""
        notice_threshold = 860  # 接近窗口最小宽度(约840)，窗口缩到最小时提示；正常使用不误报
        banner = getattr(self, "_settings_banner", None)
        if banner is None:
            return
        try:
            if root_width <= notice_threshold:
                if banner.winfo_manager() == "":
                    banner.place(relx=0.0, rely=0.0, x=24, y=58, anchor="nw")
                    banner.lift()
            else:
                if banner.winfo_manager() != "":
                    banner.place_forget()
        except Exception:
            pass

    def _mk_page_header(self, page, title, subtitle=None):
        """创建页面标题区"""
        tk.Label(page, text=title, font=("微软雅黑", 20, "bold"),
                 fg=self.C["text"], bg=self.C["bg"], anchor="w"
                 ).pack(fill="x", padx=24, pady=(20, 2))
        if subtitle:
            tk.Label(page, text=subtitle, font=("微软雅黑", 9), fg=self.C["text3"],
                     bg=self.C["bg"], anchor="w").pack(fill="x", padx=24)

    def _enumerate_installed_programs(self):
        """枚举本机已安装的程序，返回 [(显示名, exe路径或None), ...]。
        来源：注册表 App Paths / Uninstall(32+64位) / HKCR Applications。
        显示名优先采用软件识别库映射（保证与“谁更改了什么”的提示口径一致）。"""
        import winreg as _wr
        import re as _re
        found = {}  # 显示名 -> exe路径或None（同名去重）
        def _enum_keys(root, sub):
            out = []
            try:
                k = _wr.OpenKey(root, sub, 0, _wr.KEY_READ | 0x100)
            except OSError:
                return out
            try:
                i = 0
                while True:
                    try:
                        out.append(_wr.EnumKey(k, i))
                    except OSError:
                        break
                    i += 1
            finally:
                _wr.CloseKey(k)
            return out
        def _add_name(name, path=None):
            if not name or not isinstance(name, str):
                return
            name = name.strip()
            if not name or len(name) > 60:
                return
            # 显示名不应是完整路径/裸 exe 名：退化为 basename
            if os.sep in name or name.endswith(".exe"):
                name = os.path.basename(name)
                name = name[:-4] if name.lower().endswith(".exe") else name
            # 优先识别库映射（口径一致）：按 exe 名/路径识别。
            # 仅采纳 high/medium 可信度的映射；identify 未命中时返回
            # (输入串, "low")，不得把路径本身当作显示名。
            mapped = None
            conf = "low"
            try:
                if path:
                    mapped, conf = identify_tamperer(path)
                if not mapped or conf == "low":
                    mapped2, conf2 = identify_tamperer(name)
                    if mapped2 and conf2 != "low":
                        mapped, conf = mapped2, conf2
            except Exception:
                mapped = None
            final = (mapped or name) if conf != "low" else name
            if final not in found:
                found[final] = path or None
        # 1) App Paths（exe 名 → 路径）
        for root, sub in ((_wr.HKEY_LOCAL_MACHINE,
                           r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
                          (_wr.HKEY_CURRENT_USER,
                           r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths")):
            for exe_name in _enum_keys(root, sub):
                path = None
                try:
                    k = _wr.OpenKey(root, sub + "\\" + exe_name, 0, _wr.KEY_READ | 0x100)
                    try:
                        path, _ = _wr.QueryValueEx(k, "")
                    except OSError:
                        path = None
                    finally:
                        _wr.CloseKey(k)
                except OSError:
                    pass
                if path and isinstance(path, str):
                    path = path.strip().strip('"')
                base = exe_name[:-4] if exe_name.lower().endswith(".exe") else exe_name
                _add_name(base, path)
        # 2) Uninstall（DisplayName + DisplayIcon）
        for root, sub in ((_wr.HKEY_LOCAL_MACHINE,
                           r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                          (_wr.HKEY_LOCAL_MACHINE,
                           r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                          (_wr.HKEY_CURRENT_USER,
                           r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")):
            for key_name in _enum_keys(root, sub):
                try:
                    k = _wr.OpenKey(root, sub + "\\" + key_name, 0, _wr.KEY_READ | 0x100)
                except OSError:
                    continue
                dn = icon = None
                try:
                    try:
                        dn, _ = _wr.QueryValueEx(k, "DisplayName")
                    except OSError:
                        pass
                    try:
                        icon, _ = _wr.QueryValueEx(k, "DisplayIcon")
                    except OSError:
                        pass
                finally:
                    _wr.CloseKey(k)
                if not dn:
                    continue
                base = _re.sub(r"\s*[\d.]+([a-zA-Z]?\d*)*\s*$", "", str(dn).strip()).strip() or str(dn).strip()
                # DisplayIcon 可能是 "C:\path\app.exe,0" 形式（也可能带引号）
                exe_path = None
                if icon:
                    p = str(icon).split(",")[0].strip().strip('"')
                    if p.lower().endswith(".exe") and os.path.exists(p):
                        exe_path = p
                _add_name(base, exe_path)
        # 3) HKCR\Applications（ProgID 应用）
        try:
            k = _wr.OpenKey(_wr.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\Applications",
                            0, _wr.KEY_READ | 0x100)
            try:
                i = 0
                while True:
                    try:
                        name = _wr.EnumKey(k, i)
                    except OSError:
                        break
                    i += 1
                    base = name[:-4] if name.lower().endswith(".exe") else name
                    _add_name(base, None)
            finally:
                _wr.CloseKey(k)
        except OSError:
            pass
        return list(found.items())

    def _pick_program(self, target_callback, title="从本机程序选择"):
        """程序选择窗口：候选 = 本机已安装程序（注册表枚举，名称经识别库
        归一化，保证与“谁更改了什么”提示一致）+ 当前运行进程名。
        选中后回调 target_callback(程序名)，无需用户手动输入。"""
        win = tk.Toplevel(self.root)
        win.title(title)
        win.configure(bg=self.C["bg"])
        win.geometry("480x560")
        win.transient(self.root)
        try:
            win.grab_set()
        except Exception:
            pass
        # 候选集合：本机已安装程序 + 当前运行进程名
        candidates = {}
        for name, path in self._enumerate_installed_programs():
            candidates[name] = path
        try:
            import subprocess as _sp
            _out = _sp.run(["tasklist", "/FO", "CSV", "/NH"],
                           capture_output=True, text=True, timeout=8).stdout
            for line in _out.splitlines():
                _p = line.split('","')[0].strip('"')
                if _p and _p.lower().endswith(".exe"):
                    _base = _p[:-4]
                    if _base not in candidates:
                        candidates[_base] = None
        except Exception:
            pass
        ordered = sorted(candidates.items(), key=lambda kv: kv[0].lower())
        tk.Label(win, text="搜索并选择程序（双击或点击确定）",
                 font=("微软雅黑", 10, "bold"), fg=self.C["text"],
                 bg=self.C["bg"], anchor="w").pack(fill="x", padx=16, pady=(14, 4))
        search_var = tk.StringVar()
        entry = tk.Entry(win, textvariable=search_var, font=("微软雅黑", 9),
                         bg=self.C["btn"], fg=self.C["text"], relief="flat",
                         highlightthickness=0, insertbackground=self.C["text"])
        entry.pack(fill="x", padx=16, pady=4)
        listbox = tk.Listbox(win, font=("微软雅黑", 9), bg=self.C["btn"],
                             fg=self.C["text"], selectbackground=self.C["nav_sel"],
                             relief="flat", highlightthickness=0)
        listbox.pack(fill="both", expand=True, padx=16, pady=(2, 8))
        tk.Label(win, text=f"共 {len(ordered)} 个候选（本机已安装程序 + 当前运行进程）",
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["bg"], anchor="w").pack(fill="x", padx=16)
        ops = tk.Frame(win, bg=self.C["bg"])
        ops.pack(fill="x", padx=16, pady=(4, 14))

        def _refresh(_a=None, _b=None, _c=None):
            q = search_var.get().strip().lower()
            listbox.delete(0, tk.END)
            for name, _path in ordered:
                if not q or q in name.lower():
                    listbox.insert(tk.END, name)

        def _confirm():
            sel = listbox.curselection()
            if sel:
                try:
                    target_callback(listbox.get(sel[0]))
                    win.destroy()
                except Exception:
                    win.destroy()

        search_var.trace_add("write", _refresh)
        listbox.bind("<Double-Button-1>", lambda _e: _confirm())
        entry.bind("<Return>", lambda _e: _confirm())
        self._mk_button(ops, "确定添加", _confirm, kind="primary").pack(side="left", padx=(0, 8))
        self._mk_button(ops, "取消", win.destroy).pack(side="left")
        _refresh()
        entry.focus_set()
        return win

    def _mk_scroll_container(self, page):
        """创建可滚动内容容器，返回 content_frame（页面内滚动区）
        滚轮全局响应：绑定到整个窗口，鼠标在任意子控件（按钮/卡片）上
        滚动都生效；Text/ScrolledText/Listbox 等自带滚轮的控件除外（避免双滚动）"""
        canvas = tk.Canvas(page, bg=self.C["bg"], highlightthickness=0, bd=0)
        vsb = ttk.Scrollbar(page, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True, padx=(24, 8), pady=8)
        content = tk.Frame(canvas, bg=self.C["bg"])
        cw = canvas.create_window((0, 0), window=content, anchor="nw")
        def _sync_scroll(_e=None):
            try:
                canvas.configure(scrollregion=canvas.bbox("all"))
                # 自动隐藏滚动条：内容未超出视口时不显示（状态页等短页面
                # 不再出现多余的滚动条；内容超高时自动恢复显示）
                try:
                    _bb = canvas.bbox("all")
                    if _bb[3] - _bb[1] <= canvas.winfo_height() + 2:
                        if vsb.winfo_manager():
                            vsb.pack_forget()
                    else:
                        if not vsb.winfo_manager():
                            vsb.pack(side="right", fill="y", before=canvas)
                except Exception:
                    pass
            except Exception:
                pass
        content.bind("<Configure>", _sync_scroll)
        # 保底同步：容器映射后强制刷新滚动区域（覆盖 Configure 事件未触发的场景，
        # 避免内容被裁剪、视口外设置项不可见且无法滚动）
        try:
            canvas._sync_scroll = _sync_scroll
            self.root.after(300, lambda: _sync_scroll(None))
            self.root.after(600, lambda: _sync_scroll(None))
        except Exception:
            pass
        def _sync_width(_e):
            canvas.itemconfig(cw, width=_e.width)
        canvas.bind("<Configure>", _sync_width)
        # 收集所有滚动容器 canvas，供全局滚轮分发
        if not hasattr(self, "_scroll_canvases"):
            self._scroll_canvases = []
        self._scroll_canvases.append(canvas)
        # 点击页面空白/背景时交还滚轮（清除小项激活）
        canvas.bind("<Button-1>", lambda _e: self._wheel_active.clear())
        # 全局兜底绑定（仅一次）
        if not getattr(self, "_scroll_bound", False):
            self._scroll_bound = True
            def _on_mousewheel(_e):
                # 弹窗/详情窗口（Toplevel）：只滚动该窗口自身的活动滚动控件，
                # 绝不带动主界面——bind_all 在 Toplevel 内也会触发本回调，
                # 若不拦截会导致"弹窗里滚轮，主界面跟着滚"。
                try:
                    _tl = _e.widget.winfo_toplevel()
                except Exception:
                    _tl = None
                if _tl is not None and _tl is not self.root:
                    _tw = getattr(_tl, "_wheel_text", None)
                    if _tw is not None:
                        try:
                            _tw.yview_scroll(int(-_e.delta / 120), "units")
                        except Exception:
                            pass
                    return
                # 主窗口内：滚动当前可见页面
                for c in self._scroll_canvases:
                    if c.winfo_ismapped():
                        try:
                            c.yview_scroll(int(-_e.delta / 120), "units")
                        except Exception:
                            pass
                        break
            def _on_click(_e):
                # 点击任意处：若是可滚动小项则激活（交由小项 Button-1 先执行），
                # 否则交还滚轮给页面
                w = _e.widget
                if w not in self._all_wheel_items:
                    self._wheel_active.clear()
            self.root.bind_all("<MouseWheel>", _on_mousewheel)
            self.root.bind_all("<Button-1>", _on_click, add="+")
        return content

    def _collect_wheel_items(self, widget, depth=0):
        """递归收集 widget 下所有可滚动小项控件。
        ScrolledText 拆取其内部 Text（滚轮事件实际落在 Text 上）。"""
        out = []
        try:
            children = widget.winfo_children()
        except Exception:
            return out
        for c in children:
            if isinstance(c, scrolledtext.ScrolledText):
                for sub in c.winfo_children():
                    if isinstance(sub, tk.Text):
                        out.append(sub)
                        break
            elif isinstance(c, (tk.Text, tk.Listbox, tk.Spinbox, ttk.Combobox)):
                out.append(c)
            if depth < 8:
                out.extend(self._collect_wheel_items(c, depth + 1))
        return out

    def _bind_wheel_item(self, w):
        """绑定小项滚轮：单击激活后才滚动小项自身；未激活时滚轮滚动页面。"""
        def _wheel(_e):
            if w in self._wheel_active:
                try:
                    w.yview_scroll(int(-_e.delta / 120), "units")
                except Exception:
                    pass
            else:
                for c in self._scroll_canvases:
                    if c.winfo_ismapped():
                        try:
                            c.yview_scroll(int(-_e.delta / 120), "units")
                        except Exception:
                            pass
                        break
            return "break"
        try:
            w.bind("<MouseWheel>", _wheel)
            # 唯一激活：点击某小项时，其他已激活小项全部解除。
            # （原实现用 add() 叠加，点击多个小项后它们同时保持激活，
            #  用户感知为"点击大界面/别处后小界面滚轮没结束"；
            #  改为 set 替换后，任意时刻只有最后点击的小项响应滚轮。）
            w.bind("<Button-1>", lambda _e, _w=w: self._wheel_active.clear() or self._wheel_active.add(_w), add="+")
        except Exception:
            pass

    def _flow_wrap(self, parent, widgets, gap=8, anchor="left"):
        """Flow 布局：容器宽度不足时按钮自动换行（窗口缩放适配）。
        使用 grid 直接管理（按钮 master=parent），避免 pack(in_=行容器)
        在部分会话/环境下静默失败导致按钮完全不显示。"""
        state = {"busy": False, "pending": False}
        def _relayout(_e=None):
            if state["busy"]:
                state["pending"] = True
                return
            state["busy"] = True
            try:
                avail = parent.winfo_width()
                if avail <= 1:
                    # 保底布局：窗口/容器尚未映射（如页面未显示、Configure 未触发）时，
                    # 按估算宽度立即布局，确保按钮一定渲染出来；后续 Configure 触发再精确重排
                    try:
                        avail = max(parent.winfo_reqwidth(), 720)
                    except Exception:
                        avail = 720
                widths = []
                for w in widgets:
                    try:
                        w.update_idletasks()
                        widths.append(w.winfo_reqwidth())
                    except Exception:
                        widths.append(0)
                for w in widgets:
                    try:
                        w.grid_forget()
                    except Exception:
                        pass
                # 贪心分行后逐行放置（grid 行/列，按钮仍归属 parent，无需 in_）
                row_i = 0
                col_i = 0
                total = 0
                for w, rw in zip(widgets, widths):
                    if col_i > 0 and total + rw + gap > avail:
                        row_i += 1
                        col_i = 0
                        total = 0
                    try:
                        w.grid(row=row_i, column=col_i, sticky="w", padx=(0, gap), pady=2)
                    except Exception:
                        pass
                    col_i += 1
                    total += rw + gap
            finally:
                state["busy"] = False
                if state["pending"]:
                    state["pending"] = False
                    try:
                        parent.after_idle(_relayout)
                    except Exception:
                        pass
        parent.bind("<Configure>", _relayout)
        try:
            self.root.after(50, _relayout)
        except Exception:
            pass
        # 二次保底：页面显示后再布局一次，覆盖首次 after 时容器尚未映射的场景
        try:
            self.root.after(150, _relayout)
        except Exception:
            pass
        return _relayout

    # ---------- 页面：状态 ----------
    def _build_page_home(self, parent):
        page = tk.Frame(parent, bg=self.C["bg"])
        self._pages["home"] = page
        self._mk_page_header(page, "状态", "扩展名保护卫士 · 实时监控文件关联注册表")
        # 全局可滑动：整页内容放入滚动容器（窗口最大化后内容仍可完整访问）
        body = self._mk_scroll_container(page)

        # 水平两栏：左侧=保护输出（可滚动），右侧=保护状态+启动/停止按钮
        # （原布局按钮在输出框上方，窗口高度不足时被推出视口需下滑才可见；
        #  用户建议：将按钮放到输出框右侧，打开状态页即可直接操作）
        mid_row = tk.Frame(body, bg=self.C["bg"])
        mid_row.pack(fill="both", expand=True, pady=(0, 12))

        # 左栏：主界面输出窗口（实时输出保护事件与状态）
        out_card = tk.Frame(mid_row, bg=self.C["card"],
                            highlightbackground=self.C["card_border"],
                            highlightthickness=1, bd=0)
        out_card.pack(side="left", fill="both", expand=True)
        tk.Label(out_card, text="保护输出", font=("微软雅黑", 11, "bold"),
                 fg=self.C["text"], bg=self.C["card"], anchor="w"
                 ).pack(fill="x", padx=16, pady=(12, 4))
        self.status_output = scrolledtext.ScrolledText(out_card, font=("Consolas", 9),
                                                       wrap="word", state="disabled",
                                                       bg="#1A1A1A", fg="#D4D4D4",
                                                       insertbackground="#D4D4D4",
                                                       relief="flat", bd=0, height=26,
                                                       highlightbackground=self.C["card_border"],
                                                       highlightthickness=1)
        self.status_output.pack(fill="both", expand=True, padx=16, pady=(0, 14))
        for tag, color in (("info", "#D4D4D4"), ("warn", "#FCE100"),
                           ("error", "#FF99A4"), ("success", "#6CCB5F")):
            self.status_output.tag_config(tag, foreground=color)

        # 右栏：保护状态（状态行 + 启动/停止 + 进程自我保护 + 实时提示）
        side = tk.Frame(mid_row, bg=self.C["bg"], width=320)
        side.pack(side="right", fill="y", padx=(12, 0))
        side.pack_propagate(False)
        card, cb = self._mk_card(side, "保护状态", "实时监控 7 项注册表位置，阻止第三方软件篡改默认打开方式")
        self.status_label = tk.Label(cb, text="● 状态：未初始化",
                                     font=("微软雅黑", 14, "bold"),
                                     fg=self.C["text2"], bg=self.C["card"], anchor="w")
        self.status_label.pack(fill="x", pady=(4, 8))
        self._protect_btns = []
        btn_start = self._mk_button(cb, "启动保护", self._start_protection, kind="success")
        btn_stop = self._mk_button(cb, "停止保护", self._stop_protection, kind="danger")
        btn_stop.configure(state="disabled")
        self.btn_start = btn_start
        self.btn_stop = btn_stop
        # 进程自我保护状态（与启动/停止按钮合并排布、自动换行）
        self._selfprotect_label = tk.Label(cb, text="进程自我保护：—",
                                           font=("微软雅黑", 10),
                                           fg=self.C["text2"], bg=self.C["card"], anchor="w")
        btn_selfprotect = self._mk_button(cb, "重新启用", self._reenable_selfprotect, kind="default")
        self.btn_selfprotect = btn_selfprotect
        self._protect_btns += [btn_start, btn_stop, btn_selfprotect]
        self._flow_wrap(cb, self._protect_btns, gap=8)
        # （BH0-BH5 保护级说明已移至「关于」大菜单，状态页保持简洁）

        # 实时状态提示行：弹窗开关 / 弹窗暂停 / 全局锁定 / 保护已停止 等关键状态
        # （避免用户误以为"弹窗开着"或"保护还在跑"）
        self._home_hints = tk.Label(cb, text="", font=("微软雅黑", 8, "bold"),
                                    fg=self.C["warn"], bg=self.C["card"],
                                    anchor="w", justify="left")
        self._home_hints.pack(fill="x", pady=(6, 0))
        self._refresh_home_hints()

        # 底部信息栏：权限摘要 + 常用操作（按钮自动换行适配窗口缩放）
        bar = tk.Frame(body, bg=self.C["card"],
                       highlightbackground=self.C["card_border"],
                       highlightthickness=1, bd=0)
        bar.pack(fill="x")
        info_col = tk.Frame(bar, bg=self.C["card"])
        info_col.pack(side="left", padx=16, pady=10)
        self._perm_detail_label = tk.Label(info_col, text="权限：—",
                                           font=("微软雅黑", 9),
                                           fg=self.C["text3"], bg=self.C["card"], anchor="w")
        self._perm_detail_label.pack(fill="x", pady=1)
        op_col = tk.Frame(bar, bg=self.C["card"])
        op_col.pack(side="right", fill="x", expand=True, padx=16, pady=10)
        op_btns = []
        for text, cmd, kind in [
            ("备份当前基准", self._backup_current, "default"),
            ("深层扫描", self._manual_deep_scan, "default"),
            ("历史版本管理", self._show_history, "default"),
        ]:
            # 不设固定宽度：按钮按文字自适应大小（窗口缩放时自动伸展/换行）
            op_btns.append(self._mk_button(op_col, text, cmd, kind=kind))
        # 检查更新：更新源为 GitHub raw（国内常不可达/需代理），禁用入口避免误导
        _chk_btn = self._mk_button(op_col, "检查更新", lambda: self._check_update(True), kind="primary")
        try:
            _chk_btn.config(state="disabled")
        except Exception:
            pass
        op_btns.append(_chk_btn)
        # 全局锁定按钮单独创建：文字随锁定状态实时切换（避免固定文字误导）
        self._global_lock_btn = self._mk_button(
            op_col, "全局锁定", self._toggle_global_lock, kind="default")
        op_btns.append(self._global_lock_btn)
        self._flow_wrap(op_col, op_btns, gap=6)

    # ---------- 页面：扩展名 ----------
    def _build_page_exts(self, parent):
        page = tk.Frame(parent, bg=self.C["bg"])
        self._pages["exts"] = page
        self._mk_page_header(page, "扩展名", "保护范围与基准信息")
        body = self._mk_scroll_container(page)

        card, cb = self._mk_card(body, "统计信息")
        self._ext_info_var = tk.StringVar(value="保护扩展名：—\n基准模式：—\n基准时间：—")
        tk.Label(cb, textvariable=self._ext_info_var, font=("微软雅黑", 10),
                 fg=self.C["text2"], bg=self.C["card"], anchor="w", justify="left"
                 ).pack(fill="x", pady=2)

        # ============ 单扩展名锁定工具（三区布局） ============
        lock_card, lock_cb = self._mk_card(
            body, "单扩展名锁定工具",
            "锁定扩展名的默认打开方式，防止被其他软件篡改；配置自动保存在文件中")

        # ---- ① 顶部：扩展名配置区 ----
        ext_cfg = tk.Frame(lock_cb, bg=self.C["card"])
        ext_cfg.pack(fill="x", pady=(2, 6))
        tk.Label(ext_cfg, text="目标扩展名", font=("微软雅黑", 9), fg=self.C["text2"],
                 bg=self.C["card"], anchor="w").pack(side="left", padx=(0, 10))
        _common_exts = [".txt", ".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls",
                        ".ppt", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp",
                        ".mp3", ".wav", ".flac", ".m4a", ".mp4", ".mkv", ".avi",
                        ".mov", ".wmv", ".zip", ".rar", ".7z", ".tar", ".gz",
                        ".exe", ".msi", ".bat", ".cmd", ".html", ".htm", ".md",
                        ".csv", ".json", ".xml", ".py", ".js", ".css"]
        self._lock_ext_var = tk.StringVar()
        self._lock_ext_entry = ttk.Combobox(ext_cfg, textvariable=self._lock_ext_var,
                                            values=_common_exts, font=("微软雅黑", 9))
        try:
            self._lock_ext_entry.configure(
                background=self.C["btn"], foreground=self.C["text"],
                fieldbackground=self.C["btn"], arrowcolor=self.C["text"])
        except Exception:
            pass
        self._lock_ext_entry.pack(side="left", fill="x", expand=True)
        self._lock_ext_entry.bind("<FocusOut>", lambda e: self._lock_ext_normalize())
        self._lock_ext_entry.bind("<Return>", lambda e: self._lock_ext_normalize())
        self._lock_ext_entry.bind("<<ComboboxSelected>>", lambda e: self._lock_ext_refresh_info())
        self._lock_ext_var.trace_add("write", lambda *a: self._lock_ext_refresh_info())

        # ---- ② 中部：核心操作与信息区（左右分栏） ----
        core = tk.Frame(lock_cb, bg=self.C["card"])
        core.pack(fill="x", pady=4)
        # 左栏：竖向操作按钮组（等宽等高）
        left_ops = tk.Frame(core, bg=self.C["card"])
        left_ops.pack(side="left", padx=(0, 12))
        self._mk_button(left_ops, "锁定为当前程序", self._lock_ext_pick_current,
                        kind="primary").pack(fill="x", pady=2)
        self._mk_button(left_ops, "锁定为其他程序", self._lock_ext_pick_other).pack(fill="x", pady=2)
        # 右栏：当前程序信息展示区（与按钮组水平对齐）
        info = tk.Frame(core, bg=self.C["card"], highlightbackground=self.C["card_border"],
                        highlightthickness=1)
        info.pack(side="left", fill="both", expand=True)
        tk.Label(info, text="当前选中程序", font=("微软雅黑", 8), fg=self.C["text3"],
                 bg=self.C["card"], anchor="w").pack(fill="x", padx=10, pady=(6, 0))
        self._lock_cur_name = tk.Label(info, text="未选择程序", font=("微软雅黑", 11, "bold"),
                                       fg=self.C["text"], bg=self.C["card"], anchor="w")
        self._lock_cur_name.pack(fill="x", padx=10, pady=(2, 4))
        tk.Label(info, text="程序路径", font=("微软雅黑", 8), fg=self.C["text3"],
                 bg=self.C["card"], anchor="w").pack(fill="x", padx=10)
        self._lock_cur_path = tk.Label(info, text="", font=("微软雅黑", 8),
                                       fg=self.C["text2"], bg=self.C["card"],
                                       anchor="w", justify="left")
        self._lock_cur_path.pack(fill="x", padx=10, pady=(2, 6))
        self._lock_full_path = ""
        # 悬停显示完整路径：使用独立提示框（tooltip），不改变路径标签自身文字，
        # 避免文字伸缩导致鼠标移出反复触发的抖动
        self._lock_cur_path.bind("<Enter>", self._lock_tooltip_show)
        self._lock_cur_path.bind("<Leave>", self._lock_tooltip_hide)
        self._lock_tooltip_win = None

        # ---- ③ 底部：已锁定程序管理区 ----
        tk.Label(lock_cb, text="已锁定扩展名列表", font=("微软雅黑", 9, "bold"),
                 fg=self.C["text"], bg=self.C["card"], anchor="w").pack(fill="x", pady=(8, 2))
        lk_list_frame = tk.Frame(lock_cb, bg=self.C["card"])
        lk_list_frame.pack(fill="x", pady=2)
        self._locked_ext_listbox = tk.Listbox(
            lk_list_frame, font=("微软雅黑", 9), height=5,
            bg=self.C["btn"], fg=self.C["text"], selectbackground=self.C["nav_sel"],
            relief="flat", highlightthickness=0, activestyle="none")
        self._locked_ext_listbox.pack(side="left", fill="x", expand=True)
        _sb = tk.Scrollbar(lk_list_frame, orient="vertical",
                           command=self._locked_ext_listbox.yview)
        _sb.pack(side="right", fill="y")
        self._locked_ext_listbox.config(yscrollcommand=_sb.set)
        self._locked_ext_listbox.bind("<<ListboxSelect>>", self._lock_ext_on_select)
        lk_ops = tk.Frame(lock_cb, bg=self.C["card"])
        lk_ops.pack(fill="x", pady=(4, 0))
        # 右下角：解除锁定（仅选中后激活）
        self._lock_unlock_btn = self._mk_button(lk_ops, "解除锁定", self._lock_ext_unlock,
                                                width=10, kind="danger")
        self._lock_unlock_btn.configure(state="disabled")
        self._lock_unlock_btn.pack(side="right")
        self._mk_button(lk_ops, "刷新状态", self._refresh_locked_ext_list,
                        width=10).pack(side="right", padx=(0, 8))
        self._lock_ext_status = tk.Label(lock_cb, text="", font=("微软雅黑", 9),
                                         fg=self.C["text2"], bg=self.C["card"],
                                         anchor="w", justify="left")
        self._lock_ext_status.pack(fill="x", pady=(0, 4))
        self._lock_row_map = {}
        self._refresh_locked_ext_list()
        return body

    def _lock_ext_normalize(self):
        """扩展名规范化：自动补 . 前缀 + 统一小写"""
        v = self._lock_ext_var.get().strip().lower()
        if v and not v.startswith("."):
            self._lock_ext_var.set("." + v)

    def _lock_ext_refresh_info(self):
        """输入扩展名后实时刷新右栏当前程序信息"""
        try:
            ext = self._lock_ext_var.get().strip().lower()
            if not ext.startswith("."):
                self._lock_cur_name.config(text="未选择程序")
                self._lock_cur_path.config(text="")
                self._lock_full_path = ""
                return
            progid = get_prog_id(ext)
            if not progid:
                self._lock_cur_name.config(text="未选择程序")
                self._lock_cur_path.config(text="系统默认打开方式（未锁定）")
                self._lock_full_path = ""
                return
            name, _ = identify_tamperer(progid)
            path = progid_to_path(progid)
            display = name or progid
            self._lock_cur_name.config(text=display)
            if path:
                self._lock_full_path = path
                self._lock_cur_path.config(text=self._lock_shorten(path))
            elif str(progid).lower().startswith("appx"):
                self._lock_full_path = ""
                self._lock_cur_path.config(text="（商店应用，无文件路径）")
            else:
                self._lock_full_path = ""
                self._lock_cur_path.config(text=progid)
        except Exception:
            pass

    def _lock_shorten(self, p, maxlen=56):
        p = str(p)
        if len(p) <= maxlen:
            return p
        half = maxlen // 2 - 1
        return f"{p[:half]}…{p[-half:]}"

    def _lock_show_full_path(self, show):
        try:
            if show and self._lock_full_path:
                self._lock_cur_path.config(text=self._lock_full_path, fg=self.C["accent"])
            else:
                self._lock_cur_path.config(
                    text=self._lock_shorten(self._lock_full_path) if self._lock_full_path else "",
                    fg=self.C["text2"])
        except Exception:
            pass

    def _lock_tooltip_show(self, event=None):
        """鼠标悬停路径时显示完整路径提示框（不改变路径标签自身文字）"""
        try:
            if not self._lock_full_path:
                return
            self._lock_tooltip_hide()
            tip = tk.Toplevel(self.root)
            tip.wm_overrideredirect(True)
            tip.attributes("-topmost", True)
            tip.configure(bg="#3A3A3A")
            lbl = tk.Label(tip, text=self._lock_full_path, font=("微软雅黑", 8),
                           bg="#3A3A3A", fg="#FFFFFF", padx=10, pady=6,
                           anchor="w", justify="left")
            lbl.pack()
            # 定位在鼠标附近（右下偏移，避免遮挡路径）
            x = self.root.winfo_pointerx() + 14
            y = self.root.winfo_pointery() + 14
            tip.wm_geometry(f"+{x}+{y}")
            self._lock_tooltip_win = tip
        except Exception:
            pass

    def _lock_tooltip_hide(self, _event=None):
        try:
            if getattr(self, "_lock_tooltip_win", None) is not None:
                try:
                    self._lock_tooltip_win.destroy()
                except Exception:
                    pass
                self._lock_tooltip_win = None
        except Exception:
            pass

    def _lock_ext_pick_current(self):
        """锁定为当前程序：直接锁定该扩展名当前的默认打开方式（不弹窗）"""
        try:
            self._lock_ext_normalize()
            ext = self._lock_ext_var.get().strip().lower()
            if not ext.startswith("."):
                self._lock_ext_status.config(text="请先输入目标扩展名（如 .txt）", fg=self.C["warn"])
                return
            if ext.lower() in self._lock_unlockable_exts:
                self._lock_ext_status.config(
                    text=f"扩展名 {ext} 属于系统/可执行类，不支持锁定", fg=self.C["error"])
                return
            progid = get_prog_id(ext)
            if not progid:
                self._lock_ext_status.config(
                    text=f"扩展名 {ext} 当前为系统默认（无自定义打开方式），"
                         f"请先在系统「设置→默认应用」中指定，或使用「锁定为其他程序」",
                    fg=self.C["warn"])
                return
            # 优先用可解析的程序路径作为锁定目标（列表显示更友好），否则退回 ProgId
            path = progid_to_path(progid)
            target = path if path else progid
            self._lock_ext_lock_path(ext, target)
        except Exception as e:
            self._lock_ext_status.config(text=f"锁定失败: {e}", fg=self.C["error"])

    def _lock_ext_pick_other(self):
        """锁定为其他程序：弹出本机文件选择窗口，选择备选程序切换默认打开方式"""
        self._lock_ext_pick_program("锁定为其他程序")

    def _lock_ext_pick_program(self, title):
        try:
            self._lock_ext_normalize()
            ext = self._lock_ext_var.get().strip().lower()
            if not ext.startswith("."):
                self._lock_ext_status.config(text="请先输入目标扩展名（如 .txt）", fg=self.C["warn"])
                return
            if ext.lower() in self._lock_unlockable_exts:
                self._lock_ext_status.config(
                    text=f"扩展名 {ext} 属于系统/可执行类，不支持锁定", fg=self.C["error"])
                return
            path = filedialog.askopenfilename(
                title=title,
                initialdir=_safe_filedialog_dir(),
                filetypes=[("程序文件", "*.exe *.bat *.cmd"), ("所有文件", "*.*")])
            if not path:
                return
            self._lock_ext_lock_path(ext, path)
        except Exception as e:
            self._lock_ext_status.config(text=f"选择程序失败: {e}", fg=self.C["error"])

    def _lock_ext_lock_path(self, ext, path):
        """按程序路径/ProgId 锁定扩展名：写入文件配置、同步基准并立即应用"""
        ext = ext.strip().lower()
        if not ext.startswith("."):
            self._lock_ext_status.config(text="扩展名格式错误（应以 . 开头）", fg=self.C["warn"])
            return
        if ext.lower() in self._lock_unlockable_exts:
            self._lock_ext_status.config(
                text=f"扩展名 {ext} 属于系统/可执行类，不支持锁定", fg=self.C["error"])
            return
        # 目标有效性检查：程序路径必须真实存在；ProgId（含 Windows 商店应用 AppX）
        # 不是文件系统路径，跳过文件存在性检查（注册表写入由 _recover_locked 完成）
        is_progid = (_lock_target_to_progid(path) == path)
        if not is_progid and not os.path.isfile(path):
            self._lock_ext_status.config(text=f"程序文件不存在: {path}", fg=self.C["warn"])
            return
        try:
            cfg = self.baseline_mgr.config
            locked = cfg.setdefault("locked_defaults", {})
            is_update = ext in locked
            if is_update and str(locked[ext]).lower() == path.lower():
                self._lock_ext_status.config(
                    text=f"{ext} 已锁定为 {self._lock_target_name(path)}，无需重复锁定",
                    fg=self.C["warn"])
                return
            locked[ext] = path
            self.baseline_mgr.save_config()
            try:
                self.baseline_mgr.update_extension(ext, reason="锁定设置")
            except Exception as e:
                logger.warning(f"锁定 {ext} 后同步基准失败: {e}")
                self._lock_ext_status.config(
                    text=f"配置已保存，但基准同步失败（{e}），下次扫描将按新基准比对", fg=self.C["warn"])
            # 立即应用锁定（恢复目标=所选程序；失败不阻塞，监控线程会持续保障）
            try:
                _ok, fcnt, det = self._recover_locked(ext, path)
                if fcnt:
                    logger.warning(f"锁定 {ext} 立即应用部分失败: "
                                   f"{'; '.join(d for d in det if '失败' in d or '异常' in d)}")
            except Exception as e:
                logger.warning(f"锁定 {ext} 立即应用异常: {e}")
            self._refresh_locked_ext_list()
            name = self._lock_target_name(path)
            verb = "已更新锁定目标" if is_update else "已锁定"
            self._lock_ext_status.config(
                text=f"{verb} {ext} → {name}（{path}），配置已保存到文件",
                fg=self.C["success"])
            self._append_log(f"{verb}扩展名默认应用: {ext} → {path}", "success")
            self._lock_ext_refresh_info()
        except Exception as e:
            self._lock_ext_status.config(text=f"锁定失败: {e}", fg=self.C["error"])

    def _lock_target_name(self, target):
        """锁定目标的显示名：路径→程序文件名；ProgId/AppX→识别名"""
        try:
            if _lock_target_to_progid(target) != target:
                return os.path.splitext(os.path.basename(target))[0]
            name, _ = identify_tamperer(target)
            return name or target
        except Exception:
            return str(target)

    def _lock_ext_on_select(self, _e=None):
        """列表选中：激活解除锁定按钮"""
        try:
            sel = self._locked_ext_listbox.curselection()
            if sel and hasattr(self, "_lock_unlock_btn"):
                self._lock_unlock_btn.configure(state="normal")
            elif hasattr(self, "_lock_unlock_btn"):
                self._lock_unlock_btn.configure(state="disabled")
        except Exception:
            pass

    def _refresh_locked_ext_list(self):
        """刷新锁定扩展名列表（每行：扩展名 | 关联程序名称 | 程序路径）"""
        try:
            locked = self.baseline_mgr.config.get("locked_defaults", {}) or {}
            self._locked_ext_listbox.delete(0, tk.END)
            self._lock_row_map = {}
            idx = 0
            for ext in sorted(locked.keys()):
                target = str(locked[ext])
                if _lock_target_to_progid(target) != target:
                    disp_name = os.path.splitext(os.path.basename(target))[0]
                    disp_path = target
                else:
                    name, _ = identify_tamperer(target)
                    disp_name = name or target
                    disp_path = progid_to_path(target) or target
                    if str(target).lower().startswith("appx") and disp_path == target:
                        disp_path = "（商店应用，无文件路径）"
                status = ""
                try:
                    cur = get_prog_id(ext)
                    if cur and cur.lower() == _lock_target_to_progid(target).lower():
                        status = "  ✓"
                    elif cur:
                        status = f"  ✗ 当前={cur}"
                    else:
                        status = "  ○"
                except Exception:
                    status = "  ?"
                self._locked_ext_listbox.insert(
                    tk.END, f"{ext} | {disp_name} | {self._lock_shorten(disp_path, 40)}{status}")
                self._lock_row_map[idx] = ext
                idx += 1
            self._lock_ext_on_select()
        except Exception:
            pass

    def _lock_ext_read_current(self):
        """读取输入扩展名当前的默认打开方式"""
        ext = self._lock_ext_entry.get().strip().lower()
        if not ext.startswith("."):
            self._lock_ext_status.config(text="请输入扩展名（以 . 开头，如 .txt）", fg=self.C["warn"])
            return
        try:
            progid = get_prog_id(ext)
            if progid:
                name, _ = identify_tamperer(progid)
                self._lock_ext_status.config(
                    text=f"扩展名 {ext} 当前默认: {progid}" + (f"（{name}）" if name else ""),
                    fg=self.C["text2"])
            else:
                self._lock_ext_status.config(text=f"扩展名 {ext} 当前为系统默认（无 UserChoice 记录）", fg=self.C["text2"])
        except Exception as e:
            self._lock_ext_status.config(text=f"读取失败: {e}", fg=self.C["error"])

    def _lock_ext_default(self):
        """锁定输入扩展名当前的默认打开方式：写入文件配置并同步基准"""
        ext = self._lock_ext_entry.get().strip().lower()
        if not ext.startswith("."):
            self._lock_ext_status.config(text="请输入扩展名（以 . 开头，如 .txt）", fg=self.C["warn"])
            return
        try:
            progid = get_prog_id(ext)
            if not progid:
                self._lock_ext_status.config(
                    text=f"扩展名 {ext} 没有可锁定的默认应用（请先在系统中设置默认打开方式）", fg=self.C["warn"])
                return
            cfg = self.baseline_mgr.config
            locked = cfg.setdefault("locked_defaults", {})
            is_update = ext in locked
            if is_update:
                if locked[ext].lower() == progid.lower():
                    self._lock_ext_status.config(
                        text=f"{ext} 已锁定为 {progid}，无需重复锁定", fg=self.C["warn"])
                    return
            locked[ext] = progid
            self.baseline_mgr.save_config()
            # 同步基准：锁定值成为恢复目标
            try:
                self.baseline_mgr.update_extension(ext, reason="锁定设置")
            except Exception as e:
                logger.warning(f"锁定 {ext} 后同步基准失败: {e}")
                self._lock_ext_status.config(
                    text=f"配置已保存，但基准同步失败（{e}），下次扫描将按新基准比对", fg=self.C["warn"])
                self._refresh_locked_ext_list()
                self._append_log(f"锁定 {ext} → {progid} 配置已保存，基准同步失败: {e}", "warn")
                return
            self._refresh_locked_ext_list()
            name, _ = identify_tamperer(progid)
            verb = "已更新锁定目标" if is_update else "已锁定"
            self._lock_ext_status.config(
                text=f"{verb} {ext} → {progid}（{name or '未知软件'}），配置已保存到文件", fg=self.C["success"])
            self._append_log(f"{verb}扩展名默认应用: {ext} → {progid}", "success")
        except Exception as e:
            self._lock_ext_status.config(text=f"锁定失败: {e}", fg=self.C["error"])

    def _lock_ext_unlock(self):
        """解除选中的扩展名锁定项"""
        sel = self._locked_ext_listbox.curselection()
        if not sel:
            self._lock_ext_status.config(text="请先在列表中选中要解除锁定的扩展名", fg=self.C["warn"])
            return
        ext = self._lock_row_map.get(sel[0])
        if not ext:
            self._lock_ext_status.config(text="无法解析选中的锁定项，请刷新列表后重试", fg=self.C["warn"])
            return
        try:
            cfg = self.baseline_mgr.config
            locked = cfg.get("locked_defaults", {}) or {}
            if ext in locked:
                del locked[ext]
                self.baseline_mgr.save_config()
                # 解锁后同步基准为当前实际关联，恢复普通保护
                try:
                    self.baseline_mgr.update_extension(ext, reason="锁定解锁")
                except Exception as e:
                    logger.warning(f"解锁 {ext} 后同步基准失败: {e}")
                    self._lock_ext_status.config(
                        text=f"解锁配置已保存，但基准同步失败（{e}）", fg=self.C["warn"])
                    self._refresh_locked_ext_list()
                    return
            self._refresh_locked_ext_list()
            self._lock_ext_status.config(text=f"已解除 {ext} 的锁定，恢复普通保护", fg=self.C["success"])
            self._append_log(f"已解除扩展名锁定: {ext}", "info")
        except Exception as e:
            self._lock_ext_status.config(text=f"解锁失败: {e}", fg=self.C["error"])

    def _lock_ext_unlock_all(self):
        """解锁全部扩展名锁定项"""
        try:
            cfg = self.baseline_mgr.config
            locked = cfg.get("locked_defaults", {}) or {}
            if not locked:
                self._lock_ext_status.config(text="当前没有已锁定的扩展名", fg=self.C["text2"])
                return
            exts = list(locked.keys())
            locked.clear()
            self.baseline_mgr.save_config()
            sync_fail = []
            for ext in exts:
                try:
                    self.baseline_mgr.update_extension(ext, reason="锁定解锁")
                except Exception as e:
                    sync_fail.append(f"{ext}({e})")
                    logger.warning(f"解锁全部: {ext} 基准同步失败: {e}")
            self._refresh_locked_ext_list()
            if sync_fail:
                self._lock_ext_status.config(
                    text=f"已解锁 {len(exts)} 个扩展名（{len(sync_fail)} 个基准同步失败: {'; '.join(sync_fail[:3])}）",
                    fg=self.C["warn"])
            else:
                self._lock_ext_status.config(text=f"已解锁全部 {len(exts)} 个扩展名，配置已保存到文件", fg=self.C["text2"])
            self._append_log(f"已解锁全部扩展名: {', '.join(exts)}", "info")
        except Exception as e:
            self._lock_ext_status.config(text=f"解锁失败: {e}", fg=self.C["error"])

    def _add_prog_to_listbox(self, listbox, name):
        """从程序选择器添加白名单程序（去重后自动保存）"""
        try:
            exists = [listbox.get(i) for i in range(listbox.size())]
            if name and name not in exists:
                listbox.insert(tk.END, name)
                self._append_log(f"已添加白名单程序: {name}", "success")
                self._save_settings_if_ready()
        except Exception:
            pass

    def _save_settings_if_ready(self):
        """设置页已构建时触发自动保存（构建期间调用则跳过）"""
        try:
            if hasattr(self, "_settings_page_ready") and self._settings_page_ready:
                self._auto_save_fn()
        except Exception:
            pass

    def _refresh_blacklist_ui(self):
        """刷新进程黑名单列表（来源：process_blacklist.json）"""
        try:
            if not hasattr(self, "_bl_listbox"):
                return
            self._bl_listbox.delete(0, tk.END)
            pe = getattr(self, "process_enforcer", None)
            items = sorted(pe._blacklist) if pe else []
            for it in items:
                self._bl_listbox.insert(tk.END, it)
        except Exception:
            pass

    def _add_blacklist_program(self, name):
        """添加程序到进程黑名单（进程名，小写保存）"""
        try:
            pe = getattr(self, "process_enforcer", None)
            if not pe:
                return
            item = name.strip()
            if not item:
                return
            if item.lower() not in {x.lower() for x in pe._blacklist}:
                pe._blacklist.add(item.lower())
                try:
                    pe._save()
                except Exception:
                    pass
                self._append_log(f"已添加进程黑名单: {item}", "warn")
            self._refresh_blacklist_ui()
        except Exception:
            pass

    def _remove_blacklist_program(self):
        """移除选中的黑名单项"""
        try:
            pe = getattr(self, "process_enforcer", None)
            if not pe:
                return
            sel = self._bl_listbox.curselection()
            if not sel:
                return
            item = self._bl_listbox.get(sel[0])
            pe._blacklist.discard(item)
            try:
                pe._save()
            except Exception:
                pass
            self._append_log(f"已移除进程黑名单: {item}", "info")
            self._refresh_blacklist_ui()
        except Exception:
            pass

    def _clear_blacklist_ui(self):
        """清空全部进程黑名单"""
        try:
            pe = getattr(self, "process_enforcer", None)
            if not pe:
                return
            if messagebox.askyesno("确认", "确定清空全部进程黑名单？"):
                pe._blacklist.clear()
                try:
                    pe._save()
                except Exception:
                    pass
                self._append_log("进程黑名单已清空", "info")
                self._refresh_blacklist_ui()
        except Exception:
            pass

    def _refresh_ext_page(self):
        """切换到扩展名页时刷新统计"""
        try:
            count = len(self.baseline_mgr.get_protected_extensions())
            mode = self.baseline_mgr.config.get("baseline_mode", "-")
            mode_text = "目前方式" if mode == "current" else "默认方式" if mode == "default" else "-"
            btime = self.baseline_mgr.config.get("baseline_time", "-")
            self._ext_info_var.set(f"保护扩展名：{count}\n基准模式：{mode_text}\n基准时间：{btime}")
        except Exception:
            pass

    # ---------- 页面：工具（异常修复） ----------
    def _build_page_tools(self, parent):
        page = tk.Frame(parent, bg=self.C["bg"])
        self._pages["tools"] = page
        self._mk_page_header(page, "异常修复", "20 项独立修复 + 辅助工具")
        content = self._mk_scroll_container(page)

        self._repair_status_var = tk.StringVar(value="就绪 · 点击任意按钮执行对应修复，完成后自动返回状态页")
        status_bar = tk.Frame(content, bg=self.C["card"], height=34)
        status_bar.pack(fill="x", pady=(4, 8))
        status_bar.pack_propagate(False)
        tk.Label(status_bar, textvariable=self._repair_status_var, font=("微软雅黑", 9),
                 fg=self.C["text2"], bg=self.C["card"], anchor="w").pack(fill="x", padx=12)

        # ============ 一键检测常见异常（提权 / 基准 / 锁定） ============
        qc = tk.LabelFrame(content, text="", bg=self.C["card"], bd=0,
                           highlightbackground=self.C["card_border"], highlightthickness=1)
        qc.pack(fill="x", pady=(6, 2))
        qhead = tk.Frame(qc, bg=self.C["card"])
        qhead.pack(fill="x", padx=12, pady=(8, 2))
        tk.Label(qhead, text="一键检测常见异常（提权 / 基准 / 锁定）",
                 font=("微软雅黑", 10, "bold"),
                 fg=self.C["text"], bg=self.C["card"]).pack(side="left")
        self._mk_button(qhead, "开始检测", self._repair_quick_check,
                        kind="primary").pack(side="right")
        self._qc_labels = {}
        qc_body = tk.Frame(qc, bg=self.C["card"])
        qc_body.pack(fill="x", padx=12, pady=(2, 10))
        for key, title in [("priv", "提权与监控"), ("base", "基准完整性"),
                           ("lock", "锁定有效性")]:
            row = tk.Frame(qc_body, bg=self.C["card"])
            row.pack(fill="x", pady=2)
            tk.Label(row, text=title, width=12, font=("微软雅黑", 9),
                     fg=self.C["text2"], bg=self.C["card"],
                     anchor="w").pack(side="left")
            st = tk.Label(row, text="未检测", font=("微软雅黑", 9),
                          fg=self.C["text3"], bg=self.C["card"], anchor="w")
            st.pack(side="left", fill="x", expand=True)
            btn = self._mk_button(row, "查看输出", None, kind="default")
            btn.configure(state="disabled")
            btn.pack(side="right")
            self._qc_labels[key] = (st, btn)
        # 弹窗检测：功能测试行（依次触发批量/持续/多个/单个弹窗）
        prow = tk.Frame(qc_body, bg=self.C["card"])
        prow.pack(fill="x", pady=2)
        tk.Label(prow, text="弹窗检测", width=12, font=("微软雅黑", 9),
                 fg=self.C["text2"], bg=self.C["card"],
                 anchor="w").pack(side="left")
        pst = tk.Label(prow, text="未测试", font=("微软雅黑", 9),
                       fg=self.C["text3"], bg=self.C["card"], anchor="w")
        pst.pack(side="left", fill="x", expand=True)
        pbtn = self._mk_button(prow, "测试", self._qc_popup_test, kind="default")
        pbtn.pack(side="right")
        self._qc_labels["popup"] = (pst, pbtn)

        def make_button(parent_w, text, command, height=1):
            # 统一配色：全部使用标准深色按钮风格（取消多色混杂）
            return tk.Button(parent_w, text=text, command=command,
                             font=("微软雅黑", 9, "bold"),
                             bg=self.C["btn"], fg=self.C["text"],
                             activebackground=self.C["nav_sel"], activeforeground=self.C["text"],
                             relief="flat", cursor="hand2", bd=0,
                             highlightthickness=0, height=height,
                             padx=8, pady=6)

        def _wrap_jump(cmd):
            """执行修复命令后自动跳转至状态页（保护输出窗口）"""
            def _f():
                try:
                    cmd()
                except Exception:
                    pass
                finally:
                    try:
                        self._select_nav("home")
                    except Exception:
                        pass
            return _f

        def add_section(title):
            sec = tk.LabelFrame(content, text="", bg=self.C["card"], bd=0,
                                highlightbackground=self.C["card_border"], highlightthickness=1)
            sec.pack(fill="x", pady=(6, 2))
            head = tk.Frame(sec, bg=self.C["card"])
            head.pack(fill="x", padx=12, pady=(8, 2))
            tk.Label(head, text=title, font=("微软雅黑", 10, "bold"),
                     fg=self.C["text"], bg=self.C["card"]).pack(side="left")
            grid = tk.Frame(sec, bg=self.C["card"])
            grid.pack(fill="x", padx=12, pady=(2, 10))
            return grid

        def place_buttons(grid, buttons):
            grid.columnconfigure(0, weight=1, uniform="btn")
            grid.columnconfigure(1, weight=1, uniform="btn")
            for i, (text, command) in enumerate(buttons):
                r, c = divmod(i, 2)
                make_button(grid, text, _wrap_jump(command)).grid(row=r, column=c, sticky="ew", padx=3, pady=3)

        place_buttons(add_section("一、解除注册表锁定（最核心）"), [
            ("① 解除所有注册表锁定", self._repair_unlock_registry),
            ("② 清除锁定计数", self._repair_clear_lock_count),
        ])
        place_buttons(add_section("二、重置持续篡改追踪状态"), [
            ("③ 清除单扩展名篡改历史", self._repair_clear_ext_history),
            ("④ 清除批量篡改历史", self._repair_clear_progid_history),
            ("⑤ 清除持续篡改标记", self._repair_clear_persistent_exts),
            ("⑥ 清除批量篡改标记", self._repair_clear_batch_progids),
            ("⑦ 退出持续篡改模式", self._repair_exit_persistent_mode),
            ("⑧ 清除高频观察期", self._repair_clear_unlocked_exts),
        ])
        place_buttons(add_section("三、重置防护引擎状态"), [
            ("⑨ 清除冷却期", self._repair_clear_cooldown),
            ("⑩ 清除本周期同意记录", self._repair_clear_allowed_cycle),
            ("⑪ 清除 UserChoice 失败计数", self._repair_clear_uc_fail),
            ("⑫ 清除处理中集合", self._repair_clear_handling_exts),
        ])
        place_buttons(add_section("四、清除弹窗 / 通知状态"), [
            ("⑬ 关闭所有活动弹窗", self._repair_close_toasts),
            ("⑭ 清空弹窗队列", self._repair_clear_popup_queue),
            ("⑮ 清空批量弹窗队列", self._repair_clear_batch_queue),
            ("⑯ 取消批量计时器", self._repair_cancel_batch_timer),
            ("⑰ 解除弹窗暂停", self._repair_clear_popup_pause),
        ])
        place_buttons(add_section("五、进程打击状态"), [
            ("⑱ 清除进程黑名单", self._repair_clear_blacklist),
            ("⑲ 清除打击历史", self._repair_clear_strike_history),
        ])
        place_buttons(add_section("六、其他 / 辅助工具"), [
            ("历史版本管理", self._show_history),
            ("锁定模式 / 解除锁定", self._repair_global_lock),
            ("重置启动宽限期", self._repair_reset_grace),
            ("用户视角检查", self._manual_verify_view),
        ])

        bottom = tk.Frame(content, bg=self.C["bg"])
        bottom.pack(fill="x", pady=(8, 4))
        make_button(bottom, "一键全部修复（20 项全部执行）", _wrap_jump(self._repair_all), height=2).pack(fill="x", pady=2)

    def _manual_verify_view(self):
        """用户视角检查：派发独立进程（交互用户权限）读取指定扩展名 7 位置
        真实状态，与程序本进程视角对比，显示差异。
        用于自查"程序看到的和系统实际看到的是否一致"（TI 重映射/HKCR 合并
        视图与用户视角可能不同；恢复/同意后也用它确认真正生效）。"""
        try:
            import tkinter.simpledialog as _sd
        except Exception:
            _sd = None
        if _sd is None:
            self._append_log("用户视角检查：无法加载输入对话框", "error")
            return
        ext = _sd.askstring(APP_NAME, "输入要检查的扩展名（如 .jpeg）", parent=self.root)
        if not ext:
            return
        ext = ext.strip().lower()
        if not ext.startswith("."):
            ext = "." + ext
        self._append_log(f"正在执行用户视角检查: {ext} ...", "info")

        def _do():
            try:
                _rep = interactive_verify_ext(ext)
                if not _rep:
                    self.root.after(0, lambda: self._append_log(
                        f"{ext} 用户视角检查失败（独立进程未返回，可能无交互会话或未提权）", "error"))
                    return
                _ok, _data = _rep
                _items = (_data or {}).get("items", {})
                # 程序本进程视角（TI/普通权限）
                _local = {}
                try:
                    _paths = get_extension_paths(ext, get_prog_id(ext))
                    for _k, (_r, _p, _n) in _paths.items():
                        _v, _t, _pr, _ro = reg_probe_value(_r, _p, _n)
                        _local[_k] = _v
                except Exception:
                    pass
                _lines = [f"[{ext}] 用户视角 vs 程序视角："]
                for _k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext",
                           "hkcr_command", "hkcu_command", "hklm_command"):
                    _uv = (_items.get(_k) or {}).get("value")
                    _lv = _local.get(_k)
                    _same = (_uv == _lv) or (_uv is None and _lv is None)
                    _lines.append(f"  {_k}: 用户视角={_uv} | 程序视角={_lv} | {'相同' if _same else '不同'}")
                _msg = "\n".join(_lines)
                self.root.after(0, lambda: self._append_log(_msg, "info"))
                try:
                    self.root.after(0, lambda: messagebox.showinfo(APP_NAME, _msg))
                except Exception:
                    pass
            except Exception as _e:
                self.root.after(0, lambda: self._append_log(f"{ext} 用户视角检查异常: {_e}", "error"))
        threading.Thread(target=_do, daemon=True).start()

    def _lighten(self, hex_color, amount=0.18):
        try:
            h = hex_color.lstrip('#')
            r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
            r = min(255, int(r + (255 - r) * amount))
            g = min(255, int(g + (255 - g) * amount))
            b = min(255, int(b + (255 - b) * amount))
            return f'#{r:02x}{g:02x}{b:02x}'
        except Exception:
            return hex_color

    # ---------- 页面：日志 ----------
    def _build_page_log(self, parent):
        page = tk.Frame(parent, bg=self.C["bg"])
        self._pages["log"] = page
        self._mk_page_header(page, "日志", "运行日志 · 实时保护事件记录")
        log_wrap = tk.Frame(page, bg=self.C["bg"])
        log_wrap.pack(fill="both", expand=True, padx=24, pady=16)
        self.log_text = scrolledtext.ScrolledText(log_wrap, font=("Consolas", 9),
                                                  wrap="word", state="disabled",
                                                  bg="#1A1A1A", fg="#D4D4D4",
                                                  insertbackground="#D4D4D4",
                                                  relief="flat", bd=0,
                                                  highlightbackground=self.C["card_border"],
                                                  highlightthickness=1)
        self.log_text.pack(fill="both", expand=True)
        self.log_text.tag_config("info", foreground="#D4D4D4")
        self.log_text.tag_config("warn", foreground="#FCE100")
        self.log_text.tag_config("error", foreground="#FF99A4")
        self.log_text.tag_config("success", foreground="#6CCB5F")

    # ---------- 页面：设置 ----------
    def _merge_keep_cfg(self, lb, cfg_list):
        """合并 Listbox 当前内容与 config 已有白名单：保留弹窗「永久关闭」新增但页面尚未刷新的项，
        避免保存设置时把新加的白名单冲掉。去重保序。"""
        seen = []
        try:
            for i in range(lb.size()):
                v = lb.get(i)
                if v and v not in seen:
                    seen.append(v)
        except Exception:
            pass
        for v in (cfg_list or []):
            if v and v not in seen:
                seen.append(v)
        return seen

    def _build_page_settings(self, parent):
        page = tk.Frame(parent, bg=self.C["bg"])
        self._pages["settings"] = page
        self._mk_page_header(page, "设置", "配置保护行为与运行选项")
        # 顶部过小提示（浮层通知：place 覆盖在页面顶部，不占用布局、不挤掉设置项；
        # 窗口过窄时由 _apply_small_adapt 显示，窗口恢复自动消失）
        banner = tk.Frame(page, bg="#8E1F1B", highlightbackground="#C0392B",
                          highlightthickness=1)
        tk.Label(banner, text="⚠ 窗口过小：部分设置项显示可能不全，建议放大窗口",
                 font=("微软雅黑", 9, "bold"), bg="#8E1F1B", fg="#FFFFFF",
                 anchor="w").pack(fill="x", padx=14, pady=7)
        self._settings_banner = banner
        content = self._mk_scroll_container(page)

        cfg = self.baseline_mgr.config
        dark = self.C

        # ===== 节1：提醒 =====
        sec, body = self._mk_card(content, "提醒")
        autostart_var = tk.BooleanVar(value=cfg.get("autostart", True))
        popup_var = tk.BooleanVar(value=cfg.get("show_popup", True))
        clearlog_var = tk.BooleanVar(value=cfg.get("clear_log_on_start", False))
        nokill_var = tk.BooleanVar(value=cfg.get("persistent_no_kill", False))
        batch_popup_var = tk.StringVar(value=cfg.get("batch_popup_mode", "single"))
        mode_var = tk.StringVar(value=cfg.get("operation_mode", "normal"))
        _loaded_timeout = cfg.get("block_timeout", NOTIFY_TIMEOUT)
        if _loaded_timeout < 1: _loaded_timeout = 1
        elif _loaded_timeout > 180: _loaded_timeout = 180
        block_var = tk.IntVar(value=_loaded_timeout)

        def _row(parent_w, text, create_widget):
            row = tk.Frame(parent_w, bg=dark["card"])
            row.pack(fill="x", pady=3)
            tk.Label(row, text=text, font=("微软雅黑", 9), fg=dark["text2"],
                     bg=dark["card"], anchor="w").pack(side="left")
            # 控件在行容器内创建（master=row），避免 pack(in_=row) 在部分
            # 会话/环境下静默失败导致右侧控件完全不显示
            w = create_widget(row)
            if w is not None:
                try:
                    w.pack(side="right")
                except Exception:
                    pass
            return w

        def _check(parent_w, text, var):
            chk = tk.Checkbutton(parent_w, text=text, variable=var,
                                 font=("微软雅黑", 9), bg=dark["card"], fg=dark["text2"],
                                 selectcolor=dark["card"], activebackground=dark["card"],
                                 activeforeground=dark["text"], highlightthickness=0, bd=0,
                                 anchor="w")
            chk.pack(fill="x", pady=3, anchor="w")
            return chk

        _check(body, "开机自启", autostart_var)
        _check(body, "检测到更改时弹窗通知（取消则静默阻止）", popup_var)
        block_spin = _row(body, "弹窗等待时间（秒）:", lambda r: tk.Spinbox(r, from_=1, to=180,
             textvariable=block_var, width=6, bg=dark["btn"], fg=dark["text"],
             buttonbackground=dark["btn"], relief="flat", highlightthickness=0))
        tk.Label(body, text="范围 1-180 秒；关闭弹窗时此值强制为 1 秒",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w").pack(fill="x")
        _row(body, "批量弹窗模式:", lambda r: self._mk_radio_row(r, batch_popup_var,
             [("single", "单个(队列)"), ("simultaneous", "同时(堆叠)")]))
        tk.Label(body, text="单个：一次弹一个，超时自动阻止后下一个缩短为6秒；同时：所有弹窗同时弹出",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w", justify="left").pack(fill="x")
        _row(body, "运行模式:", lambda r: self._mk_radio_row(r, mode_var,
             [("normal", "正常"), ("quiet", "临时免打扰"), ("game", "游戏模式"),
              ("demo", "演示模式"), ("silent", "静默模式"), ("paused", "临时暂停")]))
        tk.Label(body, text="正常：默认弹窗；免打扰/游戏/演示/静默：关闭或压制提醒；暂停：短时停用检测",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w", justify="left").pack(fill="x")
        _check(body, "每次启动清空日志", clearlog_var)
        _check(body, "持续/批量篡改时不终止进程（仅锁定注册表）", nokill_var)

        # ===== 节2：基准 =====
        sec2, body2 = self._mk_card(content, "基准")
        hist_var = tk.IntVar(value=cfg.get("history_versions", MAX_HISTORY_VERSIONS))
        hist_spin = _row(body2, "基准保留版本数:", lambda r: tk.Spinbox(r, from_=1, to=20,
             textvariable=hist_var, width=6, bg=dark["btn"], fg=dark["text"],
             buttonbackground=dark["btn"], relief="flat", highlightthickness=0))
        b_ops = tk.Frame(body2, bg=dark["card"])
        b_ops.pack(fill="x", pady=6)
        _base_btns = [
            self._mk_button(b_ops, "备份当前基准", self._backup_current, small_adapt=True),
            self._mk_button(b_ops, "深层扫描", self._manual_deep_scan, small_adapt=True),
            self._mk_button(b_ops, "历史版本管理", self._show_history, small_adapt=True),
            self._mk_button(b_ops, "查看基准说明", self._open_baseline_download, small_adapt=True),
            self._mk_button(b_ops, "从文件加载基准", lambda: self._load_baseline_from_file(self.root), small_adapt=True),
        ]
        # 换行适配：窗口窄时按钮自动换行，杜绝按钮被裁掉（“设置项消失”）
        self._settings_flow_refresh = self._flow_wrap(b_ops, _base_btns, gap=8)

        # ===== 节3：权限 =====
        sec3, body3 = self._mk_card(content, "权限")
        perm_var = tk.StringVar(value=cfg.get("default_permission", "t"))
        audit_level_var = tk.StringVar(value=cfg.get("audit_level", "normal"))
        _row(body3, "默认权限级别:", lambda r: self._mk_radio_row(r, perm_var,
             [("user", "普通用户"), ("administrator", "管理员"), ("system", "SYSTEM"), ("t", "TI(推荐)")]))
        tk.Label(body3, text="低于 TI 权限可能导致 UserChoice 恢复失败，保护不生效",
                 font=("微软雅黑", 8), fg=dark["error"], bg=dark["card"], anchor="w").pack(fill="x")
        # （记录级别已移至「关于」大菜单：audit_level_var 仍在设置页定义，供自动保存绑定使用）
        a_ops = tk.Frame(body3, bg=dark["card"])
        a_ops.pack(fill="x", pady=6)
        self._mk_button(a_ops, "导出审计日志", self._export_audit_log, small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(a_ops, "查看运行日志", lambda: self._select_nav("log"), small_adapt=True).pack(side="left")
        tk.Label(body3, text="审计日志记录：进程名/路径/命令行/数字签名/父进程/时间/注册表路径/旧值/新值",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w").pack(fill="x")

        # ===== 节4：白名单 =====
        sec4, body4 = self._mk_card(content, "白名单")
        tk.Label(body4, text="白名单扩展名（任意程序对该扩展名的操作自动允许）",
                 font=("微软雅黑", 9, "bold"), fg=dark["text2"], bg=dark["card"], anchor="w").pack(fill="x")
        tk.Label(body4, text="弹窗点「永久关闭」的扩展名会出现在这里；选中后点「删除选中」即可恢复保护",
                 font=("微软雅黑", 8), fg=dark["warn"], bg=dark["card"], anchor="w").pack(fill="x", pady=(0, 2))
        ext_list_frame = tk.Frame(body4, bg=dark["card"])
        ext_list_frame.pack(fill="x", pady=4)
        ext_listbox = tk.Listbox(ext_list_frame, font=("微软雅黑", 9), height=5,
                                 bg=dark["btn"], fg=dark["text"],
                                 selectbackground=dark["nav_sel"], relief="flat", highlightthickness=0)
        ext_listbox.pack(side="left", fill="x", expand=True)
        tk.Scrollbar(ext_list_frame, orient="vertical", command=ext_listbox.yview).pack(side="right", fill="y")
        ext_listbox.config(yscrollcommand=lambda *a: None)
        # 保存 Listbox 引用：弹窗「永久关闭」新增白名单后实时刷新（不重建页面）
        self._wl_ext_listbox = ext_listbox
        for e in cfg.get("whitelist_exts", []):
            # 兼容历史存量：无点项显示时补点（统一带点存储）
            ext_listbox.insert(tk.END, str(e) if str(e).startswith(".") else "." + str(e))
        ext_entry = tk.Entry(body4, font=("微软雅黑", 9), bg=dark["btn"], fg=dark["text"],
                             relief="flat", highlightthickness=0, insertbackground=dark["text"])
        ext_entry.pack(fill="x", pady=4)
        def add_whitelist_ext():
            raw = ext_entry.get().strip().lower()
            ok, res = _normalize_ext_input(raw)
            if not ok:
                if raw:
                    self._append_log(f"白名单扩展名添加失败：{res}", "warn")
                return
            val = res
            if val not in [ext_listbox.get(i).lower() for i in range(ext_listbox.size())]:
                ext_listbox.insert(tk.END, val)
                ext_entry.delete(0, tk.END)
                save_settings()
                self._append_log(f"已添加白名单扩展名: {val}", "success")
        def del_whitelist_ext():
            sel = ext_listbox.curselection()
            if sel:
                ext_listbox.delete(sel[0])
                save_settings()
        ext_ops = tk.Frame(body4, bg=dark["card"])
        ext_ops.pack(fill="x")
        self._mk_button(ext_ops, "添加", add_whitelist_ext, width=8, small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(ext_ops, "删除选中", del_whitelist_ext, width=10, small_adapt=True).pack(side="left")

        tk.Label(body4, text="白名单程序（程序对任意扩展名的操作自动同意）",
                 font=("微软雅黑", 9, "bold"), fg=dark["text2"], bg=dark["card"], anchor="w").pack(fill="x", pady=(12, 0))
        prog_list_frame = tk.Frame(body4, bg=dark["card"])
        prog_list_frame.pack(fill="x", pady=4)
        prog_listbox = tk.Listbox(prog_list_frame, font=("微软雅黑", 9), height=5,
                                  bg=dark["btn"], fg=dark["text"],
                                  selectbackground=dark["nav_sel"], relief="flat", highlightthickness=0)
        prog_listbox.pack(side="left", fill="x", expand=True)
        tk.Scrollbar(prog_list_frame, orient="vertical", command=prog_listbox.yview).pack(side="right", fill="y")
        prog_listbox.config(yscrollcommand=lambda *a: None)
        for p in cfg.get("whitelist_programs", []):
            prog_listbox.insert(tk.END, p)
        prog_entry = tk.Entry(body4, font=("微软雅黑", 9), bg=dark["btn"], fg=dark["text"],
                              relief="flat", highlightthickness=0, insertbackground=dark["text"])
        prog_entry.pack(fill="x", pady=4)
        def add_whitelist_prog():
            val = prog_entry.get().strip()
            ok, err = _is_valid_prog_name(val)
            if not ok:
                if val:
                    self._append_log(f"白名单程序添加失败：{err}", "warn")
                return
            if val not in [prog_listbox.get(i) for i in range(prog_listbox.size())]:
                prog_listbox.insert(tk.END, val)
                prog_entry.delete(0, tk.END)
                save_settings()
                self._append_log(f"已添加白名单程序: {val}", "success")
        def del_whitelist_prog():
            sel = prog_listbox.curselection()
            if sel:
                prog_listbox.delete(sel[0])
                save_settings()
        prog_ops = tk.Frame(body4, bg=dark["card"])
        prog_ops.pack(fill="x")
        self._mk_button(prog_ops, "添加", add_whitelist_prog, width=8, small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(prog_ops, "删除选中", del_whitelist_prog, width=10, small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(prog_ops, "从程序/进程选择", lambda: self._pick_program(
            lambda name: self._add_prog_to_listbox(prog_listbox, name)),
            small_adapt=True).pack(side="left")
        tk.Label(body4, text="推荐用「从程序/进程选择」添加；手动输入须填完整进程名（如 notepad.exe），无效输入会被拒绝",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w", justify="left").pack(fill="x")

        # ===== 节4.5：进程黑名单 =====
        sec4b, body4b = self._mk_card(content, "进程黑名单")
        tk.Label(body4b, text="黑名单中的进程被识别为篡改者时将遭到强终止（进程名 / 路径）",
                 font=("微软雅黑", 9, "bold"), fg=dark["text2"], bg=dark["card"], anchor="w").pack(fill="x")
        # #1 进程打击强度开关（gentle=非黑名单进程只降权不强杀，strict=原行为）
        try:
            _strike_var = tk.StringVar(value=cfg.get("process_strike_level", "gentle"))
            _strike_row = tk.Frame(body4b, bg=dark["card"])
            _strike_row.pack(fill="x", pady=(4, 0))
            tk.Label(_strike_row, text="进程打击强度", font=("微软雅黑", 9),
                     fg=dark["text2"], bg=dark["card"]).pack(side="left")
            def _set_strike(_v=None):
                _lv = _strike_var.get()
                try:
                    cfg["process_strike_level"] = _lv
                    if self.process_enforcer is not None:
                        self.process_enforcer._strike_level = _lv
                    self._append_log(f"进程打击强度已设为 {'严格（黑名单外也强杀）' if _lv == 'strict' else '温和（非黑名单进程只降权）'}", "info")
                except Exception:
                    pass
            tk.Radiobutton(_strike_row, text="温和（默认）", variable=_strike_var, value="gentle",
                           command=_set_strike, font=("微软雅黑", 9), bg=dark["card"],
                           fg=dark["text2"], selectcolor=dark["card"],
                           activebackground=dark["card"], activeforeground=dark["text"],
                           highlightthickness=0).pack(side="left", padx=(16, 4))
            tk.Radiobutton(_strike_row, text="严格", variable=_strike_var, value="strict",
                           command=_set_strike, font=("微软雅黑", 9), bg=dark["card"],
                           fg=dark["text2"], selectcolor=dark["card"],
                           activebackground=dark["card"], activeforeground=dark["text"],
                           highlightthickness=0).pack(side="left", padx=4)
            tk.Label(body4b, text="温和：未拉黑进程（仅关联可疑）只降权不冻结/强杀；严格：按原逻辑全部执行",
                     font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w", justify="left").pack(fill="x", pady=(0, 2))
        except Exception:
            pass
        bl_list_frame = tk.Frame(body4b, bg=dark["card"])
        self._bl_listbox = tk.Listbox(bl_list_frame, font=("微软雅黑", 9), height=5,
                                      bg=dark["btn"], fg=dark["text"],
                                      selectbackground=dark["nav_sel"], relief="flat",
                                      highlightthickness=0)
        self._bl_listbox.pack(side="left", fill="x", expand=True)
        tk.Scrollbar(bl_list_frame, orient="vertical", command=self._bl_listbox.yview).pack(side="right", fill="y")
        self._bl_listbox.config(yscrollcommand=lambda *a: None)
        bl_ops = tk.Frame(body4b, bg=dark["card"])
        bl_ops.pack(fill="x", pady=4)
        self._mk_button(bl_ops, "从本机程序选择", lambda: self._pick_program(
            lambda name: self._add_blacklist_program(name)),
            small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(bl_ops, "移除选中", self._remove_blacklist_program, width=10, small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(bl_ops, "清空黑名单", self._clear_blacklist_ui, width=10, small_adapt=True).pack(side="left")
        tk.Label(body4b, text="提示：自动拉黑（关联篡改≥3次）与手动添加均保存在文件中，重启后仍然生效",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w", justify="left").pack(fill="x")
        self._refresh_blacklist_ui()

        # ===== 底部：设置自动保存（无保存/放弃按钮，修改即生效） =====
        save_row = tk.Frame(content, bg=dark["bg"])
        save_row.pack(fill="x", pady=10)
        self._last_perm_prompted = None

        # ===== 最底部：完全退出程序按钮 =====
        exit_row = tk.Frame(content, bg=dark["bg"])
        exit_row.pack(fill="x", pady=(2, 12))
        exit_btn = tk.Button(exit_row, text="完全退出程序",
                             font=("微软雅黑", 9, "bold"),
                             command=self._exit_program, relief="flat",
                             bg="#c0392b", fg="white", activebackground="#e74c3c",
                             activeforeground="white", cursor="hand2",
                             padx=18, pady=6)
        exit_btn.pack(side="right")
        tk.Label(exit_row, text="完全退出后监控停止，开机自启的实例将不再保护扩展名",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["bg"],
                 anchor="w").pack(side="left")

        def save_settings(ask_perm=False):
            old_perm = cfg.get("default_permission", "t")
            new_perm = perm_var.get()
            cfg["history_versions"] = hist_var.get()
            cfg["default_permission"] = new_perm
            cfg["autostart"] = autostart_var.get()
            cfg["show_popup"] = popup_var.get()
            cfg["operation_mode"] = mode_var.get() if mode_var.get() in OPERATION_MODES else "normal"
            cfg["audit_level"] = audit_level_var.get() if audit_level_var.get() in AUDIT_LEVELS else "normal"
            self.change_history.set_audit_level(cfg["audit_level"])
            _save_timeout = block_var.get()
            if _save_timeout < 1: _save_timeout = 1
            elif _save_timeout > 180: _save_timeout = 180
            cfg["block_timeout"] = _save_timeout
            # 弹窗开关只控制是否显示弹窗，不销毁用户设置的等待时长；
            # （旧逻辑在关闭弹窗时把超时写死为1秒，重开弹窗后变成1秒的bug）
            cfg["clear_log_on_start"] = clearlog_var.get()
            cfg["persistent_no_kill"] = nokill_var.get()
            cfg["batch_popup_mode"] = batch_popup_var.get()
            cfg["whitelist_exts"] = self._merge_keep_cfg(ext_listbox, cfg.get("whitelist_exts", []))
            cfg["whitelist_programs"] = [prog_listbox.get(i) for i in range(prog_listbox.size())]
            self.baseline_mgr.save_config()
            if autostart_var.get():
                if not is_autostart_set():
                    try:
                        add_to_autostart()
                    except Exception:
                        pass
            else:
                try:
                    remove_from_autostart()
                except Exception:
                    pass
            self._append_log("设置已自动保存", "success")
            # 权限变更：询问是否立即重启生效（每次变化仅询问一次）
            if new_perm != old_perm and ask_perm and self._last_perm_prompted != new_perm:
                self._last_perm_prompted = new_perm
                perm_labels = {"user": "普通用户", "administrator": "管理员", "system": "SYSTEM", "t": "TI"}
                new_label = perm_labels.get(new_perm, new_perm)
                if messagebox.askyesno(APP_NAME, f"运行权限已自动保存为【{new_label}】。\n\n是否立即重启程序使设置生效？"):
                    self._restart_app()

        def _restart_app():
            try:
                if self.monitor is not None:
                    self.monitor.stop()
                try:
                    self.baseline_mgr.save()
                except Exception:
                    pass
                import subprocess
                exe_path = sys.executable if getattr(sys, 'frozen', False) else os.path.abspath(sys.argv[0])
                subprocess.Popen([exe_path, '--restart'], shell=False)
                _final_exit(0)
            except Exception as e:
                messagebox.showerror(APP_NAME, f"重启失败: {e}\n请手动重启程序。")

        # ===== 自动保存绑定：任何设置修改立即写入文件（无需点击保存） =====
        self._auto_save_fn = save_settings
        self._settings_page_ready = True
        # 记录级别变量共享给「关于」大菜单（同一变量，双向同步自动保存）
        self._audit_level_var = audit_level_var
        for _v in (autostart_var, popup_var, clearlog_var, nokill_var,
                   batch_popup_var, mode_var, audit_level_var):
            _v.trace_add("write", lambda *a: save_settings(ask_perm=False))
        perm_var.trace_add("write", lambda *a: save_settings(ask_perm=True))
        for _sb in (block_spin, hist_spin):
            _sb.configure(command=lambda: save_settings(ask_perm=False))

        tk.Label(save_row, text="* 设置修改后自动保存；运行权限更改需重启生效", font=("微软雅黑", 8),
                 fg=dark["text3"], bg=dark["bg"]).pack(side="right")
        return content

    # ---------- 页面：关于（新增大菜单：程序信息/保护级别/识别库/许可） ----------
    def _build_page_about(self, parent):
        page = tk.Frame(parent, bg=self.C["bg"])
        self._pages["about"] = page
        self._mk_page_header(page, "关于", "程序信息、保护级别与许可说明")

        content = tk.Frame(page, bg=self.C["bg"])
        content.pack(fill="x", padx=24, pady=(8, 0))

        # ===== 节1：程序信息 =====
        sec1, body1 = self._mk_card(content, "程序信息")
        tk.Label(body1, text=f"{APP_NAME} v{APP_VERSION}",
                 font=("微软雅黑", 12, "bold"), fg=self.C["text"],
                 bg=self.C["card"], anchor="w").pack(fill="x")
        tk.Label(body1, text="扩展名保护卫士：阻止第三方软件私自篡改文件扩展名默认打开方式。\n"
                             "保护扩展名相关的注册表键（HKCR/HKCU UserChoice/HKLM 等 7 项位置），\n"
                             "支持基准校准、自动恢复与全局锁定。",
                 font=("微软雅黑", 9), fg=self.C["text2"], bg=self.C["card"],
                 anchor="w", justify="left").pack(fill="x", pady=(6, 0))
        tk.Label(body1, text="项目主页：https://github.com/TXZDMM/OPSTController",
                 font=("微软雅黑", 9), fg=self.C["info"], bg=self.C["card"],
                 anchor="w", cursor="hand2").pack(fill="x", pady=(4, 0))

        # ===== 节2：保护级别（记录级别） =====
        sec2, body2 = self._mk_card(content, "保护级别")
        tk.Label(body2, text="记录级别：决定审计日志中每条记录的详细程度",
                 font=("微软雅黑", 9, "bold"), fg=self.C["text2"],
                 bg=self.C["card"], anchor="w").pack(fill="x", pady=(0, 4))
        audit_var = getattr(self, "_audit_level_var", None)
        if audit_var is None:
            _cfg_lv = self.baseline_mgr.config.get("audit_level", "normal")
            if _cfg_lv not in ("minimal", "normal", "detailed", "full"):
                _cfg_lv = "normal"
            audit_var = tk.StringVar(value=_cfg_lv)
            self._audit_level_var = audit_var
        _row_about = tk.Frame(body2, bg=self.C["card"])
        _row_about.pack(fill="x", pady=4)
        self._mk_radio_row(_row_about, audit_var,
                           [("minimal", "极简"), ("normal", "普通"),
                            ("detailed", "详细"), ("full", "完整")])
        level_desc = {
            "minimal": "仅记录扩展名、操作与结果（最少信息）",
            "normal": "追加篡改程序名称（默认推荐）",
            "detailed": "追加进程路径与命令行",
            "full": "追加数字签名、父进程与完整注册表新旧值",
        }
        _cur_lv = audit_var.get() if audit_var.get() in level_desc else "normal"
        tk.Label(body2, text=level_desc.get(_cur_lv, ""),
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["card"],
                 anchor="w", justify="left").pack(fill="x", pady=(2, 0))
        audit_var.trace_add("write", lambda *a: self._on_audit_level_changed(audit_var, level_desc, body2))

        # 保护级说明（BH0-BH5 + 红名单），自状态页迁入
        bh_info = (
            "保护强度分级（针对注册表键的防护深度）：\n"
            "BH0：仅检测不阻止 | BH1：自动恢复基准值并验证 | BH2：ACL锁定UserChoice键\n"
            "BH3：ACL锁定 + System完整性标签 | BH4：强锁定 + 进程降为Untrusted\n"
            "BH5：强锁定 + Untrusted降权 + NtSuspendProcess冻结 | 红名单：进程永久拒绝注册表操作"
        )
        tk.Label(body2, text=bh_info, font=("微软雅黑", 8), fg=self.C["text3"],
                 bg=self.C["card"], anchor="w", justify="left").pack(fill="x", pady=(8, 0))

        # ===== 节3：软件识别库 =====
        sec3, body3 = self._mk_card(content, "软件识别库")
        # 条数 = 内置库（已含用户扩展）总数，而非仅 userdata/program_names.json
        # 文件条数——旧文件是首次运行时生成的 533 条快照，会误导用户以为库没扩充
        try:
            _lib_count = len(_KNOWN_PROGID_MAP)
        except Exception:
            _lib_count = 0
        tk.Label(body3, text=f"内置识别库：{_lib_count} 条程序名称记录",
                 font=("微软雅黑", 9, "bold"), fg=self.C["text2"],
                 bg=self.C["card"], anchor="w").pack(fill="x")
        tk.Label(body3, text="当检测到关联被修改时，程序会解析篡改者的进程名/ProgId，\n"
                             "从识别库中匹配主流软件（浏览器、播放器、办公软件等），\n"
                             "直接告诉你「是哪款软件改了什么」。",
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["card"],
                 anchor="w", justify="left").pack(fill="x", pady=(4, 0))

        # ===== 节4：许可说明 =====
        sec4, body4 = self._mk_card(content, "许可")
        tk.Label(body4, text="本项目以开源形式发布，禁止用于任何非法用途。\n"
                             "使用 TI(TrustedInstaller) 特权需要系统管理员支持。",
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["card"],
                 anchor="w", justify="left").pack(fill="x")

    def _on_audit_level_changed(self, var, desc_map, body):
        """关于页记录级别变化：更新说明文字（自动保存由设置页共享变量 trace 完成）"""
        try:
            for w in body.winfo_children():
                if isinstance(w, tk.Label) and w.cget("text") in desc_map.values():
                    w.config(text=desc_map.get(var.get(), ""))
        except Exception:
            pass

    def _mk_radio_row(self, parent, var, options):
        """创建横向单选按钮组，返回容器 frame"""
        frame = tk.Frame(parent, bg=self.C["card"])
        for val, label in options:
            rb = tk.Radiobutton(frame, text=label, variable=var, value=val,
                                font=("微软雅黑", 8), bg=self.C["card"], fg=self.C["text2"],
                                selectcolor=self.C["card"], activebackground=self.C["card"],
                                activeforeground=self.C["text"], highlightthickness=0, bd=0)
            rb.pack(side="left", padx=4)
        return frame

    def _init_app(self):
        # 右上角绝对真实权限状态：基于进程令牌SID + 完整性级别双重验证
        actual_status, actual_ti, actual_admin, actual_integrity, actual_sid = get_real_permission_detail()
        status_text = actual_status
        if actual_ti:
            fg = "#2ecc71"
            level = "success"
        elif actual_admin:
            fg = "#f39c12"
            level = "warn"
        else:
            fg = "#e67e22"
            level = "warn"

        self.ti_status = status_text
        display_text = "权限：" + status_text + " [" + actual_integrity + "]"
        self.priv_label.config(text=display_text, fg=fg)
        try:
            self._perm_detail_label.config(text=f"{display_text}\nSID: {actual_sid}")
        except Exception:
            pass
        self._append_log("当前真实权限：" + status_text + "，完整性级别：" + actual_integrity + "，SID：" + actual_sid, level)
        if self.privilege_failure_detail:
            self._append_log("提权失败原因：" + self.privilege_failure_detail, "error")
            self._append_log("提示：当前进程未真实取得 TrustedInstaller/SYSTEM token，程序仅保留当前真实 token。", "warn")

        # 启动提示
        self._append_log("按钮说明：启动保护=开启实时监控 | 停止保护=暂停监控 | 备份当前=以当前状态保存基准 | 深层扫描=全量校验 | 异常修复=工具面板(历史基准/解除锁定/重置状态) | 设置=配置选项", "info")
        self._append_log("防护记录可在「防护记录」大菜单中查看，支持搜索/详情/对比当前状态/导出", "info")
        if is_autostart_set():
            self._append_log("已添加到开机自启", "success")
        else:
            self._append_log("未添加到开机自启（可在设置中开启）", "warn")
        self._append_log("关闭窗口=后台常驻；完全退出请运行 停止OPSTcontroller.bat 或执行 OPSTcontroller.exe --stop", "info")

        # 每次启动清空日志
        if self.baseline_mgr.config.get("clear_log_on_start", False):
            self.log_text.configure(state="normal")
            self.log_text.delete("1.0", "end")
            self.log_text.configure(state="disabled")
            # 同时清空日志文件
            try:
                open(LOG_FILE, 'w').close()
            except OSError:
                pass

        if not self.baseline_mgr.is_initialized():
            self._show_setup()
        else:
            self._refresh_status()
            self._append_log("程序已启动，基准已加载。", "info")
            self._append_log(f"保护扩展名数量: {len(self.baseline_mgr.get_protected_extensions())}", "info")
        # 进程自我保护（仅TI/SYSTEM权限下生效；失败时已自动降级仅写DACL）
        if self.ti_elevated:
            ok, msg = protect_self_process()
            if ok:
                self._process_protected = True
                self._append_log("进程自我保护已启用：普通任务管理器无法终止本进程", "success")
                self._set_selfprotect_label(True, msg)
            else:
                self._process_protected = False
                self._append_log(f"进程自我保护启用失败: {msg}", "warn")
                self._set_selfprotect_label(False, msg)
        else:
            self._append_log("当前未提权，进程自我保护不可用。", "warn")
            self._set_selfprotect_label(False, "未提权，不可用")
        # 启动无响应监测看门狗
        self._start_watchdog()
        # 启动心跳（每2秒更新一次）
        self._heartbeat()

        # 自动开启保护
        if self.baseline_mgr.is_initialized():
            self.root.after(500, self._start_protection)
        # 初始按钮状态按监控真实状态刷新（未启动时"停止保护"灰置，启动后可用）
        self._update_protect_buttons()

    def _show_setup(self):
        self._append_log("首次运行，需要校准基准...", "warn")
        dialog = SetupDialog(self.root, None)
        choice = dialog.show()
        if choice is None:
            self._append_log("未选择基准方式，程序将退出。", "error")
            self.root.after(500, self.root.quit)
            return

        if choice == "import":
            # 用户选择导入基准文件
            self._append_log("请选择要导入的基准文件...", "info")
            from tkinter import filedialog
            path = filedialog.askopenfilename(
                title="选择基准文件",
                initialdir=_safe_filedialog_dir(),
                filetypes=[("JSON文件", "*.json"), ("所有文件", "*.*")]
            )
            if not path:
                self._append_log("未选择文件，程序将退出。", "error")
                self.root.after(500, self.root.quit)
                return
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                # 校验
                if not isinstance(data, dict) or len(data) == 0:
                    raise ValueError("文件格式不正确")
                self.baseline_mgr.baseline = data
                self.baseline_mgr.save()
                self.baseline_mgr.config["initialized"] = True
                self.baseline_mgr.config["baseline_mode"] = "default"
                self.baseline_mgr.save_config()
                self._append_log(f"已导入基准: {os.path.basename(path)} ({len(data)}个扩展名)", "success")
                self._on_setup_done(len(data))
            except Exception as e:
                self._append_log(f"导入失败: {e}", "error")
                messagebox.showerror(APP_NAME, f"导入失败: {e}")
                self.root.after(500, self.root.quit)
            return

        mode_text = '目前方式' if choice == 'current' else '默认方式'
        if choice == 'default':
            self._append_log("以系统默认方式创建基准...", "info")
        self._append_log(f"正在创建基准（模式: {mode_text}，后台执行，请稍候）...", "info")

        def progress_cb(done, total):
            self.root.after(0, lambda: self._append_log(f"基准创建进度: {done}/{total}", "info"))

        def do_create():
            try:
                count = self.baseline_mgr.create_baseline(choice, progress_cb=progress_cb)
                self.root.after(0, lambda: self._on_setup_done(count))
            except Exception as e:
                self.root.after(0, lambda: self._append_log(f"基准创建失败: {e}", "error"))

        threading.Thread(target=do_create, daemon=True).start()

    def _on_setup_done(self, count):
        self._append_log(f"基准创建完成，共保护 {count} 个扩展名。", "success")
        self._refresh_status()
        # 首次启动：等待5秒让后台软件（如PotPlayer）完成关联注册，然后自动同步基准
        self._append_log("首次启动：等待5秒让系统稳定后自动同步基准...", "info")
        self.root.after(5000, self._first_run_auto_backup)

    def _first_run_auto_backup(self):
        """首次启动专用：自动以当前状态重建基准，捕获启动后被软件修改的关联"""
        self._append_log("正在自动同步首次启动后的关联状态...", "info")
        def do_backup():
            try:
                count = self.baseline_mgr.create_baseline("current")
                self.root.after(0, lambda: self._on_first_run_backup_done(count))
            except Exception as e:
                self.root.after(0, lambda: self._append_log(f"首次同步失败: {e}", "error"))
                self.root.after(0, lambda: self.root.after(500, self._start_protection))
        threading.Thread(target=do_backup, daemon=True).start()

    def _on_first_run_backup_done(self, count):
        self._append_log(f"首次启动基准同步完成，共保护 {count} 个扩展名。", "success")
        self._append_log("提示：如遇其他软件反复篡改关联，可在 设置-关于 中反馈。", "info")
        self._refresh_status()
        # 第二次同步：再等3秒，捕获慢启动软件的关联注册
        if not hasattr(self, '_first_sync_done'):
            self._first_sync_done = True
            self.root.after(3000, self._first_run_auto_backup2)
        else:
            self.root.after(500, self._start_protection)

    def _first_run_auto_backup2(self):
        """第二次自动同步"""
        self._append_log("正在执行第二次基准同步...", "info")
        def do_backup():
            try:
                count = self.baseline_mgr.create_baseline("current")
                self.root.after(0, lambda: self._on_first_run_backup_done(count))
            except Exception as e:
                self.root.after(0, lambda: self._append_log(f"第二次同步失败: {e}", "error"))
                self.root.after(0, lambda: self.root.after(500, self._start_protection))
        threading.Thread(target=do_backup, daemon=True).start()

    def _refresh_status(self):
        count = len(self.baseline_mgr.get_protected_extensions())
        mode = self.baseline_mgr.config.get("baseline_mode", "-")
        mode_text = "目前方式" if mode == "current" else "默认方式" if mode == "default" else "-"
        btime = self.baseline_mgr.config.get("baseline_time", "-")
        self.ext_count_label.config(text=f"保护扩展名：{count}")
        self.bottom_label.config(text=f"基准模式: {mode_text} | 基准时间: {btime}")

    def _refresh_home_hints(self):
        """刷新状态页实时提示：弹窗开关/暂停、全局锁定、保护状态"""
        try:
            hints = []
            cfg = self.baseline_mgr.config
            if not cfg.get("show_popup", True):
                hints.append("⚠ 弹窗已关闭：更改将静默阻止，不弹出确认")
            try:
                if time.time() < self._popup_paused_until:
                    left = int(self._popup_paused_until - time.time())
                    hints.append(f"⏸ 弹窗暂停中（剩余约 {left} 秒）")
            except Exception:
                pass
            if getattr(self, "_global_lock_mode", False):
                hints.append("🔒 全局锁定已启用（ACL 保护全部扩展名）")
            elif self.monitor is None or not self.monitor.is_alive():
                hints.append("⏹ 实时保护已停止：仅记录不阻止，请点击「启动保护」")
            txt = "；".join(hints)
            if txt != self._home_hints.cget("text"):
                self._home_hints.config(text=txt)
            # 定时自刷新（暂停倒计时、状态变化等随时间推进），避免陈旧提示
            if not getattr(self, "_exiting", False):
                self.root.after(10000, self._refresh_home_hints)
        except Exception:
            pass

    def _update_protect_buttons(self):
        """按监控线程真实存活状态刷新「启动保护/停止保护」按钮。
        所有监控状态变化点（手动启动/停止/看门狗重启/自动启动）都必须调用，
        否则自动启动或看门狗重启路径下「停止保护」按钮保持灰置不可用
        （用户反馈：状态菜单里看不到停止保护按钮）。"""
        # 线程安全：看门狗等后台线程可能调用（_restart_monitor 在看门狗循环里），
        # 与 _append_log 一致，非主线程一律调度到主线程执行
        if threading.current_thread() is not threading.main_thread():
            try:
                self.root.after(0, self._update_protect_buttons)
            except Exception:
                pass
            return
        try:
            running = self.monitor is not None and self.monitor.is_alive()
            self.btn_start.config(state="disabled" if running else "normal")
            self.btn_stop.config(state="normal" if running else "disabled")
            if running:
                self.status_label.config(text="● 状态：保护中", fg="#2ecc71")
            elif self.baseline_mgr.is_initialized():
                self.status_label.config(text="● 状态：已停止", fg="#e74c3c")
        except Exception:
            pass

    def _start_protection(self):
        if not self.baseline_mgr.is_initialized():
            messagebox.showwarning(APP_NAME, "请先创建基准！")
            return
        if self.monitor and self.monitor.is_alive():
            return
        self.monitor = MonitorThread(
            self.engine, self.baseline_mgr,
            popup_callback=self._show_notification,
            log_callback=self._append_log,
            root=self.root,
            process_enforcer=self.process_enforcer
        )
        self.monitor.start()
        self.engine.paused = False
        self._update_protect_buttons()
        self._append_log("实时保护已启动。", "success")
        self._refresh_home_hints()

    def _stop_protection(self):
        if self.monitor:
            self.monitor.stop()
            # 等待监控线程安全退出（最多3秒），避免竞争
            try:
                self.monitor.join(timeout=3)
            except Exception:
                pass
            self.monitor = None
        self._update_protect_buttons()
        self._append_log("实时保护已停止。", "warn")
        self._refresh_home_hints()

    def _heartbeat(self):
        """主线程心跳：每2秒更新一次时间戳，证明主线程响应正常"""
        if self._exiting:
            return
        self._heartbeat_time = time.time()
        self.root.after(2000, self._heartbeat)

    def _start_watchdog(self):
        """启动看门狗线程：监测主线程是否无响应，超时则自动重启"""
        self._watchdog_stop.clear()
        self._watchdog_thread = threading.Thread(target=self._watchdog_loop, daemon=True)
        self._watchdog_thread.start()
        self._append_log("无响应监测已启动（超时30秒自动重启）", "info")

    def _watchdog_loop(self):
        """看门狗循环：每5秒检查一次主线程心跳（30秒超时自动重启）；
        同时监测监控线程周期心跳，卡死/死亡则告警并重启监控（防保护静默失效）"""
        while not self._watchdog_stop.is_set():
            time.sleep(5)
            if self._exiting:
                break
            elapsed = time.time() - self._heartbeat_time
            if elapsed > 30:
                logger.error(f"看门狗：主线程无响应{elapsed:.1f}秒，执行自动重启")
                try:
                    self._append_log(f"检测到程序无响应（{elapsed:.1f}秒），正在自动重启...", "error")
                except Exception:
                    pass
                # 自动重启（直接启动，不经 cmd 中间层，避免句柄继承导致 _MEI 清理失败）
                try:
                    import subprocess
                    exe_path = sys.executable if getattr(sys, 'frozen', False) else os.path.abspath(sys.argv[0])
                    subprocess.Popen([exe_path, '--restart'], shell=False)
                except Exception:
                    pass
                time.sleep(1)
                _final_exit(1)
                break
            # 监控线程心跳检查：保护静默失效检测
            mon = self.monitor
            if mon is not None:
                if not mon.is_alive():
                    log_event("SYSTEM", "监控", "异常", "监控线程已退出，保护已静默失效，正在重启...")
                    self._restart_monitor("监控线程已退出")
                elif time.time() - mon.last_cycle_ts > 30:
                    log_event("SYSTEM", "监控", "异常", f"监控线程卡死{time.time()-mon.last_cycle_ts:.0f}秒无心跳，正在重启...")
                    self._restart_monitor("监控线程卡死")

    def _restart_monitor(self, reason):
        """重启监控线程（幂等）：安全停止旧线程后重新创建"""
        try:
            old = self.monitor
            if old is not None:
                old._stop_event.set()
                try:
                    old.join(timeout=3)
                except Exception:
                    pass
            self.monitor = MonitorThread(
                self.engine, self.baseline_mgr,
                popup_callback=self._show_notification,
                log_callback=self._append_log,
                root=self.root
            )
            self.monitor.start()
            self._update_protect_buttons()
            self._append_log(f"监控线程已重启（原因：{reason}）", "warn")
            log_event("SYSTEM", "监控", "重启", f"原因={reason}")
        except Exception as e:
            self._append_log(f"监控线程重启失败: {e}", "error")
            log_event("SYSTEM", "监控", "重启失败", str(e))

    def _stop_watchdog(self):
        """停止看门狗"""
        self._watchdog_stop.set()

    def _hide_to_background(self):
        """关闭按钮：隐藏窗口，后台继续保护"""
        self.root.withdraw()
        self._append_log("主窗口已隐藏，后台保护持续运行。再次运行程序可恢复窗口。", "info")

    def _show_main_window(self):
        """从后台恢复显示主窗口"""
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
        self.root.attributes("-topmost", True)
        self.root.after(500, lambda: self.root.attributes("-topmost", False))

    def _check_exit_event(self):
        """定期检查跨进程信号：退出信号 + 显示窗口信号"""
        if self._exiting:
            return
        # 退出信号
        if check_exit_event(self.exit_event):
            self._append_log("收到退出信号，正在关闭...", "warn")
            self._exit_program()
            return
        # 显示窗口信号（第二个实例双击时触发）
        if check_exit_event(self.show_event):
            self._show_main_window()
        self.root.after(500, self._check_exit_event)

    def _exit_program(self):
        """优雅退出程序：停止监控，保存，关闭"""
        if self._exiting:
            return
        self._exiting = True
        self._stop_watchdog()
        self._append_log("正在退出程序...", "info")
        # 停止监控线程
        if self.monitor is not None and self.monitor.is_alive():
            try:
                self.monitor.stop()
            except Exception:
                pass
        # 关闭事件句柄
        try:
            if self.exit_event:
                _CloseHandle(self.exit_event)
            if self.show_event:
                _CloseHandle(self.show_event)
        except Exception:
            pass
        # 保存基准
        try:
            self.baseline_mgr.save()
        except Exception:
            pass
        self._append_log("程序已退出。", "info")
        # 销毁主窗口后强制退出进程，确保后台线程也终止。
        # 延迟 3.5 秒：给安全软件完成对 PyInstaller _MEI 解压目录的扫描，
        # 否则 bootloader 退出时清理临时目录会因文件被锁弹
        # "Failed to remove temporary directory" Warning。
        def _force_exit():
            try:
                self.root.destroy()
            except Exception:
                pass
            import os
            # 退出前最后一次尝试清理本进程残留 _MEI（当前进程已无文件句柄）
            try:
                cur_mei = os.path.normcase(getattr(sys, '_MEIPASS', '') or '')
                for d in glob.glob(os.path.join(tempfile.gettempdir(), "_MEI*")):
                    try:
                        if cur_mei and os.path.normcase(os.path.abspath(d)) == cur_mei:
                            continue
                        shutil.rmtree(d, ignore_errors=True)
                    except Exception:
                        pass
            except Exception:
                pass
            _final_exit(0)
        self.root.after(3500, _force_exit)

    def _backup_current(self):
        """以当前状态备份为新基准，支持对比选择部分更新。
        扫描放后台线程：1284 扩展名 × 7 位置全量差异扫描约需数秒，
        主线程执行会冻结 UI 且无任何完成反馈（用户只看到"正在扫描"卡住）。"""
        if not self.baseline_mgr.is_initialized():
            messagebox.showwarning(APP_NAME, "请先创建基准！")
            return
        if getattr(self, "_backup_scan_running", False):
            self._append_log("备份扫描正在进行中，请稍候...", "warn")
            return
        self._backup_scan_running = True
        self._append_log("正在扫描当前状态与基准的差异（后台进行，请稍候）...", "info")

        def _scan():
            try:
                inconsistencies, new_exts = self.engine.deep_scan()
                self.root.after(0, lambda: self._backup_scan_done(inconsistencies, new_exts))
            except Exception as e:
                self.root.after(0, lambda: self._append_log(f"备份扫描异常: {e}", "error"))
            finally:
                self._backup_scan_running = False
        threading.Thread(target=_scan, daemon=True).start()

    def _backup_scan_done(self, inconsistencies, new_exts):
        """备份扫描完成回调：输出明确成功/失败结果"""
        try:
            if not inconsistencies and not new_exts:
                self._append_log("扫描完成：当前状态与基准完全一致，无需更新。", "success")
                messagebox.showinfo(APP_NAME, "当前状态与基准完全一致，无需更新。")
                return
            self._append_log(
                f"扫描完成：发现 {len(inconsistencies)} 个扩展名有差异、"
                f"{len(new_exts)} 个新扩展名，弹出选择窗口可勾选更新。", "success")
            self._show_backup_selector(inconsistencies, new_exts)
        except Exception as e:
            self._append_log(f"备份扫描结果处理失败: {e}", "error")

    def _show_backup_selector(self, inconsistencies, new_exts):
        """基准对比选择窗口：用户勾选要更新的扩展名"""
        win = tk.Toplevel(self.root)
        win.title("基准对比 - 选择更新项")
        win.geometry("680x560")
        win.transient(self.root)
        win.grab_set()

        tk.Label(win, text=f"发现 {len(inconsistencies)} 个扩展名有差异，{len(new_exts)} 个新扩展名。勾选要更新的项：",
                 font=("微软雅黑", 9), wraplength=640, justify="left").pack(anchor="w", padx=10, pady=8)

        # 全选/取消全选
        btn_bar = tk.Frame(win)
        btn_bar.pack(fill="x", padx=10)
        check_vars = {}

        def select_all():
            for v in check_vars.values():
                v.set(True)

        def deselect_all():
            for v in check_vars.values():
                v.set(False)

        tk.Button(btn_bar, text="全选", command=select_all, font=("微软雅黑", 9), width=8).pack(side="left", padx=2)
        tk.Button(btn_bar, text="取消全选", command=deselect_all, font=("微软雅黑", 9), width=8).pack(side="left", padx=2)

        # 差异列表（带滚动条）
        list_frame = tk.Frame(win)
        list_frame.pack(fill="both", expand=True, padx=10, pady=8)
        canvas = tk.Canvas(list_frame)
        scrollbar = tk.Scrollbar(list_frame, orient="vertical", command=canvas.yview)
        scroll_frame = tk.Frame(canvas)
        scroll_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=scroll_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # 显示差异扩展名
        row = 0
        for ext, mismatches in inconsistencies.items():
            var = tk.BooleanVar(value=True)
            check_vars[ext] = var
            detail_parts = []
            for key, bl_val, cur_val, _ in mismatches[:3]:
                label = ProtectionEngine.ITEM_LABELS.get(key, key)
                detail_parts.append(f"{label}:{bl_val}→{cur_val}")
            detail = "; ".join(detail_parts)
            if len(mismatches) > 3:
                detail += f" 等{len(mismatches)}项"
            tk.Checkbutton(scroll_frame, text=f"{ext}  {detail}", variable=var,
                           font=("微软雅黑", 8), wraplength=600, justify="left").grid(row=row, column=0, sticky="w", padx=5, pady=1)
            row += 1
        # 新扩展名
        for ext in new_exts:
            var = tk.BooleanVar(value=True)
            check_vars[ext] = var
            tk.Checkbutton(scroll_frame, text=f"{ext}  [新扩展名，基准中不存在]", variable=var,
                           font=("微软雅黑", 8), fg="#27ae60").grid(row=row, column=0, sticky="w", padx=5, pady=1)
            row += 1

        # 底部按钮
        bottom = tk.Frame(win)
        bottom.pack(fill="x", padx=10, pady=8)

        def confirm_backup():
            selected = [ext for ext, v in check_vars.items() if v.get()]
            if not selected:
                messagebox.showwarning(APP_NAME, "请至少选择一个扩展名！")
                return
            win.destroy()
            # 暂停监控
            was_running = self.monitor and self.monitor.is_alive()
            if was_running and self.monitor is not None:
                self.monitor.pause()
                time.sleep(0.5)
            self._append_log(f"正在更新 {len(selected)} 个扩展名的基准...", "info")

            def do_partial_backup():
                try:
                    count = self.baseline_mgr.update_selected_extensions(selected)
                    self.root.after(0, lambda: self._on_backup_done(count, was_running))
                except Exception as e:
                    self.root.after(0, lambda: self._on_backup_failed(str(e), was_running))

            threading.Thread(target=do_partial_backup, daemon=True).start()

        tk.Button(bottom, text="确认更新选中项", command=confirm_backup, font=("微软雅黑", 10, "bold"),
                  bg="#27ae60", fg="white", width=15).pack(side="right", padx=5)
        tk.Button(bottom, text="取消", command=win.destroy, font=("微软雅黑", 10), width=8).pack(side="right", padx=5)

    def _on_backup_done(self, count, was_running):
        self._refresh_status()
        self._append_log(f"备份完成，共 {count} 个扩展名。", "success")
        if was_running and self.monitor is not None:
            self.monitor.resume()
            self._append_log("监控已恢复。", "info")
        messagebox.showinfo(APP_NAME,
            f"备份完成，共保护 {count} 个扩展名。\n\n"
            "如遇bug，请点击停止守护，停止守护后退出程序守护将不会继续。\n"
            "守护启动时，关闭主窗口程序将继续在后台守护。")

    def _on_backup_failed(self, error, was_running):
        self._append_log(f"备份失败: {error}", "error")
        if was_running and self.monitor is not None:
            self.monitor.resume()
        messagebox.showerror(APP_NAME, f"备份失败: {error}")

    def _show_deep_scan_result(self, inconsistencies, new_exts, protecting):
        """深层扫描报告对话框：正式报告风格，含统计摘要、分类列表、详情查看、导出报告"""
        import time as _time
        scan_time = _time.strftime("%Y-%m-%d %H:%M:%S")

        win = tk.Toplevel(self.root)
        win.title("深层扫描报告")
        win.geometry("880x680")
        win.configure(bg="#1f2429")
        win.transient(self.root)
        win.grab_set()
        win.update_idletasks()
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        win.geometry(f"880x680+{(sw-880)//2}+{(sh-680)//2}")

        # ===== 标题栏 =====
        title_frame = tk.Frame(win, bg="#1f2429", height=70)
        title_frame.pack(fill="x")
        title_frame.pack_propagate(False)
        tk.Label(title_frame, text="深层扫描报告", font=("微软雅黑", 16, "bold"),
                 bg="#1f2429", fg="#e6edf3").pack(side="left", padx=20, pady=10)
        tk.Label(title_frame, text=f"扫描时间：{scan_time}\n版本：v{APP_VERSION}",
                 font=("微软雅黑", 9), bg="#1f2429", fg="#8b98a5", justify="right").pack(side="right", padx=20, pady=10)

        # ===== 统计摘要栏 =====
        stats_frame = tk.Frame(win, bg="#262c31", bd=1, relief="solid")
        stats_frame.pack(fill="x", padx=10, pady=8)

        # 按类型统计
        type_counts = {}
        for ext, mismatches in inconsistencies.items():
            for key, _, _, _ in mismatches:
                type_counts[key] = type_counts.get(key, 0) + 1

        total_issues = len(inconsistencies)
        total_new = len(new_exts)

        stat_items = [
            ("不一致项", str(total_issues), "#e74c3c"),
            ("新扩展名", str(total_new), "#27ae60"),
            ("无效关联", str(type_counts.get("invalid_association", 0)), "#e67e22"),
            ("ProgId变更", str(type_counts.get("userchoice_progid", 0) + type_counts.get("assoc_progid", 0)), "#3498db"),
            ("命令变更", str(sum(v for k,v in type_counts.items() if "command" in k.lower())), "#9b59b6"),
            ("Hash变更", str(sum(v for k,v in type_counts.items() if "hash" in k.lower())), "#1abc9c"),
        ]
        for i, (label, val, color) in enumerate(stat_items):
            cell = tk.Frame(stats_frame, bg="#262c31")
            cell.grid(row=0, column=i, padx=15, pady=8)
            tk.Label(cell, text=val, font=("微软雅黑", 14, "bold"), fg=color, bg="#262c31").pack()
            tk.Label(cell, text=label, font=("微软雅黑", 8), fg="#666", bg="#262c31").pack()

        # ===== 列表表头 =====
        list_frame = tk.Frame(win)
        list_frame.pack(fill="both", expand=True, padx=10, pady=(0,5))

        header_frame = tk.Frame(list_frame, bg="#30363d")
        header_frame.pack(fill="x")
        headers = [("序号", 50), ("扩展名", 90), ("问题类型", 280), ("严重程度", 80), ("状态", 80), ("操作", 240)]
        for text, w in headers:
            tk.Label(header_frame, text=text, font=("微软雅黑", 9, "bold"), fg="#e6edf3", bg="#30363d",
                     width=w//8, anchor="w").pack(side="left", padx=5, pady=6)

        # 滚动列表
        canvas = tk.Canvas(list_frame, highlightthickness=0)
        sb = tk.Scrollbar(list_frame, orient="vertical", command=canvas.yview)
        scroll_frame = tk.Frame(canvas)
        scroll_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0,0), window=scroll_frame, anchor="nw", width=840)
        canvas.configure(yscrollcommand=sb.set)
        canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        actions = {}

        def set_action(ext, act, label):
            actions[ext] = act
            label_map = {"recover": "[恢复]", "update": "[更新]", "ignore": "[忽略]", "add": "[纳入]"}
            label.config(text=label_map.get(act, f"[{act}]"), fg="#27ae60")

        def show_detail(ext, mismatches):
            detail_win = tk.Toplevel(win)
            detail_win.title(f"不一致详情 - {ext}")
            detail_win.geometry("650x450")
            detail_win.transient(win)
            detail_win.grab_set()
            sw2, sh2 = detail_win.winfo_screenwidth(), detail_win.winfo_screenheight()
            detail_win.geometry(f"650x450+{(sw2-650)//2}+{(sh2-450)//2}")

            # 详情标题
            tk.Label(detail_win, text=f"{ext} 不一致详情", font=("微软雅黑", 12, "bold"),
                     bg="#1f2429", fg="#e6edf3").pack(fill="x", pady=(0,10))

            detail_win.configure(bg="#1f2429")
            text = tk.Text(detail_win, font=("Consolas", 9), wrap="word", padx=10, pady=10,
                           bg="#23282e", fg="#e6edf3", insertbackground="#e6edf3")
            text.pack(fill="both", expand=True, padx=10, pady=(0,5))
            for i, (key, bl_val, cur_val, extra) in enumerate(mismatches, 1):
                text.insert("end", f"━━━ 第 {i} 项 ━━━\n", "header")
                text.insert("end", f"  检测项：{key}\n")
                text.insert("end", f"  基准值：{bl_val}\n")
                text.insert("end", f"  当前值：{cur_val}\n")
                if extra:
                    text.insert("end", f"  补充说明：{extra}\n")
                text.insert("end", "\n")
            text.tag_config("header", foreground="#58a6ff", font=("Consolas", 9, "bold"))
            text.config(state="disabled")
            try:
                detail_win._wheel_text = text  # 滚轮只滚动本窗口，不带动主界面
            except Exception:
                pass

            tk.Button(detail_win, text="关闭", font=("微软雅黑",9), width=12,
                      command=detail_win.destroy).pack(pady=8)

        def mismatch_summary(mismatches):
            parts = []
            for key, bl_val, cur_val, extra in mismatches:
                if key == "invalid_association":
                    parts.append(f"无效关联:{extra}")
                elif "progid" in key.lower():
                    parts.append(f"ProgId:{bl_val}→{cur_val}")
                elif "command" in key.lower():
                    parts.append("命令路径变更")
                elif "hash" in key.lower():
                    parts.append("UserChoice Hash变更")
                else:
                    parts.append(key)
            return "; ".join(parts[:2]) + (f" 等{len(mismatches)}项" if len(mismatches) > 2 else "")

        def get_severity(mismatches):
            has_invalid = any(k == "invalid_association" for k,_,_,_ in mismatches)
            has_progid = any("progid" in k.lower() for k,_,_,_ in mismatches)
            if has_invalid:
                return "高", "#e74c3c"
            elif has_progid:
                return "中", "#e67e22"
            else:
                return "低", "#f39c12"

        # 不一致项列表
        row_idx = 0
        for ext, mismatches in inconsistencies.items():
            bg = "#23282e" if row_idx % 2 == 0 else "#262c31"
            row_frame = tk.Frame(scroll_frame, bg=bg)
            row_frame.pack(fill="x")

            tk.Label(row_frame, text=str(row_idx+1), font=("微软雅黑", 9), bg=bg, fg="#e6edf3", width=6, anchor="center").pack(side="left", padx=2, pady=4)
            tk.Label(row_frame, text=ext, font=("微软雅黑", 9, "bold"), bg=bg, fg="#e6edf3", width=10, anchor="w").pack(side="left", padx=2, pady=4)
            tk.Label(row_frame, text=mismatch_summary(mismatches), font=("微软雅黑", 8), bg=bg,
                     fg="#c9d1d9", width=38, anchor="w", wraplength=280).pack(side="left", padx=2, pady=4)

            sev_text, sev_color = get_severity(mismatches)
            tk.Label(row_frame, text=sev_text, font=("微软雅黑", 8, "bold"), fg="white", bg=sev_color,
                     width=6).pack(side="left", padx=5, pady=4)

            status_lbl = tk.Label(row_frame, text="[待处理]", font=("微软雅黑", 8), fg="#e67e22", bg=bg, width=8)
            status_lbl.pack(side="left", padx=2, pady=4)

            btn_frame = tk.Frame(row_frame, bg=bg)
            btn_frame.pack(side="left", padx=2, pady=4)
            tk.Button(btn_frame, text="详情", font=("微软雅黑",8), width=5,
                      command=lambda e=ext,m=mismatches: show_detail(e,m)).pack(side="left", padx=1)
            tk.Button(btn_frame, text="恢复", font=("微软雅黑",8), width=5, bg="#e74c3c", fg="white",
                      command=lambda e=ext,l=status_lbl: set_action(e,"recover",l)).pack(side="left", padx=1)
            tk.Button(btn_frame, text="更新", font=("微软雅黑",8), width=5, bg="#3498db", fg="white",
                      command=lambda e=ext,l=status_lbl: set_action(e,"update",l)).pack(side="left", padx=1)
            tk.Button(btn_frame, text="忽略", font=("微软雅黑",8), width=5,
                      command=lambda e=ext,l=status_lbl: set_action(e,"ignore",l)).pack(side="left", padx=1)
            row_idx += 1

        # 新扩展名
        for ext in new_exts:
            bg = "#182b22" if row_idx % 2 == 0 else "#1d3529"
            row_frame = tk.Frame(scroll_frame, bg=bg)
            row_frame.pack(fill="x")

            tk.Label(row_frame, text=str(row_idx+1), font=("微软雅黑", 9), bg=bg, fg="#e6edf3", width=6, anchor="center").pack(side="left", padx=2, pady=4)
            tk.Label(row_frame, text=ext, font=("微软雅黑", 9, "bold"), bg=bg, fg="#e6edf3", width=10, anchor="w").pack(side="left", padx=2, pady=4)
            tk.Label(row_frame, text="新扩展名，基准中不存在", font=("微软雅黑", 8), bg=bg,
                     fg="#27ae60", width=38, anchor="w").pack(side="left", padx=2, pady=4)
            tk.Label(row_frame, text="低", font=("微软雅黑", 8, "bold"), fg="white", bg="#27ae60",
                     width=6).pack(side="left", padx=5, pady=4)

            status_lbl = tk.Label(row_frame, text="[待处理]", font=("微软雅黑", 8), fg="#e67e22", bg=bg, width=8)
            status_lbl.pack(side="left", padx=2, pady=4)

            btn_frame = tk.Frame(row_frame, bg=bg)
            btn_frame.pack(side="left", padx=2, pady=4)
            tk.Button(btn_frame, text="纳入", font=("微软雅黑",8), width=5, bg="#27ae60", fg="white",
                      command=lambda e=ext,l=status_lbl: set_action(e,"add",l)).pack(side="left", padx=1)
            tk.Button(btn_frame, text="忽略", font=("微软雅黑",8), width=5,
                      command=lambda e=ext,l=status_lbl: set_action(e,"ignore",l)).pack(side="left", padx=1)
            row_idx += 1

        # ===== 底部操作栏 =====
        bottom_frame = tk.Frame(win, bg="#1f2429", bd=1, relief="solid")
        bottom_frame.pack(fill="x", side="bottom", padx=10, pady=8)

        def apply_all(act):
            for ext in inconsistencies:
                actions[ext] = act
            for ext in new_exts:
                actions[ext] = "add" if act == "recover" else act
            win.destroy()

        def do_apply():
            win.destroy()

        def ignore_invalid():
            """忽略所有仅含无效关联的项"""
            count = 0
            for ext, mismatches in inconsistencies.items():
                # 仅当所有mismatch都是invalid_association时才忽略
                if all(k == "invalid_association" for k, _, _, _ in mismatches):
                    actions[ext] = "ignore"
                    count += 1
            self._append_log(f"已忽略 {count} 个纯无效关联项", "info")
            win.destroy()

        def export_report():
            try:
                from tkinter import filedialog
                path = filedialog.asksaveasfilename(defaultextension=".txt",
                    initialdir=_safe_filedialog_dir(),
                    filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")],
                    initialfile=f"深层扫描报告_{scan_time.replace(':','-')}.txt")
                if not path:
                    return
                with open(path, 'w', encoding='utf-8') as f:
                    f.write("=" * 60 + "\n")
                    f.write("          OPSTcontroller 深层扫描报告\n")
                    f.write("=" * 60 + "\n")
                    f.write(f"扫描时间：{scan_time}\n")
                    f.write(f"程序版本：v{APP_VERSION}\n")
                    f.write(f"不一致项：{total_issues}\n")
                    f.write(f"新扩展名：{total_new}\n")
                    f.write("=" * 60 + "\n\n")
                    for ext, mismatches in inconsistencies.items():
                        f.write(f"【{ext}】\n")
                        for key, bl_val, cur_val, extra in mismatches:
                            f.write(f"  - {key}: 基准={bl_val} → 当前={cur_val}")
                            if extra:
                                f.write(f" ({extra})")
                            f.write("\n")
                        f.write("\n")
                    if new_exts:
                        f.write("【新扩展名】\n")
                        for ext in new_exts:
                            f.write(f"  - {ext}\n")
                messagebox.showinfo(APP_NAME, f"报告已导出至:\n{path}")
            except Exception as e:
                messagebox.showerror(APP_NAME, f"导出失败: {e}")

        def close_ignore_all():
            """关闭并忽略所有未处理项"""
            for ext in inconsistencies:
                if ext not in actions:
                    actions[ext] = "ignore"
            for ext in new_exts:
                if ext not in actions:
                    actions[ext] = "ignore"
            win.destroy()

        tk.Button(bottom_frame, text="导出报告", font=("微软雅黑",9), width=10,
                  command=export_report).pack(side="left", padx=8, pady=8)
        tk.Button(bottom_frame, text="全部恢复", font=("微软雅黑",9), width=10, bg="#e74c3c", fg="white",
                  command=lambda: apply_all("recover")).pack(side="left", padx=5, pady=8)
        tk.Button(bottom_frame, text="全部更新基准", font=("微软雅黑",9), width=12, bg="#3498db", fg="white",
                  command=lambda: apply_all("update")).pack(side="left", padx=5, pady=8)
        tk.Button(bottom_frame, text="忽略全部空值", font=("微软雅黑",9), width=12,
                  command=ignore_invalid).pack(side="left", padx=5, pady=8)
        tk.Button(bottom_frame, text="应用选择", font=("微软雅黑",10,"bold"), width=12, bg="#27ae60", fg="white",
                  command=do_apply).pack(side="right", padx=8, pady=8)
        tk.Button(bottom_frame, text="关闭（全部忽略）", font=("微软雅黑",9), width=14,
                  command=close_ignore_all).pack(side="right", padx=5, pady=8)

        win.wait_window()

        # 执行选择的操作
        recover_count = update_count = ignore_count = add_count = 0
        for ext, act in actions.items():
            if act == "recover" and ext in inconsistencies:
                s,f,dets = self.engine.recover_extension(ext, inconsistencies[ext])
                refresh_file_associations()
                recover_count += 1
                self._append_log(f"  {ext}: 已恢复", "success" if f==0 else "warn")
                # 程序恢复会触发注册表通知：标记吸收窗口，避免同一篡改被恢复动作再次弹窗
                if self.monitor is not None:
                    try:
                        self.monitor.mark_self_write(ext)
                    except Exception:
                        pass
            elif act == "update":
                self.baseline_mgr.update_extension(ext)
                update_count += 1
                self._append_log(f"  {ext}: 已更新为当前基准", "info")
            elif act == "add":
                self.baseline_mgr.update_extension(ext)
                add_count += 1
                self._append_log(f"  {ext}: 已纳入保护", "info")
            elif act == "ignore":
                ignore_count += 1
                self._append_log(f"  {ext}: 已忽略", "info")
        self._refresh_status()
        msg = f"恢复{recover_count}项，更新{update_count}项，新增{add_count}项，忽略{ignore_count}项"
        if recover_count + update_count + add_count + ignore_count > 0:
            messagebox.showinfo(APP_NAME, f"深层扫描处理完成：\n{msg}")

    def _manual_deep_scan(self):
        if not self.baseline_mgr.is_initialized():
            messagebox.showwarning(APP_NAME, "请先创建基准！")
            return
        if self._deep_scan_running:
            self._append_log("深层扫描已在运行，请等待当前扫描完成。", "warn")
            return
        protecting = self.monitor is not None
        if not protecting:
            self._append_log("保护已停止，本次扫描仅检测不自动恢复。", "warn")
        self._append_log("开始深层扫描（后台执行，界面保持响应）...", "info")
        self._deep_scan_running = True
        self._scan_started_at = time.time()
        self.root.update()

        def _do_scan():
            try:
                inconsistencies, new_exts = self.engine.deep_scan()
                elapsed = time.time() - self._scan_started_at
                self.root.after(0, lambda: self._deep_scan_done(inconsistencies, new_exts, protecting, elapsed))
            except Exception as e:
                import traceback
                tb = traceback.format_exc()
                self.root.after(0, lambda: self._deep_scan_error(e, tb))

        threading.Thread(target=_do_scan, daemon=True).start()

    def _deep_scan_error(self, exc, tb):
        """深层扫描线程异常回调（主线程）"""
        self._deep_scan_running = False
        self._append_log(f"深层扫描异常: {exc}", "error")
        try:
            messagebox.showerror(APP_NAME, f"深层扫描失败：\n{exc}")
        except Exception:
            pass

    def _deep_scan_done(self, inconsistencies, new_exts, protecting, elapsed=0):
        """深层扫描完成（主线程回调）"""
        self._deep_scan_running = False
        self._append_log(f"深层扫描完成（耗时 {elapsed:.0f} 秒）", "info")
        if not inconsistencies and not new_exts:
            self._append_log("深层扫描完成，未发现异常。", "success")
            messagebox.showinfo(APP_NAME, "深层扫描完成，一切正常。")
            return
        self._append_log(f"深层扫描发现 {len(inconsistencies)} 个不一致项，{len(new_exts)} 个新扩展名", "warn")
        self._show_deep_scan_result(inconsistencies, new_exts, protecting)

    def _update_baseline(self):
        if not messagebox.askyesno(APP_NAME, "确定要以当前状态更新全部基准吗？\n这将覆盖现有基准并保存历史版本。"):
            return
        mode = self.baseline_mgr.config.get("baseline_mode", "current")
        count = self.baseline_mgr.create_baseline(mode)
        self._refresh_status()
        self._append_log(f"基准已更新，共 {count} 个扩展名。", "success")
        messagebox.showinfo(APP_NAME, f"基准更新完成，共保护 {count} 个扩展名。")

    def _show_history(self):
        files = self.baseline_mgr.list_history()
        if not files:
            messagebox.showinfo(APP_NAME, "暂无历史版本。")
            return
        win = tk.Toplevel(self.root)
        win.title("基准历史版本")
        win.geometry("450x350")
        tk.Label(win, text=f"保留最近 {MAX_HISTORY_VERSIONS} 个历史版本：",
                 font=("微软雅黑", 10)).pack(pady=10)
        listbox = tk.Listbox(win, font=("Consolas", 10), height=10)
        listbox.pack(fill="both", expand=True, padx=15, pady=5)
        for f in files:
            listbox.insert("end", f)
        btn_frame = tk.Frame(win)
        btn_frame.pack(pady=10)

        def restore_selected():
            sel = listbox.curselection()
            if not sel:
                return
            filename = listbox.get(sel[0])
            if messagebox.askyesno(APP_NAME, f"确定恢复到版本 {filename} 吗？"):
                if self.baseline_mgr.restore_history(filename):
                    self._refresh_status()
                    self._append_log(f"已恢复历史基准: {filename}", "success")
                    win.destroy()
                else:
                    messagebox.showerror(APP_NAME, "恢复失败。")

        tk.Button(btn_frame, text="恢复选中版本", font=("微软雅黑", 9),
                  command=restore_selected).pack(side="left", padx=5)
        tk.Button(btn_frame, text="关闭", font=("微软雅黑", 9),
                  command=win.destroy).pack(side="left", padx=5)

    def _update_status(self, text, color="#2ecc71"):
        """更新状态栏显示"""
        try:
            self.status_label.config(text=f"● 状态：{text}", fg=color)
        except Exception:
            pass

    def _toggle_global_lock(self):
        """切换全局锁定模式"""
        if self._global_lock_mode:
            # 已锁定 → 请求解锁（需要确认）
            if not messagebox.askyesno(APP_NAME,
                "【解锁确认】\n\n"
                "当前处于全局锁定模式，所有扩展名注册表键均被ACL保护。\n"
                "解锁后，任何程序都可以修改文件关联。\n\n"
                "确定要解除全局锁定吗？"):
                return
            self._unlock_all_extensions()
            self._global_lock_mode = False
            self._append_log("全局锁定已解除", "success")
            self._update_status("正常监控中")
            self._refresh_global_lock_btn()
            self._refresh_home_hints()
        else:
            # 未锁定 → 进入锁定模式
            if not messagebox.askyesno(APP_NAME,
                "【锁定确认】\n\n"
                "全局锁定将对所有已备份扩展名的注册表键设置ACL保护，\n"
                "仅允许SYSTEM/TI写入，阻止普通程序和管理员修改文件关联。\n\n"
                "锁定后如需安装新软件或修改默认打开方式，请先解锁。\n\n"
                "确定要启用全局锁定吗？"):
                return
            locked_count = self._lock_all_extensions()
            self._global_lock_mode = True
            _fail, _fexts = getattr(self, "_lock_fail_count", (0, []))
            _suffix = f"（{_fail} 个失败: {'、'.join(_fexts[:5])}…）" if _fail else ""
            self._append_log(f"全局锁定已启用，共锁定 {locked_count} 个扩展名{_suffix}", "success" if not _fail else "warn")
            self._update_status("全局锁定中")
            self._refresh_global_lock_btn()
            self._refresh_home_hints()

    def _refresh_global_lock_btn(self):
        """全局锁定按钮文字/配色随当前状态实时切换"""
        try:
            btn = getattr(self, "_global_lock_btn", None)
            if btn is None:
                return
            if self._global_lock_mode:
                btn.config(text="解除全局锁定",
                           bg="#c0392b", fg="white",
                           activebackground="#e74c3c", activeforeground="white")
            else:
                btn.config(text="全局锁定",
                           bg=self.C["btn"], fg=self.C["text"],
                           activebackground=self.C["nav_sel"], activeforeground=self.C["text"])
        except Exception:
            pass

    def _lock_all_extensions(self):
        """锁定所有基准中的扩展名注册表键，返回锁定数量"""
        exts = list(self.baseline_mgr.baseline.keys())
        locked = 0
        failed = 0
        failed_exts = []
        for ext in exts:
            try:
                prog_id = None
                snap = self.baseline_mgr.baseline.get(ext, {})
                if isinstance(snap, dict):
                    prog_id = snap.get("userchoice_progid") or snap.get("hkcr_ext")
                lock_all_protected_keys(ext, prog_id)
                locked += 1
            except Exception as e:
                failed += 1
                if len(failed_exts) < 8:
                    failed_exts.append(ext)
                logger.error(f"锁定 {ext} 失败: {e}")
        if failed:
            logger.warning(f"全局锁定完成：成功 {locked}，失败 {failed}（{','.join(failed_exts)}…）")
        self._lock_fail_count = (failed, failed_exts)
        return locked

    def _unlock_all_extensions(self):
        """解锁所有扩展名注册表键"""
        exts = list(self.baseline_mgr.baseline.keys())
        unlocked = 0
        for ext in exts:
            try:
                prog_id = None
                snap = self.baseline_mgr.baseline.get(ext, {})
                if isinstance(snap, dict):
                    prog_id = snap.get("userchoice_progid") or snap.get("hkcr_ext")
                unlock_all_protected_keys(ext, prog_id)
                unlocked += 1
            except Exception as e:
                logger.error(f"解锁 {ext} 失败: {e}")
        self._append_log(f"已解除 {unlocked} 个扩展名的注册表锁定", "info")
        return unlocked

    def _show_emergency_panel(self):
        """异常修复面板（兼容旧调用）：直接切换到主窗口「工具」页"""
        self._select_nav("tools")

    def _repair_set_status(self, msg):
        """更新修复面板状态"""
        try:
            self._repair_status_var.set(msg)
            self.root.update_idletasks()
        except Exception:
            pass

    def _repair_apply(self, title, fn):
        """执行单个修复动作，统一日志与状态反馈"""
        try:
            fn()
            self._repair_set_status(f"{title} · 已完成")
            self._append_log(f"[异常修复] {title} 已完成", "success")
        except Exception as e:
            logger.error(f"{title} 失败: {e}")
            self._repair_set_status(f"{title} · 失败")
            self._append_log(f"[异常修复] {title} 失败: {e}", "error")

    def _repair_pt(self):
        """返回持续篡改追踪器（可能为 None）"""
        return self.monitor.persistent_tracker if self.monitor else None

    # ============ 一、解除注册表锁定 ============
    def _repair_unlock_registry(self, win=None, confirm=True):
        """① 解除所有扩展名的注册表锁定（清除 Deny ACL 恢复可写）"""
        if confirm and not messagebox.askyesno(APP_NAME, "确定要解除所有扩展名的注册表锁定吗？\n\n将清除所有被锁定扩展名在 UserChoice 等键上的 Deny ACL，恢复可写状态。"):
            return
        count = 0
        for ext in list(self.baseline_mgr.baseline.keys()):
            try:
                prog_id = None
                snap = self.baseline_mgr.baseline.get(ext, {})
                if isinstance(snap, dict):
                    prog_id = snap.get("userchoice_progid") or snap.get("hkcr_ext")
                unlock_all_protected_keys(ext, prog_id)
                count += 1
            except Exception as e:
                logger.error(f"解锁 {ext} 失败: {e}")
        pt = self._repair_pt()
        if pt:
            pt._locked_exts.clear()
        if self._global_lock_mode:
            self._global_lock_mode = False
        self._repair_set_status(f"已解除 {count} 个扩展名的注册表锁定")
        self._append_log(f"[异常修复] 已解除 {count} 个扩展名的注册表锁定", "success")

    def _repair_clear_lock_count(self):
        """② 清除锁定计数"""
        def _do():
            pt = self._repair_pt()
            if pt:
                pt._lock_count.clear()
        self._repair_apply("清除锁定计数", _do)

    # ============ 二、重置持续篡改追踪状态 ============
    def _repair_clear_ext_history(self):
        def _do():
            pt = self._repair_pt()
            if pt:
                pt._ext_history.clear()
        self._repair_apply("清除单扩展名篡改历史", _do)

    def _repair_clear_progid_history(self):
        def _do():
            pt = self._repair_pt()
            if pt:
                pt._progid_history.clear()
        self._repair_apply("清除批量篡改历史", _do)

    def _repair_clear_persistent_exts(self):
        def _do():
            pt = self._repair_pt()
            if pt:
                locked_exts = list(pt._locked_exts.keys())  # 先记录再清空
                pt._persistent_exts.clear()
                pt._locked_exts.clear()
                pt._lock_count.clear()
                pt._unlocked_exts.clear()
                pt._ext_history.clear()
                # 实际解锁仍锁定的注册表键，否则"修复了还在锁定"
                unlocked_n = 0
                for e in locked_exts:
                    bl = self.baseline_mgr.baseline.get(e, {})
                    prog_id = _get_prog_id_from_baseline(bl)
                    ok_cnt, total, _ = unlock_all_protected_keys(e, prog_id)
                    if ok_cnt > 0:
                        unlocked_n += 1
                if unlocked_n:
                    log_event("SYSTEM", "异常修复", "解锁", f"已实际解锁{unlocked_n}个扩展名的注册表键")
        self._repair_apply("清除持续篡改标记", _do)

    def _repair_clear_batch_progids(self):
        def _do():
            pt = self._repair_pt()
            if pt:
                pt._batch_progids.clear()
        self._repair_apply("清除批量篡改标记", _do)

    def _repair_exit_persistent_mode(self):
        def _do():
            if self.monitor:
                self.monitor._persistent_mode = False
                self.monitor._persistent_cooldown_until = 0
        self._repair_apply("退出持续篡改模式", _do)

    def _repair_clear_unlocked_exts(self):
        def _do():
            pt = self._repair_pt()
            if pt:
                pt._unlocked_exts.clear()
        self._repair_apply("清除高频观察期", _do)

    # ============ 三、重置防护引擎状态 ============
    def _repair_clear_cooldown(self):
        self._repair_apply("清除冷却期", self.engine.cooldown.clear)

    def _repair_clear_allowed_cycle(self):
        self._repair_apply("清除本周期同意记录", self.engine.allowed_this_cycle.clear)

    def _repair_clear_uc_fail(self):
        self._repair_apply("清除 UserChoice 失败计数", self.engine._uc_fail_count.clear)

    def _repair_clear_handling_exts(self):
        def _do():
            if self.monitor:
                self.monitor._handling_exts.clear()
        self._repair_apply("清除处理中集合", _do)

    # ============ 四、清除弹窗 / 通知状态 ============
    def _repair_close_toasts(self):
        def _do():
            for toast in self.active_toasts[:]:
                try:
                    toast.destroy()
                except Exception:
                    pass
            self.active_toasts.clear()
        self._repair_apply("关闭所有活动弹窗", _do)

    def _repair_clear_popup_queue(self):
        def _do():
            self._popup_queue.clear()
            self._popup_queue_active = False
        self._repair_apply("清空弹窗队列", _do)

    def _repair_clear_batch_queue(self):
        self._repair_apply("清空批量弹窗队列", self._batch_queue.clear)

    def _repair_cancel_batch_timer(self):
        def _do():
            if self._batch_timer:
                try:
                    self.root.after_cancel(self._batch_timer)
                except Exception:
                    pass
                self._batch_timer = None
            self._batch_popup_active = False
        self._repair_apply("取消批量计时器", _do)

    def _repair_clear_popup_pause(self):
        def _do():
            self._popup_paused_until = 0
        self._repair_apply("解除弹窗暂停", _do)

    # ============ 五、进程打击状态 ============
    def _repair_clear_blacklist(self):
        """⑱ 清除进程黑名单"""
        def _do():
            if self.monitor and self.monitor.process_enforcer:
                pe = self.monitor.process_enforcer
                pe._blacklist.clear()
                pe._redlist.clear()
                pe._save()
        self._repair_apply("清除进程黑名单", _do)

    def _repair_clear_strike_history(self):
        def _do():
            if self.monitor and self.monitor.process_enforcer:
                pe = self.monitor.process_enforcer
                pe._blacklist_history.clear()
                pe._suspect_count.clear()
                pe._save()
        self._repair_apply("清除打击历史", _do)

    # ============ 其他 / 辅助 ============
    def _repair_global_lock(self, win=None):
        """锁定模式 / 解除锁定"""
        self._toggle_global_lock()
        if self._global_lock_mode:
            self._repair_set_status("全局锁定已启用")
        else:
            self._repair_set_status("全局锁定已解除")

    def _repair_reset_grace(self, win=None):
        """重置启动宽限期"""
        if self.monitor:
            self.monitor._grace_until = time.time() + self.monitor.GRACE_PERIOD_SECONDS
            self.monitor._grace_logged = False
            self.monitor._grace_logged_exts.clear()
        self._repair_set_status("启动宽限期已重置")
        self._append_log("[异常修复] 启动宽限期已重置", "success")

    # ============ 一键全部修复 ============
    def _repair_all(self, win=None):
        """一键全部修复：依次执行全部 20 项状态修复"""
        if not messagebox.askyesno(APP_NAME,
            "【一键全部修复确认】\n\n"
            "将依次执行全部 20 项修复：\n"
            "① 解除注册表锁定（含清除锁定计数）\n"
            "② 重置持续篡改追踪状态\n"
            "③ 重置防护引擎状态\n"
            "④ 清除弹窗 / 通知状态\n"
            "⑤ 清除进程黑名单与打击历史\n"
            "⑥ 重置启动宽限期\n\n"
            "确定执行吗？"):
            return
        self._append_log("=== 开始一键全部修复 ===", "warn")
        steps = [
            ("解除注册表锁定", lambda: self._repair_unlock_registry(confirm=False)),
            ("清除锁定计数", self._repair_clear_lock_count),
            ("清除单扩展名篡改历史", self._repair_clear_ext_history),
            ("清除批量篡改历史", self._repair_clear_progid_history),
            ("清除持续篡改标记", self._repair_clear_persistent_exts),
            ("清除批量篡改标记", self._repair_clear_batch_progids),
            ("退出持续篡改模式", self._repair_exit_persistent_mode),
            ("清除高频观察期", self._repair_clear_unlocked_exts),
            ("清除冷却期", self._repair_clear_cooldown),
            ("清除本周期同意记录", self._repair_clear_allowed_cycle),
            ("清除 UserChoice 失败计数", self._repair_clear_uc_fail),
            ("清除处理中集合", self._repair_clear_handling_exts),
            ("关闭所有活动弹窗", self._repair_close_toasts),
            ("清空弹窗队列", self._repair_clear_popup_queue),
            ("清空批量弹窗队列", self._repair_clear_batch_queue),
            ("取消批量计时器", self._repair_cancel_batch_timer),
            ("解除弹窗暂停", self._repair_clear_popup_pause),
            ("清除进程黑名单", self._repair_clear_blacklist),
            ("清除打击历史", self._repair_clear_strike_history),
            ("重置启动宽限期", self._repair_reset_grace),
        ]
        for i, (name, fn) in enumerate(steps, 1):
            self._repair_set_status(f"正在执行 {i}/{len(steps)}：{name}...")
            try:
                fn()
            except Exception as e:
                logger.error(f"一键修复步骤「{name}」失败: {e}")
        self._update_status("异常修复完成，正常监控中")
        self._repair_set_status("全部修复完成！")
        self._append_log("=== 一键全部修复完成 ===", "success")
        messagebox.showinfo(APP_NAME, "一键全部修复完成！\n\n全部 20 项状态已重置，保护已恢复正常。")

    # ---------- 一键检测常见异常（提权 / 基准 / 锁定） ----------
    def _repair_quick_check(self):
        """一键检测三类常见异常（后台线程，避免阻塞 UI）"""
        try:
            self._repair_status_var.set("正在检测…（提权 / 基准 / 锁定）")
            import threading
            threading.Thread(target=self._qc_scan, daemon=True).start()
        except Exception as e:
            self._repair_status_var.set(f"检测启动失败: {e}")

    def _qc_scan(self):
        """后台：扫描三类异常状态"""
        res = {}
        # 1) 提权与监控
        try:
            priv_txt = getattr(self, "ti_status", "") or ""
            priv_ok = bool(priv_txt) and "未知" not in priv_txt
            mon = getattr(self, "monitor", None)
            mon_ok = bool(mon) and getattr(mon, "is_alive", lambda: False)()
            res["priv"] = priv_ok and mon_ok
        except Exception:
            res["priv"] = False
        # 2) 基准完整性
        try:
            bl = self.baseline_mgr.baseline
            res["base"] = bool(bl) and len(bl) >= 50
        except Exception:
            res["base"] = False
        # 3) 锁定有效性
        try:
            locked = self.baseline_mgr.config.get("locked_defaults", {}) or {}
            bad = []
            for ext, target in locked.items():
                try:
                    cur = get_prog_id(ext)
                    if not cur or cur.lower() != str(target).lower():
                        bad.append(ext)
                except Exception:
                    bad.append(ext)
            res["lock"] = (not bad, bad)
        except Exception:
            locked = self.baseline_mgr.config.get("locked_defaults", {}) or {}
            res["lock"] = (False, list(locked.keys()))
        self.root.after(0, lambda: self._qc_apply(res))

    def _qc_apply(self, res):
        """主线程：更新检测结果 UI"""
        try:
            texts = {"priv": (lambda ok: ("TI/SYSTEM 提权 + 监控运行正常"
                                          if ok else "提权未生效或监控线程未运行")),
                     "base": (lambda ok: ("基准完整（%d 项）" % len(self.baseline_mgr.baseline)
                                          if ok else "基准缺失或过少（需重建）"))}
            for key in ("priv", "base"):
                st, btn = self._qc_labels[key]
                ok = res[key]
                st.config(text=texts[key](ok), fg=(self.C["success"] if ok else self.C["error"]))
                btn.configure(state="disabled" if ok else "normal",
                              command=lambda k=key: self._qc_view_output(k, None))
            st, btn = self._qc_labels["lock"]
            ok, bad = res["lock"]
            if ok:
                st.config(text="全部锁定项与当前关联一致", fg=self.C["success"])
            else:
                shown = "、".join(bad[:6]) + ("…" if len(bad) > 6 else "")
                st.config(text=f"{len(bad)} 项锁定失效：{shown}", fg=self.C["error"])
            btn.configure(state="disabled" if ok else "normal",
                          command=lambda d=bad: self._qc_view_output("lock", d))
            self._repair_status_var.set(
                "检测完成：异常项右侧「查看输出」查看详情；修复请到对应页面处理")
        except Exception as e:
            self._repair_status_var.set(f"检测结果展示失败: {e}")

    def _qc_view_output(self, key, data):
        """查看输出：展示该检测项的详细状态（只读窗口 + 输出到主输出框），
        不再一键修复——用户明确要求"修复按钮删除，改为查看输出"。"""
        try:
            lines = []
            if key == "priv":
                lines.append("提权与监控状态：")
                lines.append(f"  提权状态：{getattr(self, 'ti_status', '未知')}")
                mon = getattr(self, "monitor", None)
                lines.append(f"  监控线程：{'运行中' if mon and mon.is_alive() else '未运行'}")
                lines.append("  如需修复：到「状态」页点击 启动保护 / 重新启用")
            elif key == "base":
                bl = self.baseline_mgr.baseline
                lines.append(f"基准完整性：共 {len(bl)} 项")
                lines.append(f"  状态：{'基准正常' if len(bl) >= 50 else '基准过少，建议重建基准'}")
                lines.append("  如需修复：到「扩展名·默认应用」页点击 备份当前")
            elif key == "lock":
                lines.append(f"锁定失效项：{len(data or [])} 个")
                for e in (data or [])[:20]:
                    exp = (self.baseline_mgr.config.get("locked_defaults", {}) or {}).get(e, "?")
                    lines.append(f"  {e}  期望: {exp}  当前: {get_prog_id(e) or '无'}")
                lines.append("  如需修复：到「扩展名·默认应用」页选中该行重新锁定")
            txt = "\n".join(lines)
            self._append_log(f"[异常修复·查看输出] {key}:\n{txt}", "info")
            # 只读展示窗口
            dlg = tk.Toplevel(self.root)
            dlg.title(f"查看输出 - {key}")
            dlg.geometry("560x400")
            dlg.configure(bg=self.C["bg"])
            dlg.transient(self.root)
            t = tk.Text(dlg, font=("Consolas", 9), wrap="word",
                        bg=self.C["btn"], fg=self.C["text"], relief="flat",
                        highlightthickness=0, state="disabled")
            t.pack(fill="both", expand=True, padx=14, pady=14)
            t.config(state="normal")
            t.insert("end", txt)
            t.config(state="disabled")
            try:
                dlg._wheel_text = t
            except Exception:
                pass
        except Exception as e:
            self._append_log(f"[异常修复·查看输出] 失败: {e}", "error")

    def _repair_quick_fix(self, key, bad=None):
        """执行对应异常的一键修复"""
        try:
            if key == "priv":
                self._restart_monitor("异常修复：监控重启")
                self._repair_status_var.set(
                    "已重启监控线程；若界面权限仍非 TI/SYSTEM，请重启程序重新提权")
            elif key == "base":
                self._repair_status_var.set("正在重建基准（当前方式）…")
                self.root.update_idletasks()
                self.baseline_mgr.create_baseline(mode="current")
                self._repair_status_var.set(
                    f"基准已重建（{len(self.baseline_mgr.baseline)} 项）")
                self._append_log("异常修复：重建基准完成", "info")
            elif key == "lock" and bad:
                cfg = self.baseline_mgr.config
                locked = cfg.get("locked_defaults", {}) or {}
                n_ok = 0
                for ext in bad:
                    target = locked.get(ext)
                    if not target:
                        continue
                    try:
                        _ok, fcnt, det = self._recover_locked(ext, target)
                        if not fcnt:
                            n_ok += 1
                    except Exception as e:
                        logger.warning(f"恢复锁定 {ext} 失败: {e}")
                self._repair_status_var.set(f"已恢复 {n_ok}/{len(bad)} 项失效锁定")
                self._append_log(f"异常修复：恢复失效锁定 {n_ok}/{len(bad)}", "info")
            self._repair_quick_check()  # 自动复查
        except Exception as e:
            self._repair_status_var.set(f"修复失败: {e}")

    # ---------- 弹窗检测（依次测试四种弹窗场景） ----------
    def _qc_popup_test(self):
        """弹窗检测：点击后依次测试 批量更改→持续更改→多个弹窗→单个弹窗"""
        try:
            if getattr(self, "_qc_popup_testing", False):
                self._repair_status_var.set("弹窗测试已在运行中，请先关闭已弹出的测试弹窗")
                return
            self._qc_popup_testing = True
            self._qc_labels["popup"][0].config(text="测试中：批量更改弹窗…", fg=self.C["warn"])
            self._append_log("弹窗检测开始：依次测试 批量更改→持续更改→多个弹窗→单个弹窗", "info")
            self.root.after(0, self._qc_popup_step1)
        except Exception as e:
            self._qc_popup_testing = False
            self._qc_labels["popup"][0].config(text=f"测试失败: {e}", fg=self.C["error"])

    def _qc_popup_step1(self):
        """场景1：批量更改（同一程序 3 个扩展名 → 批量弹窗）"""
        try:
            def mk(ext, prog):
                return [("userchoice_progid", "系统默认", prog, 1)]
            self._show_batch_popup(
                "弹窗测试·批量更改",
                [(e, mk(e, "TestApp"), (1, 0, "测试")) for e in (".bt1", ".bt2", ".bt3")])
            self._append_log("弹窗检测(1/4)：批量更改弹窗已弹出", "info")
            self.root.after(4000, self._qc_popup_step2)
        except Exception as e:
            self._qc_popup_step_err(1, e)

    def _qc_popup_step2(self):
        """场景2：持续更改（连续快速弹出多个单弹窗）"""
        try:
            self._qc_labels["popup"][0].config(text="测试中：持续更改弹窗…", fg=self.C["warn"])
            def mk(ext, prog):
                return [("userchoice_progid", "系统默认", prog, 1)]
            for i in range(3):
                self.root.after(i * 900, lambda i=i: self._show_single_notification(
                    f".ct{i}", mk(f".ct{i}", "TestApp2"), (1, 0, "测试")))
            self._append_log("弹窗检测(2/4)：持续更改弹窗序列已触发", "info")
            self.root.after(4200, self._qc_popup_step3)
        except Exception as e:
            self._qc_popup_step_err(2, e)

    def _qc_popup_step3(self):
        """场景3：多个弹窗（同一时刻同时弹出 3 个单弹窗）"""
        try:
            self._qc_labels["popup"][0].config(text="测试中：多个弹窗…", fg=self.C["warn"])
            def mk(ext, prog):
                return [("userchoice_progid", "系统默认", prog, 1)]
            for i in range(3):
                self._show_single_notification(
                    f".mt{i}", mk(f".mt{i}", "TestApp3"), (1, 0, "测试"))
            self._append_log("弹窗检测(3/4)：多个弹窗已同时触发", "info")
            self.root.after(4000, self._qc_popup_step4)
        except Exception as e:
            self._qc_popup_step_err(3, e)

    def _qc_popup_step4(self):
        """场景4：单个弹窗（最后单独弹出一个）"""
        try:
            self._qc_labels["popup"][0].config(text="测试中：单个弹窗…", fg=self.C["warn"])
            self._show_single_notification(
                ".st1", [("userchoice_progid", "系统默认", "TestApp4", 1)],
                (1, 0, "测试"))
            self._append_log("弹窗检测(4/4)：单个弹窗已弹出", "info")
            self._qc_labels["popup"][0].config(
                text="测试完成：四类弹窗已依次弹出", fg=self.C["success"])
            self._repair_status_var.set(
                "弹窗检测完成：批量/持续/多个/单个 四类弹窗已依次弹出，请观察显示是否正常")
            self._qc_popup_testing = False
            # 清理测试期间可能被写入基准的假扩展名（防止污染真实基准）
            try:
                bl = self.baseline_mgr.baseline
                changed = False
                for fake in (".bt1", ".bt2", ".bt3", ".ct0", ".ct1", ".ct2",
                             ".mt0", ".mt1", ".mt2", ".st1"):
                    if fake in bl:
                        del bl[fake]
                        changed = True
                if changed:
                    self.baseline_mgr.save()
                    self._append_log("已清理弹窗测试产生的临时扩展名条目", "info")
            except Exception as e:
                self._append_log(f"清理测试扩展名失败: {e}", "warn")
        except Exception as e:
            self._qc_popup_step_err(4, e)

    def _qc_popup_step_err(self, step, e):
        """弹窗测试某步失败"""
        self._qc_popup_testing = False
        self._qc_labels["popup"][0].config(text=f"第{step}步失败: {e}", fg=self.C["error"])
        self._append_log(f"弹窗检测第{step}步失败: {e}", "error")

    # ---------- 更新检查 ----------
    def _check_update(self, manual=False):
        """检查更新（后台线程联网）：读取 update.json 对比版本号，
        有新版时提示并可跳转下载页；失败/无新版静默（手动检查时给出反馈）"""
        try:
            def _worker():
                try:
                    import urllib.request
                    import json as _json
                    cfg = self.baseline_mgr.config
                    url = str(cfg.get("update_url") or UPDATE_URL).strip()
                    req = urllib.request.Request(url, headers={"User-Agent": "%s/%s" % (APP_NAME, APP_VERSION)})
                    with urllib.request.urlopen(req, timeout=6) as r:
                        data = _json.loads(r.read().decode("utf-8"))
                    remote = str(data.get("version", "")).strip()
                    if not remote:
                        self.root.after(0, lambda: self._update_result(None, "更新清单缺少版本号", manual))
                        return
                    new = self._version_gt(remote, APP_VERSION)
                    if new:
                        self.root.after(0, lambda: self._update_result(
                            (remote, str(data.get("url", "")), str(data.get("notes", ""))),
                            None, manual))
                    else:
                        self.root.after(0, lambda: self._update_result(False, None, manual))
                except Exception as e:
                    self.root.after(0, lambda: self._update_result(None, str(e), manual))
            import threading
            threading.Thread(target=_worker, daemon=True).start()
        except Exception as e:
            if manual:
                messagebox.showwarning(APP_NAME, f"检查更新失败: {e}")

    @staticmethod
    def _version_gt(a, b):
        """版本号比较：'0.9.2' > '0.8.1' → True"""
        import re
        try:
            def _v(s):
                return [int(x) for x in re.findall(r"\d+", s)][:4]
            return _v(a) > _v(b)
        except Exception:
            return False

    def _update_result(self, info, err, manual):
        """主线程处理更新检查结果"""
        try:
            if err:
                if manual:
                    messagebox.showwarning(
                        APP_NAME,
                        f"无法检查更新：\n{err}\n\n（离线或无更新源时可忽略；"
                        f"更新地址可在配置 update_url 中调整）")
                return
            if info is False:
                if manual:
                    messagebox.showinfo(APP_NAME, f"当前已是最新版本（v{APP_VERSION}）")
                return
            if not info:
                return
            remote, url, notes = info
            msg = (f"发现新版本 v{remote}（当前 v{APP_VERSION}）\n\n"
                   f"更新内容：\n{notes or '（未提供）'}\n\n"
                   f"点击「确定」前往下载页面。")
            if messagebox.showinfo(APP_NAME, msg) and url:
                try:
                    import webbrowser
                    webbrowser.open(url)
                except Exception:
                    pass
            self._append_log(f"发现新版本 v{remote}，可前往下载", "info")
        except Exception:
            pass

    def _build_page_history(self, parent):
        """页面：防护记录 —— 历史更改审计（统计概览 + 可搜索记录表格 + 详情/状态检查）"""
        page = tk.Frame(parent, bg=self.C["bg"])
        self._pages["history"] = page
        self._mk_page_header(page, "防护记录", "程序识别并处理的所有关联更改审计，自动保存在文件中")
        body = self._mk_scroll_container(page)

        # —— 统计概览 ——
        card, cb = self._mk_card(body, "统计概览", "实时汇总防护记录数据（每次刷新时重新计算）")
        self._hist_stat_var = tk.StringVar(value="统计计算中…")
        tk.Label(cb, textvariable=self._hist_stat_var, font=("微软雅黑", 9),
                 fg=self.C["text2"], bg=self.C["card"], anchor="w", justify="left"
                 ).pack(fill="x", pady=2)

        # —— 记录列表 ——
        list_card, list_cb = self._mk_card(body, "记录列表",
            "输入关键词过滤（扩展名 / 篡改者）；单击行查看摘要，双击行对比该扩展名当前注册表状态")
        search_row = tk.Frame(list_cb, bg=self.C["card"])
        search_row.pack(fill="x", pady=(0, 6))
        self._hist_search_var = tk.StringVar()
        tk.Entry(search_row, textvariable=self._hist_search_var,
                 font=("微软雅黑", 9), bg=self.C["btn"], fg=self.C["text"],
                 relief="flat", highlightthickness=0, insertbackground=self.C["text"]
                 ).pack(side="left", fill="x", expand=True, padx=(0, 8))
        self._hist_search_var.trace_add("write", lambda *a: self._refresh_history_table())

        tree_frame = tk.Frame(list_cb, bg=self.C["card"])
        tree_frame.pack(fill="x", pady=2)
        cols = ("time", "ext", "tamperer", "action", "result")
        tree = ttk.Treeview(tree_frame, columns=cols, show="headings", height=10)
        headers = {"time": "时间", "ext": "扩展名", "tamperer": "篡改者", "action": "操作", "result": "结果"}
        widths = {"time": 150, "ext": 90, "tamperer": 150, "action": 90, "result": 70}
        for c in cols:
            tree.heading(c, text=headers[c])
            tree.column(c, width=widths[c], anchor="w", stretch=True)
        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="x", expand=True)
        vsb.pack(side="right", fill="y")
        self._hist_tree = tree
        try:
            st = ttk.Style(self.root)
            st.configure("Hist.Treeview", background=self.C["btn"], fieldbackground=self.C["btn"],
                         foreground=self.C["text"], borderwidth=0, rowheight=24)
            st.configure("Hist.Treeview.Heading", background=self.C["nav"], foreground=self.C["text2"],
                         borderwidth=0, relief="flat")
            st.map("Hist.Treeview", background=[("selected", self.C["nav_sel"])],
                   foreground=[("selected", self.C["text"])])
            tree.configure(style="Hist.Treeview")
        except Exception:
            pass

        detail = tk.Text(list_cb, font=("微软雅黑", 9), height=7, wrap="word",
                         bg=self.C["btn"], fg=self.C["text"], relief="flat",
                         highlightthickness=0, state="disabled")
        detail.pack(fill="x", pady=(6, 0))
        self._hist_detail_text = detail

        ops = tk.Frame(list_cb, bg=self.C["card"])
        ops.pack(fill="x", pady=(8, 2))
        self._mk_button(ops, "刷新", self._refresh_history_table, width=8).pack(side="left", padx=(0, 8))
        self._mk_button(ops, "清空记录", self._history_clear, width=10, kind="danger").pack(side="left", padx=(0, 8))
        self._mk_button(ops, "导出记录", self._history_export, width=10).pack(side="left", padx=(0, 8))
        self._mk_button(ops, "撤销选中", self._history_revoke, width=10, kind="primary").pack(side="left", padx=(0, 8))
        self._mk_button(ops, "检查当前状态", self._history_check_status, width=12).pack(side="left")
        tree.bind("<ButtonRelease-1>", lambda _e: self._history_show_detail())
        tree.bind("<Double-Button-1>", lambda _e: self._history_check_status())
        self._refresh_history_table()

    def _refresh_history_table(self):
        """刷新防护记录表格（含统计概览与搜索过滤）"""
        try:
            from collections import Counter
            q = self._hist_search_var.get().strip().lower()
            records = self.change_history.get_records(limit=100000)
            # 统计概览
            total = len(records)
            today = datetime.now().strftime("%Y-%m-%d")
            today_cnt = sum(1 for r in records if str(r.get("timestamp", "")).startswith(today))
            blocked = sum(1 for r in records if r.get("action") == "auto_blocked")
            consented = sum(1 for r in records if r.get("action") == "user_consent")
            ext_counter = Counter(str(r.get("ext", "")) for r in records)
            tam_counter = Counter(str(r.get("tamperer") or "未知") for r in records)
            top_exts = "、".join(f"{e}({c})" for e, c in ext_counter.most_common(5)) or "—"
            top_tams = "、".join(f"{t}({c})" for t, c in tam_counter.most_common(5)) or "—"
            self._hist_stat_var.set(
                f"总记录: {total}  今日: {today_cnt}  自动阻止: {blocked}  用户同意: {consented}\n"
                f"Top 扩展名: {top_exts}\nTop 篡改者: {top_tams}")
            # 表格（倒序：最新在前）
            tree = self._hist_tree
            tree.delete(*tree.get_children())
            for i, rec in enumerate(reversed(records)):
                ext = str(rec.get("ext", ""))
                tam = str(rec.get("tamperer") or "未知")
                if q and q not in ext.lower() and q not in tam.lower():
                    continue
                action_text = {"user_consent": "用户同意", "auto_blocked": "自动阻止",
                               "detected_only": "仅检测"}.get(rec.get("action"), str(rec.get("action")))
                tree.insert("", tk.END, iid=str(i), values=(
                    str(rec.get("timestamp", "")), ext, tam, action_text, str(rec.get("result", ""))))
        except Exception as e:
            if hasattr(self, "_hist_stat_var"):
                self._hist_stat_var.set(f"读取记录失败: {e}")

    def _history_rows(self):
        """返回当前表格对应的记录列表（与显示顺序一致：倒序 + 过滤）"""
        q = self._hist_search_var.get().strip().lower()
        records = self.change_history.get_records(limit=100000)
        rows = []
        for rec in reversed(records):
            ext = str(rec.get("ext", ""))
            tam = str(rec.get("tamperer") or "未知")
            if q and q not in ext.lower() and q not in tam.lower():
                continue
            rows.append(rec)
        return rows

    def _history_show_detail(self):
        """单击行显示该记录摘要"""
        try:
            sel = self._hist_tree.selection()
            if not sel:
                return
            rows = self._history_rows()
            idx = int(sel[0])
            if idx < 0 or idx >= len(rows):
                return
            rec = rows[idx]
            txt = self._hist_detail_text
            txt.configure(state="normal")
            txt.delete("1.0", tk.END)
            txt.insert(tk.END, f"时间: {rec.get('timestamp', '')}\n")
            txt.insert(tk.END, f"扩展名: {rec.get('ext', '')}   篡改者: {rec.get('tamperer') or '未知'}\n")
            txt.insert(tk.END, f"操作: {rec.get('action', '')}   结果: {rec.get('result', '')}\n")
            txt.insert(tk.END, "更改详情:\n")
            for ch in rec.get("changes", []):
                txt.insert(tk.END, f"  {ch.get('item', '')}: {ch.get('old', '')} → {ch.get('new', '')}\n")
            src = rec.get("source") or {}
            if isinstance(src, dict) and src.get("process_name"):
                txt.insert(tk.END, f"来源进程: {src.get('process_name')} {src.get('process_path') or ''}\n")
            txt.configure(state="disabled")
        except Exception:
            pass

    def _history_check_status(self):
        """双击行：对比该扩展名当前注册表状态与基准"""
        try:
            sel = self._hist_tree.selection()
            if not sel:
                return
            rows = self._history_rows()
            idx = int(sel[0])
            if idx < 0 or idx >= len(rows):
                return
            rec = rows[idx]
            ext = str(rec.get("ext", ""))
            txt = self._hist_detail_text
            txt.configure(state="normal")
            txt.delete("1.0", tk.END)
            bl = self.baseline_mgr.baseline.get(ext, {})
            txt.insert(tk.END, f"=== {ext} 当前注册表状态 ===")
            if not bl:
                txt.insert(tk.END, "\n\n该扩展名不在当前基准中（可能已移除或为新扩展名）")
                txt.configure(state="disabled")
                return
            try:
                mismatches = self.engine.check_extension(ext)
            except Exception:
                mismatches = []
            item_order = ["userchoice_progid", "userchoice_hash", "hkcr_ext",
                          "hkcu_ext", "hklm_ext", "hkcr_command", "hkcu_command"]
            labels = {"userchoice_progid": "UserChoice.ProgId", "userchoice_hash": "UserChoice.Hash",
                      "hkcr_ext": "HKCR 默认值", "hkcu_ext": "HKCU\\Software\\Classes",
                      "hklm_ext": "HKLM\\Software\\Classes", "hkcr_command": "HKCR 命令",
                      "hkcu_command": "HKCU 命令"}
            mismatch_keys = {m[0] for m in mismatches}
            for key in item_order:
                bl_item = bl.get(key, {})
                blv = bl_item.get("value") if isinstance(bl_item, dict) else None
                tag = " ✓" if key not in mismatch_keys else " ✗ 不一致"
                txt.insert(tk.END, f"\n{labels.get(key, key)}: {blv if blv is not None else '（无）'}{tag}")
            if mismatch_keys:
                txt.insert(tk.END, f"\n\n存在 {len(mismatch_keys)} 项不一致，可到「扩展名」页更新基准，或到「异常修复」页处理")
            else:
                txt.insert(tk.END, "\n\n当前状态与基准完全一致")
            txt.configure(state="disabled")
        except Exception as e:
            txt = getattr(self, "_hist_detail_text", None)
            if txt:
                txt.configure(state="normal")
                txt.delete("1.0", tk.END)
                txt.insert(tk.END, f"检查失败: {e}")
                txt.configure(state="disabled")

    def _history_revoke(self):
        """撤销至选中记录：即同意该次操作（同步基准为当前实际关联，
        如有锁定则解除该扩展名锁定，恢复普通保护）。二次确认后执行。"""
        sel = self._hist_tree.selection()
        if not sel:
            self._hist_stat_var.set("撤销失败：请先选中一条记录")
            return
        try:
            idx = int(sel[0]) if str(sel[0]).isdigit() else -1
            rows = self._history_rows()
            if idx < 0 or idx >= len(rows):
                self._hist_stat_var.set("撤销失败：记录已失效，请刷新列表")
                return
            rec = rows[idx]
            ext = str(rec.get("ext", ""))
            tam = str(rec.get("tamperer") or "未知")
            if not ext.startswith("."):
                self._hist_stat_var.set("撤销失败：该记录无有效扩展名")
                return
            if not messagebox.askyesno(
                    "撤销记录",
                    f"即将撤销至选中项，即同意此次操作\n\n"
                    f"扩展名: {ext}\n"
                    f"关联程序: {tam}\n\n"
                    f"将同步基准，并（如有锁定）解除该扩展名锁定，是否继续？"):
                return
            # 1) 如有锁定 → 解除（恢复普通保护）
            cfg = self.baseline_mgr.config
            locked = cfg.get("locked_defaults", {}) or {}
            if ext in locked:
                del locked[ext]
                self.baseline_mgr.save_config()
                self._append_log(f"撤销记录: 已解除 {ext} 的锁定", "info")
            # 2) 同步基准为当前实际关联（同意此次操作）
            self.baseline_mgr.update_extension(ext, reason="撤销记录-同意")
            # 3) 记录一次同意操作
            try:
                self.change_history.add_record(ext, tam, rec.get("changes") or {},
                                               "user_consent", "同意(撤销至记录)",
                                               source=rec.get("source"))
            except Exception as e:
                logger.warning(f"撤销记录后写入历史失败: {e}")
            self._refresh_history_table()
            self._hist_stat_var.set(f"已撤销至 {ext}（同意 {tam}），基准已同步")
            self._append_log(f"撤销记录: {ext} → {tam}（同意）", "success")
        except Exception as e:
            self._hist_stat_var.set(f"撤销失败: {e}")

    def _history_clear(self):
        """清空全部防护记录"""
        if not messagebox.askyesno(APP_NAME, "确定清空全部防护记录？\n（记录保存在文件中，清空后不可恢复）"):
            return
        try:
            self.change_history.clear()
            self._refresh_history_table()
            txt = getattr(self, "_hist_detail_text", None)
            if txt:
                txt.configure(state="normal")
                txt.delete("1.0", tk.END)
                txt.configure(state="disabled")
            self._append_log("已清空全部防护记录", "warn")
            messagebox.showinfo(APP_NAME, "防护记录已清空")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"清空失败: {e}")

    def _history_export(self):
        """导出防护记录（JSON 审计文件）"""
        try:
            path = filedialog.asksaveasfilename(
                title="导出防护记录", defaultextension=".json",
                initialdir=_safe_filedialog_dir(),
                initialfile="opst-protect-history.json",
                filetypes=[("JSON 文件", "*.json"), ("所有文件", "*.*")])
            if not path:
                return
            ok = self.change_history.export_records(path)
            if ok:
                messagebox.showinfo(APP_NAME, f"记录已导出到:\n{path}")
            else:
                messagebox.showerror(APP_NAME, "导出失败")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"导出失败: {e}")

    def _build_page_defapps(self, parent, embed=False):
        """页面：默认应用 —— 受保护扩展名 × 当前默认打开程序总览，
        发现异常关联后可直接锁定/解除锁定（替代原诊断页）。
        embed=True：不建独立页面，把内容追加到传入的滚动容器（与扩展名页合并）"""
        if not embed:
            page = tk.Frame(parent, bg=self.C["bg"])
            self._pages["defapps"] = page
            self._mk_page_header(page, "默认应用",
                                 "查看每个扩展名当前由哪款软件打开，异常关联一键锁定")
            body = self._mk_scroll_container(page)
        else:
            body = parent
        # 统计 + 操作卡
        card, cb = self._mk_card(body, "受保护扩展名的默认应用",
            "选择列表任意行，用下方按钮锁定/解除锁定默认打开方式；搜索框可按扩展名过滤")
        self._defapps_stats = {}
        stats = tk.Frame(cb, bg=self.C["card"])
        stats.pack(fill="x", pady=(0, 8))
        for label in ["受保护总数", "已锁定", "商店应用", "关联异常"]:
            f = tk.Frame(stats, bg=self.C["card"])
            f.pack(side="left", padx=(0, 14))
            tk.Label(f, text=label, font=("微软雅黑", 8), fg=self.C["text3"],
                     bg=self.C["card"]).pack(anchor="w")
            v = tk.Label(f, text="—", font=("微软雅黑", 11, "bold"),
                         fg=self.C["accent"], bg=self.C["card"])
            v.pack(anchor="w")
            self._defapps_stats[label] = v
        # 工具栏：搜索 / 筛选 / 刷新
        bar = tk.Frame(cb, bg=self.C["card"])
        bar.pack(fill="x", pady=(0, 6))
        tk.Label(bar, text="搜索扩展名:", font=("微软雅黑", 9),
                 fg=self.C["text2"], bg=self.C["card"]).pack(side="left")
        self._defapps_search = tk.Entry(bar, font=("微软雅黑", 9), width=16,
                                        bg=self.C["btn"], fg=self.C["text"],
                                        insertbackground=self.C["text"], relief="flat")
        self._defapps_search.pack(side="left", padx=(6, 10))
        self._defapps_search.bind("<Return>", lambda e: self._defapps_load())
        self._defapps_search.bind("<KeyRelease>", self._defapps_search_key)
        tk.Label(bar, text="筛选:", font=("微软雅黑", 9),
                 fg=self.C["text2"], bg=self.C["card"]).pack(side="left")
        self._defapps_filter = tk.StringVar(value="全部")
        for opt in ["全部", "已锁定", "商店应用", "正常"]:
            tk.Radiobutton(bar, text=opt, variable=self._defapps_filter, value=opt,
                           command=self._defapps_load, font=("微软雅黑", 9),
                           fg=self.C["text2"], bg=self.C["card"],
                           selectcolor=self.C["card"], activebackground=self.C["card"],
                           highlightthickness=0).pack(side="left", padx=(0, 6))
        self._mk_button(bar, "刷新", self._defapps_load, kind="primary").pack(side="right")
        self._mk_button(bar, "导出清单", self._defapps_export).pack(side="right", padx=(0, 8))
        # 列表（Treeview：高效承载 1283 行）
        from tkinter import ttk
        tv_style = ttk.Style(self.root)
        try:
            tv_style.theme_use("clam")
            tv_style.configure("Defapps.Treeview",
                               background=self.C["btn"], fieldbackground=self.C["btn"],
                               foreground=self.C["text"], rowheight=24,
                               bordercolor=self.C["line"], lightcolor=self.C["line"],
                               darkcolor=self.C["line"])
            tv_style.configure("Defapps.Treeview.Heading",
                               background=self.C["btn"], foreground=self.C["text2"],
                               relief="flat", font=("微软雅黑", 9, "bold"))
            tv_style.map("Defapps.Treeview",
                         background=[("selected", self.C["accent"])],
                         foreground=[("selected", "#ffffff")])
        except Exception:
            pass
        tv_frame = tk.Frame(cb, bg=self.C["card"])
        tv_frame.pack(fill="both", expand=True)
        cols = ("prog", "name", "path", "status")
        self._defapps_tv = ttk.Treeview(tv_frame, columns=cols, show="headings",
                                        style="Defapps.Treeview", height=18)
        for cid, (txt, w) in {"prog": ("扩展名", 110), "name": ("默认程序", 230),
                              "path": ("程序路径", 420), "status": ("状态", 110)}.items():
            self._defapps_tv.heading(cid, text=txt)
            self._defapps_tv.column(cid, width=w, anchor="w", stretch=(cid != "path"))
        self._defapps_tv.tag_configure("locked", foreground="#7ee787")
        self._defapps_tv.tag_configure("appx", foreground="#58a6ff")
        self._defapps_tv.tag_configure("abnormal", foreground="#ffa657")
        self._defapps_tv.tag_configure("normal", foreground="#7ee787")
        vsb = ttk.Scrollbar(tv_frame, orient="vertical", command=self._defapps_tv.yview)
        self._defapps_tv.configure(yscrollcommand=vsb.set)
        self._defapps_tv.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self._defapps_tv.bind("<<TreeviewSelect>>", self._defapps_select)
        self._defapps_tv.bind("<Double-1>", self._defapps_goto_detail)
        self._defapps_tv.bind("<MouseWheel>", self._defapps_wheel)
        # 行操作按钮
        ops = tk.Frame(cb, bg=self.C["card"])
        ops.pack(fill="x", pady=(8, 0))
        self._defapps_btns = {}
        specs = [("lockcur", "锁定为当前程序", self._defapps_lock_current, "primary"),
                 ("lockoth", "锁定为其他程序", self._defapps_lock_other, ""),
                 ("unlock", "解除锁定", self._defapps_unlock, "")]
        for k, t, cmd, kind in specs:
            b = self._mk_button(ops, t, cmd, kind=kind)
            b.configure(state="disabled")
            b.pack(side="left", padx=(0, 8))
            self._defapps_btns[k] = b
        # 「打开扩展名页」是跳转按钮：始终可用，不依赖选中行
        b = self._mk_button(ops, "打开扩展名页", self._defapps_goto_detail, kind="")
        b.pack(side="left", padx=(0, 8))
        self._defapps_btns["goto"] = b
        self._defapps_row = None
        self._defapps_status = tk.Label(cb, text="加载中…", font=("微软雅黑", 9),
                                        fg=self.C["text3"], bg=self.C["card"],
                                        anchor="w")
        self._defapps_status.pack(fill="x", pady=(6, 0))
        self.root.after(80, self._defapps_load)

    def _defapps_wheel(self, event):
        """列表滚轮：直接滚动列表（主内容区大列表）"""
        try:
            delta = -1 if event.delta > 0 else 1
            self._defapps_tv.yview_scroll(delta, "units")
        except Exception:
            pass
        return "break"

    def _defapps_search_key(self, _e=None):
        """搜索框输入实时过滤（防抖）"""
        try:
            self.root.after_cancel(getattr(self, "_defapps_search_after", None))
        except Exception:
            pass
        self._defapps_search_after = self.root.after(300, self._defapps_load)

    def _defapps_load(self, _e=None):
        """按搜索/筛选重建列表行（后台线程扫描，避免阻塞 UI）"""
        try:
            q = self._defapps_search.get().strip().lower() if hasattr(self, "_defapps_search") else ""
            flt = self._defapps_filter.get() if hasattr(self, "_defapps_filter") else "全部"
            self._defapps_status.config(text="加载中…（后台扫描全部受保护扩展名）")
            import threading
            threading.Thread(target=self._defapps_build_rows, args=(q, flt),
                             daemon=True).start()
        except Exception as e:
            self._defapps_status.config(text=f"加载失败: {e}", fg=self.C["error"])

    def _defapps_build_rows(self, q, flt):
        """后台线程：扫描扩展名默认应用并收集行数据"""
        try:
            bl = self.baseline_mgr.baseline
            locked = self.baseline_mgr.config.get("locked_defaults", {}) or {}
            if not hasattr(self, "_defapps_name_cache"):
                self._defapps_name_cache = {}
            cache = self._defapps_name_cache
            rows = []
            n_lock = n_appx = n_abn = 0
            for ext in sorted(bl.keys()):
                if q and q not in ext.lower():
                    continue
                try:
                    prog = get_prog_id(ext) or ""
                except Exception:
                    prog = ""
                is_locked = ext in locked
                is_appx = prog.lower().startswith("appx") if prog else False
                abn = False
                if is_locked:
                    want = str(locked[ext])
                    if not prog or prog.lower() != want.lower():
                        abn = True
                        n_abn += 1
                if is_locked:
                    n_lock += 1
                if is_appx:
                    n_appx += 1
                status = "已锁定" if is_locked else ("商店应用" if is_appx else "正常")
                if flt == "已锁定" and not is_locked:
                    continue
                if flt == "商店应用" and not is_appx:
                    continue
                if flt == "正常" and (is_locked or is_appx):
                    continue
                if prog:
                    name = cache.get(prog)
                    if name is None:
                        nm, _ = identify_tamperer(prog)
                        name = nm or prog
                        cache[prog] = name
                    path = progid_to_path(prog)
                    if is_appx:
                        path = "（商店应用，无文件路径）"
                else:
                    name, path = "系统默认", ""
                tag = "locked" if is_locked else ("appx" if is_appx else ("abnormal" if abn else ("normal" if not prog else "")))
                path_short = path if len(path) <= 60 else path[:28] + "…" + path[-28:]
                rows.append((ext, name, path_short, status, tag))
            total = len(bl)
            shown = len(rows)
            self.root.after(0, lambda: self._defapps_apply_rows(
                rows, total, shown, n_lock, n_appx, n_abn))
        except Exception as e:
            self.root.after(0, lambda e=e: self._defapps_status.config(
                text=f"加载失败: {e}", fg=self.C["error"]))

    def _defapps_apply_rows(self, rows, total, shown, n_lock, n_appx, n_abn):
        """主线程：应用扫描结果到 Treeview（数据量 1000+ 时逐批插入避免卡顿）"""
        try:
            tv = self._defapps_tv
            tv.delete(*tv.get_children())
            step = 200
            for i in range(0, len(rows), step):
                batch = rows[i:i + step]
                for ext, name, path_short, status, tag in batch:
                    tv.insert("", "end", values=(ext, name, path_short, status), tags=(tag,))
                if i + step < len(rows):
                    self.root.update_idletasks()
            self._defapps_stats["受保护总数"].config(text=str(total))
            self._defapps_stats["已锁定"].config(text=str(n_lock))
            self._defapps_stats["商店应用"].config(text=str(n_appx))
            self._defapps_stats["关联异常"].config(
                text=str(n_abn), fg=(self.C["error"] if n_abn else self.C["accent"]))
            self._defapps_status.config(
                text=f"共 {total} 个扩展名受保护，当前显示 {shown} 行；双击行可跳转扩展名页")
            self._defapps_row = None
            for k, b in self._defapps_btns.items():
                if k != "goto":
                    b.configure(state="disabled")
        except Exception as e:
            self._defapps_status.config(text=f"加载失败: {e}", fg=self.C["error"])

    def _defapps_select(self, _e=None):
        """选中行：记录扩展名/ProgId，激活操作按钮"""
        try:
            sel = self._defapps_tv.selection()
            if not sel:
                return
            vals = self._defapps_tv.item(sel[0], "values")
            if not vals:
                return
            ext = vals[0]
            prog = get_prog_id(ext) or ""
            locked = self.baseline_mgr.config.get("locked_defaults", {}) or {}
            self._defapps_row = (ext, prog, ext in locked)
            self._defapps_btns["lockcur"].configure(state="normal" if prog else "disabled")
            self._defapps_btns["lockoth"].configure(state="normal")
            self._defapps_btns["unlock"].configure(state="normal" if ext in locked else "disabled")
            self._defapps_btns["goto"].configure(state="normal")
        except Exception:
            pass

    def _defapps_lock_current(self):
        """锁定选中扩展名为当前默认程序"""
        try:
            if not self._defapps_row:
                return
            ext, prog, _ = self._defapps_row
            if not prog:
                self._defapps_status.config(text=f"{ext} 当前为系统默认（无自定义程序），"
                                                 f"请用「锁定为其他程序」选择", fg=self.C["warn"])
                return
            if ext.lower() in self._lock_unlockable_exts:
                self._defapps_status.config(text=f"{ext} 属于系统/可执行类，不支持锁定",
                                            fg=self.C["error"])
                return
            path = progid_to_path(prog)
            target = path if path else prog
            self._lock_ext_lock_path(ext, target)
            self._defapps_status.config(
                text=f"{ext} 已锁定为 {self._lock_target_name(target)}", fg=self.C["success"])
            self._defapps_load()
        except Exception as e:
            self._defapps_status.config(text=f"锁定失败: {e}", fg=self.C["error"])

    def _defapps_lock_other(self):
        """锁定选中扩展名为其他程序（文件选择）"""
        try:
            if not self._defapps_row:
                return
            ext = self._defapps_row[0]
            self._lock_ext_var.set(ext)
            self._lock_ext_pick_program("锁定为其他程序")
            self.root.after(600, self._defapps_load)
        except Exception as e:
            self._defapps_status.config(text=f"操作失败: {e}", fg=self.C["error"])

    def _defapps_unlock(self):
        """解除选中扩展名的锁定"""
        try:
            if not self._defapps_row:
                return
            ext, _, _ = self._defapps_row
            cfg = self.baseline_mgr.config
            locked = cfg.get("locked_defaults", {}) or {}
            if ext not in locked:
                self._defapps_status.config(text=f"{ext} 当前未锁定", fg=self.C["warn"])
                return
            del locked[ext]
            self.baseline_mgr.save_config()
            try:
                self.baseline_mgr.update_extension(ext, reason="默认应用解锁")
            except Exception as e:
                logger.warning(f"默认应用解锁 {ext} 基准同步失败: {e}")
            self._append_log(f"默认应用解除锁定: {ext}", "info")
            self._defapps_status.config(text=f"已解除 {ext} 锁定，恢复普通保护", fg=self.C["success"])
            self._defapps_load()
        except Exception as e:
            self._defapps_status.config(text=f"解锁失败: {e}", fg=self.C["error"])

    def _defapps_goto_detail(self, _e=None):
        """打开扩展名详情窗口（默认方式/当前状态/7位置/锁定/更改记录）"""
        try:
            sel = self._defapps_tv.selection()
            ext = None
            if sel:
                vals = self._defapps_tv.item(sel[0], "values")
                if vals:
                    ext = vals[0]
            if not ext and self._defapps_row:
                ext = self._defapps_row[0]
            if ext:
                self._show_ext_detail(ext)
        except Exception:
            pass

    def _show_ext_detail(self, ext):
        """扩展名详情窗口：显示默认方式/当前方式/7个保护位置/锁定状态/更改记录"""
        try:
            win = tk.Toplevel(self.root)
            win.title(f"扩展名详情 - {ext}")
            win.geometry("600x720")
            win.configure(bg=self.C["bg"])
            win.transient(self.root)
            try:
                win.grab_set()
            except Exception:
                pass

            # ---- 标题 ----
            tk.Label(win, text=f"扩展名详情：{ext}", font=("微软雅黑", 15, "bold"),
                     bg=self.C["bg"], fg=self.C["text"]).pack(anchor="w", padx=16, pady=(14, 2))
            tk.Label(win, text="基准快照 vs 当前注册表状态 · 双击行/「打开扩展名页」均进入此窗口",
                     font=("微软雅黑", 8), bg=self.C["bg"], fg=self.C["text3"],
                     anchor="w").pack(anchor="w", padx=16)

            # ---- 摘要区 ----
            bl = self.baseline_mgr.baseline.get(ext, {}) or {}
            cur_prog = ""
            try:
                cur_prog = get_prog_id(ext) or ""
            except Exception:
                pass
            # 基准主关联：UserChoice 无记录时回退 ext 三位置（如 WinRAR 锁定在 HKLM 级）
            def _bl_main_progid():
                for _k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext"):
                    _v = (bl.get(_k, {}) or {}).get("value")
                    if _v:
                        return _v
                return None
            bl_main = _bl_main_progid()
            cur_name = "系统默认"
            cur_path = ""
            if cur_prog:
                cur_name, _ = identify_tamperer(cur_prog)
                cur_name = cur_name or cur_prog
                cur_path = progid_to_path(cur_prog)
            bl_name = "无记录"
            if bl_main:
                bl_name, _ = identify_tamperer(bl_main)
                bl_name = bl_name or bl_main

            cfg = self.baseline_mgr.config
            locked_cfg = cfg.get("locked_defaults", {}) or {}
            pt = self.monitor.persistent_tracker if self.monitor else None
            user_locked = ext in locked_cfg
            prog_locked = bool(pt) and (ext in pt._locked_exts or ext in pt._persistent_exts)
            unlocked_ob = bool(pt) and ext in pt._unlocked_exts
            if user_locked:
                lock_txt = "已锁定（用户锁定默认方式）"
            elif prog_locked:
                lock_txt = "已锁定（程序锁定/持续篡改观察中）"
            elif unlocked_ob:
                lock_txt = "已解锁（高频观察期）"
            else:
                lock_txt = "未锁定"
            # 关联状态用真实 7 位置检测结果判定（仅对比 userchoice 会在
            # "UserChoice 无 + HKLM 级关联"时误报不一致）
            try:
                _mism = self.engine.check_extension(ext)
                _mism_real = [m for m in _mism if m[0] != "new_progid_command"]
                same = not _mism_real
            except Exception:
                same = True
            diff_txt = "一致" if same else "不一致 ⚠"

            tk.Label(win, text=f"默认方式（基准）：{bl_name}", font=("微软雅黑", 10),
                     bg=self.C["bg"], fg=self.C["text"], anchor="w").pack(fill="x", padx=16, pady=(8, 1))
            tk.Label(win, text=f"当前方式：{cur_name}", font=("微软雅黑", 10),
                     bg=self.C["bg"], fg=(self.C["text"] if same else self.C["error"]),
                     anchor="w").pack(fill="x", padx=16, pady=1)
            if cur_path:
                tk.Label(win, text=f"程序路径：{cur_path}", font=("微软雅黑", 8),
                         bg=self.C["bg"], fg=self.C["text2"], anchor="w", wraplength=560,
                         justify="left").pack(fill="x", padx=16)
            tk.Label(win, text=f"关联状态：{diff_txt} ｜ 锁定状态：{lock_txt}",
                     font=("微软雅黑", 10, "bold"),
                     bg=self.C["bg"], fg=(self.C["success"] if same else self.C["error"]),
                     anchor="w").pack(fill="x", padx=16, pady=(4, 2))

            # ---- 7 位置明细（滚动文本） ----
            tk.Label(win, text="7 个保护位置状态", font=("微软雅黑", 10, "bold"),
                     bg=self.C["bg"], fg=self.C["text"], anchor="w").pack(fill="x", padx=16, pady=(6, 2))
            txt_frame = tk.Frame(win, bg=self.C["bg"])
            txt_frame.pack(fill="both", expand=True, padx=16)
            detail = tk.Text(txt_frame, font=("Consolas", 9), wrap="word",
                             bg=self.C["btn"], fg=self.C["text"], relief="flat",
                             highlightthickness=0, state="disabled")
            sb = tk.Scrollbar(txt_frame, orient="vertical", command=detail.yview)
            detail.configure(yscrollcommand=sb.set)
            detail.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")
            try:
                win._wheel_text = detail  # 详情窗口滚轮只滚动本窗口，不带动主界面
            except Exception:
                pass

            # 逐位置读取当前值（复用检测逻辑的读取方式）
            def read_cur(key, bl_item):
                if key in ("userchoice_progid", "userchoice_hash"):
                    uc_path_fixed = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
                    uc_name = "ProgId" if key == "userchoice_progid" else "Hash"
                    try:
                        v, t = reg_read_value(HKCU, uc_path_fixed, uc_name)
                    except Exception:
                        return None, None
                    return v, t
                root_name = bl_item.get("root")
                root = _get_root(str(root_name)) if root_name else None
                if root is None:
                    root = _get_root(_key_root_name(key))
                path = bl_item.get("path", "")
                name = bl_item.get("name", "")
                try:
                    if str(root_name) == "HKCR" and HKCU_REMAPPED:
                        return read_hkcr_effective(path, name)[0], None
                    if root is None or not path:
                        return None, None
                    return reg_read_value(root, path, name)
                except Exception:
                    return None, None

            detail.config(state="normal")
            detail.delete("1.0", "end")
            for key, bl_item in list(bl.items()):
                if key == "new_progid_command" or not isinstance(bl_item, dict):
                    continue
                label = ProtectionEngine.ITEM_LABELS.get(key, key)
                bl_val = bl_item.get("value")
                if bl_item.get("read_ok", True) is False:
                    detail.insert("end", f"● {label}\n  基准：读取失败（权限不足/重映射盲区）\n", "warn")
                    continue
                cur_val, cur_type = read_cur(key, bl_item)
                bl_txt = "（无）" if bl_val is None else str(bl_val)
                cur_txt = "（无）" if cur_val is None else str(cur_val)
                m = "一致" if bl_val == cur_val else "不一致 ⚠"
                tag = "ok" if bl_val == cur_val else "bad"
                detail.insert("end", f"● {label}\n", "bold")
                detail.insert("end", f"  基准：{bl_txt}\n  当前：{cur_txt}\n", "info")
                detail.insert("end", f"  状态：{m}\n", tag)
            # 新 ProgId 植入命令检测
            npc = bl.get("new_progid_command")
            if npc:
                detail.insert("end", f"● 新 ProgId 植入命令\n  {str(npc)[:200]}\n", "bad")

            # ---- 更改记录（最近 10 条） ----
            detail.insert("end", "\n──── 更改记录（最近 10 条） ────\n", "bold")
            try:
                records = self.change_history.get_records(limit=100000)
                mine = [r for r in records if str(r.get("ext", "")).lower() == ext.lower()]
                mine.sort(key=lambda r: str(r.get("timestamp", "")), reverse=True)
                if not mine:
                    detail.insert("end", "（无更改记录）\n", "info")
                for r in mine[:10]:
                    ts = str(r.get("timestamp", ""))
                    tam = str(r.get("tamperer") or "未知")
                    act = str(r.get("action", ""))
                    res = str(r.get("result", ""))
                    detail.insert("end", f"{ts}  [{tam}] {act} → {res}\n", "info")
            except Exception as e:
                detail.insert("end", f"读取更改记录失败: {e}\n", "bad")
            detail.tag_config("bold", foreground=self.C["text"], font=("微软雅黑", 9, "bold"))
            detail.tag_config("ok", foreground=self.C["success"])
            detail.tag_config("bad", foreground=self.C["error"])
            detail.tag_config("warn", foreground=self.C["warn"])
            detail.tag_config("info", foreground=self.C["text2"])
            detail.config(state="disabled")

            # ---- 底部操作按钮 ----
            ops = tk.Frame(win, bg=self.C["bg"])
            ops.pack(fill="x", padx=16, pady=(8, 12))

            def _lock_current():
                try:
                    target = cur_path if cur_path else cur_prog
                    if not target:
                        self._append_log(f"{ext} 当前为系统默认，请用「锁定为其他程序」", "warn")
                        return
                    if ext.lower() in getattr(self, "_lock_unlockable_exts", set()):
                        self._append_log(f"{ext} 属于系统/可执行类，不支持锁定", "warn")
                        return
                    self._lock_ext_lock_path(ext, target)
                    self._append_log(f"{ext} 已锁定为 {target}", "success")
                    win.destroy()
                    self._defapps_load()
                except Exception as e:
                    self._append_log(f"锁定失败: {e}", "error")

            def _unlock():
                try:
                    if ext not in locked_cfg:
                        self._append_log(f"{ext} 当前未锁定", "warn")
                        return
                    del locked_cfg[ext]
                    self.baseline_mgr.save_config()
                    try:
                        self.baseline_mgr.update_extension(ext, reason="详情页解锁")
                    except Exception as e:
                        logger.warning(f"详情页解锁 {ext} 基准同步失败: {e}")
                    if pt:
                        try:
                            pt._locked_exts.discard(ext)
                            pt._persistent_exts.discard(ext)
                            pt._lock_count.pop(ext, None)
                        except Exception:
                            pass
                    self._append_log(f"已解除 {ext} 锁定，恢复普通保护", "success")
                    win.destroy()
                    self._defapps_load()
                except Exception as e:
                    self._append_log(f"解锁失败: {e}", "error")

            tk.Button(ops, text="锁定为当前程序", command=_lock_current, font=("微软雅黑", 9),
                      bg=self.C["accent"], fg="#0B2B44", relief="flat", cursor="hand2",
                      padx=12, pady=4).pack(side="left", padx=(0, 8))
            tk.Button(ops, text="解除锁定", command=_unlock, font=("微软雅黑", 9),
                      bg="#D84A3B", fg="#FFFFFF", relief="flat", cursor="hand2",
                      padx=12, pady=4).pack(side="left", padx=(0, 8))
            tk.Button(ops, text="关闭", command=win.destroy, font=("微软雅黑", 9),
                      bg=self.C["btn"], fg=self.C["text"], relief="flat", cursor="hand2",
                      padx=12, pady=4).pack(side="right")
        except Exception as e:
            self._append_log(f"打开扩展名详情失败: {e}", "error")

    def _defapps_export(self):
        """导出默认应用清单为 CSV"""
        try:
            path = filedialog.asksaveasfilename(
                title="导出默认应用清单", defaultextension=".csv",
                initialdir=_safe_filedialog_dir(),
                initialfile="opst-default-apps.csv",
                filetypes=[("CSV 文件", "*.csv"), ("所有文件", "*.*")])
            if not path:
                return
            locked = self.baseline_mgr.config.get("locked_defaults", {}) or {}
            bl = self.baseline_mgr.baseline
            rows = []
            for ext in sorted(bl.keys()):
                try:
                    prog = get_prog_id(ext) or ""
                except Exception:
                    prog = ""
                name = "系统默认"
                path_s = ""
                if prog:
                    name, _ = identify_tamperer(prog)
                    name = name or prog
                    path_s = progid_to_path(prog)
                rows.append(f'"{ext}","{name}","{path_s}","{"已锁定" if ext in locked else ""}"')
            with open(path, "w", encoding="utf-8-sig") as f:
                f.write("\ufeff扩展名,默认程序,程序路径,锁定状态\n")
                f.write("\n".join(rows))
            messagebox.showinfo(APP_NAME, f"已导出 {len(rows)} 条默认应用清单到:\n{path}")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"导出失败: {e}")

    # =====================================================================
    # 页面：配置与备份 —— 一键备份/恢复配置、导出导入黑白名单
    # =====================================================================
    def _build_page_config(self, parent, embed=False):
        """页面：配置与备份 —— 一键备份/恢复配置文件，导出/导入黑白名单。
        embed=True：不建独立页面，把内容追加到传入的滚动容器（与设置页合并）"""
        if not embed:
            page = tk.Frame(parent, bg=self.C["bg"])
            self._pages["config"] = page
            self._mk_page_header(page, "配置与备份",
                                 "备份/恢复全部配置（基准、锁定、黑白名单），导出导入名单以便迁移")
            body = self._mk_scroll_container(page)
        else:
            body = parent
        dark = self.C

        # 节1：一键备份 / 恢复
        sec, cb = self._mk_card(body, "配置备份与恢复",
            "备份包含：基准快照、锁定配置、黑白名单、识别库与防护记录；恢复后建议重启程序生效")
        ops = tk.Frame(cb, bg=dark["card"])
        ops.pack(fill="x", pady=(0, 6))
        self._mk_button(ops, "一键备份配置", self._cfg_backup, kind="primary", small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(ops, "从备份恢复", self._cfg_restore, small_adapt=True).pack(side="left")
        self._cfg_status = tk.Label(cb, text="尚未操作。点击「一键备份配置」打包全部设置；「从备份恢复」导入先前备份。",
                                    font=("微软雅黑", 9), fg=dark["text2"], bg=dark["card"],
                                    anchor="w", justify="left", wraplength=620)
        self._cfg_status.pack(fill="x", pady=(4, 0))

        # 节2：黑白名单迁移
        sec2, cb2 = self._mk_card(body, "黑白名单迁移",
            "导出当前白名单/黑名单/锁定配置为 JSON 文件，可在其他电脑上导入")
        ops2 = tk.Frame(cb2, bg=dark["card"])
        ops2.pack(fill="x", pady=(0, 6))
        self._mk_button(ops2, "导出名单与锁定", self._cfg_export_lists, small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(ops2, "导入名单与锁定", self._cfg_import_lists, small_adapt=True).pack(side="left")

        # 节3：当前配置概览
        sec3, cb3 = self._mk_card(body, "当前配置概览",
            "实时统计当前受保护范围与运行配置规模")
        self._cfg_overview = tk.Text(cb3, font=("Consolas", 9), height=10, wrap="word",
                                     bg=dark["btn"], fg=dark["text"], relief="flat",
                                     highlightthickness=0, state="disabled")
        self._cfg_overview.pack(fill="x")
        self._cfg_refresh_overview()

    def _cfg_refresh_overview(self):
        """刷新当前配置概览（无副作用，仅读取统计）"""
        try:
            cfg = self.baseline_mgr.config or {}
            locked = cfg.get("locked_defaults", {}) or {}
            wl_ext = cfg.get("whitelist_exts", []) or []
            wl_prog = cfg.get("whitelist_programs", []) or []
            bl_prog = cfg.get("blacklist_programs", []) or []
            baseline = self.baseline_mgr.baseline or {}
            # 识别库条数 = 内置库（含用户扩展）总数，而非旧 program_names.json 快照条数
            n_names = len(_KNOWN_PROGID_MAP)
            lines = [
                f"基准规模      : {len(baseline)} 个扩展名（基准时间: {cfg.get('baseline_time', '无')}）",
                f"单扩展名锁定  : {len(locked)} 个",
                f"白名单扩展名  : {len(wl_ext)} 个",
                f"白名单程序    : {len(wl_prog)} 个（{'、'.join(str(x) for x in wl_prog[:6])}{'…' if len(wl_prog) > 6 else ''}）",
                f"黑名单程序    : {len(bl_prog)} 个",
                f"识别库        : {n_names} 条软件名称",
                f"运行模式      : {cfg.get('operation_mode', 'normal')}    弹窗: {'开' if cfg.get('show_popup', True) else '关'}",
                f"默认权限级别  : {cfg.get('default_permission', 't')}    审计级别: {cfg.get('audit_level', 'normal')}",
                f"基准保留版本  : {cfg.get('history_versions', MAX_HISTORY_VERSIONS)} 份",
            ]
            self._cfg_overview.configure(state="normal")
            self._cfg_overview.delete("1.0", tk.END)
            self._cfg_overview.insert(tk.END, "\n".join(lines) + "\n")
            self._cfg_overview.configure(state="disabled")
        except Exception as e:
            logger.warning(f"刷新配置概览失败: {e}")

    def _cfg_backup(self):
        """一键备份配置：打包 config/baseline/识别库/防护记录 到用户选择的 zip"""
        try:
            import zipfile
            from datetime import datetime as _dt
            stamp = _dt.now().strftime("%Y%m%d-%H%M%S")
            path = filedialog.asksaveasfilename(
                title="备份配置", defaultextension=".zip",
                initialdir=_safe_filedialog_dir(),
                initialfile=f"OPSTconfig-backup-{stamp}.zip",
                filetypes=[("ZIP压缩包", "*.zip"), ("所有文件", "*.*")])
            if not path:
                return
            ud = USERDATA_DIR
            files = []
            for name in ("config.json", "baseline.json", "program_names.json", "change_history.json", "protector.log"):
                fp = os.path.join(ud, name)
                if os.path.exists(fp):
                    files.append(fp)
            hist = os.path.join(ud, "baseline_history")
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                for fp in files:
                    z.write(fp, os.path.join("userdata", os.path.basename(fp)))
                if os.path.isdir(hist):
                    for root, _, fs in os.walk(hist):
                        for f in fs:
                            full = os.path.join(root, f)
                            z.write(full, os.path.join("userdata", "baseline_history", f))
                z.writestr("backup_info.txt",
                           f"OPSTcontroller v{APP_VERSION} 配置备份\n时间: {_dt.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                           f"包含: {'、'.join(os.path.basename(f) for f in files)}\n")
            self._cfg_status.config(text=f"备份完成，已保存到:\n{path}", fg=self.C["success"])
            self._append_log(f"配置备份完成: {path}", "success")
        except Exception as e:
            self._cfg_status.config(text=f"备份失败: {e}", fg=self.C["error"])
            messagebox.showerror(APP_NAME, f"备份失败: {e}")

    def _cfg_restore(self):
        """从备份 zip 恢复配置（先备份当前，再解压覆盖；提示重启生效）"""
        try:
            import zipfile
            path = filedialog.askopenfilename(
                title="选择配置备份",
                initialdir=_safe_filedialog_dir(),
                filetypes=[("ZIP压缩包", "*.zip"), ("所有文件", "*.*")])
            if not path:
                return
            # 先备份当前配置（防误操作）
            try:
                ud = USERDATA_DIR
                cur = os.path.join(ud, "config.json")
                if os.path.exists(cur):
                    import shutil
                    shutil.copy2(cur, os.path.join(ud, "config.before_restore.json"))
            except Exception:
                pass
            with zipfile.ZipFile(path, "r") as z:
                bad = z.testzip()
                if bad is not None:
                    raise IOError(f"备份包损坏（{bad}）")
                names = z.namelist()
                if not any(n.endswith("config.json") for n in names):
                    raise IOError("该备份包不包含 config.json，不是有效的配置备份")
                # 路径穿越防护：拒绝绝对路径与 .. 逃逸，只允许 userdata/ 前缀
                import posixpath as _pp
                for n in names:
                    if n.startswith("/") or ".." in _pp.normpath(n).split("/"):
                        raise IOError(f"备份包含非法路径条目: {n}，已中止恢复")
                z.extractall(USERDATA_DIR)
            # 恢复后重载内存配置与基准
            try:
                self.baseline_mgr.load()
                self._refresh_locked_ext_list()
                self._cfg_refresh_overview()
            except Exception as e:
                logger.warning(f"恢复后重载配置失败: {e}")
            self._cfg_status.config(
                text=f"已从备份恢复配置，建议重启程序使全部设置生效（当前内存已重载）", fg=self.C["success"])
            self._append_log(f"已从备份恢复配置: {path}", "success")
        except Exception as e:
            self._cfg_status.config(text=f"恢复失败: {e}", fg=self.C["error"])
            messagebox.showerror(APP_NAME, f"恢复失败: {e}")

    def _cfg_export_lists(self):
        """导出白名单/黑名单/锁定配置为 JSON（用于迁移）"""
        try:
            cfg = self.baseline_mgr.config or {}
            payload = {
                "export_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "app_version": APP_VERSION,
                "whitelist_exts": cfg.get("whitelist_exts", []),
                "whitelist_programs": cfg.get("whitelist_programs", []),
                "blacklist_programs": cfg.get("blacklist_programs", []),
                "locked_defaults": cfg.get("locked_defaults", {}),
            }
            path = filedialog.asksaveasfilename(
                title="导出名单与锁定", defaultextension=".json",
                initialdir=_safe_filedialog_dir(),
                initialfile="opst-lists-export.json",
                filetypes=[("JSON文件", "*.json"), ("所有文件", "*.*")])
            if not path:
                return
            with open(path, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            self._cfg_status.config(text=f"名单已导出:\n{path}", fg=self.C["success"])
            self._append_log(f"已导出名单与锁定配置: {path}", "success")
        except Exception as e:
            self._cfg_status.config(text=f"导出失败: {e}", fg=self.C["error"])
            messagebox.showerror(APP_NAME, f"导出失败: {e}")

    def _cfg_import_lists(self):
        """导入白名单/黑名单/锁定配置 JSON（合并导入，不删除现有项）"""
        try:
            path = filedialog.askopenfilename(
                title="选择名单导出文件",
                initialdir=_safe_filedialog_dir(),
                filetypes=[("JSON文件", "*.json"), ("所有文件", "*.*")])
            if not path:
                return
            with open(path, "r", encoding="utf-8") as f:
                payload = json.load(f)
            if not isinstance(payload, dict) or "export_time" not in payload:
                raise IOError("该文件不是有效的名单导出文件")
            cfg = self.baseline_mgr.config
            for key in ("whitelist_exts", "whitelist_programs", "blacklist_programs"):
                vals = payload.get(key, []) or []
                cur = cfg.setdefault(key, [])
                for v in vals:
                    if v not in cur:
                        cur.append(v)
            ld = payload.get("locked_defaults", {}) or {}
            locked = cfg.setdefault("locked_defaults", {})
            for ext, progid in ld.items():
                if ext not in locked:
                    locked[ext] = progid
            self.baseline_mgr.save_config()
            self._cfg_refresh_overview()
            self._cfg_status.config(
                text=f"导入完成（合并方式）: 白名单扩展名{len(cfg.get('whitelist_exts', []))}个 / 白名单程序{len(cfg.get('whitelist_programs', []))}个 / 锁定{len(locked)}个",
                fg=self.C["success"])
            self._append_log(f"已导入名单与锁定配置: {path}", "success")
        except Exception as e:
            self._cfg_status.config(text=f"导入失败: {e}", fg=self.C["error"])
            messagebox.showerror(APP_NAME, f"导入失败: {e}")

    def _show_settings(self):
        """设置对话框（兼容旧调用）：直接切换到主窗口「设置」页"""
        self._select_nav("settings")

    def _open_baseline_download(self):
        """打开项目主页（默认基准说明与导入方式）"""
        url = "https://github.com/TXZDMM/OPSTController"
        opened = False
        # 方法1：用explorer.exe打开（TI下最可靠，利用用户态已运行的explorer）
        try:
            import subprocess
            _popen(['explorer.exe', url], creationflags=0x08000000)
            opened = True
        except Exception:
            pass
        # 方法2：ShellExecuteW兜底
        if not opened:
            try:
                ctypes.windll.shell32.ShellExecuteW(None, "open", url, None, None, 1)
                opened = True
            except Exception:
                pass
        if opened:
            self._append_log("已打开项目主页（基准说明）", "info")
        else:
            self._append_log("打开浏览器失败，请手动访问", "error")
            messagebox.showinfo(APP_NAME, f"请手动复制访问:\n{url}")

    def _load_baseline_from_file(self, parent_win):
        """从文件加载基准（严格校验格式）"""
        from tkinter import filedialog
        path = filedialog.askopenfilename(
            title="选择基准文件",
            initialdir=_safe_filedialog_dir(),
            filetypes=[("JSON文件", "*.json"), ("所有文件", "*.*")],
            parent=parent_win
        )
        if not path:
            return
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except Exception as e:
            messagebox.showerror(APP_NAME, f"文件读取失败: {e}")
            return
        # 严格校验：必须是dict，key必须以.开头，value必须是含7项保护字段的dict
        if not isinstance(data, dict) or len(data) == 0:
            messagebox.showerror(APP_NAME, "文件格式不正确：不是有效的基准数据。")
            return
        valid_exts = 0
        required_keys = {"root", "path", "name", "value", "type"}
        for ext, items in data.items():
            if not isinstance(ext, str) or not ext.startswith("."):
                messagebox.showerror(APP_NAME, f"文件格式不正确：扩展名'{ext}'无效。")
                return
            if not isinstance(items, dict):
                messagebox.showerror(APP_NAME, f"文件格式不正确：{ext}的数据不是字典。")
                return
            # 每个扩展名至少应有hkcr_ext项
            if "hkcr_ext" not in items:
                messagebox.showerror(APP_NAME, f"文件格式不正确：{ext}缺少hkcr_ext项。")
                return
            for item_key, item_val in items.items():
                if not isinstance(item_val, dict) or not required_keys.issubset(item_val.keys()):
                    messagebox.showerror(APP_NAME, f"文件格式不正确：{ext}的{item_key}项字段缺失。")
                    return
            valid_exts += 1
        if valid_exts == 0:
            messagebox.showerror(APP_NAME, "文件中没有有效的扩展名数据。")
            return
        # 校验通过，加载
        self.baseline_mgr._push_history()
        self.baseline_mgr.baseline = data
        self.baseline_mgr.save()
        self.baseline_mgr.config["initialized"] = True
        self.baseline_mgr.save_config()
        self._refresh_status()
        self._append_log(f"已从文件加载基准: {os.path.basename(path)} ({valid_exts}个扩展名)", "success")
        parent_win.destroy()

    def _reset_popup_timeout_reason(self):
        """10秒无新增更改后，恢复到正常配置的弹窗超时。"""
        self._popup_last_reason = None
        if self._popup_timeout_reset_after is not None:
            try:
                self.root.after_cancel(self._popup_timeout_reset_after)
            except Exception:
                pass
            self._popup_timeout_reset_after = None

    def _export_audit_log(self):
        """导出审计记录 JSON"""
        from tkinter import filedialog
        path = filedialog.asksaveasfilename(
            title="导出审计日志",
            defaultextension=".json",
            initialdir=_safe_filedialog_dir(),
            filetypes=[("JSON文件", "*.json"), ("所有文件", "*.*")],
            initialfile="opst_audit_log.json",
        )
        if not path:
            return
        try:
            ok = self.change_history.export_records(path)
            if ok:
                self._append_log(f"审计日志已导出: {path}", "success")
                messagebox.showinfo(APP_NAME, f"审计日志已导出至:\n{path}")
        except Exception as e:
            self._append_log(f"导出审计日志失败: {e}", "error")
            messagebox.showerror(APP_NAME, f"导出失败: {e}")

    def _show_notification(self, ext, mismatches, recover_result, extra_timeout=0, ask_first=False):
        """监控线程调用：在主线程显示右下角通知。
        支持两种批量弹窗模式：
        - simultaneous（同时）：所有弹窗同时弹出，各自独立计时
        - single（单个，默认）：队列式，一次只显示最上面一个，只有它计时；
          上一个超时自动阻止→下一个缩短为2秒；10秒内无新更改时恢复正常超时
        批量合并：同一进程5秒内篡改≥3个扩展名时，合并为一个批量弹窗
        ask_first=True：先询问模式（检测后先弹窗，同意才更新基准、超时才恢复）"""
        if threading.current_thread() is not threading.main_thread():
            self.root.after(0, self._show_notification, ext, mismatches, recover_result, extra_timeout, ask_first)
            return

        # 持续篡改模式下，静默恢复且不弹窗，避免重复打扰
        if self.monitor is not None and self.monitor.persistent_tracker.is_persistent(ext):
            self._append_log(f"{ext} 处于持续篡改观察中，静默恢复且不弹窗", "warn")
            return

        mode = self.baseline_mgr.config.get("operation_mode", "normal")
        if mode in ("quiet", "game", "demo", "silent", "paused"):
            self._append_log(f"{ext} 当前运行模式={mode}，已压制弹窗提醒，继续静默阻止。", "warn")
            if mode == "paused":
                self._append_log(f"{ext} 暂停保护模式已启用，实时监测已临时停用。", "warn")
            return

        # 检查是否弹窗
        show_popup = self.baseline_mgr.config.get("show_popup", True)
        if not show_popup:
            self._append_log(f"{ext} 检测到更改，静默阻止（弹窗已关闭）", "warn")
            return

        # 检查是否暂停弹窗
        if time.time() < self._popup_paused_until:
            self._append_log(f"{ext} 弹窗暂停中，静默阻止", "warn")
            return

        # 白名单检查：白名单扩展名或白名单程序 → 自动允许
        whitelist_exts = self.baseline_mgr.config.get("whitelist_exts", [])
        whitelist_programs = self.baseline_mgr.config.get("whitelist_programs", [])
        # 识别篡改者
        _tamperer_for_whitelist = None
        for key, bl_val, cur_val, _ in mismatches:
            if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and cur_val:
                _tamperer_for_whitelist, _ = identify_tamperer(cur_val)
                break
        # 检查扩展名白名单（统一带点规范化比较，兼容历史无点存量）
        _wl_norm = {str(e).lower() if str(e).startswith(".") else "." + str(e).lower() for e in whitelist_exts}
        if ext.lower() in _wl_norm:
            self.baseline_mgr.update_extension(ext)
            self.engine.clear_cooldown(ext)
            self.engine.allowed_this_cycle.add(ext)
            if self.monitor is not None:
                self.monitor.persistent_tracker.clear_ext_history(ext)
            self._append_log(f"{ext} 在白名单扩展名中，自动允许更改", "success")
            self.root.after(10000, lambda: self.engine.allowed_this_cycle.discard(ext))
            return
        # 检查程序白名单
        if _tamperer_for_whitelist and _tamperer_for_whitelist in whitelist_programs:
            self.baseline_mgr.update_extension(ext)
            self.engine.clear_cooldown(ext)
            self.engine.allowed_this_cycle.add(ext)
            if self.monitor is not None:
                self.monitor.persistent_tracker.clear_ext_history(ext)
            self._append_log(f"{ext} 被白名单程序[{_tamperer_for_whitelist}]更改，自动允许", "success")
            self.root.after(10000, lambda: self.engine.allowed_this_cycle.discard(ext))
            return

        # 识别篡改者
        tamperer_name = None
        for key, bl_val, cur_val, _ in mismatches:
            if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and cur_val:
                tamperer_name, _ = identify_tamperer(cur_val)
                break
        tamperer_key = tamperer_name if tamperer_name else "__unknown__"

        # ask_first 先询问模式：立即显示单个弹窗，不进批量队列。
        # 否则弹窗延迟5秒，监控下一轮重复检测会先判"持续篡改"并静默恢复，
        # 用户来不及点"单次同意"（18:29:35→18:29:37 BH3 实锤）。
        if ask_first:
            self._show_single_notification(ext, mismatches, recover_result, extra_timeout, ask_first)
            return

        # 批量合并：加入队列
        if tamperer_key not in self._batch_queue:
            self._batch_queue[tamperer_key] = []
        self._batch_queue[tamperer_key].append((ext, mismatches, recover_result))

        # 如果已有≥3个，立即触发批量弹窗
        if len(self._batch_queue[tamperer_key]) >= 3:
            self._trigger_batch_popup(tamperer_key)
            return

        # 否则启动/重置5秒定时器
        if self._batch_timer is not None:
            try:
                self.root.after_cancel(self._batch_timer)
            except Exception:
                pass
        self._batch_timer = self.root.after(5000, lambda: self._flush_batch_queue())

        self._append_log(f"{ext} 已加入批量队列（{tamperer_name}，当前{len(self._batch_queue[tamperer_key])}个）", "info")
        return

    def _flush_batch_queue(self):
        """5秒无新增后，检查每个篡改者的队列，≥3个弹批量弹窗，<3个弹单个弹窗"""
        self._batch_timer = None
        for tamperer_key in list(self._batch_queue.keys()):
            items = self._batch_queue.pop(tamperer_key, [])
            if not items:
                continue
            if len(items) >= 3:
                # 批量弹窗
                tamperer_name = items[0][1] and None
                # 从第一个item的mismatches中获取tamperer_name
                for key, bl_val, cur_val, _ in items[0][1]:
                    if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and cur_val:
                        tamperer_name, _ = identify_tamperer(cur_val)
                        break
                self._show_batch_popup(tamperer_name, items)
            else:
                # 逐个弹单个弹窗
                for ext, mismatches, recover_result in items:
                    self._show_single_notification(ext, mismatches, recover_result)

    def _trigger_batch_popup(self, tamperer_key):
        """立即触发某个篡改者的批量弹窗"""
        items = self._batch_queue.pop(tamperer_key, [])
        if not items:
            return
        tamperer_name = None
        for key, bl_val, cur_val, _ in items[0][1]:
            if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and cur_val:
                tamperer_name, _ = identify_tamperer(cur_val)
                break
        self._show_batch_popup(tamperer_name, items)

    def _show_batch_popup(self, tamperer_name, items):
        """显示批量弹窗"""
        if self._batch_popup_active:
            # 已有批量弹窗，加入队列
            for ext, mismatches, recover_result in items:
                self._popup_queue.append((ext, mismatches, recover_result, 0, False))
            return
        self._batch_popup_active = True
        self._append_log(f"批量弹窗：{tamperer_name} 更改了 {len(items)} 个扩展名", "warn")

        def on_block_all(tname, its):
            self._batch_popup_active = False
            for ext, mismatches, recover_result in its:
                self._append_log(f"  {ext}: 已阻止", "success")
                # 记录历史
                changes = []
                for key, bl_val, cur_val, _ in mismatches:
                    label = ProtectionEngine.ITEM_LABELS.get(key, key)
                    changes.append({"item": label, "old": str(bl_val), "new": str(cur_val)})
                s, f, _ = recover_result
                result = "success" if f == 0 else ("partial" if s > 0 else "fail")
                self.change_history.add_record(ext, tname, changes, "auto_blocked", result)
            self._append_log(f"批量阻止完成，共 {len(its)} 项", "success")
            self._process_remaining_batch()

        def on_allow_all(tname, its):
            self._batch_popup_active = False
            for ext, mismatches, recover_result in its:
                self.baseline_mgr.update_extension(ext)
                self.engine.clear_cooldown(ext)
                self.engine.allowed_this_cycle.add(ext)
                if self.monitor is not None:
                    self.monitor.persistent_tracker.clear_ext_history(ext)
                    # 批量允许=同意所有更改：解除锁定状态+解锁注册表键
                    try:
                        self.monitor.persistent_tracker.clear_locked(ext)
                        bl = self.baseline_mgr.baseline.get(ext, {})
                        prog_id = _get_prog_id_from_baseline(bl)
                        ok_cnt, total, dets = unlock_all_protected_keys(ext, prog_id)
                        if ok_cnt > 0:
                            self._append_log(f"  已解除 {ext} 的锁定（{ok_cnt}/{total}位置）。", "info")
                            log_event(ext, "解锁", "成功", f"批量允许后解除锁定 {ok_cnt}/{total}位置")
                    except Exception as e:
                        self._append_log(f"解除 {ext} 锁定失败: {e}", "error")
                changes = []
                for key, bl_val, cur_val, _ in mismatches:
                    label = ProtectionEngine.ITEM_LABELS.get(key, key)
                    changes.append({"item": label, "old": str(bl_val), "new": str(cur_val)})
                self.change_history.add_record(ext, tname, changes, "user_consent", "success")
                self._append_log(f"  {ext}: 已允许", "info")
            self._append_log(f"批量允许完成，共 {len(its)} 项", "info")
            self._process_remaining_batch()

        def on_view_onebyone(tname, its):
            self._batch_popup_active = False
            # 加入单个弹窗队列
            for ext, mismatches, recover_result in its:
                self._popup_queue.append((ext, mismatches, recover_result, 0))
            if not self.active_toasts:
                self._process_popup_queue()

        def on_pause():
            self._batch_popup_active = False
            self._popup_paused_until = time.time() + 300
            self._append_log("弹窗已暂停5分钟，期间静默阻止", "warn")
            # 清空所有队列
            self._batch_queue.clear()
            self._popup_queue.clear()

        def on_close(tname, its):
            self._batch_popup_active = False
            # 关闭等同全部阻止
            for ext, mismatches, recover_result in its:
                changes = []
                for key, bl_val, cur_val, _ in mismatches:
                    label = ProtectionEngine.ITEM_LABELS.get(key, key)
                    changes.append({"item": label, "old": str(bl_val), "new": str(cur_val)})
                s, f, _ = recover_result
                result = "success" if f == 0 else ("partial" if s > 0 else "fail")
                self.change_history.add_record(ext, tname, changes, "auto_blocked", result)
            self._append_log(f"批量弹窗关闭，已阻止 {len(its)} 项", "warn")
            self._process_remaining_batch()

        toast = BatchNotificationToast(self.root, tamperer_name, items,
                                       on_block_all, on_allow_all, on_view_onebyone, on_pause, on_close,
                                       self._show_main_window)

    def _process_remaining_batch(self):
        """处理剩余的批量队列"""
        if self._batch_queue:
            self.root.after(300, self._flush_batch_queue)

    def _show_single_notification(self, ext, mismatches, recover_result, extra_timeout=0, ask_first=False):
        """显示单个弹窗（原_show_notification的核心逻辑）。ask_first=True：检测后先弹窗询问，
        用户点"单次同意"→更新基准(新值生效)；超时/关闭→自动恢复基准。"""
        # 先询问模式去重：同一扩展名已有待处理弹窗时，不再重复入队（监控每2秒轮询会重复触发）
        if ask_first:
            try:
                if ext in self._pending_ask:
                    return
                # 弹窗骚扰上限：同扩展名连续弹窗（用户均未同意）达阈值后
                # 自动转静默阻止（后台恢复+记录，不再弹窗打扰）。
                # 持续篡改对抗场景（外部程序反复改、用户不干预）下避免无限弹窗刷屏
                try:
                    if self._popup_count.get(ext, 0) >= self.POPUP_LIMIT:
                        self._append_log(f"{ext} 弹窗已达上限（{self.POPUP_LIMIT}次未同意），自动转静默阻止", "warn")
                        log_event(ext, "弹窗", "静默", f"连续{self.POPUP_LIMIT}次未同意,转静默阻止")
                        # 加入待处理集合：静默恢复期间防止监控轮询重复触发恢复线程
                        self._pending_ask.add(ext)
                        if self.monitor is not None:
                            def _silent_recover(_ext=ext, _mm=mismatches):
                                try:
                                    self.monitor._recover_with_verify(_ext, _mm)
                                finally:
                                    try:
                                        self._pending_ask.discard(_ext)
                                    except Exception:
                                        pass
                            threading.Thread(target=_silent_recover, daemon=True).start()
                        else:
                            try:
                                self._pending_ask.discard(ext)
                            except Exception:
                                pass
                        return
                except Exception:
                    pass
                self._pending_ask.add(ext)
            except Exception:
                pass
        popup_mode = self.baseline_mgr.config.get("batch_popup_mode", "single")

        # 构造更改详情列表（用于历史记录）
        changes_for_history = []
        for key, bl_val, cur_val, _ in mismatches:
            label = ProtectionEngine.ITEM_LABELS.get(key, key)
            changes_for_history.append({"item": label, "old": str(bl_val), "new": str(cur_val)})

        def on_consent(extension):
            self.baseline_mgr.update_extension(extension)
            self.engine.clear_cooldown(extension)
            self.engine.allowed_this_cycle.add(extension)
            if self.monitor is not None:
                self.monitor.persistent_tracker.clear_ext_history(extension)
                # 同意后必须解除锁定：清持续标记+锁定标记+解锁注册表ACL键，
                # 否则"用户都同意了还锁定"，且键被锁用户无法再更改
                try:
                    self.monitor.persistent_tracker.clear_locked(extension)
                    bl = self.baseline_mgr.baseline.get(extension, {})
                    prog_id = _get_prog_id_from_baseline(bl)
                    ok_cnt, total, dets = unlock_all_protected_keys(extension, prog_id)
                    if ok_cnt > 0:
                        self._append_log(f"已解除 {extension} 的锁定（{ok_cnt}/{total}位置），可自由更改。", "info")
                        log_event(extension, "解锁", "成功", f"用户同意后解除锁定 {ok_cnt}/{total}位置")
                except Exception as e:
                    self._append_log(f"解除 {extension} 锁定失败: {e}", "error")
            self.change_history.add_record(extension, tamperer_name, changes_for_history, "user_consent", "success")
            self._append_log(f"用户同意 {extension} 的更改，已更新基准并重置篡改计数。", "warn")
            log_event(extension, "更改", "已同意", "用户单次同意")
            self._popup_last_reason = "consent"  # 用户同意→下一个弹窗恢复正常超时
            # 用户同意：弹窗骚扰计数清零（同一扩展名重新获得弹窗资格）
            try:
                self._popup_count.pop(extension, None)
            except Exception:
                pass
            self.root.after(10000, lambda: self.engine.allowed_this_cycle.discard(extension))
            # 清除"待询问"标记，允许后续再次检测时重新弹窗
            try:
                if ask_first and self._pending_ask is not None:
                    self._pending_ask.discard(extension)
            except Exception:
                pass
            # 同意后独立进程二次检测（用户视角确认更改真实生效；后台执行不阻塞 UI）
            try:
                def _post_consent_verify(_ext=extension):
                    _vok, _vrep = interactive_verify_ext(_ext)
                    if _vrep and isinstance(_vrep, dict):
                        _vi = _vrep.get("items", {})
                        _vuc = (_vi.get("userchoice_progid", {}) or {}).get("value")
                        _vhk = (_vi.get("hkcr_ext", {}) or {}).get("value")
                        _vbl = self.baseline_mgr.baseline.get(_ext, {}) or {}
                        _vexp = (_vbl.get("userchoice_progid", {}) or {}).get("value")
                        _vd = "通过" if (_vexp is not None and _vuc == _vexp) else "未通过"
                        log_event(_ext, "更改", "二次检测",
                                  f"用户视角UserChoice={_vuc} 期望={_vexp} HKCR默认={_vhk} 结果={_vd}")
                    else:
                        log_event(_ext, "更改", "二次检测", "独立进程派发失败/超时")
                threading.Thread(target=_post_consent_verify, daemon=True).start()
            except Exception:
                pass

        def on_close(toast):
            if toast in self.active_toasts:
                idx = self.active_toasts.index(toast)
                self.active_toasts.remove(toast)
                if popup_mode == "simultaneous":
                    # 关闭后，后面的弹窗向右移动填补空位
                    delta_x = NotificationToast.TOAST_WIDTH + 10
                    for t in self.active_toasts[idx:]:
                        t.move_right(delta_x)
            self._append_log(f"{toast.ext} 通知已关闭，保持恢复状态。", "info")
            # 先询问模式（ask_first）：仅当用户超时未操作时才自动恢复基准（默认阻止）。
            # 用户已点"单次同意"(consent)/"永久关闭"(forever)/"关闭1分钟"(pause_min)时
            # 不得再恢复——否则"用户都同意了还恢复"（18:38:38同意→18:38:43误恢复实锤）。
            if toast.ask_first and toast.close_reason == "timeout":
                try:
                    # 先恢复，恢复完成后再移除"待弹窗"标记：恢复期间监控线程若
                    # 检测到未恢复状态（仍是被篡改值）会被 _pending_ask 跳过，
                    # 不会重复累积持续篡改计数。此前先移除标记再恢复，恢复的
                    # 4.8 秒窗口内监控再次检测到"未恢复"→ record_change 计数+1
                    # → 达到阈值误判"持续篡改"→ BH3 锁定（日志 12:06:54 实锤）。
                    s2, f2, d2, v2 = self.monitor._recover_with_verify(toast.ext, toast.mismatches)
                    if self._pending_ask is not None:
                        self._pending_ask.discard(toast.ext)
                    if v2:
                        self._append_log(f"{toast.ext} 弹窗超时未处理，已自动恢复为基准关联。", "warn")
                        log_event(toast.ext, "恢复", "成功", "先询问弹窗超时自动恢复")
                    else:
                        self._append_log(f"{toast.ext} 弹窗超时自动恢复未通过验证: {'; '.join(d2) if d2 else '未知'}", "error")
                        log_event(toast.ext, "恢复", "失败", "先询问弹窗超时恢复未通过")
                except Exception as e:
                    self._append_log(f"{toast.ext} 超时恢复异常: {e}", "error")
            elif toast.ask_first:
                # 用户已操作（同意/暂停/永久关闭）：仅清除待询问标记，不恢复
                try:
                    if self._pending_ask is not None:
                        self._pending_ask.discard(toast.ext)
                except Exception:
                    pass
            # 记录更改历史：超时自动阻止
            if toast.close_reason == "timeout":
                s, f, _ = recover_result
                result = "success" if f == 0 else ("partial" if s > 0 else "fail")
                self.change_history.add_record(toast.ext, toast.tamperer_name, changes_for_history, "auto_blocked", result)
                self._popup_last_reason = "timeout"
                # 弹窗骚扰计数：超时未同意 → +1（达到 POPUP_LIMIT 后自动转静默）
                try:
                    self._popup_count[toast.ext] = self._popup_count.get(toast.ext, 0) + 1
                except Exception:
                    pass
                if self._popup_timeout_reset_after is not None:
                    try:
                        self.root.after_cancel(self._popup_timeout_reset_after)
                    except Exception:
                        pass
                self._popup_timeout_reset_after = self.root.after(10000, self._reset_popup_timeout_reason)
            else:
                self._popup_last_reason = toast.close_reason
            # 单个模式：记录关闭原因，处理队列中下一个
            if popup_mode == "single":
                if self._popup_queue:
                    self.root.after(300, self._process_popup_queue)
                else:
                    self._popup_queue_active = False

        def on_pause_min(extension):
            """关闭弹窗1分钟：暂停弹窗提醒60秒，期间静默阻止"""
            self._popup_paused_until = time.time() + 60
            # 先询问模式：暂停=静默阻止，立即恢复基准并清除待询问标记
            if toast.ask_first:
                try:
                    # 同 on_close 竞态修复：先恢复再移除待弹窗标记
                    s2, f2, d2, v2 = self.monitor._recover_with_verify(extension, toast.mismatches)
                    if self._pending_ask is not None:
                        self._pending_ask.discard(extension)
                    if v2:
                        self._append_log(f"{extension} 已恢复为基准关联（弹窗暂停1分钟）。", "warn")
                    else:
                        self._append_log(f"{extension} 恢复未通过验证: {'; '.join(d2) if d2 else '未知'}", "error")
                except Exception as e:
                    self._append_log(f"{extension} 暂停时恢复异常: {e}", "error")
            self._append_log(f"{extension} 弹窗已关闭1分钟，期间静默阻止", "warn")
            log_event(extension, "弹窗", "暂停1分钟", "用户选择关闭弹窗1分钟")

        def on_forever(extension):
            """永久关闭：该扩展名永久忽略（加入白名单），不再弹窗与阻止"""
            try:
                if ask_first and self._pending_ask is not None:
                    self._pending_ask.discard(extension)
            except Exception:
                pass
            whitelist = self.baseline_mgr.config.get("whitelist_exts", [])
            if not any(e.lower() == extension.lower() for e in whitelist):
                whitelist.append(extension)
                self.baseline_mgr.config["whitelist_exts"] = whitelist
                try:
                    self.baseline_mgr.save_config()  # 白名单属 config，必须落盘 config.json
                except Exception:
                    pass
                # 实时刷新设置页白名单 Listbox（若已构建），不重建页面
                try:
                    lb = getattr(self, "_wl_ext_listbox", None)
                    if lb is not None and lb.winfo_exists():
                        existing = [lb.get(i).lower() for i in range(lb.size())]
                        if extension.lower() not in existing:
                            lb.insert(tk.END, extension)
                except Exception:
                    pass
            self.baseline_mgr.update_extension(extension)
            self.engine.clear_cooldown(extension)
            self.engine.allowed_this_cycle.add(extension)
            if self.monitor is not None:
                self.monitor.persistent_tracker.clear_ext_history(extension)
                # 永久忽略=接受当前关联，同样解除锁定让用户可自由更改
                try:
                    self.monitor.persistent_tracker.clear_locked(extension)
                    bl = self.baseline_mgr.baseline.get(extension, {})
                    prog_id = _get_prog_id_from_baseline(bl)
                    ok_cnt, total, dets = unlock_all_protected_keys(extension, prog_id)
                    if ok_cnt > 0:
                        self._append_log(f"已解除 {extension} 的锁定（{ok_cnt}/{total}位置）。", "info")
                        log_event(extension, "解锁", "成功", "永久忽略后解除锁定")
                except Exception as e:
                    self._append_log(f"解除 {extension} 锁定失败: {e}", "error")
            self.change_history.add_record(extension, tamperer_name, changes_for_history, "forever_ignore", "success")
            self._append_log(f"已永久关闭 {extension} 的弹窗提醒（已加入白名单，不再阻止）。如需恢复，请到「设置→白名单」删除该扩展名", "warn")
            log_event(extension, "更改", "永久忽略", "用户永久关闭弹窗")

        # 单个模式：如果当前有活动弹窗，加入队列不立即显示
        if popup_mode == "single" and self.active_toasts:
            self._popup_queue.append((ext, mismatches, recover_result, extra_timeout, ask_first))
            self._append_log(f"{ext} 已加入弹窗队列（当前{len(self._popup_queue)}个等待）", "info")
            return

        # 识别篡改者
        tamperer_name = None
        for key, bl_val, cur_val, _ in mismatches:
            if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and cur_val:
                tamperer_name, _ = identify_tamperer(cur_val)
                break

        # 计算超时时间
        if popup_mode == "single" and self._popup_last_reason == "timeout":
            timeout = 6  # 上一个超时自动阻止 → 下一个缩短为6秒（用户反馈2秒太短）
            self._append_log(f"上一个弹窗超时自动阻止，本次弹窗超时缩短为6秒", "info")
        else:
            _cfg_timeout = self.baseline_mgr.config.get("block_timeout", NOTIFY_TIMEOUT)
            if _cfg_timeout < 1: _cfg_timeout = 1
            elif _cfg_timeout > 180: _cfg_timeout = 180
            timeout = _cfg_timeout + extra_timeout
            if extra_timeout > 0:
                self._append_log(f"批量篡改防护生效，本次弹窗自动阻止时间+{extra_timeout}秒", "info")

        # 同时模式：向右水平扩展（不重叠）；单个模式：固定位置
        if popup_mode == "simultaneous":
            stack_count = len(self.active_toasts)
            y_offset = 0
            x_offset = stack_count * (NotificationToast.TOAST_WIDTH + 10)
        else:
            y_offset = 0
            x_offset = 0

        toast = NotificationToast(self.root, ext, mismatches, recover_result,
                                  on_consent, on_close, on_pause_min, on_forever,
                                  self._show_main_window,
                                  y_offset=y_offset, x_offset=x_offset, timeout=timeout,
                                  tamperer_name=tamperer_name, ask_first=ask_first)
        self.active_toasts.append(toast)
        self._popup_queue_active = True

    def _process_popup_queue(self):
        """单个模式：从队列取出下一个弹窗显示"""
        if not self._popup_queue:
            self._popup_queue_active = False
            # 不重置_popup_last_reason，保留到下一个弹窗使用
            return
        ext, mismatches, recover_result, extra_timeout, ask_first = self._popup_queue.pop(0)
        # 递归调用_show_notification，此时active_toasts为空，会直接显示
        self._show_notification(ext, mismatches, recover_result, extra_timeout, ask_first)

    def _append_log(self, msg, level="info"):
        # 线程安全：非主线程调用时通过 after 调度到主线程
        if threading.current_thread() is not threading.main_thread():
            self.root.after(0, self._append_log, msg, level)
            return
        timestamp = datetime.now().strftime("%H:%M:%S")
        # 行数上限：防止长时间运行后 Text 控件无限增长导致界面卡顿
        MAX_LOG_LINES = 1500
        for box in (self.log_text, getattr(self, "status_output", None)):
            if box is None:
                continue
            try:
                box.configure(state="normal")
                box.insert("end", f"[{timestamp}] {msg}\n", level)
                try:
                    line_count = int(box.index("end-1c").split(".")[0])
                    if line_count > MAX_LOG_LINES:
                        # 超出上限：删除最早的一行（O(1) 级删除，避免全量重建）
                        box.delete("1.0", "2.0")
                except Exception:
                    pass
                box.see("end")
                box.configure(state="disabled")
            except Exception:
                pass

    def run(self):
        self.root.mainloop()


# ============================================================
# 单实例检测 + 自启动 + 激活已有实例
# ============================================================
def create_single_instance_mutex():
    """创建命名互斥体，返回 (mutex_handle, is_first_instance)"""
    mutex = _CreateMutexW(None, False, MUTEX_NAME)
    is_first = (ctypes.get_last_error() != 183)  # 183 = ERROR_ALREADY_EXISTS
    return mutex, is_first


def activate_existing_instance():
    """第二个实例启动时，通过命名事件通知已有实例显示主窗口，然后退出。
    命名事件比 FindWindowW 更可靠（不依赖窗口标题，对隐藏窗口有效）。"""
    if signal_show_window():
        sys.exit(0)
    # 事件方式失败，尝试 FindWindowW 兜底
    user32 = ctypes.WinDLL('user32', use_last_error=True)
    user32.FindWindowW.restype = ctypes.c_void_p
    user32.ShowWindow.restype = ctypes.c_int
    user32.SetForegroundWindow.restype = ctypes.c_int
    hwnd = user32.FindWindowW(None, f"{APP_NAME} v{APP_VERSION}")
    if hwnd:
        user32.ShowWindow(hwnd, 5)  # SW_SHOW
        user32.SetForegroundWindow(hwnd)
        sys.exit(0)
    # 完全找不到：可能残留互斥体，释放并正常启动
    return None


def create_exit_event():
    """创建退出信号事件（自动重置），返回句柄"""
    _CreateEventW = kernel32.CreateEventW
    _CreateEventW.restype = ctypes.c_void_p
    _CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
    # bManualReset=False(自动重置), bInitialState=False
    return _CreateEventW(None, False, False, EXIT_EVENT_NAME)


def signal_exit():
    """设置退出事件，通知运行中的实例退出。返回是否成功"""
    _OpenEventW = kernel32.OpenEventW
    _OpenEventW.restype = ctypes.c_void_p
    _OpenEventW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
    _SetEvent = kernel32.SetEvent
    _SetEvent.restype = ctypes.c_int
    _SetEvent.argtypes = [ctypes.c_void_p]
    _CloseHandle = kernel32.CloseHandle
    _CloseHandle.restype = ctypes.c_int
    _CloseHandle.argtypes = [ctypes.c_void_p]
    EVENT_MODIFY_STATE = 0x0002
    h = _OpenEventW(EVENT_MODIFY_STATE, False, EXIT_EVENT_NAME)
    if h:
        _SetEvent(h)
        _CloseHandle(h)
        return True
    return False


def check_exit_event(hEvent):
    """检查退出事件是否被触发。返回 True 表示收到退出信号"""
    if not hEvent:
        return False
    WAIT_OBJECT_0 = 0
    WAIT_TIMEOUT = 258
    ret = _WaitForSingleObject(hEvent, 0)  # 0超时，不阻塞
    return ret == WAIT_OBJECT_0


def create_show_event():
    """创建显示窗口事件（自动重置）"""
    _CreateEventW = kernel32.CreateEventW
    _CreateEventW.restype = ctypes.c_void_p
    _CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
    return _CreateEventW(None, False, False, SHOW_EVENT_NAME)


def signal_show_window():
    """设置显示窗口事件，通知运行中的实例显示主窗口。返回是否成功"""
    _OpenEventW = kernel32.OpenEventW
    _OpenEventW.restype = ctypes.c_void_p
    _OpenEventW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
    _SetEvent = kernel32.SetEvent
    _SetEvent.restype = ctypes.c_int
    _SetEvent.argtypes = [ctypes.c_void_p]
    _CloseHandle = kernel32.CloseHandle
    _CloseHandle.restype = ctypes.c_int
    _CloseHandle.argtypes = [ctypes.c_void_p]
    EVENT_MODIFY_STATE = 0x0002
    h = _OpenEventW(EVENT_MODIFY_STATE, False, SHOW_EVENT_NAME)
    if h:
        _SetEvent(h)
        _CloseHandle(h)
        return True
    return False


def add_to_autostart():
    """添加到开机自启动（HKCU Run），返回 bool"""
    exe_path = None
    try:
        if getattr(sys, 'frozen', False):
            exe_path = sys.executable
        else:
            exe_path = os.path.abspath(sys.argv[0])
        key = winreg.OpenKey(HKCU, AUTOSTART_KEY, 0, winreg.KEY_SET_VALUE | KEY_READ_64)
        # 开机自启动带 --background 后台参数：纯后台运行（隐藏窗口，不出现任务栏）
        winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, f'"{exe_path}" --background')
        winreg.CloseKey(key)
        return True
    except OSError as e:
        logger.error(f"添加自启动失败(winreg): {e}")
        # 兜底：部分受限环境 winreg 打开被拒时改用 reg 命令
        # （/d 值内引号需以 \" 转义，reg 才能写入带引号的路径）
        try:
            import subprocess
            if exe_path is None:
                exe_path = sys.executable
            r = subprocess.run(
                ["reg", "add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                 "/v", APP_NAME, "/d", f'\\"{exe_path}\\" --background', "/f"],
                capture_output=True, text=True)
            return r.returncode == 0
        except Exception as e2:
            logger.error(f"添加自启动失败(reg兜底): {e2}")
            return False


def is_autostart_set():
    """检查是否已添加自启动（值必须带 --background 或旧版 -m 后台参数才算有效）"""
    try:
        key = winreg.OpenKey(HKCU, AUTOSTART_KEY, 0, KEY_READ_64)
        val, _ = winreg.QueryValueEx(key, APP_NAME)
        winreg.CloseKey(key)
        if not val:
            return False
        # 旧版本写入的裸路径（不带后台参数）视为未设置，启动时自动升级为带 --background 的启动项
        if "--background" not in str(val) and "-m" not in str(val):
            return False
        return True
    except OSError:
        return False


def remove_from_autostart():
    """从开机自启动移除，返回 bool"""
    try:
        key = winreg.OpenKey(HKCU, AUTOSTART_KEY, 0, winreg.KEY_SET_VALUE | KEY_READ_64)
        winreg.DeleteValue(key, APP_NAME)
        winreg.CloseKey(key)
        return True
    except OSError:
        # 兜底：reg 命令删除
        try:
            import subprocess
            r = subprocess.run(
                ["reg", "delete", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                 "/v", APP_NAME, "/f"],
                capture_output=True, text=True)
            return r.returncode == 0
        except Exception:
            return False


# ============================================================
# 管理员权限检查
# ============================================================
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def _kill_opst_except_self():
    """taskkill 所有 OPSTcontroller 进程（排除自身 PID）。
    修复：taskkill /IM 会误杀 --stop 实例自己，导致提权强杀流程中断。"""
    try:
        r = _run(['tasklist', '/FI', 'IMAGENAME eq OPSTcontroller.exe', '/FO', 'CSV'],
                 capture_output=True, text=True)
        pids = []
        for line in r.stdout.splitlines():
            if 'OPSTcontroller.exe' not in line:
                continue
            parts = line.split('","')
            if len(parts) >= 2:
                pid = parts[1].strip('"').strip()
                if pid.isdigit() and int(pid) != os.getpid():
                    pids.append(pid)
        for pid in pids:
            _run(['taskkill', '/F', '/PID', pid], capture_output=True)
        return len(pids)
    except Exception:
        return 0


def _force_kill_all_opst():
    """管理员+SeDebug 强杀所有 OPSTcontroller 进程（排除自身）。
    自我保护实例对普通令牌返回 ACCESS_DENIED；管理员启用 SeDebugPrivilege
    后可绕过 Deny ACL 完成 TerminateProcess（与 kill_admin.py 同机制）。"""
    try:
        kernel32 = ctypes.windll.kernel32
        enable_all_privileges()
        self_pid = os.getpid()
        TH32CS_SNAPPROCESS = 0x00000002
        class _PE32(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD),
                        ("th32DefaultHeapID", ctypes.c_void_p),
                        ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD),
                        ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                        ("szExeFile", ctypes.c_wchar * 260)]
        snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snapshot in (-1, 0):
            return 0
        killed = 0
        pe = _PE32()
        pe.dwSize = ctypes.sizeof(_PE32)
        if kernel32.Process32FirstW(snapshot, ctypes.byref(pe)):
            while True:
                if pe.szExeFile.lower() == "opstcontroller.exe" and pe.th32ProcessID != self_pid:
                    h = kernel32.OpenProcess(0x1001, False, pe.th32ProcessID)  # TERMINATE|QUERY
                    if h:
                        if kernel32.TerminateProcess(h, 1):
                            killed += 1
                        kernel32.CloseHandle(h)
                if not kernel32.Process32NextW(snapshot, ctypes.byref(pe)):
                    break
        kernel32.CloseHandle(snapshot)
        try:
            log_event("KillAdmin", "完成", f"强杀结果", f"killed={killed} admin={is_admin()}")
        except Exception:
            pass
        return killed
    except Exception as e:
        try:
            log_event("KillAdmin", "异常", "强杀失败", repr(e))
        except Exception:
            pass
        return -1


def run_as_admin():
    """以管理员权限重新启动程序"""
    try:
        if getattr(sys, 'frozen', False):
            # 打包后：直接以管理员身份运行 exe
            params = ' '.join([f'"{arg}"' for arg in sys.argv[1:]])
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, params, None, 1
            )
        else:
            # 脚本模式：python script.py
            script = os.path.abspath(sys.argv[0])
            params = ' '.join([f'"{arg}"' for arg in sys.argv[1:]])
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, f'"{script}" {params}', None, 1
            )
    except Exception as e:
        print(f"无法提升权限: {e}")


def get_current_token_privileges():
    """返回当前进程令牌中已启用特权的名称列表。用于判断提权前置条件是否满足。"""
    try:
        advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        HANDLE = ctypes.c_void_p
        DWORD = ctypes.c_uint32
        BOOL = ctypes.c_int
        LUID = ctypes.c_ulonglong
        TOKEN_PRIVILEGES = ctypes.c_void_p

        kernel32.GetCurrentProcess.restype = HANDLE
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.CloseHandle.restype = BOOL
        kernel32.CloseHandle.argtypes = [HANDLE]
        advapi32.OpenProcessToken.restype = BOOL
        advapi32.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
        advapi32.GetTokenInformation.restype = BOOL
        advapi32.GetTokenInformation.argtypes = [HANDLE, ctypes.c_uint, ctypes.c_void_p, DWORD, ctypes.POINTER(DWORD)]
        advapi32.LookupPrivilegeNameW.restype = BOOL
        advapi32.LookupPrivilegeNameW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(LUID), ctypes.c_void_p, ctypes.POINTER(DWORD)]

        hToken = HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0020, ctypes.byref(hToken)):
            return []

        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            # Windows 实际布局 12 字节/条，数组型结构必须 pack=4
            _pack_ = 4
            _fields_ = [("Luid", LUID), ("Attributes", DWORD)]
        class TOKEN_PRIVILEGES_STRUCT(ctypes.Structure):
            _fields_ = [("PrivilegeCount", DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 64)]

        token_privs = TOKEN_PRIVILEGES_STRUCT()
        needed = DWORD()
        if not advapi32.GetTokenInformation(hToken, 3, ctypes.byref(token_privs), ctypes.sizeof(token_privs), ctypes.byref(needed)):
            kernel32.CloseHandle(hToken)
            return []

        enabled = []
        for i in range(token_privs.PrivilegeCount):
            attr = token_privs.Privileges[i].Attributes
            if not attr & 0x00000002:
                continue
            luid = token_privs.Privileges[i].Luid
            name_buf = ctypes.create_unicode_buffer(256)
            name_len = DWORD(256)
            # 仅输出已启用的，避免误报
            if advapi32.LookupPrivilegeNameW(None, ctypes.byref(luid), name_buf, ctypes.byref(name_len)):
                enabled.append(name_buf.value)

        kernel32.CloseHandle(hToken)
        return enabled
    except Exception:
        return []


def get_ti_precheck_failure_reason():
    """返回真实的提权前置条件失败原因，供日志输出。"""
    reasons = []
    if not is_admin():
        reasons.append("当前会话不是一个真实管理员 token（IsUserAnAdmin=False）")
    enabled = set(get_current_token_privileges())
    required = [
        "SeImpersonatePrivilege",
        "SeAssignPrimaryTokenPrivilege",
        "SeIncreaseQuotaPrivilege",
        "SeDebugPrivilege",
        "SeTcbPrivilege",
    ]
    missing = [p for p in required if p not in enabled]
    if missing:
        reasons.append(f"当前会话缺少关键提权特权：{', '.join(missing)}")
    nsudo_exe = _find_nsudo_exe()
    if not nsudo_exe:
        reasons.append("备用提权链路缺失：runtime 和项目候选目录中未发现 NSudoLC.exe/NSudoLG.exe")
    if not reasons:
        reasons.append("当前会话已具备管理员/特权上下文，但 TrustedInstaller token 仍未建立")
    return "; ".join(reasons)


# ============================================================
# TrustedInstaller 提权（无视权限模式）
# 原理：获取 TrustedInstaller 服务的进程令牌，以该令牌启动自身
# ============================================================
def get_real_permission_detail():
    """绝对真实地检测当前进程权限状态。
    返回 (status_text, is_ti_system, is_admin, integrity_level, user_sid)
    status_text: "TI(TrustedInstaller)" / "SYSTEM" / "管理员" / "普通用户"
    检测依据：进程令牌的用户SID + 完整性级别 + IsUserAnAdmin，三重验证。
    """
    try:
        advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        HANDLE = ctypes.c_void_p
        DWORD = ctypes.c_uint32
        BOOL = ctypes.c_int

        kernel32.GetCurrentProcess.restype = HANDLE
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.CloseHandle.restype = BOOL
        kernel32.CloseHandle.argtypes = [HANDLE]
        advapi32.OpenProcessToken.restype = BOOL
        advapi32.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
        advapi32.GetTokenInformation.restype = BOOL
        advapi32.GetTokenInformation.argtypes = [HANDLE, ctypes.c_uint, ctypes.c_void_p, DWORD, ctypes.POINTER(DWORD)]
        advapi32.ConvertSidToStringSidW.restype = BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]

        hToken = HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0018, ctypes.byref(hToken)):
            return "普通用户", False, False, "未知", ""

        class SID_AND_ATTRIBUTES(ctypes.Structure):
            # Windows x64 实际布局 16 字节/条（PSID 8 对齐到8 + Attributes 4 + 尾部填充4）。
            # 含指针成员不能 pack=4（那会变成 12，数组型 TokenGroups 读错位）。
            _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", DWORD)]
        class TOKEN_USER(ctypes.Structure):
            _fields_ = [("User", SID_AND_ATTRIBUTES)]

        tuser = TOKEN_USER()
        needed = DWORD()
        user_sid = ""
        if not advapi32.GetTokenInformation(hToken, 1, ctypes.byref(tuser), ctypes.sizeof(tuser), ctypes.byref(needed)):
            buf_size = max(needed.value if needed.value else 4096, ctypes.sizeof(tuser))
            tuser_buf = ctypes.create_string_buffer(buf_size)
            if advapi32.GetTokenInformation(hToken, 1, tuser_buf, buf_size, ctypes.byref(needed)):
                user_ptr = ctypes.cast(tuser_buf, ctypes.POINTER(TOKEN_USER)).contents.User.Sid
                sid_str = ctypes.c_wchar_p()
                if advapi32.ConvertSidToStringSidW(user_ptr, ctypes.byref(sid_str)) and sid_str.value:
                    user_sid = sid_str.value
        else:
            user_ptr = tuser.User.Sid
            sid_str = ctypes.c_wchar_p()
            if advapi32.ConvertSidToStringSidW(user_ptr, ctypes.byref(sid_str)) and sid_str.value:
                user_sid = sid_str.value

        integrity = "未知"
        try:
            class TOKEN_MANDATORY_LABEL(ctypes.Structure):
                _fields_ = [("Label", SID_AND_ATTRIBUTES)]
            tml_buf = ctypes.create_string_buffer(256)
            tml_needed = DWORD()
            if advapi32.GetTokenInformation(hToken, 25, tml_buf, 256, ctypes.byref(tml_needed)):
                label_sid = ctypes.cast(tml_buf, ctypes.POINTER(TOKEN_MANDATORY_LABEL)).contents.Label.Sid
                il_sid_str = ctypes.c_wchar_p()
                if advapi32.ConvertSidToStringSidW(label_sid, ctypes.byref(il_sid_str)) and il_sid_str.value:
                    il = il_sid_str.value
                    if il.endswith("-16384"):
                        integrity = "System"
                    elif il.endswith("-12288"):
                        integrity = "High"
                    elif il.endswith("-8192"):
                        integrity = "Medium"
                    elif il.endswith("-4096"):
                        integrity = "Low"
                    else:
                        integrity = il.split("-")[-1]
        except Exception:
            pass

        # 枚举令牌组：检测 TI 服务组（S-1-5-80-956008885-...）。
        # NSudo 8.2 的 -U:T 实际产出"SYSTEM 身份 + TI 组"令牌（能力等同 TrustedInstaller 服务），
        # 仅看 user SID 会误判为普通 SYSTEM，导致界面显示"SYSTEM"而非 TI。
        ti_group_present = False
        try:
            class TOKEN_GROUPS(ctypes.Structure):
                _fields_ = [("GroupCount", DWORD), ("Groups", SID_AND_ATTRIBUTES * 64)]
            tg = TOKEN_GROUPS()
            tg_needed = DWORD()
            if advapi32.GetTokenInformation(hToken, 2, ctypes.byref(tg), ctypes.sizeof(tg), ctypes.byref(tg_needed)):
                for gi in range(min(tg.GroupCount, 64)):
                    g_sid = tg.Groups[gi].Sid
                    g_str = ctypes.c_wchar_p()
                    if (g_sid and advapi32.ConvertSidToStringSidW(g_sid, ctypes.byref(g_str))
                            and g_str.value and g_str.value.startswith("S-1-5-80-956008885-")):
                        ti_group_present = True
                        break
        except Exception:
            pass

        kernel32.CloseHandle(hToken)

        is_ti_system = False
        is_admin = False
        status = "普通用户"

        if user_sid == "S-1-5-18":
            status = "SYSTEM"
            is_ti_system = True
            if ti_group_present:
                # SYSTEM 身份 + TI 服务组 = TrustedInstaller 能力（NSudo 8.2 -U:T 形态）
                status = "TI/SYSTEM"
        elif user_sid.startswith("S-1-5-80-956008885-"):
            status = "TI(TrustedInstaller)"
            is_ti_system = True
        elif user_sid.startswith("S-1-5-80-"):
            status = "TI(TrustedInstaller)"
            is_ti_system = True
        else:
            try:
                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                is_admin = False
            if is_admin:
                status = "管理员"
            else:
                status = "普通用户"

        if is_ti_system and integrity and integrity != "System" and integrity != "未知":
            status = status + "(完整性" + integrity + ")"

        return status, is_ti_system, is_admin, integrity, user_sid
    except Exception:
        return "普通用户", False, False, "未知", ""


def is_system_or_ti():
    """检查当前是否以 SYSTEM 或 TrustedInstaller 权限运行。基于真实令牌SID检测。"""
    _, is_ti_sys, _, _, _ = get_real_permission_detail()
    return is_ti_sys


def get_current_permission_status():
    """返回 (状态文本, 是否为 TI/SYSTEM, 是否为管理员)。严格按当前进程真实令牌判断。"""
    status, is_ti_sys, is_admin, _, _ = get_real_permission_detail()
    return status, is_ti_sys, is_admin


def get_runtime_permission_label(base_status, ti_attempt_failed=False):
    """把当前权限状态显式化：真实权限优先，失败的 TI 提权不混进状态文字中。"""
    if base_status == "TI/SYSTEM":
        return "TI/SYSTEM"
    if base_status == "管理员":
        return "管理员"
    return "普通用户"


def run_as_trustedinstaller():
    """
    以 TrustedInstaller 权限重新启动程序。
    返回 True 表示已发起提权重启（当前进程应退出），False 表示提权失败。
    所有错误写入日志文件（windowed模式下print不可见）。
    所有Win32 API均显式声明argtypes+restype，避免64位句柄截断/溢出。
    """
    try:
        advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

        # ===== 所有API完整类型声明（64位安全）=====
        LPWSTR = ctypes.c_wchar_p
        DWORD = ctypes.c_uint32
        BOOL = ctypes.c_int
        HANDLE = ctypes.c_void_p
        LPVOID = ctypes.c_void_p
        LPDWORD = ctypes.POINTER(DWORD)

        # 结构体
        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", DWORD), ("HighPart", ctypes.c_long)]
        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            # Windows 实际布局 12 字节/条，pack=4 保持一致
            _pack_ = 4
            _fields_ = [("Luid", LUID), ("Attributes", DWORD)]
        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [("PrivilegeCount", DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]
        class SERVICE_STATUS_PROCESS(ctypes.Structure):
            _fields_ = [
                ("dwServiceType", DWORD), ("dwCurrentState", DWORD),
                ("dwControlsAccepted", DWORD), ("dwWin32ExitCode", DWORD),
                ("dwServiceSpecificExitCode", DWORD), ("dwCheckPoint", DWORD),
                ("dwWaitHint", DWORD), ("dwProcessId", DWORD), ("dwServiceFlags", DWORD),
            ]
        class STARTUPINFOW(ctypes.Structure):
            _fields_ = [
                ("cb", DWORD), ("lpReserved", LPWSTR), ("lpDesktop", LPWSTR),
                ("lpTitle", LPWSTR), ("dwX", DWORD), ("dwY", DWORD),
                ("dwXSize", DWORD), ("dwYSize", DWORD),
                ("dwXCountChars", DWORD), ("dwYCountChars", DWORD),
                ("dwFillAttribute", DWORD), ("dwFlags", DWORD),
                ("wShowWindow", ctypes.c_ushort), ("cbReserved2", ctypes.c_ushort),
                ("lpReserved2", LPVOID), ("hStdInput", HANDLE),
                ("hStdOutput", HANDLE), ("hStdError", HANDLE),
            ]
        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [("hProcess", HANDLE), ("hThread", HANDLE),
                        ("dwProcessId", DWORD), ("dwThreadId", DWORD)]

        # API 原型声明
        advapi32.OpenSCManagerW.restype = HANDLE
        advapi32.OpenSCManagerW.argtypes = [LPWSTR, LPWSTR, DWORD]
        advapi32.OpenServiceW.restype = HANDLE
        advapi32.OpenServiceW.argtypes = [HANDLE, LPWSTR, DWORD]
        advapi32.CloseServiceHandle.restype = BOOL
        advapi32.CloseServiceHandle.argtypes = [HANDLE]
        advapi32.QueryServiceStatusEx.restype = BOOL
        advapi32.QueryServiceStatusEx.argtypes = [HANDLE, DWORD, LPVOID, DWORD, LPDWORD]
        advapi32.StartServiceW.restype = BOOL
        advapi32.StartServiceW.argtypes = [HANDLE, DWORD, ctypes.POINTER(LPWSTR)]
        kernel32.OpenProcess.restype = HANDLE
        kernel32.OpenProcess.argtypes = [DWORD, BOOL, DWORD]
        kernel32.CloseHandle.restype = BOOL
        kernel32.CloseHandle.argtypes = [HANDLE]
        kernel32.GetCurrentProcess.restype = HANDLE
        kernel32.GetCurrentProcess.argtypes = []
        advapi32.OpenProcessToken.restype = BOOL
        advapi32.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
        advapi32.DuplicateTokenEx.restype = BOOL
        advapi32.DuplicateTokenEx.argtypes = [HANDLE, DWORD, LPVOID, ctypes.c_int, ctypes.c_int, ctypes.POINTER(HANDLE)]
        advapi32.LookupPrivilegeValueW.restype = BOOL
        advapi32.LookupPrivilegeValueW.argtypes = [LPWSTR, LPWSTR, ctypes.POINTER(LUID)]
        advapi32.AdjustTokenPrivileges.restype = BOOL
        advapi32.AdjustTokenPrivileges.argtypes = [HANDLE, BOOL, ctypes.POINTER(TOKEN_PRIVILEGES), DWORD, LPVOID, LPDWORD]
        advapi32.CreateProcessWithTokenW.restype = BOOL
        advapi32.CreateProcessWithTokenW.argtypes = [HANDLE, DWORD, LPWSTR, LPWSTR, DWORD, LPVOID, LPWSTR, ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION)]
        advapi32.CreateProcessAsUserW.restype = BOOL
        advapi32.CreateProcessAsUserW.argtypes = [HANDLE, LPWSTR, LPWSTR, LPVOID, LPVOID, BOOL, DWORD, LPVOID, LPWSTR, ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION)]

        def _log(msg):
            try:
                log_event("TI提权", "步骤", msg, "")
            except Exception:
                pass

        # 1. 打开服务控制管理器
        scm = advapi32.OpenSCManagerW(None, None, 0x0001)  # SC_MANAGER_CONNECT
        if not scm:
            _log(f"OpenSCManager失败,错误码:{ctypes.get_last_error()}")
            return False
        _log("已打开服务控制管理器")

        # 2. 打开 TrustedInstaller 服务
        service = advapi32.OpenServiceW(scm, "TrustedInstaller", 0x0010 | 0x0020 | 0x0008)
        advapi32.CloseServiceHandle(scm)
        if not service:
            _log(f"OpenService失败,错误码:{ctypes.get_last_error()}")
            return False
        _log("已打开TrustedInstaller服务")

        # 3. 查询服务状态，如果未运行则启动
        ssp = SERVICE_STATUS_PROCESS()
        bytes_needed = DWORD()
        qok = advapi32.QueryServiceStatusEx(service, 0, ctypes.byref(ssp), ctypes.sizeof(ssp), ctypes.byref(bytes_needed))
        if not qok:
            _log(f"QueryServiceStatusEx失败,错误码:{ctypes.get_last_error()},内置方法放弃,将使用NSudo")
            advapi32.CloseServiceHandle(service)
            return False

        if ssp.dwCurrentState != 4:  # SERVICE_RUNNING
            _log(f"TrustedInstaller服务未运行(状态:{ssp.dwCurrentState}),正在启动...")
            start_ok = advapi32.StartServiceW(service, 0, None)
            start_err = ctypes.get_last_error()
            if not start_ok and start_err != 1056:  # 1056=ERROR_SERVICE_ALREADY_RUNNING视为成功
                _log(f"StartServiceW返回失败,错误码:{start_err},尝试sc.exe方式...")
                try:
                    import subprocess
                    _run(['sc.exe', 'start', 'TrustedInstaller'], capture_output=True, timeout=10)
                except Exception as e2:
                    _log(f"sc.exe启动异常:{e2}")
            elif start_err == 1056:
                _log("StartService返回1056(服务已在运行),直接查询状态")
            for _ in range(15):  # 最多3秒，快速失败交给NSudo
                time.sleep(0.2)
                if advapi32.QueryServiceStatusEx(service, 0, ctypes.byref(ssp), ctypes.sizeof(ssp), ctypes.byref(bytes_needed)):
                    if ssp.dwCurrentState == 4:
                        break
                else:
                    _log(f"轮询中QueryServiceStatusEx失败,错误码:{ctypes.get_last_error()}")
                    break
            if ssp.dwCurrentState != 4:
                _log(f"TrustedInstaller服务启动失败,最终状态:{ssp.dwCurrentState},StartService错误码:{start_err}")
                advapi32.CloseServiceHandle(service)
                return False

        ti_pid = ssp.dwProcessId
        advapi32.CloseServiceHandle(service)
        _log(f"TrustedInstaller服务运行中,PID:{ti_pid}")

        if ti_pid == 0:
            _log("TrustedInstaller PID为0")
            return False

        # 4. 打开 TrustedInstaller 进程
        hProcess = kernel32.OpenProcess(0x0400, False, ti_pid)  # PROCESS_QUERY_INFORMATION
        if not hProcess:
            _log(f"OpenProcess失败,错误码:{ctypes.get_last_error()}")
            return False
        _log("已打开TrustedInstaller进程")

        # 5. 打开进程令牌（MAXIMUM_ALLOWED确保所有权限）
        hToken = HANDLE()
        if not advapi32.OpenProcessToken(hProcess, 0x02000000, ctypes.byref(hToken)):  # MAXIMUM_ALLOWED
            _log(f"OpenProcessToken失败,错误码:{ctypes.get_last_error()}")
            kernel32.CloseHandle(hProcess)
            return False
        kernel32.CloseHandle(hProcess)
        _log("已打开TrustedInstaller进程令牌")

        # 6. 复制令牌（主令牌）
        hDupToken = HANDLE()
        if not advapi32.DuplicateTokenEx(hToken, 0x10000000, None, 2, 1, ctypes.byref(hDupToken)):
            _log(f"DuplicateTokenEx失败,错误码:{ctypes.get_last_error()}")
            kernel32.CloseHandle(hToken)
            return False
        kernel32.CloseHandle(hToken)
        _log("已复制TrustedInstaller令牌(主令牌)")

        # 7. 启用当前进程必需特权
        hCurToken = HANDLE()
        advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(hCurToken))
        enabled_privs = []
        for priv_name in ("SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege", "SeDebugPrivilege", "SeTcbPrivilege"):
            luid = LUID()
            if advapi32.LookupPrivilegeValueW(None, priv_name, ctypes.byref(luid)):
                tp = TOKEN_PRIVILEGES()
                tp.PrivilegeCount = 1
                tp.Privileges[0].Luid = luid
                tp.Privileges[0].Attributes = 0x00000002  # SE_ENABLED
                advapi32.AdjustTokenPrivileges(hCurToken, False, ctypes.byref(tp), 0, None, None)
                if ctypes.get_last_error() == 0:
                    enabled_privs.append(priv_name)
        kernel32.CloseHandle(hCurToken)
        _log(f"已启用特权:{','.join(enabled_privs) if enabled_privs else '无'}")

        required_privs = ["SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege", "SeDebugPrivilege", "SeTcbPrivilege"]
        missing_privs = [p for p in required_privs if p not in get_current_token_privileges()]
        if missing_privs:
            _log(f"提权前置条件未满足：当前令牌缺少关键特权 {missing_privs}")
            return False

        # 8. 以 TrustedInstaller 令牌启动自身
        if getattr(sys, 'frozen', False):
            exe_path = sys.executable
            cmdline = f'"{exe_path}"'
            if sys.argv[1:]:
                cmdline += ' ' + ' '.join([f'"{a}"' for a in sys.argv[1:]])
        else:
            exe_path = sys.executable
            script = os.path.abspath(sys.argv[0])
            cmdline = f'"{exe_path}" "{script}"'
            if sys.argv[1:]:
                cmdline += ' ' + ' '.join([f'"{a}"' for a in sys.argv[1:]])

        si = STARTUPINFOW()
        si.cb = ctypes.sizeof(si)

        # CreateProcessWithTokenW 的 lpCommandLine 必须是可写缓冲区
        cmdline_buf = ctypes.create_unicode_buffer(cmdline)

        def _new_pi():
            p = PROCESS_INFORMATION()
            return p

        # 方案1: CreateProcessWithTokenW (LOGON_WITH_PROFILE)
        pi = _new_pi()
        result = advapi32.CreateProcessWithTokenW(
            hDupToken, 0x1, None,  # LOGON_WITH_PROFILE=0x1
            cmdline_buf,
            0x00000010, None, None,  # CREATE_NEW_CONSOLE
            ctypes.byref(si), ctypes.byref(pi)
        )
        err1 = ctypes.get_last_error()

        # 方案2: CreateProcessWithTokenW (无logon flag)
        if not result:
            pi = _new_pi()
            result = advapi32.CreateProcessWithTokenW(
                hDupToken, 0, None,
                cmdline_buf,
                0x00000010, None, None,
                ctypes.byref(si), ctypes.byref(pi)
            )
            err2 = ctypes.get_last_error()
        else:
            err2 = 0

        # 方案3: CreateProcessAsUserW
        if not result:
            pi = _new_pi()
            result = advapi32.CreateProcessAsUserW(
                hDupToken, None, cmdline_buf,
                None, None, False,
                0x00000010, None, None,
                ctypes.byref(si), ctypes.byref(pi)
            )
            err3 = ctypes.get_last_error()
        else:
            err3 = 0

        kernel32.CloseHandle(hDupToken)
        if pi.hProcess:
            kernel32.CloseHandle(pi.hProcess)
        if pi.hThread:
            kernel32.CloseHandle(pi.hThread)

        if result:
            _log(f"提权成功,新PID:{pi.dwProcessId}")
            return True
        else:
            _log(f"三种方案均失败: WithToken(PROFILE)={err1}, WithToken(0)={err2}, AsUser={err3}")
            return False
    except Exception as e:
        import traceback
        try:
            log_event("TI提权", "异常", f"{type(e).__name__}: {e}", traceback.format_exc()[:500])
        except Exception:
            pass
        return False


def _find_nsudo_exe():
    """严格查找 NSudo：优先运行时目录/程序目录，支持 OPST_NSudo_PATH 环境变量覆盖，拒绝模糊搜索与个人路径。"""
    roots = []
    for base in (
        os.environ.get("OPST_NSudo_PATH", ""),
        NSUDO_ROOT,
        RUNTIME_DIR,
        APP_DIR,
        os.path.dirname(APP_DIR),
    ):
        if base and os.path.isdir(base):
            roots.append(base)

    seen = set()
    for root in roots:
        if root in seen:
            continue
        seen.add(root)
        # 同时查找 root 直接目录与 root\runtime 子目录：onedir 发行版中 exe 位于
        # 子目录（如 OPSTcontroller_Release\OPSTcontroller\）而 runtime 与其父目录
        # 同级（OPSTcontroller_Release\runtime\），仅查 root 直接目录会漏掉 NSudo，
        # 导致提权失败、UserChoice 写入被拒、恢复/同意实际不生效。
        for base_dir in (root, os.path.join(root, "runtime")):
            for name in NSUDO_CANDIDATES:
                path = os.path.join(base_dir, name)
                if os.path.isfile(path):
                    target = os.path.join(RUNTIME_DIR, name)
                    try:
                        os.makedirs(RUNTIME_DIR, exist_ok=True)
                        if os.path.abspath(path) != os.path.abspath(target):
                            shutil.copy2(path, target)
                    except Exception:
                        pass
                    return target if os.path.exists(target) else path
    return None


def _nsudo_precheck():
    """严格校验启动前提：管理员身份 + 有效 NSudo 路径 + 可执行文件存在。"""
    if not is_admin():
        return False, "当前会话不是管理员 token，无法执行 NSudo 提权。"
    nsudo_exe = _find_nsudo_exe()
    if not nsudo_exe or not os.path.isfile(nsudo_exe):
        return False, "未找到有效的 NSudo 可执行文件：请将其放入程序目录 runtime/ 下，或通过环境变量 OPST_NSudo_PATH 指定所在目录。"
    return True, nsudo_exe


def ensure_nsudo_available():
    """返回 (ok, path, reason)；所有提权必须经过严格前置检查。"""
    ok, result = _nsudo_precheck()
    if not ok:
        return False, None, result
    return True, result, "OK"


def elevate_via_nsudo():
    """使用 NSudo 以 TrustedInstaller/SYSTEM 权限重启当前程序。"""
    try:
        ok, nsudo_exe, reason = ensure_nsudo_available()
        if not ok:
            log_event("NSudo", "失败", reason, NSUDO_ROOT)
            return False

        if getattr(sys, 'frozen', False):
            target = sys.executable
        else:
            target = f'{sys.executable} "{os.path.abspath(sys.argv[0])}"'

        os.environ["OPST_SKIP_TI"] = "1"
        env = os.environ.copy()

        def _try_nsudo(user_mode):
            args = [nsudo_exe, f"-U:{user_mode}", "-P:E", "-ShowWindowMode:Show", target]
            log_event("NSudo", "调用", f"尝试模式={user_mode}", " ".join(args))
            try:
                proc = _run(args, cwd=RUNTIME_DIR, env=env, capture_output=True, text=True, timeout=20)
                out = (proc.stdout or "") + (proc.stderr or "")
                log_event("NSudo", "输出", f"返回码={proc.returncode}", out[:500] if out else "(无输出)")
                if proc.returncode == 0:
                    time.sleep(1)
                    found = any('OPSTcontroller.exe' in line for line in os.popen('tasklist /FI "IMAGENAME eq OPSTcontroller.exe" /NH').read().splitlines())
                    if found:
                        log_event("NSudo", "验证", "目标进程已启动", "")
                        return True, out
                    log_event("NSudo", "验证", "目标进程未找到，NSudo 命令已返回，但未观察到新实例", "")
                    return False, out
                return False, out
            except subprocess.TimeoutExpired:
                log_event("NSudo", "超时", f"模式={user_mode} 超时，可能已启动新实例", "")
                return True, "timeout(可能已启动)"
            except Exception as e:
                log_event("NSudo", "异常", f"模式={user_mode}: {e}", "")
                return False, str(e)

        for user_mode in ("T", "S"):
            ok, _ = _try_nsudo(user_mode)
            if ok:
                log_event("NSudo", "成功", f"已通过 NSudo({user_mode}) 发起提权", "")
                return True

        log_event("NSudo", "失败", "TrustedInstaller 和 SYSTEM 都未成功发起新实例", "")
        return False
    except Exception as e:
        log_event("NSudo", "异常", str(e), "")
        return False


def elevate_via_nsudo_system_only():
    """仅使用 NSudo 以 SYSTEM 权限重启程序。"""
    try:
        ok, nsudo_exe, reason = ensure_nsudo_available()
        if not ok:
            log_event("NSudo", "失败", reason, NSUDO_ROOT)
            return False

        if getattr(sys, 'frozen', False):
            target = sys.executable
        else:
            target = f'{sys.executable} "{os.path.abspath(sys.argv[0])}"'

        os.environ["OPST_SKIP_TI"] = "1"
        env = os.environ.copy()
        args = [nsudo_exe, "-U:S", "-P:E", "-ShowWindowMode:Show", target]
        log_event("NSudo", "调用", "尝试模式=S(SYSTEM)", " ".join(args))
        proc = _run(args, cwd=RUNTIME_DIR, env=env, capture_output=True, text=True, timeout=20)
        if proc.returncode == 0:
            time.sleep(1)
            found = any('OPSTcontroller.exe' in line for line in os.popen('tasklist /FI "IMAGENAME eq OPSTcontroller.exe" /NH').read().splitlines())
            if found:
                log_event("NSudo", "成功", "已通过 NSudo(SYSTEM) 发起提权", "")
                return True
        log_event("NSudo", "失败", "NSudo SYSTEM 提权未成功发起新实例", "")
        return False
    except Exception:
        return False


def enable_all_privileges():
    """启用当前进程令牌中所有可用特权（尽可能提升权限）"""
    try:
        advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        HANDLE = ctypes.c_void_p
        DWORD = ctypes.c_uint32
        kernel32.GetCurrentProcess.restype = HANDLE
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.CloseHandle.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [HANDLE]
        advapi32.OpenProcessToken.restype = ctypes.c_int
        advapi32.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
        advapi32.GetTokenInformation.restype = ctypes.c_int
        advapi32.GetTokenInformation.argtypes = [HANDLE, ctypes.c_uint, ctypes.c_void_p, DWORD, ctypes.POINTER(DWORD)]
        advapi32.AdjustTokenPrivileges.restype = ctypes.c_int
        advapi32.AdjustTokenPrivileges.argtypes = [HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD, ctypes.c_void_p, ctypes.POINTER(DWORD)]

        hToken = HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(hToken)):
            return 0

        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", DWORD), ("HighPart", ctypes.c_long)]
        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            # Windows 实际布局 12 字节/条（LUID 8 + Attributes 4，连续无填充）。
            # 默认对齐会让 sizeof 变 16，数组型 TokenPrivileges 全部读错位，必须 pack。
            _pack_ = 4
            _fields_ = [("Luid", LUID), ("Attributes", DWORD)]
        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [("PrivilegeCount", DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 64)]

        tp = TOKEN_PRIVILEGES()
        ret_len = DWORD()
        if not advapi32.GetTokenInformation(hToken, 3, ctypes.byref(tp), ctypes.sizeof(tp), ctypes.byref(ret_len)):
            kernel32.CloseHandle(hToken)
            return 0

        count = min(tp.PrivilegeCount, 64)
        if count == 0:
            kernel32.CloseHandle(hToken)
            return 0

        # 一次性请求启用全部特权（全部成功则 err==0；1300=部分特权不可用）
        all_tp = TOKEN_PRIVILEGES()
        all_tp.PrivilegeCount = count
        for i in range(count):
            p = tp.Privileges[i]
            all_tp.Privileges[i].Luid = p.Luid
            all_tp.Privileges[i].Attributes = 0x00000002  # SE_ENABLED

        ctypes.set_last_error(0)
        ok = advapi32.AdjustTokenPrivileges(hToken, False, ctypes.byref(all_tp), 0, None, None)
        err = ctypes.get_last_error()
        if ok == 0:
            kernel32.CloseHandle(hToken)
            return 0
        if err != 1300:
            kernel32.CloseHandle(hToken)
            return count

        # 部分特权不可用（1300）：逐项确认实际成功数
        enabled_count = 0
        for i in range(count):
            one = TOKEN_PRIVILEGES()
            one.PrivilegeCount = 1
            one.Privileges[0].Luid = all_tp.Privileges[i].Luid
            one.Privileges[0].Attributes = 0x00000002
            ctypes.set_last_error(0)
            r2 = advapi32.AdjustTokenPrivileges(hToken, False, ctypes.byref(one), 0, None, None)
            e2 = ctypes.get_last_error()
            if r2 != 0 and e2 != 1300:
                enabled_count += 1
        kernel32.CloseHandle(hToken)
        return enabled_count
    except Exception:
        return 0


# ============================================================
# 主入口
# ============================================================
def main():
    # -m/--minimized/--background：开机自启动后台启动（隐藏窗口，不出现任务栏）。
    # 须在提权分支之前检测，通过环境变量 OPST_MINIMIZED 让 NSudo 子进程(TI实例)同样后台。
    _start_minimized = (("-m" in sys.argv) or ("--minimized" in sys.argv)
                        or ("--background" in sys.argv))
    if _start_minimized:
        try:
            os.environ["OPST_MINIMIZED"] = "1"
        except Exception:
            pass
    start_minimized = _start_minimized or (os.environ.get("OPST_MINIMIZED") == "1")

    # PyInstaller onefile 解压目录 _MEI 退出清理失败(弹"Failed to remove temporary
    # directory")的常见根因：进程工作目录位于 _MEI 内或子进程继承 _MEI 句柄。
    # 启动即切换到 exe 所在目录，消除 cwd 占用，减少退出时清理失败弹窗。
    if getattr(sys, 'frozen', False):
        try:
            exe_dir = os.path.dirname(os.path.abspath(sys.executable))
            if exe_dir and os.path.isdir(exe_dir):
                os.chdir(exe_dir)
        except Exception:
            pass
        # 清理历史 _MEI 残留（当前进程 _MEIPASS 本身除外）：
        # 仅尝试删除空目录（快速失败，绝不深度遍历），避免对运行中/占用
        # 目录 rmtree 深度遍历导致启动卡住；非空残留由 bootloader 或系统清理。
        try:
            cur_mei = os.path.normcase(getattr(sys, '_MEIPASS', '') or '')
            for d in glob.glob(os.path.join(tempfile.gettempdir(), "_MEI*")):
                try:
                    if cur_mei and os.path.normcase(os.path.abspath(d)) == cur_mei:
                        continue
                    os.rmdir(d)
                except Exception:
                    pass
        except Exception:
            pass
        # 延迟清理非空 _MEI 残留（防安全软件慢扫描锁文件）：后台线程在
        # 30 秒/90 秒后各重试一次，rmtree 失败静默忽略，不阻塞启动。
        # TI 子进程的环境块可能不含用户 TEMP（gettempdir 回退 C:\Windows\Temp），
        # 因此必须全根扫描：TEMP/TMP 环境变量 + gettempdir + 系统 Temp +
        # 所有用户 profile 的 AppData\Local\Temp。
        try:
            def _mei_roots():
                roots = []
                for k in ("TEMP", "TMP"):
                    v = os.environ.get(k)
                    if v:
                        roots.append(v)
                roots.append(tempfile.gettempdir())
                roots.append(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp"))
                try:
                    for p in glob.glob(os.path.join(r"C:\Users", "*", "AppData", "Local", "Temp")):
                        roots.append(p)
                except Exception:
                    pass
                uniq = []
                for r in roots:
                    if r and r not in uniq:
                        uniq.append(r)
                return uniq

            def _sweep_mei(tag):
                try:
                    ok_n = fail_n = 0
                    seen = set()
                    for root in _mei_roots():
                        for d in glob.glob(os.path.join(root, "_MEI*")):
                            ap = os.path.normcase(os.path.abspath(d))
                            if ap in seen:
                                continue
                            seen.add(ap)
                            try:
                                if cur_mei and ap == cur_mei:
                                    continue
                                shutil.rmtree(d, ignore_errors=False)
                                ok_n += 1
                            except Exception as e:
                                fail_n += 1
                                log_event("MEIClean", "失败", tag, f"{d}: {type(e).__name__}")
                    if ok_n or fail_n:
                        log_event("MEIClean", "延迟清理", tag,
                                  f"扫描根={len(_mei_roots())} 删除={ok_n} 失败={fail_n}")
                except Exception as e:
                    log_event("MEIClean", "异常", tag, repr(e))

            def _delayed_mei_cleanup():
                log_event("MEIClean", "线程", "启动",
                          f"TEMP={os.environ.get('TEMP')} TMP={os.environ.get('TMP')} "
                          f"gettempdir={tempfile.gettempdir()}")
                time.sleep(30)
                _sweep_mei("30s")
                time.sleep(60)
                _sweep_mei("90s")
            # onedir 模式不再产生 _MEI 临时目录：仅当临时目录下确实存在 _MEI*
            # 残留（如旧 onefile 版本遗留）时才启动清扫线程，避免无意义的磁盘扫描
            import glob as _glob
            _has_mei_left = False
            try:
                for _r in _mei_roots():
                    if _glob.glob(os.path.join(_r, "_MEI*")):
                        _has_mei_left = True
                        break
            except Exception:
                _has_mei_left = False
            if _has_mei_left:
                threading.Thread(target=_delayed_mei_cleanup, daemon=True).start()
        except Exception:
            pass

    # 窗口模式（PyInstaller --windowed）下无控制台，sys.stdout 可能为 None，
    # 需先兜底，避免 --stop 等路径的 print() 抛异常中断流程。
    if sys.stdout is None:
        try:
            import io
            sys.stdout = io.StringIO()
        except Exception:
            pass

    # --verify-ext <ext>：交互用户只读二次检测模式（由 TI 主进程以当前用户
    # token 降权派发）。以本进程 token 直接读取 7 位置真实状态，JSON 输出到
    # stdout 后立即退出。必须在提权分支之前返回，绝不再提权。
    if "--verify-ext" in sys.argv:
        try:
            _ve_idx = sys.argv.index("--verify-ext")
            _ve_ext = sys.argv[_ve_idx + 1] if len(sys.argv) > _ve_idx + 1 else ""
            if not _ve_ext:
                _final_exit(2)
            _ve_ext = _ve_ext.lower().strip()
            _ve_prog = get_prog_id(_ve_ext)
            _ve_paths = get_extension_paths(_ve_ext, _ve_prog)
            _ve_out = {"ext": _ve_ext, "prog_id": _ve_prog, "items": {}}

            def _ve_jsonable(v):
                # REG_BINARY 等值可能是 bytes，json.dumps 无法直接序列化
                if isinstance(v, bytes):
                    return v.decode("latin1")
                return v

            for _k, (_r, _p, _n) in _ve_paths.items():
                _v, _t, _pr, _ok = reg_probe_value(_r, _p, _n)
                _ve_out["items"][_k] = {"value": _ve_jsonable(_v), "type": _t,
                                        "present": _pr, "read_ok": _ok}
            _ve_text = json.dumps(_ve_out, ensure_ascii=False)
            try:
                # GUI 子系统下直接写 fd 1（继承的管道句柄），绕过 sys.stdout 缓冲
                os.write(1, _ve_text.encode("utf-8"))
                os._exit(0)
            except Exception:
                print(_ve_text, flush=True)
                _final_exit(0)
        except Exception as _ve_e:
            try:
                print(f"ERR {_ve_e}", flush=True)
            except Exception:
                pass
            _final_exit(1)

    # 处理 --stop 命令：向运行中的实例发送退出信号。
    # 自我保护实例（TI/SYSTEM + Deny ACL）无法被普通令牌终止：
    # 信号（命名事件跨会话不可见）与 taskkill 均失败时，
    # 自动经 runas 提升到管理员执行 --stop-admin 强杀（SeDebug+TerminateProcess）。
    if "--stop-admin" in sys.argv:
        _killed = _force_kill_all_opst()
        print(f"--stop-admin: 已终止 {_killed} 个 OPSTcontroller 进程")
        time.sleep(2)
        # 同样清理 _MEI 残留并跳过 bootloader 清理（防弹窗）
        try:
            time.sleep(3)
            _cur_mei = os.path.normcase(getattr(sys, '_MEIPASS', '') or '')
            for _d in glob.glob(os.path.join(tempfile.gettempdir(), "_MEI*")):
                try:
                    if _cur_mei and os.path.normcase(os.path.abspath(_d)) == _cur_mei:
                        continue
                    shutil.rmtree(_d, ignore_errors=True)
                except Exception:
                    pass
        except Exception:
            pass
        _final_exit(0)
    if "--stop" in sys.argv or "/stop" in sys.argv:
        signaled = signal_exit()
        if signaled:
            print("已向 OPSTcontroller 发送退出信号，等待进程退出...")
            # 等待最多5秒确认进程退出
            import subprocess
            for _ in range(10):
                time.sleep(0.5)
                r = _run(['tasklist', '/FI', 'IMAGENAME eq OPSTcontroller.exe'],
                                   capture_output=True, text=True)
                if 'OPSTcontroller.exe' not in r.stdout:
                    print("OPSTcontroller 已成功退出。")
                    sys.exit(0)
            # 进程仍在运行，尝试 taskkill
            print("信号方式未生效，尝试强制终止...")
            _kill_opst_except_self()
            time.sleep(1)
            print("已发送强制终止命令。")
        else:
            print("未找到运行中的 OPSTcontroller 实例（命名事件不存在）。")
            # 尝试 taskkill 兜底
            import subprocess
            r = _run(['tasklist', '/FI', 'IMAGENAME eq OPSTcontroller.exe'],
                               capture_output=True, text=True)
            if 'OPSTcontroller.exe' in r.stdout:
                print("检测到进程，尝试强制终止...")
                _kill_opst_except_self()
                print("已发送强制终止命令。")
        # 信号/taskkill 可能对自我保护实例无效：若进程仍在，
        # 提升到管理员执行 --stop-admin 强杀
        try:
            time.sleep(2)
            r = _run(['tasklist', '/FI', 'IMAGENAME eq OPSTcontroller.exe'],
                               capture_output=True, text=True)
            if 'OPSTcontroller.exe' in r.stdout:
                print("自我保护实例仍存活，提升管理员权限强制终止...")
                if is_admin():
                    _killed = _force_kill_all_opst()
                    print(f"已终止 {_killed} 个进程")
                else:
                    try:
                        # UAC 完全关闭环境下 ShellExecuteW(runas) 静默失败，
                        # 改用 PowerShell -Verb RunAs 提权启动 --stop-admin
                        # （与已验证有效的 kill_admin 机制一致）。
                        import subprocess as _sp
                        _sp.Popen([
                            "powershell", "-NoProfile", "-WindowStyle", "Hidden",
                            "-Command",
                            f"Start-Process -Verb RunAs -Wait -WindowStyle Hidden "
                            f"-FilePath '{sys.executable}' -ArgumentList '--stop-admin'"
                        ])
                        print("已请求管理员权限执行 --stop-admin（PowerShell RunAs）")
                    except Exception as e:
                        print(f"提权请求失败: {e}")
        except Exception:
            pass
        # 短暂等待，让安全软件完成对 _MEI 解压文件的扫描，
        # 避免 PyInstaller 退出清理时文件被锁定导致"Failed to remove temporary directory"弹窗
        try:
            time.sleep(5)
        except Exception:
            pass
        # 尽力清理非空 _MEI 残留（忽略失败：被安全软件锁住时放弃）
        try:
            _cur_mei = os.path.normcase(getattr(sys, '_MEIPASS', '') or '')
            _roots = []
            for _k in ("TEMP", "TMP"):
                _v = os.environ.get(_k)
                if _v and _v not in _roots:
                    _roots.append(_v)
            _td = tempfile.gettempdir()
            if _td not in _roots:
                _roots.append(_td)
            _sysroot = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp")
            if _sysroot not in _roots:
                _roots.append(_sysroot)
            try:
                for _p in glob.glob(os.path.join(r"C:\Users", "*", "AppData", "Local", "Temp")):
                    if _p not in _roots:
                        _roots.append(_p)
            except Exception:
                pass
            _seen = set()
            for _r in _roots:
                for _d in glob.glob(os.path.join(_r, "_MEI*")):
                    _ap = os.path.normcase(os.path.abspath(_d))
                    if _ap in _seen:
                        continue
                    _seen.add(_ap)
                    try:
                        if _cur_mei and _ap == _cur_mei:
                            continue
                        shutil.rmtree(_d, ignore_errors=True)
                    except Exception:
                        pass
        except Exception:
            pass
        # os._exit 跳过 PyInstaller bootloader 退出清理，
        # 彻底消除安全软件锁文件导致的"Failed to remove temporary directory"弹窗
        _final_exit(0)

    # 单实例检测（--restart参数时跳过）
    is_restart = "--restart" in sys.argv
    mutex, is_first = create_single_instance_mutex()
    if not is_first and not is_restart:
        result = activate_existing_instance()
        if result is not None:
            return  # 已激活已有实例，退出
        # 找不到已有窗口（可能残留互斥体），继续正常启动

    # 严格重写：启动入口只负责权限检查与重启分流，不再混入伪提权
    default_perm = "t"
    try:
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                _cfg = json.load(f)
                _loaded_perm = _cfg.get("default_permission", "t")
                if _loaded_perm in ("t", "system", "administrator", "user"):
                    default_perm = _loaded_perm
                else:
                    default_perm = "t"
    except Exception:
        pass

    ti_elevated = False
    ti_status = "普通用户"
    privilege_failure_detail = None

    # 绝对真实：先检测当前进程真实权限
    actual_status, actual_ti, actual_admin, actual_integrity, actual_sid = get_real_permission_detail()
    ti_status = actual_status
    ti_elevated = actual_ti

    if default_perm == "user":
        ti_elevated = False
        ti_status = actual_status
        log_event("SYSTEM", "提权", "跳过", "用户配置 default_permission=user，按当前真实权限运行: " + actual_status)
    elif os.environ.get("OPST_SKIP_TI", "") == "1":
        # NSudo子进程已进入，重新检测真实权限（不假设一定是TI/SYSTEM）
        actual_status2, actual_ti2, actual_admin2, actual_integrity2, actual_sid2 = get_real_permission_detail()
        ti_status = actual_status2
        ti_elevated = actual_ti2
        enabled = enable_all_privileges()
        log_event("SYSTEM", "提权", "NSudo子进程", "真实权限=" + actual_status2 + "，完整性=" + actual_integrity2 + "，已启用" + str(enabled) + "项特权")
        if not actual_ti2:
            privilege_failure_detail = "NSudo子进程未获得TI/SYSTEM权限，真实权限为: " + actual_status2
    elif actual_ti:
        ti_elevated = True
        ti_status = actual_status
        log_event("SYSTEM", "提权", "已提权", "当前进程真实权限: " + actual_status + "，完整性: " + actual_integrity)
    else:
        if not is_admin():
            kernel32.CloseHandle(mutex)
            run_as_admin()
            _final_exit(0)

        allowed_modes = {"t", "system", "administrator"}
        if default_perm not in allowed_modes:
            default_perm = "t"

        nsudo_ok, nsudo_path, nsudo_reason = ensure_nsudo_available()
        if not nsudo_ok:
            # NSudo不可用，保持真实管理员权限，不造假
            log_event("SYSTEM", "提权", "失败", "NSudo前置检查失败: " + nsudo_reason)
            ti_status = actual_status
            ti_elevated = False
            privilege_failure_detail = "NSudo不可用，无法提权到TI/SYSTEM。当前真实权限: " + actual_status + "。失败原因: " + nsudo_reason
        elif default_perm == "administrator":
            # 用户明确选择管理员模式，保持真实权限
            ti_elevated = False
            ti_status = actual_status
            log_event("SYSTEM", "提权", "用户选择", "default_permission=administrator，保持管理员权限运行: " + actual_status)
        elif default_perm == "system":
            kernel32.CloseHandle(mutex)
            time.sleep(0.3)
            if elevate_via_nsudo_system_only():
                log_event("SYSTEM", "提权", "成功", "NSudo已按SYSTEM模式发起重启")
                time.sleep(2)
                # os._exit 跳过 bootloader 清理，避免安全软件锁 _MEI 文件弹 Warning
                _final_exit(0)
            # 提权失败，保持真实权限，不造假
            log_event("SYSTEM", "提权", "失败", "NSudo SYSTEM提权未成功发起新实例")
            ti_status = actual_status
            ti_elevated = False
            privilege_failure_detail = "NSudo SYSTEM提权失败，当前真实权限: " + actual_status
            mutex, _ = create_single_instance_mutex()
        else:
            kernel32.CloseHandle(mutex)
            time.sleep(0.3)
            if elevate_via_nsudo():
                log_event("SYSTEM", "提权", "成功", "NSudo已按TI模式发起重启")
                time.sleep(2)
                # os._exit 跳过 bootloader 清理，避免安全软件锁 _MEI 文件弹 Warning
                _final_exit(0)
            # 提权失败，保持真实权限，不造假
            log_event("SYSTEM", "提权", "失败", "NSudo TI提权未成功发起新实例")
            ti_status = actual_status
            ti_elevated = False
            privilege_failure_detail = "NSudo TI提权失败，当前真实权限: " + actual_status
            mutex, _ = create_single_instance_mutex()

    if ti_elevated:
        remap_hkcu_to_interactive_user()

    # 添加开机自启
    if not is_autostart_set():
        if add_to_autostart():
            print("此程序已添加到开机自启")
            log_event("SYSTEM", "自启动", "已添加", "注册表HKCU\\Run")
        else:
            print("警告：添加开机自启失败")
    # -m/--minimized：开机自启动最小化启动（普通实例与TI实例均生效）
    app = MainWindow(ti_elevated=ti_elevated, ti_status=ti_status,
                     privilege_failure_detail=privilege_failure_detail,
                     start_minimized=start_minimized)
    app.run()
    # 保持互斥体直到程序退出
    kernel32.CloseHandle(mutex)
    # os._exit 跳过 bootloader 退出清理，避免安全软件锁 _MEI 文件弹 Warning；
    # 残留 _MEI 目录由下次启动时的空目录清理兜底
    _final_exit(0)


def _global_excepthook(exc_type, exc_value, exc_traceback):
    """全局异常捕获，写入日志文件（windowed模式下stderr不可见）"""
    import traceback
    tb = ''.join(traceback.format_exception(exc_type, exc_value, exc_traceback))
    try:
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(f"\n=== 未捕获异常 {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n{tb}\n")
    except Exception:
        pass


if __name__ == "__main__":
    sys.excepthook = _global_excepthook
    try:
        main()
    except Exception as e:
        import traceback
        tb = traceback.format_exc()
        try:
            with open(LOG_FILE, 'a', encoding='utf-8') as f:
                f.write(f"\n=== main异常 {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n{tb}\n")
        except Exception:
            pass
