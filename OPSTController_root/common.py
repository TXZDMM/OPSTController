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


RUNTIME_DIR = os.path.join(APP_DIR, "runtime")


USERDATA_DIR = os.path.join(APP_DIR, "userdata")


NSUDO_ROOT = os.environ.get("OPST_NSudo_PATH", "") or RUNTIME_DIR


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
    '_popen',
    '_run',
    '_safe_filedialog_dir',
    'advapi32',
    'kernel32',
    'log_event',
    'logger',
    'setup_logger',
]
