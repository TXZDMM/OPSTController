"""OPSTcontroller 提权/ACL/自我保护/注册表低级操作/SID/UserChoice/单实例/自启/权限。"""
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
import hashlib
from ctypes import wintypes
from tkinter import filedialog
from datetime import datetime
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from common import *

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


# P1-2：加锁前保存原始安全描述符，解锁时按原 SDDL 恢复。
# 仅用 SetKernelObjectSecurity 写死一张"宽松 DACL"不是回滚，而是把
# HKLM/HKCR 的 command 键永久改成普通用户可写。下面两个 API 用于
# 读取原 SD（DACL+SACL）并把保存的 SDDL 原样写回。
_OWNER_SECURITY_INFORMATION = 0x00000001
_GROUP_SECURITY_INFORMATION = 0x00000002
_SE_REGISTRY_KEY = 4
_SDDL_REVISION_1 = 1
_GetSecurityInfo = advapi32.GetSecurityInfo
_GetSecurityInfo.restype = DWORD
_GetSecurityInfo.argtypes = [HANDLE, ctypes.c_int, DWORD,
                             ctypes.POINTER(HANDLE), ctypes.POINTER(HANDLE),
                             ctypes.POINTER(ctypes.c_void_p),
                             ctypes.POINTER(ctypes.c_void_p),
                             ctypes.POINTER(ctypes.c_void_p)]
_ConvertSDToStringSD = advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW
_ConvertSDToStringSD.restype = BOOL
_ConvertSDToStringSD.argtypes = [ctypes.c_void_p, DWORD, DWORD,
                                 ctypes.POINTER(ctypes.c_wchar_p),
                                 ctypes.POINTER(ctypes.c_ulong)]


_LocalFree = kernel32.LocalFree


_LocalFree.restype = ctypes.c_void_p


_LocalFree.argtypes = [ctypes.c_void_p]


_TI_SID = "S-1-5-80-956008885-3418522649-1831038040-1699080151-2041879083"
# NSudo TI 子进程 token 常不可读；返回码 0 且新 PID 存活超过此秒数即按成功接受
_NSUDO_UNREADABLE_GRACE = 2.0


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


def get_registry_acl_sddl(root, sub_key):
    """读取注册表键当前的安全描述符（DACL+SACL，含 owner/group 文本）。

    返回 SDDL 字符串；读取失败返回 None。用于加锁前留底，解锁时原样恢复。
    该函数只读，不改变任何 ACL。"""
    _enable_privilege("SeSecurityPrivilege")
    _enable_privilege("SeRestorePrivilege")
    _enable_privilege("SeTakeOwnershipPrivilege")
    hKey = HKEY_T()
    try:
        access = _KEY_READ_CONTROL | _ACCESS_SYSTEM_SECURITY
        ret = _RegOpenKeyExW(root, sub_key, 0, access, ctypes.byref(hKey))
        if ret != 0:
            return None
        pSD = ctypes.c_void_p()
        pOwner = HANDLE()
        pGroup = HANDLE()
        pDacl = ctypes.c_void_p()
        pSacl = ctypes.c_void_p()
        err = _GetSecurityInfo(
            hKey, _SE_REGISTRY_KEY,
            _OWNER_SECURITY_INFORMATION | _GROUP_SECURITY_INFORMATION
            | _DACL_SECURITY_INFORMATION | _SACL_SECURITY_INFORMATION,
            ctypes.byref(pOwner), ctypes.byref(pGroup),
            ctypes.byref(pDacl), ctypes.byref(pSacl), ctypes.byref(pSD))
        if err != 0 or not pSD:
            return None
        try:
            str_sd = ctypes.c_wchar_p()
            str_len = ctypes.c_ulong()
            if not _ConvertSDToStringSD(
                    pSD, _SDDL_REVISION_1,
                    _OWNER_SECURITY_INFORMATION | _GROUP_SECURITY_INFORMATION
                    | _DACL_SECURITY_INFORMATION | _SACL_SECURITY_INFORMATION,
                    ctypes.byref(str_sd), ctypes.byref(str_len)):
                return None
            try:
                return str_sd.value or None
            finally:
                if str_sd:
                    _LocalFree(ctypes.cast(str_sd, ctypes.c_void_p))
        finally:
            _LocalFree(pSD)
    except Exception:
        return None
    finally:
        if hKey:
            _RegCloseKey(hKey)


def set_registry_acl_sddl(root, sub_key, sddl):
    r"""把保存的原始 SDDL 原样写回注册表键（DACL+SACL）。

    与 set_registry_acl_ctypes(lock=False) 的区别：这里不是写一张固定的
    "宽松 ACL"，而是恢复加锁前由 get_registry_acl_sddl 读到的原始描述符，
    因此不会把 HKLM\...\shell\open\command 永久扩权给 BUILTIN\\Users。"""
    if not sddl:
        return False, "原始SDDL为空"
    _enable_privilege("SeSecurityPrivilege")
    _enable_privilege("SeRestorePrivilege")
    _enable_privilege("SeTakeOwnershipPrivilege")
    hKey = HKEY_T()
    try:
        access = _KEY_WRITE_DAC | _KEY_READ_CONTROL | _ACCESS_SYSTEM_SECURITY
        ret = _RegOpenKeyExW(root, sub_key, 0, access, ctypes.byref(hKey))
        if ret != 0:
            return False, f"RegOpenKeyEx失败(err={ret})"
        pSD = ctypes.c_void_p()
        sdLen = ctypes.c_ulong()
        if not _ConvertStringSDToSD(sddl, 1, ctypes.byref(pSD), ctypes.byref(sdLen)):
            return False, "SDDL转换失败"
        try:
            if not _SetKernelObjectSecurity(
                    hKey, _DACL_SECURITY_INFORMATION | _SACL_SECURITY_INFORMATION, pSD):
                err = ctypes.get_last_error()
                return False, f"SetSecurity失败(err={err})"
            return True, "OK"
        finally:
            _LocalFree(pSD)
    except Exception as e:
        return False, f"异常:{str(e)[:50]}"
    finally:
        if hKey:
            _RegCloseKey(hKey)


def _safe_default_unlock_sddl(root):
    """无原始 SD 留底时的保守解锁描述符（不得给 BU/BA 写权限）。

    - HKLM/HKCR：SYSTEM/TI 完全控制，Users/Administrators 只读（KR）；
    - HKCU：SYSTEM/TI 完全控制，键 Owner 完全控制，Users/BA 只读。
    这是"不知道原 ACL 时"的最低扩权方案；正常路径应使用原 SD 恢复。"""
    try:
        _is_machine = int(root) in (int(winreg.HKEY_LOCAL_MACHINE),
                                    int(winreg.HKEY_CLASSES_ROOT))
    except Exception:
        _is_machine = True
    if _is_machine:
        return ("D:(A;;KA;;;SY)(A;;KA;;;" + _TI_SID + ")"
                "(A;;KR;;;BU)(A;;KR;;;BA)S:")
    return ("D:(A;;KA;;;SY)(A;;KA;;;" + _TI_SID + ")"
            "(A;;KA;;;OW)(A;;KR;;;BU)(A;;KR;;;BA)S:")


def set_registry_acl_ctypes(root, sub_key, lock=True, original_sddl=None):
    """用ctypes直接设置注册表键ACL（不依赖PowerShell）。
    lock=True: 仅SYSTEM/TI可写，拒绝Users/Administrators写入 + System完整性标签
    lock=False: 优先按 original_sddl 恢复原始描述符；没有留底时使用保守默认 ACL
                （SYSTEM/TI 完全控制、Users/BA 只读，绝不再给 BU/BA 完全控制）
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
                # 修复(F8c/#12)：原 `(D;;SD;;;BU)(D;;SD;;;BA)` 的 "SD" 令牌在
                # Windows SDK 的 SDDL 解析中语义为空/仅 DELETE，两条 Deny 实际
                # 拒绝空集（防护仅靠"无 allow ACE 默认拒绝"）。改为显式拒绝
                # KEY_WRITE(0x20006 = KEY_SET_VALUE|KEY_CREATE_SUB_KEY|标准写)，
                # 放在 Allow 之前（Deny 优先），并保留 System 完整性标签。
                # 审查 S5：Deny 只拒绝写，但没有给 Users/Administrators 任何读权限，
                # 资源管理器解析 open 命令时会读不到键。显式补 KR(KEY_READ) 允许读，
                # 保持"只防写、不防读"，避免锁住 .txt/.jpg 后双击打不开。
                sddl = (f"D:(D;;0x00020006;;;BU)(D;;0x00020006;;;BA)"
                        f"(A;;KA;;;SY)(A;;KA;;;{_TI_SID})"
                        f"(A;;KR;;;BU)(A;;KR;;;BA)"
                        f"S:(ML;;NW;;;S-1-16-16384)")
            else:
                # P1-2：解锁不是"写一张更宽的 ACL"，而是回滚加锁前的原始
                # 安全描述符。original_sddl 由 lock_all_protected_keys 在
                # 加锁前通过 get_registry_acl_sddl() 读取并随 lock_journal
                # 持久化；正常路径下这里恢复原 DACL+SACL，BU/BA 不会获得
                # HKLM/HKCR command 键的写权限。
                # 只有旧版本遗留、没有原始留底的锁才走保守默认值（BU/BA 仅 KR）。
                sddl = original_sddl or _safe_default_unlock_sddl(root)
            pSD = ctypes.c_void_p()
            sdLen = ctypes.c_ulong()
            if not _ConvertStringSDToSD(sddl, 1, ctypes.byref(pSD), ctypes.byref(sdLen)):
                return False, "SDDL转换失败"
            try:
                sec_info = _DACL_SECURITY_INFORMATION
                if lock:
                    sec_info |= _SACL_SECURITY_INFORMATION
                else:
                    # 修复(B1)：解锁时连同 SACL 一起替换（清除残留完整性标签）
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


_VERIFY_THROTTLE = {}        # ext -> 上次派发时间戳（秒）


_VERIFY_THROTTLE_SEC = 3.0   # 同一扩展名 3 秒内不重复派发


def spawn_as_interactive_user(exe_path, args=None, cwd=None):
    """以当前交互登录用户的 token 启动一个独立 GUI 进程，不等待退出。

    仅用于 `default_permission=user` 的真正降权：父进程若仍是 TI/SYSTEM，
    不能只把 ti_elevated 置 False 冒充普通用户，必须用用户 token 重启。
    成功返回 (True, pid, message)；失败返回 (False, None, reason)。
    """
    if os.name != "nt":
        return False, None, "仅支持 Windows"
    args = list(args or [])
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
        userenv = ctypes.WinDLL("userenv", use_last_error=True)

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

        _PH = ctypes.POINTER(wintypes.HANDLE)
        _PSI = ctypes.POINTER(STARTUPINFOW)
        _PPI = ctypes.POINTER(PROCESS_INFORMATION)
        kernel32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
        kernel32.WTSGetActiveConsoleSessionId.argtypes = []
        wtsapi32.WTSQueryUserToken.restype = wintypes.BOOL
        wtsapi32.WTSQueryUserToken.argtypes = [wintypes.DWORD, _PH]
        userenv.CreateEnvironmentBlock.restype = wintypes.BOOL
        userenv.CreateEnvironmentBlock.argtypes = [ctypes.POINTER(wintypes.LPVOID),
                                                   wintypes.HANDLE, wintypes.BOOL]
        userenv.DestroyEnvironmentBlock.restype = wintypes.BOOL
        userenv.DestroyEnvironmentBlock.argtypes = [wintypes.LPVOID]
        advapi32.CreateProcessAsUserW.restype = wintypes.BOOL
        advapi32.CreateProcessAsUserW.argtypes = [
            wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.LPVOID,
            wintypes.LPVOID, wintypes.BOOL, wintypes.DWORD, wintypes.LPVOID,
            wintypes.LPCWSTR, _PSI, _PPI]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        _enable_privilege("SeTcbPrivilege")
        _enable_privilege("SeIncreaseQuotaPrivilege")
        _enable_privilege("SeAssignPrimaryTokenPrivilege")

        session_id = kernel32.WTSGetActiveConsoleSessionId()
        if session_id == 0xFFFFFFFF:
            return False, None, "没有活动控制台会话"
        h_token = wintypes.HANDLE()
        if not wtsapi32.WTSQueryUserToken(session_id, ctypes.byref(h_token)):
            return False, None, "WTSQueryUserToken失败，无法取得交互用户令牌"
        env_block = wintypes.LPVOID()
        env_ok = bool(userenv.CreateEnvironmentBlock(
            ctypes.byref(env_block), h_token, False))
        si = STARTUPINFOW()
        si.cb = ctypes.sizeof(STARTUPINFOW)
        si.lpDesktop = "winsta0\\default"
        si.dwFlags = 0x00000001  # STARTF_USESHOWWINDOW
        si.wShowWindow = 1       # SW_SHOWNORMAL
        pi = PROCESS_INFORMATION()
        cmdline = subprocess.list2cmdline([str(exe_path)] + [str(a) for a in args])
        cmd_buf = ctypes.create_unicode_buffer(cmdline)
        ok = advapi32.CreateProcessAsUserW(
            h_token, None, cmd_buf, None, None, False,
            0x00000400 | 0x00000200,  # CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP
            env_block if env_ok else None, cwd or os.path.dirname(str(exe_path)),
            ctypes.byref(si), ctypes.byref(pi))
        err = ctypes.get_last_error()
        if env_ok:
            try:
                userenv.DestroyEnvironmentBlock(env_block)
            except Exception:
                pass
        kernel32.CloseHandle(h_token)
        if not ok:
            return False, None, "CreateProcessAsUser失败(err=%s)" % err
        pid = int(pi.dwProcessId)
        kernel32.CloseHandle(pi.hThread)
        kernel32.CloseHandle(pi.hProcess)
        return True, pid, "OK"
    except Exception as e:
        return False, None, "降权启动异常: %s" % str(e)[:120]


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
        # 4) 并发读管道 + 等待子进程结束（超时终止）
        # 修复(2026-11-16)：原实现"先 WaitForSingleObject 再读管道"。管道容量
        # 只有 4KB 左右，子进程输出一旦超过就会写阻塞、永远不退出，父进程
        # 等满 timeout(10s) 才 TerminateProcess —— 每个扩展名都白等 10 秒，
        # 且这段时间监控线程完全卡住。改为先起读线程，再等待退出。
        _out_chunks = []

        def _drain():
            _buf = ctypes.create_string_buffer(8192)
            while True:
                _n = wintypes.DWORD(0)
                if not kernel32.ReadFile(h_read, _buf, 8192, ctypes.byref(_n), None):
                    break
                if _n.value == 0:
                    break
                _out_chunks.append(_buf.raw[:_n.value])

        _reader = threading.Thread(target=_drain, daemon=True)
        _reader.start()
        wr = kernel32.WaitForSingleObject(pi.hProcess, int(timeout * 1000))
        if wr == WAIT_TIMEOUT:
            kernel32.TerminateProcess(pi.hProcess, 1)
        try:
            _reader.join(timeout=3)
        except Exception:
            pass
        out = b"".join(_out_chunks)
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
        # 扩展名会被拼进命令行：此处先按注册表子键名形态校验，非法字符
        # （引号/空白/路径分隔符等）直接不派发，避免拼出多余命令行参数。
        if not _ext_is_safe(ext) or len(str(ext)) > 64:
            return None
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


def hkcu_is_remapped():
    """HKCU 是否已重映射到交互用户配置单元（跨模块唯一正确判据）。
    修复(2026-11-15)：HKCU_REMAPPED 是模块级变量，其他模块通过
    `from privilege import *` 只拿到导入时的值副本，重映射后永不更新
    （engine/process/baseline/main_window 因此恒为 False，engine 的
    _verify_hkcu_mapping 首行即 return，自愈机制沦为死代码）。
    跨模块判断一律调用本函数，不要读裸变量。"""
    return bool(HKCU_REMAPPED)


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


def hkcu_interactive_handle():
    """返回指向交互用户的 HKCU 句柄：TI/SYSTEM 下已重映射则返回重映射句柄，
    否则返回默认 HKEY_CURRENT_USER。engine/baseline 等模块检测、恢复
    UserChoice 时必须统一用本函数取句柄——star import 拷贝的 HKCU 常量
    在重映射后仍是旧值（SYSTEM 的 .DEFAULT，读不到交互用户 FileExts），
    导致 UserChoice 篡改检测/恢复全部失效（10-17 实锤：get_prog_id 读到
    xmp.ass 而 check_extension 读 UserChoice=None，只报附属 new_progid_command）。"""
    if HKCU_REMAPPED:
        return HKCU
    return winreg.HKEY_CURRENT_USER


def _get_sid_string(sid_string):
    """将SID字符串转为PSID"""
    advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    psid = ctypes.c_void_p()
    advapi32.ConvertStringSidToSidW(sid_string, ctypes.byref(psid))
    return psid


# 允许字符与 common._is_ext_segment 对齐（Windows 真实存在 .bc! 这类扩展名），
# 只排除会破坏命令行/PowerShell 字面量的字符：引号、反斜杠/斜杠、管道、
# 重定向、脱字符与空白。
_SAFE_EXT_RE = re.compile(r'^\.?[A-Za-z0-9_.\-!#$%&()~@\'{}\[\]]{1,64}$')


def _ext_is_safe(ext):
    """扩展名是否只含注册表子键名允许的安全字符。
    锁定/解锁是把扩展名拼进 PowerShell 脚本执行的，扩展名本身来自注册表子键名
    （普通用户有权新建），不加校验就等于把提权上下文交给调用方拼字符串。"""
    try:
        return bool(ext) and bool(_SAFE_EXT_RE.match(str(ext)))
    except Exception:
        return False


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
    """用 Windows bcrypt.dll 计算 MD5（16 字节）。

    Linux/无 bcrypt 环境回退到 hashlib.md5：算法完全相同，回退只用于
    固定向量测试和源码审计，不改变 Windows 下的计算路径。"""
    try:
        bcrypt = ctypes.WinDLL('bcrypt.dll', use_last_error=True)
        alg = ctypes.c_void_p()
        if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(alg), ctypes.c_wchar_p("MD5"), None, 0) != 0:
            return hashlib.md5(data_bytes).digest()
        try:
            hash_len = ctypes.c_ulong(16)
            hash_buf = ctypes.create_string_buffer(16)
            data_len = ctypes.c_ulong(len(data_bytes))
            if bcrypt.BCryptHash(alg, None, 0, data_bytes, data_len, hash_buf, hash_len) != 0:
                return hashlib.md5(data_bytes).digest()
            return hash_buf.raw
        finally:
            bcrypt.BCryptCloseAlgorithmProvider(alg, 0)
    except Exception:
        return hashlib.md5(data_bytes).digest()


_UC_FILETIME_EPOCH_OFFSET = 11644473600  # 1601-01-01 到 1970-01-01 的秒数


def uc_minute_to_ft100(unix_minute):
    """把"Unix 分钟序号"转成 FILETIME 100ns（秒/毫秒清零），供 Hash 计算使用。
    与 _now_uc_filetime 的口径一致：UTC、wSecond=0、wMilliseconds=0。"""
    try:
        return (int(unix_minute) * 60 + _UC_FILETIME_EPOCH_OFFSET) * 10_000_000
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
                # 修复：参考实现（Mozilla WindowsUserChoice.cpp）此处为 h0 *= C0[0]，
                # 不经过 WordSwap；后续 C0[1..4] 才逐级 WordSwap。原实现的首次
                # WordSwap 导致 h0/h0_acc 全错 → Hash 不被 Windows 认可。
                h0 = (h0 * c0[0]) & 0xFFFFFFFF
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


def compute_userchoice_hash(ext, progid, ft100=None):
    """重新计算 UserChoice Hash（FveHash 算法，Mozilla 移植版）。

    Windows 的 UserChoice 校验：Hash = Base64(CS64(MD5(UTF16LE(
    ext + SID + ProgId + FILETIME(秒清零) + UserExperience字符串)))).
    恢复时若写回基准中的旧 Hash 或采用错误算法，Windows 会将其视为无效并
    删除整个 UserChoice 键（导致保护"看起来没用"）。
    写入时必须用当前时间戳重算。返回新 Hash 字符串；失败返回 None。

    修复(2026-11-16)：新增 ft100 参数。Windows 校验用的是 UserChoice 键自身的
    LastWriteTime（秒清零、按分钟参与运算），不是"调用本函数的那一刻"。原实现
    恒取 now：ProgId 写在 12:00:59、Hash 写在 12:01:00 时，键的写入时间已是
    12:01，而 Hash 里编的是 12:00 → Windows 判无效并删除整个 UserChoice 键。
    调用方应把键的写入时间换算成 ft100 传进来。
    """
    try:
        if not progid:
            return None
        guid = None
        sid = get_interactive_user_sid()
        if not sid:
            return None
        if ft100 is None:
            high, low, ft100 = _now_uc_filetime()
            if ft100 is None:
                return None
        return _compute_userchoice_hash_core(ext, sid, progid, int(ft100))
    except Exception:
        return None


def force_delete_userchoice(ext):
    """强制删除UserChoice键，尝试10种方法。返回 (success, method)"""
    if not _ext_is_safe(ext):
        return False, "扩展名含非法字符，拒绝拼入脚本"
    uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
    reg_path = _get_uc_registry_path(ext)
    _ps_path = _safe_ps_single_quote(reg_path)
    # 先检查键是否存在，不存在则无需删除，直接成功
    # 修复(2026-11-14 P1-4)：原实现把所有 OSError（含"拒绝访问/被锁"）都当成
    # "键已不存在(无需删除)"并 return True —— 结果是根本没删就报成功，
    # 恢复流程以为 UserChoice 已回退，实际打开方式没变。
    # 只有 FileNotFoundError 才是"真的不存在"；权限类错误必须继续走删除分支。
    try:
        kh = winreg.OpenKey(HKCU, uc_path, 0, KEY_READ_64)
        winreg.CloseKey(kh)
    except FileNotFoundError:
        return True, "键已不存在(无需删除)"
    except OSError:
        # 打不开 ≠ 不存在：可能是拒绝访问/被占用，继续尝试删除
        pass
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
$path = '{_ps_path}'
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
$path = '{_ps_path}'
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
    # 方法8: .NET RegistryKey.DeleteSubKeyTree（打开父键再删 UserChoice 子键）
    try:
        sid = getattr(remap_hkcu_to_interactive_user, '_last_sid', '')
        _ps_sid = _safe_ps_single_quote(sid)
        _ps_ucbase = _safe_ps_single_quote(str(uc_path)[:-len("\\UserChoice")])
        ps3 = f'''
$base = [Microsoft.Win32.Registry]::Users.OpenSubKey('{_ps_sid}\\{_ps_ucbase}', $true)
if ($base) {{ $base.DeleteSubKeyTree("UserChoice", $true); $base.Close(); Write-Output "OK" }}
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
$path = '{_ps_path}'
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
    # 收尾校验：只有"键真的不存在"或"键里已无 ProgId/Hash"才算删除成功。
    # 拒绝把"拒绝访问"当成功——否则恢复流程会报告"已恢复"而用户双击没变化。
    try:
        with winreg.OpenKey(HKCU, uc_path, 0, KEY_READ_64) as _kh:
            try:
                _p = winreg.QueryValueEx(_kh, "ProgId")[0]
            except OSError:
                _p = None
            try:
                _h = winreg.QueryValueEx(_kh, "Hash")[0]
            except OSError:
                _h = None
        if not _p and not _h:
            return True, "值已清空(等效删除,系统回退类根默认)"
        return False, "10种方法均失败(UserChoice仍存在)"
    except FileNotFoundError:
        return True, "已删除(收尾校验键不存在)"
    except OSError:
        pass
    return False, "10种方法均失败"


def lock_userchoice_key(ext):
    """锁定UserChoice注册表键：拒绝Users和Administrators写入，但保留SYSTEM/TI完全控制。
    返回 (success, message)"""
    if not _ext_is_safe(ext):
        return False, "扩展名含非法字符，拒绝拼入脚本"
    reg_path = _get_uc_registry_path(ext)
    _ps_path = _safe_ps_single_quote(reg_path)
    try:
        ps_cmd = f'''
$ErrorActionPreference = "Stop"
$path = '{_ps_path}'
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
    if not _ext_is_safe(ext):
        return False, "扩展名含非法字符，拒绝拼入脚本"
    reg_path = _get_uc_registry_path(ext)
    _ps_path = _safe_ps_single_quote(reg_path)
    methods = []
    # 方法1: PowerShell Set-Acl 移除Deny规则 + 清除完整性标签
    try:
        ps_cmd = f'''
$ErrorActionPreference = "Stop"
$path = '{_ps_path}'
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
$path = '{_ps_path}'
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
    # 修复(2026-11-16)：未声明 restype 时 ctypes 按 c_int 解释句柄，
    # 64 位下句柄值超过 32 位会被截断，随后 CloseHandle 关掉的是错误句柄
    # （真实句柄泄漏，严重时误关其他对象）。
    _k32 = ctypes.windll.kernel32
    _k32.OpenProcess.restype = ctypes.c_void_p
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.CloseHandle.argtypes = [ctypes.c_void_p]
    hProcess = _k32.OpenProcess(_PROCESS_QUERY_INFORMATION, False, pid)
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
    # 修复(2026-11-16)：补齐句柄签名，避免 64 位句柄被截断成 c_int
    _k32 = ctypes.windll.kernel32
    _k32.OpenProcess.restype = ctypes.c_void_p
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.CloseHandle.argtypes = [ctypes.c_void_p]
    hProcess = _k32.OpenProcess(0x0001 | 0x0002, False, pid)  # PROCESS_TERMINATE|PROCESS_SUSPEND_RESUME
    if not hProcess:
        return False, f"OpenProcess失败: {ctypes.get_last_error()}"
    try:
        ctypes.windll.ntdll.NtSuspendProcess.argtypes = [ctypes.c_void_p]
        nt_status = ctypes.windll.ntdll.NtSuspendProcess(hProcess)
        if nt_status == 0:
            return True, "进程已冻结(所有线程挂起)"
        else:
            return False, f"NtSuspendProcess失败: 0x{nt_status:08X}"
    finally:
        ctypes.windll.kernel32.CloseHandle(hProcess)


def resume_process(pid):
    """恢复被挂起的进程。返回 (success, message)"""
    _k32 = ctypes.windll.kernel32
    _k32.OpenProcess.restype = ctypes.c_void_p
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.CloseHandle.argtypes = [ctypes.c_void_p]
    hProcess = _k32.OpenProcess(0x0001 | 0x0002, False, pid)
    if not hProcess:
        return False, f"OpenProcess失败: {ctypes.get_last_error()}"
    try:
        ctypes.windll.ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]
        nt_status = ctypes.windll.ntdll.NtResumeProcess(hProcess)
        if nt_status == 0:
            return True, "进程已恢复"
        else:
            return False, f"NtResumeProcess失败: 0x{nt_status:08X}"
    finally:
        ctypes.windll.kernel32.CloseHandle(hProcess)


def _safe_ps_single_quote(s):
    """修复(F6/#10)：扩展名/ProgId 等外部可控字符串拼入 PowerShell 脚本时的
    单引号转义（单引号→''）。此前 `$path = "{reg_path}"` 用双引号包裹，
    含 `$(...)`/`"`/反引号的扩展名可注入 PS 命令（条件性注入）。"""
    return str(s).replace("'", "''")


def set_registry_integrity_label(reg_path, level="system"):
    """给注册表键设置完整性标签（SACL中的SYSTEM_MANDATORY_LABEL_ACE）。
    level: untrusted/low/medium/high/system
    Medium及以下进程无法写入更高完整性的键。
    返回 (success, message)"""
    sid_str = _INTEGRITY_SIDS.get(level)
    if not sid_str:
        return False, f"未知级别: {level}"
    # 修复(F6/#10)：reg_path 来自外部可控的扩展名/ProgId，拼 PS 双引号串可注入
    # `$(...)`/`"`/反引号 → 改用单引号字面量（'' 转义单引号），内容完全字面化
    _safe_path = _safe_ps_single_quote(reg_path)
    # 用PowerShell设置（最可靠）
    ps_cmd = rf'''
$ErrorActionPreference = "Stop"
$path = '{_safe_path}'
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


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL)]


def _current_user_sid_string():
    """当前进程令牌用户 SID（字符串）。失败返回空串。"""
    try:
        _adv = ctypes.WinDLL('advapi32', use_last_error=True)
        _k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        _k32.GetCurrentProcess.restype = ctypes.c_void_p
        _adv.OpenProcessToken.restype = ctypes.c_int
        _adv.OpenProcessToken.argtypes = [ctypes.c_void_p, wintypes.DWORD,
                                          ctypes.POINTER(ctypes.c_void_p)]
        _adv.GetTokenInformation.restype = ctypes.c_int
        _adv.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_uint,
                                             ctypes.c_void_p, wintypes.DWORD,
                                             ctypes.POINTER(wintypes.DWORD)]
        _adv.ConvertSidToStringSidW.restype = ctypes.c_int
        _adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p,
                                                ctypes.POINTER(ctypes.c_wchar_p)]
        _adv.LocalFree.restype = ctypes.c_void_p
        _adv.LocalFree.argtypes = [ctypes.c_void_p]
        hTok = ctypes.c_void_p()
        if not _adv.OpenProcessToken(_k32.GetCurrentProcess(), 0x0008, ctypes.byref(hTok)):
            return ""
        try:
            need = wintypes.DWORD()
            _adv.GetTokenInformation(hTok, 1, None, 0, ctypes.byref(need))
            if need.value <= 0:
                return ""
            buf = ctypes.create_string_buffer(need.value)
            if not _adv.GetTokenInformation(hTok, 1, buf, need.value, ctypes.byref(need)):
                return ""
            # TOKEN_USER 结构首字段即 PSID（64 位下为 8 字节指针）
            sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents.value
            if not sid_ptr:
                return ""
            out = ctypes.c_wchar_p()
            if not _adv.ConvertSidToStringSidW(sid_ptr, ctypes.byref(out)):
                return ""
            s = out.value or ""
            _adv.LocalFree(out)
            return s
        finally:
            _k32.CloseHandle.argtypes = [ctypes.c_void_p]
            _k32.CloseHandle(hTok)
    except Exception:
        return ""


def _restricted_named_object_sa():
    """构建受限安全属性：命名互斥体/事件仅 SYSTEM/管理员/TrustedInstaller/
    当前用户可访问。修复(F9/#14)：此前 EXIT/SHOW/MUTEX 均为默认安全描述符，
    同会话普通进程 SetEvent(Exit_Event) 即可无鉴权停掉保护（--stop 逃生门
    保留给管理员，普通用户被拒）。返回 (sa, pSD) 或 (None, None)。"""
    try:
        _usr = _current_user_sid_string()
        # 2026-11-28 实测：TI/SYSTEM 进程的 token 用户是 SYSTEM，互斥体/退出事件
        # 的 DACL 里没有交互用户 SID，普通权限下 `--stop` 打不开事件，日志只说
        # “未找到实例”，用户只能去任务管理器结束进程。把登录用户 SID 也加进来。
        _interactive = ""
        try:
            _interactive = get_interactive_user_sid() or ""
        except Exception:
            _interactive = ""
        _extra = f"(A;;GA;;;{_usr})" if _usr else ""
        if _interactive and _interactive != _usr:
            _extra += f"(A;;GA;;;{_interactive})"
        sddl = ("D:(A;;GA;;;SY)(A;;GA;;;BA)"
                f"(A;;GA;;;{_TI_SID}){_extra}")
        pSD = ctypes.c_void_p()
        sdLen = ctypes.c_ulong()
        if not _ConvertStringSDToSD(sddl, 1, ctypes.byref(pSD), ctypes.byref(sdLen)):
            return None, None
        sa = _SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
        sa.lpSecurityDescriptor = pSD
        sa.bInheritHandle = False
        return sa, pSD
    except Exception:
        return None, None


def build_nsudo_target():
    """构造交给 NSudo 的目标命令行：只含可执行文件（源码模式再加脚本路径）。

    修复(0.8.17)：NSudo 8.2 会把命令里所有以 `-` 开头的参数当成自己的选项，
    `--restart` 会被判为未知选项而直接返回 -1，表现为“NSudo 有文件但提权总失败”。
    重启标记改用环境变量 OPST_RESTART=1 传递，命令行不再出现 `--restart`。
    """
    args = [sys.executable]
    if not getattr(sys, "frozen", False):
        args.append(os.path.abspath(sys.argv[0]))
    return subprocess.list2cmdline(args)


def build_restart_commandline():
    """构造普通提权子进程命令行，统一带 --restart。

    子进程创建时父进程仍持有单实例互斥体；漏掉 --restart 会让新进程走
    “已有实例”分支并退出。使用 list2cmdline，避免程序路径含空格时被拆开。
    注意：此函数仅供 CreateProcess/Popen 使用，不能直接交给 NSudo；
    NSudo 请用 build_nsudo_target() + 环境变量 OPST_RESTART。
    """
    args = [sys.executable]
    if not getattr(sys, "frozen", False):
        args.append(os.path.abspath(sys.argv[0]))
    extra = [str(a) for a in sys.argv[1:] if str(a) != "--stop"]
    if "--restart" not in extra:
        extra.append("--restart")
    return subprocess.list2cmdline(args + extra)


def _list_opst_pids():
    """返回当前同名进程 PID；仅用于提权前后实例辨认。"""
    try:
        out = os.popen(
            'tasklist /FI "IMAGENAME eq OPSTcontroller.exe" /FO CSV /NH').read()
        pids = set()
        for line in out.splitlines():
            parts = line.split('","')
            if len(parts) >= 2:
                pid_s = parts[1].strip().strip('"')
                if pid_s.isdigit():
                    pids.add(int(pid_s))
        return pids
    except Exception:
        return set()


def create_single_instance_mutex():
    """创建命名互斥体，返回 (mutex_handle, is_first_instance)
    修复(F9/#14)：互斥体带受限 DACL（SYSTEM/管理员/TI/当前用户）。
    修复(B9)：句柄创建失败（非"已存在"）时告警并返回空句柄+True
    （不再静默继续依赖无效句柄；单实例保护降级为尽力而为）。"""
    sa, pSD = _restricted_named_object_sa()
    try:
        mutex = _CreateMutexW(ctypes.byref(sa) if sa else None, False, MUTEX_NAME)
    finally:
        if pSD:
            _LocalFree(pSD)
    _err = ctypes.get_last_error()
    if not mutex and _err not in (183, 0):
        # 修复(B9)：创建失败（如 DACL 拒绝/名称冲突）→ 明确告警，不假装成功
        try:
            log_event("SYSTEM", "单实例", "创建失败",
                      f"CreateMutexW 返回空句柄 err={_err}，单实例保护降级")
        except Exception:
            pass
        # 修复(2026-11-15)：ERROR_ACCESS_DENIED(5) 说明互斥体已被更高权限的实例
        # 创建（TI/SYSTEM 的受限 DACL 不接受当前 token 打开）——这是"已有实例"，
        # 不是"创建失败"。原实现返回 True（当首实例）会让两个实例并存、互相
        # 锁定/解锁同一批注册表键。权限拒绝一律判为非首实例。
        if _err == 5:
            return None, False
        return None, True
    is_first = (_err != 183)  # 183 = ERROR_ALREADY_EXISTS
    return mutex, is_first


def find_instance_window_title():
    """枚举可见顶层窗口，按标题前缀找本程序实例，返回 (hwnd, title) 或 None。
    升级后旧实例标题可能是任意旧版本；精确 FindWindowW 找不到时按前缀识别。"""
    try:
        user32 = ctypes.WinDLL('user32', use_last_error=True)
        user32.EnumWindows.restype = ctypes.c_int
        user32.IsWindowVisible.restype = ctypes.c_int
        user32.GetWindowTextLengthW.restype = ctypes.c_int
        found = []

        @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        def _cb(hwnd, _lparam):
            try:
                if not user32.IsWindowVisible(hwnd):
                    return True
                n = user32.GetWindowTextLengthW(hwnd)
                if n <= 0:
                    return True
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                t = buf.value or ""
                if t.startswith(f"{APP_NAME} v"):
                    found.append((hwnd, t))
                    return False
            except Exception:
                pass
            return True

        user32.EnumWindows(_cb, 0)
        return found[0] if found else None
    except Exception:
        return None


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
    if not hwnd:
        # 旧版本实例标题不同，精确匹配失败时按 APP_NAME 前缀兜底
        hit = find_instance_window_title()
        hwnd = hit[0] if hit else 0
    if hwnd:
        user32.ShowWindow(hwnd, 9)  # SW_RESTORE：同时处理最小化与隐藏
        user32.SetForegroundWindow(hwnd)
        try:
            user32.IsWindowVisible.restype = ctypes.c_int
            if user32.IsWindowVisible(hwnd):
                sys.exit(0)
        except Exception:
            pass
        # 跨完整性级别时 UIPI 可能拒绝操作。窗口仍不可见就返回失败，
        # 由 main 明确取消本次启动，不能假装已经唤出旧窗口。
    # 完全找不到：可能残留互斥体，释放并正常启动
    return None


def create_exit_event():
    """创建退出信号事件（自动重置），返回句柄
    修复(F9/#14)：事件带受限 DACL（SYSTEM/管理员/TI/当前用户），
    普通进程 SetEvent 被拒（无法静默停保护）。"""
    _CreateEventW = kernel32.CreateEventW
    _CreateEventW.restype = ctypes.c_void_p
    _CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
    sa, pSD = _restricted_named_object_sa()
    try:
        # bManualReset=False(自动重置), bInitialState=False
        return _CreateEventW(ctypes.byref(sa) if sa else None, False, False, EXIT_EVENT_NAME)
    finally:
        if pSD:
            _LocalFree(pSD)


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
    """创建显示窗口事件（自动重置），返回句柄
    修复(F9/#14)：事件带受限 DACL（SYSTEM/管理员/TI/当前用户）。"""
    _CreateEventW = kernel32.CreateEventW
    _CreateEventW.restype = ctypes.c_void_p
    _CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
    sa, pSD = _restricted_named_object_sa()
    try:
        return _CreateEventW(ctypes.byref(sa) if sa else None, False, False, SHOW_EVENT_NAME)
    finally:
        if pSD:
            _LocalFree(pSD)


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
            # 修复(2026-11-16)：TI/SYSTEM 下 HKCU 已被重映射到交互用户配置单元，
            # 但 reg.exe 是独立进程、不认识本进程的句柄重映射——它会把
            # "HKCU\...\Run" 解析成 SYSTEM 自己的配置单元，自启项写到 .DEFAULT，
            # 普通用户登录后根本不生效。重映射时改用显式 HKU\<SID> 路径。
            _sid = get_interactive_user_sid() if HKCU_REMAPPED else None
            _run_key = (f"HKEY_USERS\\{_sid}\\Software\\Microsoft\\Windows"
                        f"\\CurrentVersion\\Run") if _sid else (
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run")
            r = subprocess.run(
                ["reg", "add", _run_key,
                 "/v", APP_NAME, "/d", f'"{exe_path}" --background', "/f"],
                capture_output=True, text=True)
            return r.returncode == 0
        except Exception as e2:
            logger.error(f"添加自启动失败(reg兜底): {e2}")
            return False


def _current_exe_path():
    """当前应写入自启项的可执行文件路径（打包后为 exe，源码运行取脚本绝对路径）。"""
    if getattr(sys, "frozen", False):
        return os.path.abspath(sys.executable)
    return os.path.abspath(sys.argv[0])


def _autostart_value_exe(val):
    """从 Run 值解析出 exe 路径：支持带引号路径和裸路径，忽略后面的命令行参数。"""
    text = str(val or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        if end <= 1:
            return ""
        return text[1:end].strip()
    # 裸路径：按 .exe 截断（路径中间可能有空格）
    low = text.lower()
    pos = low.find(".exe")
    if pos >= 0:
        return text[:pos + 4].strip()
    return ""


def is_autostart_set():
    """检查是否已添加自启动，且指向当前程序路径。

    修复 R-08：原实现只看有没有 --background 参数，程序移动/改名后旧自启项
    仍返回 True，启动时跳过写入 → 自启静默失效。现在必须路径一致才算已设置。
    """
    try:
        key = winreg.OpenKey(HKCU, AUTOSTART_KEY, 0, KEY_READ_64)
        val, _ = winreg.QueryValueEx(key, APP_NAME)
        winreg.CloseKey(key)
        if not val:
            return False
        # 旧版本写入的裸路径（不带后台参数）视为未设置，启动时自动升级为带 --background 的启动项
        if "--background" not in str(val) and "-m" not in str(val):
            return False
        target = _autostart_value_exe(val)
        if not target:
            return False
        try:
            same = os.path.normcase(os.path.abspath(target)) == \
                os.path.normcase(_current_exe_path())
        except Exception:
            same = False
        return bool(same)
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


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def _kill_opst_except_self():
    """taskkill 所有 OPSTcontroller 进程（排除自身 PID）。
    修复：taskkill /IM 会误杀 --stop 实例自己，导致提权强杀流程中断。
    修复(B3/#16)：仅终止完整路径位于本程序目录的进程——tasklist 只给映像名，
    先用 OpenProcess+QueryFullProcessImageNameW 校验路径，同名良性程序不误杀。"""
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
        _exe_dir = os.path.normcase(os.path.dirname(os.path.abspath(sys.executable)))
        killed = 0
        for pid in pids:
            try:
                _k32 = ctypes.WinDLL('kernel32', use_last_error=True)
                _k32.OpenProcess.restype = ctypes.c_void_p
                _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
                _k32.QueryFullProcessImageNameW.argtypes = [
                    ctypes.c_void_p, wintypes.DWORD, ctypes.c_wchar_p,
                    ctypes.POINTER(wintypes.DWORD)]
                _k32.QueryFullProcessImageNameW.restype = ctypes.c_int
                _k32.CloseHandle.argtypes = [ctypes.c_void_p]
                _h = _k32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED_INFORMATION
                if not _h:
                    continue
                try:
                    _buf = ctypes.create_unicode_buffer(1024)
                    _size = wintypes.DWORD(1024)
                    if not _k32.QueryFullProcessImageNameW(_h, 0, _buf, ctypes.byref(_size)):
                        continue
                    _full = os.path.normcase(_buf.value)
                    if os.path.dirname(_full) != _exe_dir:
                        continue  # 同名非本程序，跳过
                finally:
                    _k32.CloseHandle(_h)
            except Exception:
                continue
            _run(['taskkill', '/F', '/PID', pid], capture_output=True)
            killed += 1
        return killed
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
        # 修复(F10/#16)：仅按映像名强杀会误杀同名良性程序；只终止完整路径
        # 位于本程序目录（或其 _internal 同源目录）的 OPSTcontroller 进程。
        _exe_dir = os.path.normcase(os.path.dirname(os.path.abspath(sys.executable)))
        _QF = kernel32.QueryFullProcessImageNameW
        _QF.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_wchar_p,
                        ctypes.POINTER(wintypes.DWORD)]
        _QF.restype = ctypes.c_int
        if kernel32.Process32FirstW(snapshot, ctypes.byref(pe)):
            while True:
                if pe.szExeFile.lower() == "opstcontroller.exe" and pe.th32ProcessID != self_pid:
                    h = kernel32.OpenProcess(0x1000 | 0x0001, False, pe.th32ProcessID)  # QUERY_LIMITED|TERMINATE
                    if h:
                        try:
                            _path_ok = False
                            buf = ctypes.create_unicode_buffer(1024)
                            size = wintypes.DWORD(1024)
                            if _QF(h, 0, buf, ctypes.byref(size)):
                                _full = os.path.normcase(buf.value)
                                _path_ok = (os.path.dirname(_full) == _exe_dir)
                            if _path_ok:
                                if kernel32.TerminateProcess(h, 1):
                                    killed += 1
                            else:
                                try:
                                    log_event("KillAdmin", "跳过", "路径不符",
                                              f"PID={pe.th32ProcessID} 路径={buf.value or '?'} 不属于本程序目录，不误杀")
                                except Exception:
                                    pass
                        finally:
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
    """以管理员权限重新启动程序。
    返回 True=已发起提权（当前进程应退出）；False=提权未发起
    （UAC 被取消 / ShellExecuteW 失败 / 无 runas 支持）。
    修复(2026-10-17)：调用方不再无脑退出——提权失败时必须继续以
    当前真实权限运行并向用户如实展示，杜绝「双击没反应」式静默退出。"""
    try:
        if getattr(sys, 'frozen', False):
            # 打包后：直接以管理员身份运行 exe
            params = ' '.join([f'"{arg}"' for arg in sys.argv[1:]])
            h = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, params, None, 1
            )
        else:
            # 脚本模式：python script.py
            script = os.path.abspath(sys.argv[0])
            params = ' '.join([f'"{arg}"' for arg in sys.argv[1:]])
            h = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, f'"{script}" {params}', None, 1
            )
        # ShellExecuteW 返回值 >32 表示成功（HINSTANCE），0~32 为失败码
        return bool(h and int(h) > 32)
    except Exception as e:
        print(f"无法提升权限: {e}")
        return False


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
        # 修复(2026-10-17)：其余 S-1-5-80 服务账户（LocalService/NetworkService/
        # 任意 Windows 服务）一律不是 TrustedInstaller，不再被误判为 TI——
        # 原第二个 startswith("S-1-5-80-") 分支会把任何服务账户标成 TI。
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
            kernel32.CloseHandle(hDupToken)
            return False

        # 8. 以 TrustedInstaller 令牌启动自身。必须带 --restart：父进程此刻仍持有
        # 单实例互斥体，否则子进程会把父进程当成“已有实例”并立即退出。
        cmdline = build_restart_commandline()
        known_pids = _list_opst_pids()

        # TrustedInstaller 服务通常运行在 Session 0。直接复制其 token 创建 GUI
        # 会把界面放到不可见的服务会话。把副本令牌切到当前交互会话；失败则不
        # 启动一个用户看不见、也无法正常交互的进程，交给 NSudo 备用链处理。
        try:
            advapi32.SetTokenInformation.restype = BOOL
            advapi32.SetTokenInformation.argtypes = [HANDLE, ctypes.c_int, LPVOID, DWORD]
            kernel32.WTSGetActiveConsoleSessionId.restype = DWORD
            kernel32.WTSGetActiveConsoleSessionId.argtypes = []
            session_id = DWORD(kernel32.WTSGetActiveConsoleSessionId())
            if session_id.value == 0xFFFFFFFF:
                _log("无法取得交互会话 ID，取消内置提权启动")
                kernel32.CloseHandle(hDupToken)
                return False
            if not advapi32.SetTokenInformation(hDupToken, 12,  # TokenSessionId
                                                ctypes.byref(session_id), ctypes.sizeof(session_id)):
                _log(f"设置提权 token 的交互会话失败，错误码:{ctypes.get_last_error()}")
                kernel32.CloseHandle(hDupToken)
                return False
        except Exception as e:
            _log(f"交互会话设置异常: {e}")
            kernel32.CloseHandle(hDupToken)
            return False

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
            _log(f"提权进程已创建，新PID:{pi.dwProcessId}，开始核验实例与令牌")
            # CreateProcess 成功只说明进程被创建；必须确认它存活且确为 TI/SYSTEM，
            # 否则父进程退出后会留下“提权看似成功、实际没有保护实例”的断链。
            if _wait_nsudo_new_instance(timeout=10.0, known_pids=known_pids):
                _log(f"提权成功并已核验新实例，PID:{pi.dwProcessId}")
                return True
            _log(f"新实例 PID:{pi.dwProcessId} 未通过存活/权限核验，父进程不退出")
            return False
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


# 修复(F5/#9)：vendored NSudo 组件 SHA-256 固定清单（2021/10-06 版本，静态 vendored）。
# runtime 目录可写 → 攻击者可替换 NSudo 窃取提权（以 TI/SYSTEM 执行任意代码）；
# 执行前强校验命中固定哈希，未命中一律拒绝提权并记录明确原因。
_NSudo_KNOWN_HASHES = {
    "NSudoLC.exe": "0078824FF64BDBC2640A654E0C0E0392534D146749DED592A150E64354ED280E",
    "NSudoLG.exe": "871E4F28FE39BCAD8D295AE46E148BE458778C0195ED660B7DB18EB595D00BD8",
    "NSudoAPI.dll": "B3A1287B4D40D7FB396CD49FFF63A1ACF6E1C5D7131D76B7999058CF103CA33A",
    "NSudoDM.dll": "D55F34FDE79021338446A2C3BC8DE36E074C473BB3038D8D8CD33DE80BD59168",
    "M2.NSudo.dll": "0444AE018EE6D1A7720609968A0ECE7D8072B0BF332854243488199863F920B0",
}


def _sha256_file(path):
    """计算文件 SHA-256（大写十六进制）。"""
    try:
        import hashlib
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(1 << 20), b''):
                h.update(chunk)
        return h.hexdigest().upper()
    except Exception:
        return ""


def _verify_nsudo_integrity(exe_path, name):
    """修复(F5/#9)：执行前校验 NSudo 组件完整性——PE 头有效 + SHA-256 命中
    固定清单（含关联 DLL）。返回 (ok, reason)。"""
    try:
        if not os.path.isfile(exe_path):
            return False, "文件不存在"
        with open(exe_path, 'rb') as f:
            head = f.read(2)
        if head != b'MZ':
            return False, "非有效PE(MZ头缺失)"
        pinned = _NSudo_KNOWN_HASHES.get(name)
        if not pinned:
            return False, f"{name} 无固定哈希清单，拒绝执行"
        got = _sha256_file(exe_path)
        if got != pinned:
            return False, (f"SHA-256 不匹配(期望{pinned[:12]}... 实际{got[:12]}...)，"
                           f"疑似被替换，拒绝提权")
        base = os.path.dirname(exe_path)
        dlls = [("NSudoAPI.dll", _NSudo_KNOWN_HASHES["NSudoAPI.dll"]),
                ("NSudoDM.dll", _NSudo_KNOWN_HASHES["NSudoDM.dll"])]
        # NSudoLG 依赖 M2.NSudo.dll；LC 不依赖。LG 候选必须把 M2 也校验，
        # 避免只替换 M2 就改变提权行为。
        if name == "NSudoLG.exe" and "M2.NSudo.dll" in _NSudo_KNOWN_HASHES:
            dlls.append(("M2.NSudo.dll", _NSudo_KNOWN_HASHES["M2.NSudo.dll"]))
        for dll, dhash in dlls:
            dp = os.path.join(base, dll)
            if not os.path.isfile(dp):
                return False, f"关联组件缺失: {dll}"
            if _sha256_file(dp) != dhash:
                return False, f"关联组件被替换: {dll}"
        return True, "OK"
    except Exception as e:
        return False, f"校验异常: {e}"


def _find_nsudo_exe():
    """严格查找 NSudo：优先运行时目录/程序目录，支持 OPST_NSudo_PATH 环境变量覆盖，拒绝模糊搜索与个人路径。
    修复(F5/#9)：找到候选后先做完整性校验（PE+SHA-256 固定清单），校验失败跳过该候选并记录原因。"""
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
                    cand = target if os.path.exists(target) else path
                    ok_v, reason_v = _verify_nsudo_integrity(cand, name)
                    if not ok_v:
                        log_event("NSudo", "完整性校验失败", name, reason_v)
                        continue  # 尝试下一个候选（LG / NSudo.exe）
                    return cand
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


def _process_token_sid(pid):
    """读取指定进程 token 的 User SID 字符串；任何失败返回 None。
    修复(2026-11-15 L7)：提权成功判据此前只比较 PID，不校验新实例的真实权限。
    NSudo 被安全软件拦截/降权/映像被替换时，新实例是普通权限进程，程序却认定
    提权成功并 os._exit 让位——用户看到"重启成功"、权限栏仍是普通用户。"""
    try:
        import ctypes as _ct
        from ctypes import wintypes as _wt
        _k32 = _ct.WinDLL("kernel32", use_last_error=True)
        _adv = _ct.WinDLL("advapi32", use_last_error=True)
        _adv.GetTokenInformation.argtypes = [_wt.HANDLE, _ct.c_int, _ct.c_void_p,
                                            _wt.DWORD, _ct.POINTER(_wt.DWORD)]
        _adv.GetTokenInformation.restype = _wt.BOOL
        _adv.ConvertSidToStringSidW.argtypes = [_ct.c_void_p, _ct.POINTER(_ct.c_wchar_p)]
        _adv.ConvertSidToStringSidW.restype = _wt.BOOL
        h_proc = _k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h_proc:
            return None
        try:
            h_tok = _wt.HANDLE()
            if not _adv.OpenProcessToken(_wt.HANDLE(h_proc), 0x0008, _ct.byref(h_tok)):
                return None
            try:
                need = _wt.DWORD(0)
                _adv.GetTokenInformation(h_tok, 1, None, 0, _ct.byref(need))  # TokenUser
                buf = _ct.create_string_buffer(max(int(need.value), 16))
                if not _adv.GetTokenInformation(h_tok, 1, buf, need, _ct.byref(need)):
                    return None
                psid = _ct.cast(buf, _ct.POINTER(_ct.c_void_p))[0]
                p_str = _ct.c_wchar_p()
                if not _adv.ConvertSidToStringSidW(_ct.c_void_p(psid), _ct.byref(p_str)):
                    return None
                try:
                    return p_str.value
                finally:
                    try:
                        _k32.LocalFree(_ct.cast(p_str, _ct.c_void_p))
                    except Exception:
                        pass
            finally:
                _k32.CloseHandle(h_tok)
        finally:
            _k32.CloseHandle(_wt.HANDLE(h_proc))
    except Exception:
        return None


def _wait_nsudo_new_instance(timeout=10.0, interval=0.5, known_pids=None):
    """等待 NSudo 拉起的新实例，并核验新进程 token。

    不能仅凭“出现另一个同名 PID”就让父进程退出：同名旧实例或降权启动都会
    造成假成功。读不到新进程 token 时同样不接受，继续等待并最终报告失败。

    0.8.17 补充：NSudo 以 TI 启动的子进程 token 连管理员进程也读不到
    （OpenProcessToken 被 DACL 拒绝）。若 NSudo 返回码为 0 且该新 PID 持续
    存活超过 2 秒，则按成功接受并在日志留痕；否则会误判 TI 失败并再拉起一个
    SYSTEM 实例，造成双实例。子进程自身仍会重新检测真实权限并显示在界面上。
    """
    pid_self = os.getpid()
    excluded = set(known_pids or ())
    excluded.add(pid_self)
    deadline = time.time() + timeout
    unreadable_since = {}
    while time.time() < deadline:
        for pid in _list_opst_pids() - excluded:
            _sid_new = _process_token_sid(pid)
            if not _sid_new:
                first = unreadable_since.setdefault(pid, time.time())
                waited = time.time() - first
                if waited >= _NSUDO_UNREADABLE_GRACE:
                    log_event("NSudo", "验证", "新实例权限不可读但持续存活",
                              f"PID={pid} 已存活 {waited:.1f}s；NSudo 返回码为 0，"
                              "按成功接受（子进程会自检并显示真实权限）")
                    return True
                if waited < 0.6:
                    log_event("NSudo", "验证", "新实例权限不可读",
                              f"PID={pid}，继续观察（TI 子进程 token 常不可读）")
                continue
            if _sid_new not in (_TI_SID, "S-1-5-18"):
                log_event("NSudo", "验证", "提权未生效",
                          f"新实例 PID={pid} token={_sid_new}"
                          f"（期望 {_TI_SID} 或 S-1-5-18）")
                continue
            return True
        time.sleep(interval)
    return False


def elevate_via_nsudo():
    """使用 NSudo 以 TrustedInstaller/SYSTEM 权限重启当前程序。"""
    try:
        ok, nsudo_exe, reason = ensure_nsudo_available()
        if not ok:
            log_event("NSudo", "失败", reason, NSUDO_ROOT)
            return False

        # 尽量启用 SeDebugPrivilege，便于核验 NSudo 拉起的 TI/SYSTEM 子进程 token
        try:
            enable_all_privileges()
        except Exception:
            pass
        target = build_nsudo_target()
        known_pids = _list_opst_pids()

        os.environ["OPST_SKIP_TI"] = "1"
        os.environ["OPST_RESTART"] = "1"
        env = os.environ.copy()

        def _try_nsudo(user_mode):
            args = [nsudo_exe, f"-U:{user_mode}", "-P:E", "-ShowWindowMode:Show", target]
            log_event("NSudo", "调用", f"尝试模式={user_mode}", " ".join(args))
            try:
                proc = _run(args, cwd=RUNTIME_DIR, env=env, capture_output=True, text=True, timeout=20)
                out = (proc.stdout or "") + (proc.stderr or "")
                log_event("NSudo", "输出", f"返回码={proc.returncode}", out[:500] if out else "(无输出)")
                if proc.returncode == 0:
                    if _wait_nsudo_new_instance(known_pids=known_pids):
                        log_event("NSudo", "验证", "已观察到新的 OPSTcontroller 实例（PID 不同于当前进程）", "")
                        return True, out
                    log_event("NSudo", "验证", "NSudo 命令已返回，但未观察到新实例（可能被拦截或目标未启动）", "")
                    return False, out
                return False, out
            except subprocess.TimeoutExpired:
                # NSudo 自身挂起：仍轮询看新实例是否已出现
                log_event("NSudo", "超时", f"模式={user_mode} 超时，继续等待新实例…", "")
                if _wait_nsudo_new_instance(known_pids=known_pids):
                    return True, "timeout(但已观察到新实例)"
                return False, "timeout"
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

        # 尽量启用 SeDebugPrivilege，便于核验 NSudo 拉起的 TI/SYSTEM 子进程 token
        try:
            enable_all_privileges()
        except Exception:
            pass
        target = build_nsudo_target()
        known_pids = _list_opst_pids()

        os.environ["OPST_SKIP_TI"] = "1"
        os.environ["OPST_RESTART"] = "1"
        env = os.environ.copy()
        args = [nsudo_exe, "-U:S", "-P:E", "-ShowWindowMode:Show", target]
        log_event("NSudo", "调用", "尝试模式=S(SYSTEM)", " ".join(args))
        try:
            proc = _run(args, cwd=RUNTIME_DIR, env=env, capture_output=True, text=True, timeout=20)
            if proc.returncode == 0:
                if _wait_nsudo_new_instance(known_pids=known_pids):
                    log_event("NSudo", "成功", "已观察到新的 SYSTEM 实例", "")
                    return True
            log_event("NSudo", "失败", "NSudo SYSTEM 提权未观察到新实例", "")
        except subprocess.TimeoutExpired:
            if _wait_nsudo_new_instance(known_pids=known_pids):
                log_event("NSudo", "成功", "已观察到新的 SYSTEM 实例（NSudo 曾超时）", "")
                return True
            log_event("NSudo", "失败", "NSudo SYSTEM 提权超时且未观察到新实例", "")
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


__all__ = [
    'HKCU_REMAPPED',
    'hkcu_is_remapped',
    'hkcu_interactive_handle',
    '_ACCESS_SYSTEM_SECURITY',
    '_AdjustTokenPrivileges',
    '_ConvertStringSDToSD',
    '_DACL_SECURITY_INFORMATION',
    '_INTEGRITY_SIDS',
    '_KEY_ALL_ACCESS',
    '_KEY_READ_CONTROL',
    '_KEY_WRITE_DAC',
    '_LUID',
    '_LUID_AND_ATTRIBUTES',
    '_LocalFree',
    '_LookupPrivilegeValueW',
    '_OpenProcessToken',
    '_PROCESS_QUERY_INFORMATION',
    '_REFRESH_DEBOUNCE',
    '_REG_LUID',
    '_REG_LUID_AND_ATTRIBUTES',
    '_REG_OPTION_BACKUP_RESTORE',
    '_REG_TOKEN_PRIVILEGES',
    '_RegAdjustTokenPrivileges',
    '_RegCloseHandle',
    '_RegCloseKey',
    '_RegCreateKeyExW',
    '_RegGetCurrentProcess',
    '_RegLookupPrivilegeValueW',
    '_RegOpenKeyExW',
    '_RegOpenProcessToken',
    '_RegSetValueExW',
    '_SACL_SECURITY_INFORMATION',
    '_SE_BACKUP',
    '_SE_ENABLED',
    '_SE_GROUP_INTEGRITY',
    '_SE_PRIVILEGE_ENABLED',
    '_SE_RESTORE',
    '_SHCNE_ASSOCCHANGED',
    '_SHCNF_FLUSH',
    '_SHCNF_IDLIST',
    '_SID_AND_ATTRIBUTES',
    '_SetKernelObjectSecurity',
    '_Shell32',
    '_TI_SID',
    '_TOKEN_ADJUST_DEFAULT',
    '_TOKEN_ADJUST_PRIVILEGES',
    '_TOKEN_INTEGRITY_LEVEL',
    '_TOKEN_MANDATORY_LABEL',
    '_TOKEN_PRIVILEGES',
    '_TOKEN_QUERY',
    '_TOKEN_USER',
    '_VERIFY_THROTTLE',
    '_VERIFY_THROTTLE_SEC',
    '_advapi32_reg',
    '_compute_userchoice_hash_core',
    '_enable_privilege',
    '_enable_privilege_for_reg',
    '_find_nsudo_exe',
    '_find_user_sid_by_enumeration',
    '_force_kill_all_opst',
    '_get_root',
    '_get_sid_ptr',
    '_get_sid_string',
    '_get_sid_via_wts',
    '_get_uc_registry_path',
    '_kernel32_reg',
    '_key_root_name',
    '_kill_opst_except_self',
    '_last_refresh_time',
    '_md5_bcrypt',
    '_now_uc_filetime',
    '_nsudo_precheck',
    '_spawn_interactive_process',
    'spawn_as_interactive_user',
    '_uc_wordswap',
    'activate_existing_instance',
    'find_instance_window_title',
    'add_to_autostart',
    'check_exit_event',
    'compute_userchoice_hash',
    'uc_minute_to_ft100',
    'create_exit_event',
    'create_show_event',
    'create_single_instance_mutex',
    'elevate_via_nsudo',
    'elevate_via_nsudo_system_only',
    'enable_all_privileges',
    'ensure_nsudo_available',
    'force_delete_userchoice',
    'force_write_reg_value',
    'get_current_permission_status',
    'get_current_token_privileges',
    'get_interactive_user_sid',
    'get_prog_id',
    'get_real_permission_detail',
    'get_runtime_permission_label',
    'get_ti_precheck_failure_reason',
    'interactive_verify_ext',
    'is_admin',
    'is_autostart_set',
    'is_system_or_ti',
    'lock_userchoice_key',
    'lower_process_integrity',
    'protect_self_process',
    'read_hkcr_effective',
    'refresh_file_associations',
    'reg_delete_key',
    'reg_delete_value',
    'reg_enum_subkeys',
    'reg_open',
    'reg_probe_value',
    'reg_read_value',
    'reg_write_value',
    'remap_hkcu_to_interactive_user',
    'remove_from_autostart',
    'resume_process',
    'run_as_admin',
    'run_as_trustedinstaller',
    'set_registry_acl_ctypes',
    'set_registry_integrity_label',
    'signal_exit',
    'signal_show_window',
    'suspend_process',
    'unlock_userchoice_key',
]
