"""OPSTcontroller 进程打击（ProcessEnforcer）与运行中篡改者探测。"""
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
from common import *
from privilege import *
from baseline import *

def _detect_running_relation_changers():
    """首启向导①：枚举当前正在运行的进程，用识别库（program_names）匹配出
    "可能修改文件关联"的常见程序（浏览器/播放器/下载工具等）。
    返回 [(友好名, 进程exe名), ...]，已按友好名去重；检测失败返回空列表（不阻断启动）。
    匹配规则保守：进程名主干需与识别库关键词精确相等或以前缀命中（长词优先），
    不做宽泛子串猜测。"""
    found = []
    try:
        enforcer = ProcessEnforcer()  # 不传黑名单路径，纯枚举进程，不读写文件
        procs = enforcer.enumerate_processes()
    except Exception:
        return found
    # 无需提示的系统进程 / 本进程自身
    skip_names = {
        "explorer.exe", "dwm.exe", "svchost.exe", "csrss.exe", "winlogon.exe",
        "services.exe", "lsass.exe", "smss.exe", "fontdrvhost.exe", "taskhostw.exe",
        "searchhost.exe", "startmenuexperiencehost.exe", "textinputhost.exe",
        "system", "idle", "registry", "memory compression", "sihost.exe",
        "runtimebroker.exe", "shellhost.exe", "shellexperiencehost.exe",
        "lockapp.exe", "logonui.exe", "wininit.exe", "spoolsv.exe",
    }
    try:
        self_exe = os.path.basename(sys.executable).lower()
    except Exception:
        self_exe = ""
    seen = set()
    kw_pairs = _get_sorted_map()  # 已按关键词长度降序（长词优先）
    for _pid, name, _path, _ in procs:
        exe = name or ""
        exe_lower = exe.lower()
        stem = exe_lower.rsplit(".", 1)[0]
        if not stem:
            continue
        if exe_lower in skip_names:
            continue
        if exe_lower and exe_lower == self_exe:
            continue
        display = None
        for kw, disp in kw_pairs:
            kw_l = kw.lower()
            if len(kw_l) < 3:
                continue
            if stem == kw_l or stem.startswith(kw_l):
                display = disp
                break
        if display:
            key = (display, exe)
            if key not in seen:
                seen.add(key)
                found.append((display, exe))
    return found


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
    REDLIST_THRESHOLD = 10  # （保留）历史拉黑次数阈值，已不再用于自动拉黑判定
    SUSPECT_REDLIST_THRESHOLD = 5  # 更改1：用户手动黑名单进程关联篡改达此次数 → 红名单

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

    @staticmethod
    def _normalize_path(p):
        """规范化路径：小写、反斜杠统一、去引号、展开环境变量。用于精确比对。"""
        if not p:
            return ""
        try:
            p = os.path.expandvars(p).strip().strip('"').strip()
            return p.lower().replace("/", "\\")
        except Exception:
            return p.lower()

    @staticmethod
    def _extract_exe_from_command(cmd):
        """从 open command 字符串提取 exe 路径。
        形如 "C:\\path\\app.exe" %1 或 "C:\\path\\app.exe" -- "%1" 或 C:\\path\\app.exe %1。"""
        if not cmd:
            return ""
        cmd = cmd.strip()
        if cmd.startswith('"'):
            end = cmd.find('"', 1)
            if end > 0:
                return cmd[1:end]
        sp = cmd.find(" ")
        return cmd[:sp] if sp > 0 else cmd

    def _progid_command_exe(self, progid):
        """读注册表 HKCR\\<progid>\\shell\\open\\command 默认值，提取 exe 路径规范化返回。
        读不到返回 None（精确匹配不到时，交由用户在 UI 手动确认，不再关键词子串猜测）。"""
        if not progid:
            return None
        try:
            import winreg
            sub = rf"{progid}\shell\open\command"
            try:
                key = winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, sub)
                try:
                    cmd, _ = winreg.QueryValueEx(key, "")
                finally:
                    winreg.CloseKey(key)
                exe = self._extract_exe_from_command(cmd)
                if exe:
                    return self._normalize_path(exe)
            except OSError:
                return None
        except Exception:
            return None

    def find_suspects(self, progid=None):
        """找出嫌疑进程：
        1. 黑名单中的进程（用户手动加入的）
        2. 与被篡改ProgId精确匹配的进程：读注册表 open command 的 exe 路径，
           规范化（大小写/斜杠归一）后与进程路径精确比对；进程名一致也算匹配。
        更改1：去掉原关键词子串猜测（_progid_to_keywords 的 kw in path 子串匹配
        会误伤 Photos 类无关进程）。精确匹配不到则不标记嫌疑，由用户在 UI 手动确认。
        返回 [(pid, name, path, reason), ...]
        """
        suspects = []
        procs = self.enumerate_processes()
        # 精确匹配目标：ProgId 注册表 command 的 exe 路径（规范化后）
        target_exe = self._progid_command_exe(progid) if progid else None
        target_name = os.path.basename(target_exe) if target_exe else None

        for pid, name, path, _ in procs:
            name_lower = name.lower()
            # 黑名单进程：始终标记（由 hunt_blacklisted_processes 按强度策略处理）
            if path in self._blacklist or name_lower in self._blacklist:
                suspects.append((pid, name, path, "黑名单"))
                continue
            # 精确匹配：进程路径 == ProgId command exe 路径，或进程文件名一致
            if target_exe:
                norm_proc = self._normalize_path(path)
                if norm_proc == target_exe:
                    suspects.append((pid, name, path, "ProgId精确匹配"))
                elif target_name and name_lower == target_name:
                    suspects.append((pid, name, path, "ProgId进程名匹配"))
        return suspects

    def record_suspect(self, path):
        """记录嫌疑进程关联篡改次数。
        更改1：不再自动拉黑（原"关联≥3次自动拉黑"已取消，避免误伤正常程序）。
        仅累计次数；若该进程已在用户手动黑名单中且关联篡改达 SUSPECT_REDLIST_THRESHOLD
        (5) 次以上，标记为红名单。返回 (newly_blacklisted, is_redlist)——
        newly 恒为 False（不再自动拉黑，拉黑只能由用户手动加入）。"""
        if not path:
            return False, False
        self._suspect_count[path] = self._suspect_count.get(path, 0) + 1
        is_red = False
        # 红名单：用户手动加入黑名单的进程，关联篡改达 5 次以上 → 标记红名单
        if (path in self._blacklist
                and self._suspect_count[path] >= self.SUSPECT_REDLIST_THRESHOLD
                and path not in self._redlist):
            self._redlist.add(path)
            is_red = True
            self._save()
        return False, is_red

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

    def hunt_blacklisted_processes(self, auto_terminate=None):
        """猎杀黑名单进程。
        更改1：强杀仅用户手动确认后执行。auto_terminate=None 时按 _strike_level 决定：
          - gentle（温和默认）：不强杀，只返回"待手动终止"条目（method 写明进程路径作为
            原因），等用户在设置页手动确认后再终止；
          - strict：找到即多方式强终止（保持原行为）。
        返回 [(name, terminated, method, is_redlist), ...]"""
        if auto_terminate is None:
            auto_terminate = (self._strike_level == "strict")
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
            is_red = path in self._redlist or name_lower in self._redlist
            red_tag = "[红名单]" if is_red else ""
            if not auto_terminate:
                # 温和档：不强杀，仅记录待手动终止（写明进程路径作为原因）
                reason = f"温和档跳过自动强杀{red_tag}; 路径={path or name}; 需手动确认后终止"
                results.append((name, False, reason, is_red))
                continue
            # 严格档：多方式强终止
            terminated, method = self.terminate_with_extreme_prejudice(pid, name)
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


__all__ = [
    'ProcessEnforcer',
    '_detect_running_relation_changers',
]
