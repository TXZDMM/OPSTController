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
import privilege as _priv  # 修复(2026-11-15)：HKCU 重映射状态动态读取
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
        # 进程处置默认为关闭：普通监控只检测并记录，只有设置中明确勾选后
        # 后台才执行降权/冻结/自动强终止。用户手动确认的单次操作另行处理。
        self._automatic_actions = False
        # 修复(2026-11-15 I2)：白名单程序此前只在 UI 层决定"是否自动放行弹窗"，
        # 进程处置链路（find_suspects/enforce）完全不知道白名单，开启后台自动
        # 处置后用户显式信任的程序仍可能被降权/冻结/终止。此处纳入同一白名单，
        # 由 UI 在创建实例时与设置保存后同步。
        self._whitelist = set()
        # 加载黑名单（修复⑤/缺陷#5：加载前 HMAC 完整性校验）
        # 修复(2026-11-16)：校验不通过时不再"重置黑名单"——那会把用户已确认的
        # 拉黑记录一次性抹掉（升级旧版未签名文件、上次保存中断都会命中），
        # 与 baseline 的处理口径统一：告警 + 照常加载 + 重新签名自愈。
        if blacklist_file and os.path.exists(blacklist_file):
            try:
                _iv = verify_userdata_file(blacklist_file)
                if _iv is False:
                    logger.warning("userdata 完整性校验不匹配：黑名单文件"
                                   "（已保留并加载，随后重新签名）")
                with open(blacklist_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        self._blacklist = set(data.get("blacklist", []))
                        self._redlist = set(data.get("redlist", []))
                    else:
                        self._blacklist = set(data)
                if _iv is False:
                    try:
                        sign_userdata_file(blacklist_file)
                        logger.warning("黑名单文件已重新签名")
                    except Exception:
                        pass
            except Exception:
                pass
        # 加载历史（修复⑤b：历史与嫌疑计数同文件持久化，支持旧格式平级 dict）
        if self._history_file and os.path.exists(self._history_file):
            try:
                _ih = verify_userdata_file(self._history_file)
                if _ih is False:
                    # 修复(2026-11-16)：同黑名单，校验不通过不再丢弃历史，改为告警+自愈签名
                    logger.warning("userdata 完整性校验不匹配：黑名单历史文件"
                                   "（已保留并加载，随后重新签名）")
                with open(self._history_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                if isinstance(data, dict) and "history" in data and isinstance(data.get("history"), dict):
                    # 新格式：{"history": {...}, "suspect_count": {...}}
                    self._blacklist_history = data["history"]
                    _sc = data.get("suspect_count")
                    if isinstance(_sc, dict):
                        self._suspect_count = _sc
                elif isinstance(data, dict):
                    # 旧格式：{path: count} 平级 dict
                    self._blacklist_history = data
                if _ih is False:
                    try:
                        sign_userdata_file(self._history_file)
                    except Exception:
                        pass
            except Exception:
                pass

    def _save(self):
        """保存黑名单+红名单+历史+嫌疑计数（修复⑤b：嫌疑计数跨会话保留，
        否则重启后红名单判定从零开始，已连续关联篡改的进程可再次触发升级打击）"""
        # 修复(2026-11-16)：改为原子写（先写 .tmp 再 os.replace）。
        # 原来直接 open('w') 覆盖：保存过程中被终止/断电会留下截断的 JSON，
        # 下次加载解析失败 → 用户手动拉黑记录与嫌疑计数整体丢失。
        # 修复(0.8.14)：原实现吞掉所有异常并返回 None，UI 丢掉返回值后
        # 照样提示「已添加/已清空」；现在返回是否两份文件都真正落盘，
        # 由调用方决定提示成功还是「仅内存生效」。
        ok = True
        if self._blacklist_file:
            try:
                BaselineManager._atomic_write_json(
                    self._blacklist_file,
                    {"blacklist": list(self._blacklist),
                     "redlist": list(self._redlist)})
                if not sign_userdata_file(self._blacklist_file):
                    ok = False
                    logger.error("黑名单文件签名失败：本次变更未进入完整性清单")
            except Exception as e:
                ok = False
                logger.error(f"黑名单保存失败: {e}")
        if self._history_file:
            try:
                BaselineManager._atomic_write_json(
                    self._history_file,
                    {"history": self._blacklist_history,
                     "suspect_count": self._suspect_count})
                if not sign_userdata_file(self._history_file):
                    ok = False
                    logger.error("黑名单历史文件签名失败：本次变更未进入完整性清单")
            except Exception as e:
                ok = False
                logger.error(f"黑名单历史保存失败: {e}")
        return ok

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
        读不到返回 None（精确匹配不到时，交由用户在 UI 手动确认，不再关键词子串猜测）。
        修复(⑤c)：TI 下裸 HKEY_CLASSES_ROOT 不含用户 HKCU\\Software\\Classes 覆盖，
        动态/用户级 ProgId 会读不到 → 改用 read_hkcr_effective 合并视图。"""
        if not progid:
            return None
        try:
            sub = rf"{progid}\shell\open\command"
            if _priv.hkcu_is_remapped():
                # 合并视图：HKLM + HKCR(系统) + 用户 HKCU\Software\Classes
                cmd, _ = read_hkcr_effective(sub, "")
            else:
                import winreg
                try:
                    key = winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, sub)
                    try:
                        cmd, _ = winreg.QueryValueEx(key, "")
                    finally:
                        winreg.CloseKey(key)
                except OSError:
                    return None
            exe = self._extract_exe_from_command(cmd)
            if exe:
                return self._normalize_path(exe)
            return None
        except Exception:
            return None

    @staticmethod
    def _is_system_path(path):
        """判断进程是否位于系统目录（C:\\Windows\\...）。
        修复(缺陷#7)：仅按 ProgId 关联匹配时，若进程落在系统目录，极可能是
        攻击者把 command 指向良性系统程序（notepad/paint 等）的嫁祸——不标记嫌疑，
        避免打击无辜进程。黑名单命中不受此限制（用户显式确认过）。"""
        if not path:
            return False
        try:
            sysroot = os.environ.get("SystemRoot", r"C:\Windows")
            p = os.path.normcase(os.path.normpath(path))
            return p.startswith(os.path.normcase(sysroot) + os.sep)
        except Exception:
            return False

    def set_whitelist(self, items):
        """同步用户白名单程序（修复 2026-11-15 I2）。
        接受进程名（chrome.exe）、不带后缀的 stem（chrome）或完整路径；
        统一小写、去引号、取 basename 归一后存入集合，供 find_suspects 豁免。"""
        try:
            norm = set()
            for it in (items or []):
                s = str(it or "").strip().strip('"').strip()
                if not s:
                    continue
                low = s.lower()
                norm.add(low)
                base = os.path.basename(low.replace("/", "\\"))
                if base:
                    norm.add(base)
                    if "." in base:
                        norm.add(base.rsplit(".", 1)[0])
            self._whitelist = norm
        except Exception as e:
            logger.error(f"同步白名单失败: {e}")

    def _in_list_normalized(self, items, name, path):
        """按归一化路径/进程名判断是否命中某个名单（黑名单/红名单）。
        修复：此前直接 `path in self._blacklist` 做裸字符串包含，路径大小写、
        \\ 与 / 的写法差异（用户手输、盘符大小写、别名路径）都会让"已拉黑的进程"
        匹配不上——黑名单形同失效，且已拉黑进程仍被降级处置。"""
        if not items:
            return False
        name_low = str(name or "").strip().strip('"').lower()
        path_norm = self._normalize_path(path)
        path_base = os.path.basename(path_norm.replace("/", "\\")) if path_norm else ""
        for it in items:
            s = str(it or "").strip().strip('"').strip()
            if not s:
                continue
            if path_norm and self._normalize_path(s) == path_norm:
                return True
            low = s.lower()
            if name_low and low == name_low:
                return True
            if path_base and low == path_base:
                return True
        return False

    def _is_blacklisted(self, name, path):
        return self._in_list_normalized(self._blacklist, name, path)

    def _is_redlisted(self, name, path):
        return self._in_list_normalized(self._redlist, name, path)

    def _is_whitelisted(self, name, path):
        """判断进程是否命中用户白名单（调用方须先判黑名单，黑名单优先）"""
        try:
            if not self._whitelist:
                return False
            name_low = str(name or "").lower()
            if name_low and name_low in self._whitelist:
                return True
            path_low = str(path or "").lower()
            if path_low:
                if path_low in self._whitelist:
                    return True
                base = os.path.basename(path_low.replace("/", "\\"))
                if base and (base in self._whitelist
                             or (("." in base) and base.rsplit(".", 1)[0] in self._whitelist)):
                    return True
            return False
        except Exception:
            return False

    def find_suspects(self, progid=None):
        """找出嫌疑进程：
        1. 黑名单中的进程（用户手动加入的）
        2. 与被篡改ProgId精确匹配的进程：读注册表 open command 的 exe 路径，
           规范化（大小写/斜杠归一）后与进程路径精确比对；进程名一致也算匹配。
        更改1：去掉原关键词子串猜测（_progid_to_keywords 的 kw in path 子串匹配
        会误伤 Photos 类无关进程）。精确匹配不到则不标记嫌疑，由用户在 UI 手动确认。
        修复(缺陷#7)：ProgId 匹配的嫌疑若位于系统目录视为嫁祸，跳过。
        返回 [(pid, name, path, reason), ...]
        """
        suspects = []
        seen_pids = set()
        procs = self.enumerate_processes()
        # 精确匹配目标：ProgId 注册表 command 的 exe 路径（规范化后）
        target_exe = self._progid_command_exe(progid) if progid else None
        target_name = os.path.basename(target_exe).lower() if target_exe else None

        for pid, name, path, _ in procs:
            if pid in seen_pids:
                continue
            seen_pids.add(pid)
            name_lower = name.lower()
            # 黑名单进程：始终标记（由 hunt_blacklisted_processes 按强度策略处理）
            if self._is_blacklisted(name, path):
                suspects.append((pid, name, path, "黑名单"))
                continue
            # 修复(2026-11-15 I2)：用户白名单程序不标嫌疑（黑名单优先，上面已判）
            if self._is_whitelisted(name, path):
                continue
            # 精确匹配：进程路径 == ProgId command exe 路径，或进程文件名一致
            if target_exe:
                norm_proc = self._normalize_path(path)
                if norm_proc == target_exe:
                    # 修复(缺陷#7)：系统目录内的精确匹配同样可能是嫁祸
                    # （command 被指向 notepad.exe 时 path==command exe）
                    if self._is_system_path(path):
                        log_event("PROCESS", "嫌疑", "跳过",
                                  f"{name}({path}) 位于系统目录，疑似嫁祸，不标记")
                        continue
                    suspects.append((pid, name, path, "ProgId精确匹配"))
                elif target_name and name_lower == target_name:
                    # 修复(缺陷#7)：仅按进程名匹配 + 系统目录 → 嫁祸（如 command 指向
                    # C:\\Windows\\System32\\notepad.exe），不标记
                    if self._is_system_path(path):
                        log_event("PROCESS", "嫌疑", "跳过",
                                  f"{name}({path}) 系统目录进程名匹配，疑似嫁祸，不标记")
                        continue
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
        # 修复(2026-11-16)：计数键改用规范化路径。原来直接用原始 path 作键，
        # 同一进程大小写/长路径不同（C:\A\x.exe 与 c:\a\x.exe）会拆成两条
        # 计数，红名单阈值永远攒不满；判断 path in self._redlist 同理。
        _key = self._normalize_path(path) or path
        self._suspect_count[_key] = self._suspect_count.get(_key, 0) + 1
        # 修复(⑤b)：计数变更即持久化（跨会话保留，重启后红名单判定不归零）
        try:
            self._save()
        except Exception:
            pass
        is_red = False
        # 红名单：用户手动加入黑名单的进程，关联篡改达 5 次以上 → 标记红名单
        if (self._in_list_normalized(self._blacklist, "", path)
                and self._suspect_count[_key] >= self.SUSPECT_REDLIST_THRESHOLD
                and _key not in self._redlist):
            self._redlist.add(_key)
            is_red = True
            self._save()
        return False, is_red

    def lower_priority(self, pid):
        try:
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            # 修复(B5)：补齐 ctypes 签名（64位下缺省 c_int 会截断句柄/布尔返回）
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.SetPriorityClass.argtypes = [ctypes.c_void_p, wintypes.DWORD]
            kernel32.SetPriorityClass.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = wintypes.BOOL
            hproc = kernel32.OpenProcess(0x0200, False, pid)
            if hproc:
                try:
                    _ok = kernel32.SetPriorityClass(hproc, 0x00000040)
                finally:
                    kernel32.CloseHandle(hproc)
                # 修复(2026-11-16)：此前忽略 SetPriorityClass 返回值，被拒（受保护
                # 进程/更高级别完整性）也照样报"降权成功"，界面与审计一起说谎。
                return bool(_ok)
        except Exception:
            pass
        return False

    def suspend_process(self, pid):
        try:
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            ntdll = ctypes.WinDLL('ntdll', use_last_error=True)
            # 修复(B5)：补齐签名（NtSuspendProcess 句柄必须按 64 位指针传参）
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            ntdll.NtSuspendProcess.argtypes = [ctypes.c_void_p]
            ntdll.NtSuspendProcess.restype = ctypes.c_long
            hproc = kernel32.OpenProcess(0x0002, False, pid)
            if hproc:
                try:
                    _nt = ntdll.NtSuspendProcess(hproc)
                finally:
                    kernel32.CloseHandle(hproc)
                # 修复(2026-11-16)：NtSuspendProcess 的 NTSTATUS 此前被丢弃，
                # 挂起失败（拒绝访问/进程已退出）也报"成功"。0 = STATUS_SUCCESS。
                return int(_nt) == 0
        except Exception:
            pass
        return False

    def terminate_process(self, pid):
        """强终止进程；修复(B4)：不只检查 TerminateProcess 返回值，
        实际验证进程已退出（0.2s 后再查存活），避免"调用成功但进程仍在"。"""
        try:
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            # 修复(B5)：补齐签名
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, wintypes.UINT]
            kernel32.TerminateProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            hproc = kernel32.OpenProcess(0x0001, False, pid)
            if hproc:
                kernel32.TerminateProcess(hproc, 1)
                kernel32.CloseHandle(hproc)
                # 修复(B4)：等待并确认进程真的退出。0.2s 对 WinForms/Tk
                # 进程偏短，曾出现“已经退出但返回 False”的假失败；改为
                # 最多等 1s，每 50ms 复查一次。
                _deadline = time.time() + 1.0
                while time.time() < _deadline:
                    if not self._is_process_alive(pid):
                        return True
                    time.sleep(0.05)
                return not self._is_process_alive(pid)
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
        """检查进程是否还在运行（用 WaitForSingleObject 判断；OpenProcess 对已终止
        的 PID 同样会成功，不能只看是否打开）。

        修复(2026-11-16)：此前 OpenProcess 用的是 0x1000，注释却当成 SYNCHRONIZE。
        0x1000 实际是 PROCESS_QUERY_LIMITED_INFORMATION，句柄没有 SYNCHRONIZE，
        WaitForSingleObject 恒返回 WAIT_FAILED，函数于是**对所有活进程都返回 False**
        ——terminate_process / terminate_with_extreme_prejudice 的"终止后复查"
        形同不存在，杀不掉也报成功；hunt 结果同样失真。
        现改为 SYNCHRONIZE|QUERY_LIMITED，并对"无法判定"保守返回 True（当作还活着），
        让上层如实报失败而不是虚报成功。"""
        try:
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, wintypes.DWORD]
            kernel32.WaitForSingleObject.restype = wintypes.DWORD
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            # SYNCHRONIZE(0x00100000) | PROCESS_QUERY_LIMITED_INFORMATION(0x1000)
            hproc = kernel32.OpenProcess(0x00101000, False, pid)
            if hproc:
                try:
                    ret = kernel32.WaitForSingleObject(hproc, 0)
                finally:
                    kernel32.CloseHandle(hproc)
                if ret == 0:        # WAIT_OBJECT_0 → 已退出
                    return False
                if ret == 258:      # WAIT_TIMEOUT → 仍在运行
                    return True
                return True         # WAIT_FAILED 等未知态：保守视为活着
            # OpenProcess 失败：ERROR_INVALID_PARAMETER(87) = 没有这个 PID
            return not (ctypes.get_last_error() == 87)
        except Exception:
            # 无法判定时保守视为活着：宁可报"未终止"，不虚报"已终止"
            return True

    @staticmethod
    def _verify_pid_path(pid, expected_path):
        """打击前重验：PID 当前是否仍指向 expected_path。
        修复(B6)：进程快照与打击动作之间 PID 可能被复用——先杀旧进程、攻击者再
        启动同名进程并复用 PID 时，按 PID 打击会误伤新进程。PID 已退出返回 False
        （跳过打击）；查询失败保守放行（True）。"""
        if not expected_path:
            return True
        try:
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.QueryFullProcessImageNameW.argtypes = [
                ctypes.c_void_p, wintypes.DWORD, ctypes.c_wchar_p,
                ctypes.POINTER(wintypes.DWORD)]
            kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            # PROCESS_QUERY_LIMITED_INFORMATION
            hproc = kernel32.OpenProcess(0x1000, False, pid)
            if not hproc:
                return False  # 进程已退出/不可访问 → 不打击
            try:
                buf = ctypes.create_unicode_buffer(1024)
                size = wintypes.DWORD(1024)
                if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
                    cur = buf.value
                    return (ProcessEnforcer._normalize_path(cur)
                            == ProcessEnforcer._normalize_path(expected_path))
                return True  # 查询失败（权限等）→ 保守放行
            finally:
                kernel32.CloseHandle(hproc)
        except Exception:
            return True

    def hunt_blacklisted_processes(self, auto_terminate=None):
        """猎杀黑名单进程。
        更改1：强杀仅用户手动确认后执行。auto_terminate=None 时按 _strike_level 决定：
          - gentle（温和默认）：不强杀，只返回"待手动终止"条目（method 写明进程路径作为
            原因），等用户在设置页手动确认后再终止；
          - strict：找到即多方式强终止（保持原行为）。
        返回 [(name, terminated, method, is_redlist), ...]"""
        if auto_terminate is None:
            auto_terminate = (self._automatic_actions
                              and self._strike_level == "strict")
        results = []
        procs = self.enumerate_processes()
        for pid, name, path, _ in procs:
            name_lower = name.lower()
            is_blacklisted = self._is_blacklisted(name, path)
            if not is_blacklisted:
                continue
            # 跳过系统关键进程
            if name_lower in ("system", "registry", "smss.exe", "csrss.exe",
                              "wininit.exe", "services.exe", "lsass.exe",
                              "svchost.exe", "explorer.exe"):
                continue
            is_red = self._is_redlisted(name, path)
            red_tag = "[红名单]" if is_red else ""
            if not auto_terminate:
                # 温和档：不强杀，仅记录待手动终止（写明进程路径作为原因）
                reason = f"温和档跳过自动强杀{red_tag}; 路径={path or name}; 需手动确认后终止"
                results.append((name, False, reason, is_red))
                continue
            # 严格档：多方式强终止
            terminated, method = self.terminate_with_extreme_prejudice(pid, name)
            if terminated:
                # 修复(2026-11-15 D7)：原实现终止成功即把该进程从黑名单移除，
                # 用户显式拉黑的条目被"消费"掉，同名/同路径程序下次启动不再受管，
                # 而历史里也没有任何"已处置"的持久标记。现保留黑名单条目（处置
                # 是幂等的：进程已结束就不会再次命中），只补一条历史记录。
                self._blacklist_history[path or name_lower] = (
                    self._blacklist_history.get(path or name_lower, 0) + 1)
                self._save()
            results.append((name, terminated, method, is_red))
        return results

    def enforce(self, progid=None, action="lower"):
        """对嫌疑进程执行打击。action: lower/suspend/terminate/untrusted/freeze
        untrusted=降为Untrusted完整性, freeze=NtSuspendProcess全冻结
        返回 处理的进程列表"""
        if not self._automatic_actions:
            # 保留嫌疑对象检测与调用方审计日志，但不改变其他进程状态。
            return [(name, "仅记录", True,
                     f"{reason}; 自动进程处置未在设置中启用")
                    for _pid, name, _path, reason in self.find_suspects(progid)]

        # 先猎杀黑名单进程
        hunt_results = self.hunt_blacklisted_processes()
        results = [(n, ("强终止" if ok else "未终止"), ok,
                    f"{m}{'[红名单]' if red else ''}")
                   for n, ok, m, red in hunt_results]

        suspects = self.find_suspects(progid)
        for pid, name, path, reason in suspects:
            if name.lower() in ("system", "registry", "smss.exe", "csrss.exe",
                                "wininit.exe", "services.exe", "lsass.exe",
                                "svchost.exe", "explorer.exe"):
                continue
            # 修复(B6)：打击前重验 PID 仍指向快照时的路径（防 PID 复用误伤新进程）
            if not self._verify_pid_path(pid, path):
                results.append((name, "跳过", False, f"{reason}(PID已变化或进程已退出)"))
                continue
            newly_blacklisted, is_red = self.record_suspect(path)
            # #1 进程打击默认降级：非黑名单进程（仅ProgId关联/可疑）的高强度
            # 动作（挂起/强终止/全冻结）自动降级为 Untrusted 降权，避免误杀
            # 正常程序；黑名单进程（用户确认/多次关联自动拉黑）仍按原动作执行。
            effective_action = action
            if (self._strike_level != "strict"
                    and action in ("terminate", "suspend", "freeze")
                    and not self._is_blacklisted(name, path)):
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
                ok, method = self.terminate_with_extreme_prejudice(pid, name)
                results.append((name, "终止", ok, f"{reason} [{method}]" if ok else reason))
            elif effective_action == "untrusted":
                ok, msg = lower_process_integrity(pid, "untrusted")
                _tag = "（原动作已降级为降权）" if degraded else ""
                results.append((name, "Untrusted降权", ok, f"{reason}({msg}){_tag}"))
            elif effective_action == "freeze":
                ok, msg = suspend_process(pid)
                results.append((name, "全冻结", ok, f"{reason}({msg})"))
            if is_red:
                # 修复：newly_blacklisted 恒 False（不再自动拉黑），提示改挂红名单状态迁移
                results.append((name, "已标记[红名单]", True, reason))
        return results

    def get_blacklist(self):
        return list(self._blacklist)

    def get_redlist(self):
        return list(self._redlist)


__all__ = [
    'ProcessEnforcer',
    '_detect_running_relation_changers',
]
