"""OPSTcontroller 检测/恢复/分层防御（ProtectionEngine/MonitorThread/PersistentTracker/全局锁定编排）。"""
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# （由 extension_protector.py 保守拆分而来；本模块为自动生成分层文件）
import winreg
import json
import copy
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
import privilege as _priv  # 修复(2026-11-15)：HKCU 重映射状态必须动态读取，见 privilege.hkcu_is_remapped()
from baseline import *
from process import *
import autostart as _autostart

def _wl_boundary(text, kw):
    """关键词在文本中是否构成整词命中（两侧为边界/分隔符，而非字母数字延续）。
    修复(缺陷#6)：仅用于白名单自动放行的整词校验（不改变 identify_tamperer
    的展示识别行为）——"ChromeEvil" 不得命中 "chrome"，而 "chromehtml" 这类
    真实 ProgId 因无分隔符也不得自动放行（防命名伪造绕过白名单）。"""
    i = text.find(kw)
    if i < 0:
        return False
    def _is_sep(ch):
        return ch in ".-_~\\/: "
    before_ok = (i == 0) or _is_sep(text[i - 1])
    j = i + len(kw)
    after_ok = (j >= len(text)) or _is_sep(text[j])
    return before_ok and after_ok


def _tamperer_autoallow_name(prog_id):
    """修复(缺陷#6)：白名单自动放行的严格识别——整词匹配，防 ProgId 命名伪造。
    攻击者可注册含白名单关键词字样的 ProgId（如 "ChromeEvil"）骗过子串匹配的
    identify_tamperer，从而让篡改被自动放行并固化成新基准。本函数仅接受
    整词命中（关键词两侧为分隔符），且 AppX 动态 ProgId 一律不放行
    （其 ApplicationName 注册表字段可伪造）。返回可放行的名称或 None。"""
    if not prog_id:
        return None
    pid_lower = str(prog_id).lower()
    # AppX 动态 ProgId 一律不放行：形式为 "<PackageFamilyName>!<AppId>"（含"!"），
    # 其 ApplicationName 注册表字段可伪造。此前仅判 startswith("appx")，
    # 真实 AppX ProgId（如 Microsoft.Windows.Photos_8wekyb3d8bbwe!App）不以此开头，
    # 会被误当普通 ProgId 整词自动放行（#6 盲区）
    if pid_lower.startswith("appx") or "!" in pid_lower:
        # AppX 应用名可伪造，自动放行一律不放行（需用户在 UI 按进程名/扩展名确认）
        return None
    for keyword, name in _get_sorted_map():
        kw = keyword.lower()
        if len(kw) < 3:
            continue
        if _wl_boundary(pid_lower, kw):
            return name
    return None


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
            for root, base in [(HKCR, prog_id),
                               (hkcu_interactive_handle(), f"Software\\Classes\\{prog_id}")]:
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
        if _priv.hkcu_is_remapped():
            friendly, _ = read_hkcr_effective(prog_id, "")
        else:
            friendly, _ = reg_read_value(HKCR, prog_id, "")
        if friendly and len(friendly) < 60:
            return friendly, "medium"
    except Exception:
        pass
    return prog_id, "low"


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


def shell_resolved_progid(ext):
    """用 Shell API AssocQueryStringW 查系统为扩展名实际解析的可执行文件路径。
    报告2建议2：恢复写回后，注册表 7 位置字符串一致不等于 Shell 真采纳了恢复后的
    ProgId；用此 API 问 Shell"这个扩展名现在实际用哪个程序打开"。
    注意：ASSOCSTR_PROGID 并无官方枚举值（AssocQueryStringW 不支持直接查 ProgId），
    实测 ASSOCSTR=9(DDEAPPLICATION) 返回的是 DDE 应用短名（如 NOTEPAD / PotPlayerMini64），
    与 ProgId（如 txtfile / PotPlayerMini64.amv）形态不同，直接比对必然误判"未采纳"。
    改用 ASSOCSTR=2(ASSOCSTR_EXECUTABLE) 返回实际可执行文件路径（如 C:\\...\\NOTEPAD.EXE），
    与基线 ProgId 解析出的 exe 路径比对，能真实反映 Shell 采纳结果。失败返回 None
    （调用方按无法判定处理，不阻断）。"""
    try:
        import ctypes
        from ctypes import wintypes
        _shlwapi = ctypes.WinDLL("shlwapi")
        _AQ = _shlwapi.AssocQueryStringW
        _AQ.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR,
                        wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        _AQ.restype = ctypes.HRESULT
        buf = ctypes.create_unicode_buffer(512)
        length = wintypes.DWORD(512)
        # ASSOCF_NONE=0, ASSOCSTR_EXECUTABLE=2（查询 Shell 实际解析的可执行文件路径）
        if _AQ(0, 2, ext, None, buf, ctypes.byref(length)) == 0:
            v = buf.value.strip()
            return v if v else None
        return None
    except Exception:
        return None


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
    # 这两类值的原文用户完全读不懂（AppX 包名 / base64 校验串），单独给结论
    if key == "userchoice_hash":
        return f"{ext} 的默认打开方式校验值发生变化（Windows 重新签名，应用本身未必改变）"
    if key == "invalid_association":
        return f"{ext} 的关联已缺失（对应程序可能已卸载）"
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


# 人类可读的检测项名称：弹窗/报告只显示这些，不显示原始 ProgId / Hash
HUMAN_ITEM_LABELS = {
    "userchoice_progid": "默认打开方式（用户设置）",
    "userchoice_hash": "默认打开方式的校验值",
    "hkcr_ext": "系统默认打开方式",
    "hkcu_ext": "用户默认打开方式",
    "hklm_ext": "全局默认打开方式",
    "hkcr_command": "系统打开命令",
    "hkcu_command": "用户打开命令",
    "hklm_command": "全局打开命令",
    "new_progid_command": "新程序的打开命令",
    "invalid_association": "关联缺失",
}


def human_item_label(key):
    """检测项的中文名。未知 key 回退为该 key，界面上任何地方都不再显示原始值。"""
    return HUMAN_ITEM_LABELS.get(key, str(key))


def human_change_body(mismatches, limit=4):
    """把差异列表变成「涉及位置：A、B」这类不含原始值的说明。
    UserChoice ProgId / Hash 这类用户读不懂的串不进入界面文本。"""
    names = []
    for key, _bl, _cur, _extra in (mismatches or []):
        label = human_item_label(key)
        if label not in names:
            names.append(label)
    if not names:
        return ""
    text = "涉及位置：" + "、".join(names[:limit])
    if len(names) > limit:
        text += f" 等{len(names)}项"
    return text


# 供 `from engine import *` 使用：下划线开头的名字不会被星号导入，
# 此前 dialogs/main_window 调用 _human_change_text 实际一直 NameError 后回退成默认文案。
human_change_text = _human_change_text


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


def _is_windows_appx_progid(prog_id):
    """是否为 Windows 商店应用（AppX/UWP）注册的 ProgId。

    两种真实形态：
      1) 动态 ProgId：AppX43hnxtbyyps62jhe9sqpdzxn1790zetc（由 Shell 生成）
      2) 包族 ProgId：Microsoft.Windows.Photos_8wekyb3d8bbwe!App
    只用于"系统归一"判断（见 check_extension），不作为放行白名单依据。
    """
    if not prog_id:
        return False
    p = str(prog_id).lower()
    if p.startswith("appx"):
        return True
    # 包族名 + 13 位 publisher hash + "!" + AppId
    return bool(re.match(r"^[a-z0-9_.\-]+_[a-z0-9]{13}!.+$", p))


def _exe_exists(path):
    """判断命令里的可执行文件是否真实存在（含 Program Files 32/64 视图互查）。

    %ProgramFiles% 在 64 位进程里展开成 Program Files，32 位应用常装在
    Program Files (x86)；只按单一展开判断会把正常应用误判成死链。

    2026-11-28 实测教训：`regedit.exe "%1"` 这类**不带路径**的注册命令，
    os.path.exists 会按当前工作目录解析而永远为假 → 系统注册表被误判"缺 open
    命令"，自愈逻辑又从 print 动词借来 notepad 写进 HKCU，把 .reg 的默认打开
    方式改成了记事本，并额外弹三个"被篡改"提示。裸文件名必须先按
    System32 / SysWOW64 / Windows / PATH 解析。
    """
    if not path:
        return False
    try:
        p = os.path.expandvars(str(path)).strip().strip('"')
    except Exception:
        p = str(path)
    if not p:
        return False
    try:
        if os.path.isabs(p):
            if os.path.exists(p):
                return True
            # Program Files 32/64 视图互查
            if "Program Files (x86)" in p:
                alt = p.replace("Program Files (x86)", "Program Files")
            elif "Program Files" in p:
                alt = p.replace("Program Files", "Program Files (x86)")
            else:
                alt = ""
            return bool(alt and os.path.exists(alt))
        base = os.path.basename(p)
        win_dir = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        for cand in (os.path.join(win_dir, "System32", base),
                     os.path.join(win_dir, "SysWOW64", base),
                     os.path.join(win_dir, base)):
            if os.path.exists(cand):
                return True
        for d in (os.environ.get("PATH") or "").split(os.pathsep):
            if d and os.path.exists(os.path.join(d, base)):
                return True
        return False
    except Exception:
        return False


def _progid_key_exists(sub_path):
    """ProgId 子键是否存在于"系统类 + 交互用户类"的任意一处。

    审查 S3：TI/SYSTEM 进程里的 HKEY_CLASSES_ROOT 只合并 HKLM 与 SYSTEM 自己的
    HKCU，不含交互用户的 HKCU\\Software\\Classes；per-user 安装的应用
    （VSCode 用户版、绿色软件等）会被误判成空壳。这里显式补读交互用户蜂巢。
    """
    import winreg as _w
    candidates = [(HKLM, "SOFTWARE\\Classes\\" + sub_path)]
    try:
        candidates.append((hkcu_interactive_handle(), "Software\\Classes\\" + sub_path))
    except Exception:
        pass
    candidates.append((_w.HKEY_CLASSES_ROOT, sub_path))
    for root, path in candidates:
        try:
            k = _w.OpenKey(root, path)
            _w.CloseKey(k)
            return True
        except OSError:
            continue
    return False


def _progid_is_registered_app(prog_id):
    r"""该 ProgId 是否是真实注册的应用（而不是攻击者临时建的壳）。

    2026-11-28 实锤：本机 `PBrush` 的 `shell\edit`、`shell\print`、`CLSID`、
    `protocol\StdFileEditing\server` 都在，只有 `shell\open\command` 被本程序的
    "残留 ProgId 清理"删掉了，导致用户选"画图"后被 Windows 判为异常应用并重置。
    有 CLSID / 协议服务 / 其它 shell 动词的 ProgId 一律视为真实应用，
    其 command 属于应用自身注册，恢复时绝不能再当"残留"删除。
    """
    if not prog_id:
        return False
    try:
        tests = (
            f"{prog_id}\\CLSID",
            f"{prog_id}\\protocol\\StdFileEditing\\server",
            f"{prog_id}\\shell\\edit\\command",
            f"{prog_id}\\shell\\print\\command",
        )
        for sub in tests:
            if _progid_key_exists(sub):
                return True
    except Exception:
        return False
    return False


def _progid_is_usable_as_appx(prog_id):
    return _is_windows_appx_progid(prog_id)


def _progid_is_usable(prog_id):
    r"""该 ProgId 是否真能打开文件。

    AppX 动态 ProgId 没有 shell\open\command（走 DelegateExecute），视为可用；
    传统 ProgId 必须有非空 shell\open\command，否则是"空壳"。
    审查 S3：读取走 HKLM + 交互用户 HKCU 两条显式路径，避免 TI 视角漏掉
    per-user 应用的 open 命令。
    """
    if not prog_id:
        return False
    if _is_windows_appx_progid(prog_id):
        return True
    try:
        cmd, _hive = _progid_verb_command(prog_id, "open")
        if cmd:
            # 审查 P2-06：命令存在不等于能打开——指向已卸载程序的死链必须识别出来，
            # 否则用户"同意"后会被 Windows 判异常并重置，形成同意→重置→再弹窗循环。
            exe = _progid_command_exe(cmd)
            if exe:
                try:
                    if not _exe_exists(exe):
                        return False
                except Exception:
                    return True
            return True
        # 无命令但有 DelegateExecute（COM 代理打开，非 AppX 的传统 ProgId）
        for root, base in ((HKLM, "SOFTWARE\\Classes"),
                           (hkcu_interactive_handle(), "Software\\Classes")):
            try:
                dv, _ = reg_read_value(root, f"{base}\\{prog_id}\\shell\\open\\command",
                                       "DelegateExecute")
            except Exception:
                dv = None
            if dv:
                return True
        # 兜底读 HKCR 合并视图（普通模式下等价于 HKCU 当前用户）
        import winreg as _w
        try:
            k = _w.OpenKey(_w.HKEY_CLASSES_ROOT, f"{prog_id}\\shell\\open\\command")
        except FileNotFoundError:
            return False
        try:
            val = _w.QueryValueEx(k, "")[0]
        finally:
            _w.CloseKey(k)
        return bool(val)
    except Exception:
        return True  # 读不到就当作可用，宁可弹窗询问，不做静默采纳


def _progid_command_exe(cmd):
    r"""从 shell 命令串里取出可执行文件路径（去引号、展开环境变量）。

    审查 G8：旧实现对未加引号的命令直接 split(" ")[0]，`C:\Program Files\App\app.exe`
    会被截成 `C:\Program`，进而被误判"死链"删掉真实应用的 open 命令。
    现改为按可执行扩展名边界截取；解析不出就返回 None（调用方一律不删）。
    """
    if not cmd:
        return None
    s = str(cmd).strip()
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
        exe = os.path.expandvars(exe).strip()
    except Exception:
        pass
    return exe


def _progid_is_external_new_assoc(prog_id):
    """判断“基线无任何关联 → 当前新出现”的 ProgId 是否是真实的外部应用。

    0.8.18-fix1：旧逻辑只要 baseline 没有 ProgId 就把“从无到有”的类关联
    视为正常（防止误伤用户首次设置默认应用）。结果是：基线建立时尚未注册
    的图片格式（.webp/.heic/.heif/.avif 等）后来被写入关联时永远不检测。
    这里只在“ProgId 有 open 命令、exe 存在且不在 Windows 系统目录”时
    认定值得上报；AppX/UWP、系统程序、空壳 ProgId 一律不报，避免误伤。
    """
    if not prog_id:
        return False
    try:
        if _is_windows_appx_progid(prog_id):
            return False
        cmd, _hive = _progid_verb_command(prog_id, "open")
        exe = _progid_command_exe(cmd)
        if not exe or not os.path.exists(exe):
            return False
        return not ProcessEnforcer._is_system_path(exe)
    except Exception:
        return False


def _progid_verb_command(prog_id, verb):
    r"""读取某 ProgId 的某个动词命令（跨 HKLM / 用户 HKCU 两处）。

    返回 (命令字符串, 所在 hive 名 "HKLM"/"HKCU")，都没有返回 (None, None)。
    用 HKLM 显式路径而不是 HKCR：HKCR 是合并视图，写回时必须知道具体落在哪个
    hive，否则会写到不确定的位置。
    """
    if not prog_id:
        return None, None
    import winreg as _w
    pairs = (
        ("HKLM", HKLM, f"SOFTWARE\\Classes\\{prog_id}\\shell\\{verb}\\command"),
        ("HKCU", hkcu_interactive_handle(),
         f"Software\\Classes\\{prog_id}\\shell\\{verb}\\command"),
    )
    for hive_name, root, path in pairs:
        try:
            val, _ = reg_read_value(root, path, "")
        except Exception:
            val = None
        if val:
            return val, hive_name
    return None, None



def _progid_heal_source(prog_id):
    r"""为一个缺 open 命令的 ProgId 找回可复用的"打开"命令（规则驱动，无名单）。

    依据：同一个 ProgId 下若还存在 edit / OLE server 命令，说明应用本身是
    完整注册的，open 只是缺了一条，可直接复用那条命令（画图 PBrush 就是这种）。

    2026-11-28 实测教训：绝不能从 print 动词借命令。regfile 的 print 命令是
    `notepad.exe "%1"`，借过来就把 .reg 的默认打开方式从"注册表编辑器"改成了
    "记事本"，属于实实在在的功能破坏，也导致程序自己改完又弹"被篡改"提示。
    返回 (命令串, hive) 或 (None, None)；取不到就不动注册表。
    """
    for verb in ("edit",):
        cmd, hive = _progid_verb_command(prog_id, verb)
        if cmd:
            exe = _progid_command_exe(cmd)
            if exe and _exe_exists(exe):
                return cmd, hive
    # 最后兜底：OLE 服务端命令（mspaint.exe 这种只写了程序名）
    import winreg as _w
    for hive_name, root in (("HKLM", HKLM), ("HKCU", hkcu_interactive_handle())):
        try:
            srv, _ = reg_read_value(
                root, f"{'SOFTWARE' if hive_name == 'HKLM' else 'Software'}\\Classes\\"
                      f"{prog_id}\\protocol\\StdFileEditing\\server", "")
        except Exception:
            srv = None
        if srv:
            cmd = f'"{srv}" "%1"'
            exe = _progid_command_exe(cmd)
            if exe and _exe_exists(exe):
                return cmd, hive_name
    return None, None


def _progid_is_healable(prog_id):
    r"""缺 open 命令、但能从同 ProgId 的其它动词找回命令——可自愈。"""
    if not prog_id or _is_windows_appx_progid(prog_id):
        return False
    if _progid_is_usable(prog_id):
        return False
    cmd, _hive = _progid_heal_source(prog_id)
    return bool(cmd)


def _progid_is_dead(prog_id):
    r"""能否判定该 ProgId 是"真残留"（可以删它的 open 命令）。

    2026-11-28 教训：旧实现只看"当前 ProgId 与基准不同"就删命令，把画图这种
    真实应用的命令删了。现在判据收紧为三条同时成立才算残留：
      1) 不是真实注册应用（无 CLSID / 协议服务 / 其它动词）；
      2) 不是 AppX；
      3) 它声明的打开程序在磁盘上根本不存在（删掉也不会影响任何能用的应用）。
    其余情况一律不动别人的注册表，改为报告。
    """
    if not prog_id or _is_windows_appx_progid(prog_id):
        return False
    if _progid_is_registered_app(prog_id):
        return False
    cmd, _hive = _progid_verb_command(prog_id, "open")
    if not cmd:
        return False
    exe = _progid_command_exe(cmd)
    if not exe:
        return False
    try:
        return not _exe_exists(exe)
    except Exception:
        return False


class ProtectionEngine:
    # 0.8.15：清单批量记账状态。放类属性，保证测试里用 __new__ 绕过 __init__
    # 构造的引擎实例也能正常记账（否则 AttributeError 被吞、清单看起来没记上）。
    _journal_defer_depth = 0
    _journal_dirty = False
    _journal_pending = 0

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
        # 0.8.10（审查 P0-01/P1-01/P1-02）：把每一次加锁/解锁记进 config["lock_journal"]，
        # 启动清锁与退出解锁只处理清单内的键，绝不遍历整个基准重写 ACL。
        try:
            set_lock_journal_sink(self._record_lock_journal)
        except Exception:
            pass
        # 修复(2026-11-16)：改为带过期的同意集合。原为 set + 每轮 clear()，
        # 轮询间隔 2 秒 → "单次同意"只对 2 秒内那一次恢复生效，系统/商店随即
        # 改回后下一轮又弹窗。改为 300 秒内视为已同意。
        self.allowed_this_cycle = _TimedAllowSet(300.0)
        self.cooldown = {}  # ext -> timestamp, 冷却期内静默恢复不弹窗
        self._uc_fail_count = {}  # ext -> UserChoice恢复连续失败次数
        # 修复(2026-11-14 P0-3)：同一份"未变化"的差异不重复累计篡改次数。
        # 原实现每轮无条件 append，监控 2 秒一轮，同一差异 2 轮（约 4 秒）就被
        # 判成"持续篡改"→升级打击+批量锁 ACL+弹窗（用户什么都没做，工具自己
        # 疯狂操作、被火绒拦截）。
        self._ext_last_sig = {}  # ext -> 上次记录的差异签名
        # 修复(2026-11-17 P1)：以下两个属性此前只写在 MonitorThread.__init__，
        # 却被 ProtectionEngine.check_extension / recover_extension 使用 →
        # AttributeError 被按扩展名的 except 吞掉，UserChoice 场景整条检测/恢复
        # 链当轮静默失效。属性归位到真正使用它的类。
        self._uc_manual = {}      # ext -> 目标ProgId（已降级为"删键+类根默认"的登记）
        # 修复(2026-11-26 P1)：UserChoice 重建"写入成功"不等于"Windows 接受"。
        # 写 ProgId+Hash 后系统仍可能在之后的 Shell 解析中判 Hash 无效并删除整个
        # 键；此前的实现重建成功即解除登记，一旦发生后删就落入"UC 丢失但类根默认
        # 等于基准 → continue"的静默分支：用户默认应用已丢失、界面显示一致、且
        # 永不重建。这里登记 (ProgId, 时间戳)，跨周期核对键是否仍在。
        self._uc_rebuilt_pending = {}
        self._warned_no_path = set()  # (key, root) 基准盲区只留痕一次
        self.UC_FAIL_THRESHOLD = 3  # 连续失败次数阈值，超过则判定Hash过期
        # 0.8.15（审查 R-05）：批量加/解锁期间抑制逐条写盘，结束后统一保存一次。
        self._journal_defer_depth = 0
        self._journal_dirty = False
        self._journal_pending = 0

    def _record_lock_journal(self, ext, progid, locked, ok_cnt, sddl_map=None):
        """记录本程序实际加/解锁的扩展名与 ProgId（P0-01；0.8.15 起按 ProgId 记账）。

        修复(0.8.15 / 审查 R-01)：原实现每个扩展名只存一个 ProgId（`journal[key]["progid"]`），
        加锁被覆盖或基准变更后旧 ProgId 彻底失联，退出/启动清锁又按 baseline 当前
        ProgId 解锁 → 旧 ProgId 的 command ACL 永久残留（用户无法再改该关联）。
        现同一扩展名记录 ProgId 列表：加锁追加、解锁只摘掉对应的那一个。
        修复(R-05)：批量加/解锁期间（_journal_defer_depth>0）不逐条写盘。
        修复(R-12)：超过上限不再按 ts 淘汰——被裁掉的正是"还没解掉的锁"。
        P1-2：locked=True 时同时保存每个注册表位置的原始 SDDL（sddl_map），
        解锁时按原样恢复；旧条目没有 sddl 时由解锁侧走保守默认 ACL。
        """
        old_config = None
        try:
            # P2-1：UI 线程的 save_settings 与监控线程的记账都会原地改
            # self.baseline.config。统一用 BaselineManager 的 RLock 串行化
            # "复制-修改-提交"，避免整份旧配置回滚覆盖用户刚改的设置。
            _cfg_lock = getattr(self.baseline, "_lock", None)
            if _cfg_lock is None:
                import threading as _threading
                _cfg_lock = _threading.RLock()
            with _cfg_lock:
                cfg = self.baseline.config
                if self._journal_defer_depth <= 0:
                    old_config = copy.deepcopy(cfg)
                journal = cfg.setdefault("lock_journal", {})
                if not isinstance(journal, dict):
                    journal = {}
                    cfg["lock_journal"] = journal
                key = str(ext).lower()
                p = str(progid or "")
                entry = journal.get(key)
                if not isinstance(entry, dict):
                    entry = {}
                progids = _journal_progids(entry)
                snaps = entry.get("sddl")
                if not isinstance(snaps, dict):
                    snaps = {}
                if locked and ok_cnt > 0:
                    if p and p.lower() not in [x.lower() for x in progids]:
                        progids.append(p)
                    # P1-2：保留第一次加锁前的原始 SD。重复加锁时不能拿
                    # "已经被本程序改过的 ACL"覆盖原留底。
                    if isinstance(sddl_map, dict):
                        for _path, _sddl in sddl_map.items():
                            if _path and _sddl:
                                snaps.setdefault(str(_path), str(_sddl))
                    # 修复(0.8.15)：即使没有 ProgId（只锁了 UserChoice），也要留一条空清单项，
                    # 否则启动/退出清锁找不到这个扩展名，UserChoice 的 ACL 会永久残留。
                    entry["progids"] = progids
                    entry["ts"] = round(time.time(), 1)
                    if snaps:
                        entry["sddl"] = snaps
                    else:
                        entry.pop("sddl", None)
                    journal[key] = entry
                elif not locked and ok_cnt > 0:
                    progids = [x for x in progids if x.lower() != p.lower()]
                    if isinstance(sddl_map, dict):
                        for _path in sddl_map:
                            snaps.pop(str(_path), None)
                    if progids:
                        entry["progids"] = progids
                        entry["ts"] = round(time.time(), 1)
                        if snaps:
                            entry["sddl"] = snaps
                        else:
                            entry.pop("sddl", None)
                        journal[key] = entry
                    else:
                        journal.pop(key, None)
                if len(journal) > 5000:
                    logger.error("锁定清单异常增长（%d 项）：可能存在未回收的 ACL 锁；"
                                 "不再按时间淘汰（那会丢失解锁线索）", len(journal))
                if old_config is None:
                    self._journal_dirty = True
                    self._journal_pending += 1
                    if self._journal_pending >= 25:
                        self.flush_journal_batch()  # 每 25 条先落盘，进程被杀也不丢线索
                    return
                if not self.baseline.save_config(previous_config=old_config):
                    logger.error(f"锁定日志配置保存失败：{ext}，已回滚旧配置")
        except Exception as e:
            if old_config is not None:
                self.baseline.config = old_config
            logger.error(f"锁定日志更新失败：{ext}: {e}")

    def _journal_sddl_map(self, ext):
        """读取某扩展名在 lock_journal 里保存的原始 SDDL 映射（P1-2）。"""
        try:
            entry = (self.baseline.config.get("lock_journal", {}) or {}).get(str(ext).lower())
            if isinstance(entry, dict) and isinstance(entry.get("sddl"), dict):
                return {str(k): str(v) for k, v in entry["sddl"].items() if k and v}
        except Exception:
            pass
        return {}

    # ---------- 0.8.15：锁的生命周期（审查 R-01 / R-02 / R-05） ----------
    def begin_journal_batch(self):
        """进入批量加/解锁：此期间的清单变更先只改内存，结束后一次落盘。"""
        self._journal_defer_depth += 1

    def flush_journal_batch(self, force=False):
        """批量中途落盘（崩溃安全）：每 25 条变更先写一次。

        修复(0.8.15/R-05 的代价)：批量加锁只在结束时保存，进程中途被杀就会留下
        "ACL 已锁、清单没记"的残留锁，正是 R-01 要消灭的情况。这里每 N 条先落盘，
        结束(force=True)再统一保存一次。
        """
        if not self._journal_dirty:
            return True
        if not force and self._journal_pending < 25:
            return True
        self._journal_pending = 0
        self._journal_dirty = False
        try:
            if self.baseline.save_config():
                return True
            logger.error("锁定清单批量保存失败：重启后可能按旧清单判断残留锁")
        except Exception as e:
            logger.error(f"锁定清单批量保存异常: {e}")
        self._journal_dirty = True  # 未落盘，留给下一次保存重试
        return False

    def end_journal_batch(self):
        """结束批量并统一落盘一次；返回是否保存成功。"""
        if self._journal_defer_depth > 0:
            self._journal_defer_depth -= 1
        if self._journal_defer_depth > 0:
            return True
        return self.flush_journal_batch(force=True)

    def _journal_targets(self, ext):
        """该扩展名在清单里记录过的所有 ProgId（含旧格式单值）。"""
        try:
            entry = (self.baseline.config.get("lock_journal", {}) or {}).get(str(ext).lower())
        except Exception:
            entry = None
        return _journal_progids(entry)

    def _progid_refs(self):
        """ProgId -> 仍引用该锁的扩展名集合（R-02 的引用计数）。

        ACL 锁落在 ProgId 的 command 键上，同一 ProgId 可能被多个扩展名共用；
        解锁前必须知道"还有谁在用"，否则同意一个扩展名会把别人的锁一起解掉。
        """
        refs = {}

        def _add(pid, e):
            if not pid:
                return
            refs.setdefault(str(pid).lower(), set()).add(str(e).lower())

        try:
            cfg = self.baseline.config or {}
            for e, ent in (cfg.get("lock_journal", {}) or {}).items():
                for pid in _journal_progids(ent):
                    _add(pid, e)
            for e, pid in (cfg.get("locked_defaults", {}) or {}).items():
                _add(pid, e)
            for e in (cfg.get("global_lock_exts", []) or []):
                snap = self.baseline.baseline.get(e, {})
                _add(_get_prog_id_from_baseline(snap) if isinstance(snap, dict) else None, e)
        except Exception:
            pass
        return refs

    def release_extension_locks(self, ext, progid=None, extra_progids=(), force=False,
                                ignore_exts=()):
        """解除某扩展名的 ACL 锁，并清掉清单里记录的旧 ProgId（R-01）。

        force=False 时按引用计数判断：该 ProgId 仍被其它锁定项引用（共享 ProgId，
        如 .txt/.md 都指向 txtfile）就保留 ACL 并记日志，避免"同意一个、解开一片"（R-02）。
        ignore_exts：同批一起释放的扩展名，它们的引用不算数（启动清锁/退出解锁用）。
        返回 (成功位置数, 总位置数, 被保留的共享锁说明列表)。
        """
        key = str(ext).lower()
        targets = list(self._journal_targets(ext))
        for pid in [progid] + list(extra_progids):
            if pid and str(pid).lower() not in [t.lower() for t in targets]:
                targets.append(str(pid))
        if not targets:
            # 清单里没有 ProgId（UserChoice-only 锁，或旧格式空值）：仍要解一次，
            # 否则 ext 的 UserChoice ACL 永远清不掉。
            try:
                snap = self.baseline.baseline.get(ext, {})
                pid = _get_prog_id_from_baseline(snap) if isinstance(snap, dict) else None
            except Exception:
                pid = None
            targets = [pid]
        refs = self._progid_refs()
        ignore = {str(e).lower() for e in ignore_exts}
        ok_total = 0
        total_all = 0
        skipped = []
        fail_details = []
        # 单次解除多个 ProgId 时也只写一次清单（R-05）；已在批量里则不加嵌套。
        own_batch = self._journal_defer_depth <= 0
        if own_batch:
            self.begin_journal_batch()
        try:
            _sddl_map = self._journal_sddl_map(key)
            for pid in targets:
                others = refs.get(str(pid).lower(), set()) - {key} - ignore
                if others and not force:
                    skipped.append(f"{pid}（仍被 {'、'.join(sorted(others)[:3])} 使用）")
                    continue
                ok, total, _dets = unlock_all_protected_keys(ext, pid, _sddl_map)
                ok_total += ok
                total_all += total
                if _dets and ok < total:
                    fail_details.append(str(_dets))
        finally:
            if own_batch:
                self.end_journal_batch()
        if skipped:
            log_event(ext, "解锁", "保留共享锁",
                      "; ".join(skipped) + "；ACL 保留")
        try:
            self._last_unlock_details[key] = "; ".join(fail_details)[:800]
        except Exception:
            pass
        return ok_total, total_all, skipped

    def release_batch_locks(self, exts, force=True):
        """批量解锁一组扩展名；批量期间清单只落盘一次（R-05）。"""
        ok_total = 0
        self.begin_journal_batch()
        try:
            for key in sorted({str(e).lower() for e in exts}):
                ok, _total, _skip = self.release_extension_locks(key, force=force)
                ok_total += ok
        finally:
            self.end_journal_batch()
        return ok_total

    def get_lock_journal(self):
        try:
            return dict(self.baseline.config.get("lock_journal", {}) or {})
        except Exception:
            return {}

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

    def _uc_pending(self):
        """重建待确认登记表。

        修复(2026-11-26)：兼容未经 __init__ 构造的实例（测试夹具用
        __new__ + 属性注入），避免新属性在旧对象上 AttributeError，
        把整条 UserChoice 检测链按扩展名异常吞掉。"""
        _m = getattr(self, "_uc_rebuilt_pending", None)
        if _m is None:
            _m = {}
            self._uc_rebuilt_pending = _m
        return _m

    def handle_uc_hash_expiry(self, ext):
        """将无法可靠重建的 UserChoice 回退到基准中的类关联。

        Windows UserChoice Hash 不是受支持的写入接口；仅非空读回不能证明
        Shell 已接受它。此处不伪造 Hash，而是恢复 HKCR 回退 ProgId、移除用户
        类默认覆盖并删除 UserChoice。只有注册表状态核验通过后才更新基准；
        该路径是“系统回退”，不声称恢复原来的用户级 UserChoice 选择。
        """
        with self._lock:
            bl = self.baseline.baseline.get(ext)
            if not bl:
                return False
            target = next((bl.get(k) for k in ("hkcr_ext", "hklm_ext", "hkcu_ext")
                           if isinstance(bl.get(k), dict)
                           and bl[k].get("read_ok", True)
                           and bl[k].get("value")), None)
            if target is None:
                log_event(ext, "UserChoice", "回退失败", "基准没有可用的类关联 ProgId")
                return False

            target_progid = target["value"]
            target_type = target.get("type") or winreg.REG_SZ
            user_hkcu = hkcu_interactive_handle()
            user_ext_path = f"Software\\Classes\\{ext}"

            try:
                if not reg_write_value(HKCR, ext, "", target_progid, target_type):
                    log_event(ext, "UserChoice", "回退失败", "写入 HKCR 默认 ProgId 失败")
                    return False
                if not reg_delete_value(user_hkcu, user_ext_path, ""):
                    log_event(ext, "UserChoice", "回退失败", "删除用户类默认覆盖失败")
                    return False
                # reg_delete_value 对值原本不存在也返回 True；再检查一次确保覆盖确已清除。
                _overlay, _overlay_type, _overlay_present, _overlay_read_ok = reg_probe_value(
                    user_hkcu, user_ext_path, "")
                if not _overlay_read_ok or _overlay_present:
                    log_event(ext, "UserChoice", "回退失败",
                              "用户类默认覆盖仍存在或无法读取")
                    return False
                deleted, delete_method = force_delete_userchoice(ext)
                if not deleted:
                    log_event(ext, "UserChoice", "回退失败", f"删除 UserChoice 失败: {delete_method}")
                    return False

                _uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
                _uc_value, _uc_type, _uc_present, _uc_read_ok = reg_probe_value(
                    user_hkcu, _uc_path, "ProgId")
                _hash_value, _hash_type, _hash_present, _hash_read_ok = reg_probe_value(
                    user_hkcu, _uc_path, "Hash")
                if (not _uc_read_ok or _uc_present
                        or not _hash_read_ok or _hash_present):
                    log_event(ext, "UserChoice", "回退失败",
                              f"UserChoice 值仍存在或无法读取: ProgId={_uc_value!r}, "
                              f"Hash={_hash_value!r}")
                    return False

                # 回读确认类默认值和用户覆盖；读取失败与“值不存在”必须区分。
                effective = read_hkcr_effective(ext, "")[0]
                overlay, _typ, present, read_ok = reg_probe_value(
                    user_hkcu, user_ext_path, "")
                if not read_ok or present or effective != target_progid:
                    log_event(ext, "UserChoice", "回退失败",
                              f"回读不符: HKCR={effective!r}, 用户覆盖={overlay!r}, "
                              f"present={present}, read_ok={read_ok}")
                    return False

                # OpenWith 仅用于保留“打开方式”候选，不参与默认值成功判定。
                reg_write_value(user_hkcu, f"Software\\Classes\\{ext}\\OpenWithProgids",
                                target_progid, "", winreg.REG_SZ)

                # 修复(2026-11-16)：改为走 BaselineManager.clear_userchoice——
                # 原实现直接改 bl 字典再 save()，改字段发生在基准锁之外
                # （engine 的 _lock 不等于 baseline._lock）：监控线程正在
                # save() 序列化基准时另一线程插入修改，可能抛
                # "dictionary changed size during iteration" 或写出半新半旧的基准。
                if self.baseline.clear_userchoice(ext):
                    log_event(ext, "UserChoice", "基准已同步", "按系统回退清空基准中的UserChoice记录")
                log_event(ext, "UserChoice", "系统回退完成",
                          f"ProgId={target_progid}，删除方式={delete_method}，原默认选择未恢复")
            except Exception as exc:
                log_event(ext, "UserChoice", "回退异常", repr(exc))
                return False

        self.reset_uc_failure(ext)
        # 修复(2026-11-26 P1)：系统回退已完成，重建待确认记录随之失效，
        # 否则后续检测会把"已回退到无 UC"误判为"重建后被删除"并重复登记。
        self._uc_pending().pop(ext, None)
        return True

    def ensure_progid_open_command(self, prog_id, reason=""):
        r"""给任意"缺 open 命令但应用本身完整"的 ProgId 补回 open 命令。

        规则驱动、无名字名单（0.8.8）：能从同一 ProgId 的 edit / print / OLE 服务端
        命令取到可执行路径且该 exe 存在，就复用那条命令补 open。取不到就什么都不写。
        这是"恢复应用注册完整性"，不是"猜一个 ProgId 强塞给系统"。
        """
        if not prog_id:
            return False
        try:
            if _progid_is_usable(prog_id):
                return True
            cmd, hive = _progid_heal_source(prog_id)
            if not cmd:
                return False
            import winreg as _w
            wrote = False
            if hive == "HKLM":
                wrote = reg_write_value(
                    HKLM, f"SOFTWARE\\Classes\\{prog_id}\\shell\\open\\command",
                    "", cmd, _w.REG_SZ)
            # 2026-11-28 实测：原实现无论 HKLM 是否写成功都再写一份 HKCU 覆盖，
            # 每次自愈都会新增一条用户级命令（检测端随即报“HKCU 打开命令被改”）。
            # 只有 HKLM 写不进（非提权场景）或来源本来就是 HKCU 时才写用户覆盖。
            if (not wrote) or hive == "HKCU":
                try:
                    wrote_u = reg_write_value(
                        hkcu_interactive_handle(),
                        f"Software\\Classes\\{prog_id}\\shell\\open\\command",
                        "", cmd, _w.REG_SZ)
                    wrote = wrote or wrote_u
                except Exception:
                    pass
            if _progid_is_usable(prog_id):
                log_event(prog_id, "应用注册", "自动修复",
                          f"已补回 open 命令，来源={hive}: {cmd}"
                          + (f"，原因={reason}" if reason else ""))
                return True
            log_event(prog_id, "应用注册", "自动修复失败",
                      f"补回 open 命令失败，写={wrote}，来源={hive}: {cmd}")
            return False
        except Exception as exc:
            log_event(str(prog_id), "应用注册", "自动修复异常", str(exc)[:100])
            return False

    def audit_app_registration(self):
        r"""启动时的只读注册完整性审计 + 按规则自愈（0.8.8）。

        审计对象不写死名单：基准里记录的所有 ProgId、单扩展名锁定表里的 ProgId。
        对其中"缺 open 命令"的：能按规则找回命令的自愈；找不回只报告，不动注册表。
        这样任何被旧版误删的应用都会按同一条规则被找出来，而不是靠我事先知道它的名字。
        """
        cands = []
        seen = set()

        def _add(p):
            if not p or not isinstance(p, str):
                return
            if _is_windows_appx_progid(p):
                return
            k = p.lower()
            if k in seen:
                return
            seen.add(k)
            cands.append(p)

        try:
            for _ext, bl in list(self.baseline.baseline.items()):
                if not isinstance(bl, dict):
                    continue
                for key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext"):
                    item = bl.get(key)
                    if isinstance(item, dict) and item.get("value"):
                        _add(str(item["value"]))
        except Exception:
            pass
        try:
            for _ext, p in (self.baseline.config.get("locked_defaults", {}) or {}).items():
                _add(str(p))
        except Exception:
            pass
        missing, healed = [], []
        for prog in cands:
            try:
                if _progid_is_usable(prog):
                    continue
                missing.append(prog)
                if self.ensure_progid_open_command(prog, "启动审计"):
                    healed.append(prog)
            except Exception:
                continue
        try:
            log_event("系统", "应用注册", "启动审计",
                      f"检查 {len(cands)} 个 ProgId，缺 open 命令 {len(missing)} 个，"
                      f"已修复 {len(healed)} 个"
                      + (f"；仍无效: {', '.join(missing[:8])}" if missing else ""))
        except Exception:
            pass
        # 2026-11-28 实测：自愈写回的 open 命令会被下一轮检测判成"被篡改"，
        # 启动时连弹三个提示（.reg/.ttc/.ttf）。自愈属于程序自身的修复动作，
        # 完成后立刻把相关扩展名的基准同步为当前状态，避免自吓自己。
        if healed:
            try:
                self._sync_baseline_after_heal(healed)
            except Exception as exc:
                log_event("系统", "应用注册", "同步基准失败", str(exc)[:100])
        return healed

    def _sync_baseline_after_heal(self, healed_progids):
        """把被自愈影响到的扩展名基准同步为当前值（不弹窗、只记日志）。"""
        targets = {str(p).lower() for p in (healed_progids or []) if p}
        if not targets:
            return 0
        exts = []
        try:
            items = list(self.baseline.baseline.items())
        except Exception:
            return 0
        for ext, bl in items:
            if not isinstance(bl, dict):
                continue
            for key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext"):
                item = bl.get(key)
                if isinstance(item, dict) and item.get("value") \
                        and str(item["value"]).lower() in targets:
                    exts.append(ext)
                    break
        if not exts:
            return 0
        try:
            count = self.baseline.update_selected_extensions(exts)
            log_event("系统", "应用注册", "同步基准",
                      f"同步 {count} 个扩展名")
            return count
        except Exception as exc:
            log_event("系统", "应用注册", "自愈同步基准失败", str(exc)[:100])
            return 0

    def repair_app_registration(self, reason="启动"):
        """兼容旧调用名：等同 audit_app_registration()。"""
        return self.audit_app_registration()

    def repair_legacy_font_heal(self):
        """0.8.10 曾把 .ttf/.ttc 的 open 命令按 print 动词补成 fontview.exe，
        但当时没有同步基准，升级后会被当成"被篡改"再弹一次。这里只处理这一种
        可确认的签名（基准三条命令全空 + 当前命令就是 fontview.exe），同步后即
        不再命中；其它命令一律不静默采纳。返回同步条数。"""
        exts = []
        for ext in (".ttf", ".ttc"):
            try:
                bl = self.baseline.baseline.get(ext)
                if not isinstance(bl, dict):
                    continue
                if any(((bl.get(k) or {}).get("present") or (bl.get(k) or {}).get("value"))
                       for k in ("hkcr_command", "hkcu_command", "hklm_command")):
                    continue
                snap = snapshot_extension(ext)
                for k in ("hkcr_command", "hkcu_command", "hklm_command"):
                    val = (snap.get(k) or {}).get("value")
                    if val and str(val).lower().strip().endswith('fontview.exe /p %1'):
                        exts.append(ext)
                        break
            except Exception:
                continue
        if not exts:
            return 0
        try:
            n = self.baseline.update_selected_extensions(exts)
            log_event("系统", "基准修复", "同步历史修复",
                      f"同步 {n} 个字体扩展名的基准")
            return n
        except Exception:
            return 0

    def repair_dead_baseline(self):
        r"""启动时修复"空壳 ProgId"基准（2026-11-28 用户实测反馈）。

        实测：基准里 .bmp/.jpg 的 UserChoice ProgId 是 `PBrush`，而本机 PBrush
        已无 `shell\open\command`（空壳），双击反而打不开。旧逻辑在检测到差异时
        把当前值"静默采纳"进基准——用户改 照片→画图 就被这一条吞掉，表现为
        "改了不提示"；而基准一旦被改，深度扫描前后结果又不一致。

        现改为：启动时（监控开始前）把空壳基准修成系统当前真实关联，之后所有
        变化一律按"基准 vs 当前"比对并弹窗，不再在运行期静默采纳。

        返回修复条数。"""
        fixed = 0
        try:
            items = list(self.baseline.baseline.items())
        except Exception:
            return 0
        try:
            _uhkcu = hkcu_interactive_handle()
        except Exception:
            _uhkcu = None
        for ext, bl in items:
            try:
                if not isinstance(bl, dict):
                    continue
                _uc = bl.get("userchoice_progid") or {}
                uc_progid = _uc.get("value") if isinstance(_uc, dict) else None
                if not uc_progid or _progid_is_usable(uc_progid):
                    continue
                cur_uc, cur_hash = None, None
                if _uhkcu is not None:
                    cur_uc = reg_read_value(
                        _uhkcu, f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "ProgId")[0]
                    cur_hash = reg_read_value(
                        _uhkcu, f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "Hash")[0]
                target = cur_uc if (cur_uc and _progid_is_usable(cur_uc)) else None
                if not target:
                    try:
                        target = read_hkcr_effective(ext, "")[0]
                    except Exception:
                        target = None
                if not target or not _progid_is_usable(target):
                    continue
                bl["userchoice_progid"] = {"value": target, "read_ok": True}
                if cur_uc and str(cur_uc).lower() == str(target).lower():
                    bl["userchoice_hash"] = {"value": cur_hash, "read_ok": True}
                else:
                    # 采用类默认值（并非用户 UserChoice）：清掉旧的 UC 记录，
                    # 避免拿一个不属于该 ProgId 的 Hash 去比对
                    bl["userchoice_hash"] = {"value": None, "read_ok": True}
                fixed += 1
                log_event(ext, "UserChoice", "基准修复",
                          f"空壳 ProgId {uc_progid} 已替换为当前有效关联 {target}")
            except Exception as exc:
                log_event(ext, "UserChoice", "基准修复异常", str(exc)[:120])
                continue
        if fixed:
            try:
                _saved = self.baseline.save()
            except Exception as _se:
                _saved = False
                logger.error(f"空壳 ProgId 基准修复保存异常: {_se}")
            log_event("SYSTEM", "基准修复", "完成" if _saved else "未保存",
                      f"修复 {fixed} 个空壳 ProgId 基准项"
                      + ("" if _saved else "；保存失败"))
        return fixed

    def check_extension(self, ext):
        """
        检查单个扩展名是否被更改。
        保护逻辑采用统一的“基准快照 vs 当前注册表值”比较；
        对 UserChoice / command 采取更稳妥的豁免规则，避免 Windows 自动重建、
        Hash 重计算等导致的误报，同时补充检测“新 ProgId command”。
        """
        bl = self.baseline.baseline.get(ext)
        # 0.8.18-fix1：空字典/空快照不能直接跳过。旧逻辑 `if not bl: return []`
        # 让“基准存在但所有位置都没有关联”的扩展名永久失明：程序后来第一次
        # 写入 Classes 默认值时，check_extension 直接返回空，深层扫描也因为它
        # 已在 baseline 键里而不算“新扩展名”。这里只拒绝非字典的坏数据，
        # 空快照继续走下面的“从无到有”比对。
        if not isinstance(bl, dict):
            return []

        bl_uc_progid = bl.get("userchoice_progid", {}).get("value")
        bl_uc_hash = bl.get("userchoice_hash", {}).get("value")
        uc_baseline_none = (bl_uc_progid is None and bl_uc_hash is None)

        hkcr_default = read_hkcr_effective(ext, "")[0]
        current_prog_id = get_prog_id(ext)
        # 基线记录的"有效 ProgId"（用于判断镜像位置差异是否需要上报）
        _bl_prog_early = None
        for _k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext"):
            _it = bl.get(_k)
            if isinstance(_it, dict) and _it.get("value"):
                _bl_prog_early = _it["value"]
                break
        # 0.8.18-fix1：基线“没有任何关联 ProgId”不等于“这个扩展名永远不用保护”。
        # 只要当前 HKCR 有效默认值是一个真实的外部应用（有 open 命令、exe 不在
        # Windows 目录），就允许后续镜像位置比对报差异；否则 .webp/.heic/.heif
        # 这类基线时未注册、后来首次写入关联的格式会永久漏检。
        _new_unbaselined_assoc = bool(
            not _bl_prog_early
            and hkcr_default
            and _progid_is_external_new_assoc(hkcr_default)
        )
        uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
        # UserChoice 必须用交互用户句柄读：star import 的 HKCU 在 TI 重映射后仍是
        # SYSTEM 的 .DEFAULT（无 FileExts），读不到用户真实 UserChoice（10-17 实锤）
        _uhkcu = hkcu_interactive_handle()
        cur_uc_progid = reg_read_value(_uhkcu, uc_path, "ProgId")[0]
        cur_uc_hash = reg_read_value(_uhkcu, uc_path, "Hash")[0]
        # 修复(2026-11-26 P1)：重建后的存活对账。重建只证明"写进去了"，
        # Windows 判 Hash 无效时会删除整个 UserChoice 键。确认键仍在（≥30 秒，
        # 覆盖 Explorer 重新解析窗口）才解除登记；发现消失/被改写则登记
        # _uc_manual，让下方 751 分支如实上报"用户的默认应用选择已丢失"。
        _pending_map = self._uc_pending()
        _pending = _pending_map.get(ext)
        if _pending is not None:
            _pend_ok = (cur_uc_progid is not None
                        and str(cur_uc_progid).lower() == str(_pending[0]).lower())
            if _pend_ok:
                if time.time() - _pending[1] >= 30.0:
                    _pending_map.pop(ext, None)
                    self._uc_manual.pop(ext, None)
            else:
                _pending_map.pop(ext, None)
                self._uc_manual[ext] = _pending[0]
                log_event(ext, "UserChoice", "重建后被系统回退",
                          "Windows 不接受计算的 Hash，UserChoice 已丢失，"
                          "请在系统设置中重新选择默认应用")
        uc_is_system_default = (
            uc_baseline_none and cur_uc_progid is not None
            and hkcr_default is not None
            and str(cur_uc_progid).lower() == str(hkcr_default).lower()
        )
        # 基线无 UserChoice + 当前有：不能直接判"从无到有篡改"——正常用户的默认应用
        # 选择同样表现为"从无到有"（出厂/旧基线的 UserChoice 是 SYSTEM 视角快照，
        # 读不到用户 FileExts，10-17 实锤：视角统一后把 405 项正常 UserChoice 全判
        # 篡改→疯狂恢复→火绒拦截）。改为与基线"关联 ProgId"（ext 位置基准值）比对：
        # 一致=正常选择豁免；不一致=真劫持（如迅雷 xmp vs 基线 PotPlayer）；基线无
        # 任何 ProgId=无法判定，视为正常（不自动恢复，防误伤用户正常设置）。
        uc_is_normal_choice = False
        if uc_baseline_none and cur_uc_progid is not None and not uc_is_system_default:
            _bl_assoc = None
            for _k in ("hkcr_ext", "hklm_ext", "hkcu_ext"):
                _it = bl.get(_k)
                if _it and _it.get("value"):
                    _bl_assoc = _it["value"]
                    break
            if _bl_assoc:
                # ProgId 在 Windows 语义上不区分大小写，按字节比会让
                # 仅大小写不同的正常选择被判成劫持（误恢复）
                uc_is_normal_choice = (str(cur_uc_progid).lower()
                                       == str(_bl_assoc).lower())
            else:
                # 基线无任何关联 ProgId：无法判定，视为正常不自动恢复
                uc_is_normal_choice = True

        # 修复(缺陷#21)：基线 UC=None 且"用户经系统设置合法更改默认应用"的豁免。
        # 用户经 Windows 设置更改默认应用时，Windows 会同步写用户级类根默认值
        # HKCU\Software\Classes\<ext> = 新ProgId（class 型扩展如 .3gp 尤为典型，
        # 10-17 实锤：基线 UC=None 的正常 .3gp 合法改默认被"删键回退"）；纯劫持
        # 通常只注入 UserChoice 键、不同步类根默认。当前 UserChoice 与用户级类根
        # 默认一致 → 视为用户正常选择，不得进入删键回退恢复路径。
        # （备选方案"启动仅检测不恢复"改动面过大，未采用；此豁免同时满足其意图）
        uc_is_current_assoc = False
        if uc_baseline_none and cur_uc_progid is not None and not uc_is_system_default:
            try:
                _user_class_def, _ = reg_read_value(
                    hkcu_interactive_handle(), f"Software\\Classes\\{ext}", "")
                if _user_class_def and str(_user_class_def).lower() == str(cur_uc_progid).lower():
                    uc_is_current_assoc = True
            except Exception:
                pass

        # 修复(2026-11-28 P1 误报)：Windows 商店应用（AppX/UWP）接管 UserChoice。
        # 实锤日志：设完基准 13 秒后 .jpg 报 "PBrush->AppX43hn..."（照片应用接管），
        # 被当篡改恢复；又因重建 Hash 抛 NameError 删键，用户看到"又篡改、又需重选"。
        # 2026-11-28 二次修订（用户实测反馈）：原规则"只要新值像 AppX 就静默同步"过宽，
        # 把用户在 照片/3D画图/画图 之间正常切换的弹窗也吞掉了。现收窄为：
        #   仅当"基准里的 ProgId 已是空壳（无 open command 且非 AppX）"时才采纳当前值，
        # 因为恢复一个打不开文件的 ProgId 只会把关联弄坏（本机 PBrush 实测无 open command）。
        # 其余任何 UserChoice 变化一律照常比对 → 走弹窗询问，由用户决定。
        bl_class_assoc = ((bl.get("hkcr_ext") or {}).get("value")
                          or (bl.get("hklm_ext") or {}).get("value"))
        # 2026-11-28 三次修订（用户实测"改了不提示"）：
        # 原"空壳基准就静默采纳当前"的规则被彻底关闭——它把用户 照片→画图 的改动
        # 直接写进基准，既不弹窗、深度扫描也再查不出差异。现在空壳基准改由
        # ProtectionEngine.repair_dead_baseline() 在启动时一次性修正；
        # 运行期任何 UserChoice 变化都按普通差异上报 → 弹窗由用户决定。
        uc_is_appx_takeover = False

        mismatches = []
        # 修复(A2)：hash 豁免比对也必须读交互用户句柄；star-import 的 HKCU
        # 在 TI 重映射后指向 SYSTEM .DEFAULT，读到 None 会让该豁免永远不生效
        # 修复(2026-11-26 P3)：上面已用同一句柄、同一路径读过 UC ProgId，
        # 此处重复读一次属无谓开销（1284 项 × 2 秒周期）。直接复用本轮快照。
        cur_uc_progid_for_hash = cur_uc_progid
        # 修复(2026-11-16)：ProgId 不区分大小写，按字节比会让"只差大小写"的正常
        # 状态失去 Hash 豁免，被误判为不一致并触发无谓恢复。
        uc_progid_matches = (
            (cur_uc_progid_for_hash is None and bl_uc_progid is None)
            or (cur_uc_progid_for_hash is not None and bl_uc_progid is not None
                and str(cur_uc_progid_for_hash).lower() == str(bl_uc_progid).lower())
        )

        # 用快照遍历，避免并发(主线程update_extension等)修改bl时
        # 抛 "dictionary changed size during iteration"
        for key, bl_item in list(bl.items()):
            if key == "new_progid_command" or not isinstance(bl_item, dict):
                continue

            if not bl_item.get("read_ok", True):
                # 快照时该位置读取失败（权限不足/重映射盲区，root='?' 或 read_ok=False），
                # 基准值本身不可信：跳过检测，避免把"读不到"误报为"被篡改"。
                # 例外：UserChoice 类——即使基线读不到（=基准认为无 UserChoice），
                # 只要当前出现 UserChoice 值就属于"从无到有"的关联劫持（如迅雷 xmp 植入），
                # 必须报差异，否则只报附属 new_progid_command 且恢复又跳过，形成死循环。
                if key not in ("userchoice_progid", "userchoice_hash"):
                    continue

            if (uc_is_system_default or uc_is_normal_choice or uc_is_current_assoc
                    or uc_is_appx_takeover) and key in ("userchoice_progid", "userchoice_hash"):
                continue

            if key == "userchoice_hash" and uc_progid_matches and bl_uc_progid is not None:
                continue

            root_name = bl_item.get("root")
            if key in ("userchoice_progid", "userchoice_hash"):
                # UserChoice 路径固定；基线键不存在时 root='?'，此前会被整体跳过，
                # 导致"从无到有"的 UserChoice 篡改永远检测不到。这里固定读取，
                # 且用交互用户句柄（TI 重映射后 HKCU 常量指向 SYSTEM 读不到用户）。
                uc_path_fixed = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
                uc_name = "ProgId" if key == "userchoice_progid" else "Hash"
                cur_val, cur_type = reg_read_value(hkcu_interactive_handle(), uc_path_fixed, uc_name)
                if key == "userchoice_progid" and cur_val is not None:
                    # 用户/系统已重新建立了 UserChoice：撤销"需手动重选"登记
                    self._uc_manual.pop(ext, None)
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
                    # 修复(2026-11-16)：基准有值却无路径 → 该位置永远不检测。
                    # 不再完全静默，留痕一次（只报一次，避免每轮刷日志）。
                    if bl_item.get("value") is not None:
                        _wkey = (key, str(root_name))
                        if _wkey not in self._warned_no_path:
                            self._warned_no_path.add(_wkey)
                            log_event(ext, "检测", "基准缺少路径",
                                      f"{key} 基准有值但缺少路径，root={root_name}，该位置不参与检测")
                    continue
                name = bl_item.get("name", "")
                if str(root_name) == "HKCR" and _priv.hkcu_is_remapped():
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
                    # 修复(2026-11-14 P1-4 配套)：本工具的恢复策略是"删除 UserChoice
                    # + 类根默认生效"（自算 Hash 不被 Windows 接受，写回无效）。
                    # 删除后 UC 值必然为 None，若此时"当前有效关联"仍等于基准
                    # ProgId，用户打开方式就是对的，不能再报"UserChoice 丢失"
                    # ——否则会陷入 恢复→自检失败→再恢复 的死循环。
                    if (key == "userchoice_progid"
                            and hkcr_default
                            and str(hkcr_default).lower() == str(bl_val).lower()):
                        # 修复(2026-11-16)：仅"程序写入/系统归一"的正常场景才允许按
                        # "类根默认已等于基准"放过；若此前曾因 Hash 写回失败删过
                        # UserChoice（_uc_manual 有登记），用户的默认应用选择已丢失，
                        # 必须继续报差异让界面显示，不能静默显示"一致"。
                        if self._uc_manual.get(ext):
                            mismatches.append((key, bl_val, None, None))
                        continue
                    if key == "userchoice_hash":
                        continue
                    mismatches.append((key, bl_val, None, None))
                # 修复(A5)：载体/命令值删除也必须报告（此前静默跳过，用户看不到
                # "关联已丢失"，scan_invalid_associations 又不产出结果，形成报告盲区）。
                # 归入 invalid_association（仅报告、不自动恢复/不累计篡改计数），
                # 与恢复/验证/持续判定侧的过滤逻辑配套。
                elif key in ("hkcr_ext", "hkcu_ext", "hklm_ext",
                             "hkcr_command", "hkcu_command", "hklm_command") and bl_val is not None:
                    mismatches.append(("invalid_association", bl_val, None, None))
                continue
            if key in ("hkcu_ext", "hkcr_ext", "hklm_ext") and bl_val is None:
                # 用户或 Windows 合法地把默认应用设到当前有效 ProgId 时，
                # 基线为空/None 与当前值“有值”并不构成篡改；例如 .1 处于
                # 系统默认/用户默认且与有效 ProgId 一致时，必须视作正常状态。
                # 0.8.18-fix1 例外：基线完全没有关联、当前 HKCR 默认值是一个
                # 真实外部应用时，不适用这条豁免——这正是 .webp/.heic 等
                # “基线时未注册、后来被写入”的漏检场景。
                if not _new_unbaselined_assoc:
                    if (hkcr_default is not None and str(cur_val).lower() == str(hkcr_default).lower()) \
                            or (current_prog_id and str(cur_val).lower() == str(current_prog_id).lower()):
                        continue
            # 修复(2026-11-14 误报)：hkcr_ext/hkcu_ext/hklm_ext 是同一关联在三个
            # 位置的镜像，Windows 会自己补写 HKCU\Software\Classes\<ext> 等副本。
            # 只要"当前有效 ProgId"仍等于基线 ProgId，用户可见的打开方式没有变，
            # 这些镜像位置的差异（典型：基线 None → 当前 WMP11.AssocFile.MP3）
            # 不是篡改，报出来就是"每次打开一堆篡改"。
            if (key in ("hkcr_ext", "hkcu_ext", "hklm_ext")
                    and _bl_prog_early and current_prog_id
                    and str(current_prog_id).lower() == str(_bl_prog_early).lower()):
                continue
            if not self._values_equal(bl_val, cur_val, bl_type, cur_type,
                                      ignore_case=(key != "userchoice_hash")):
                mismatches.append((key, bl_val, cur_val, cur_type))

        # 修复(2026-11-28)：系统商店应用接管的基准同步。同步失败不阻断检测，
        # 但会每轮再记一次日志（可见），不静默。
        if uc_is_appx_takeover and cur_uc_progid:
            try:
                self.baseline.set_userchoice(ext, cur_uc_progid, cur_uc_hash)
                log_event(ext, "UserChoice", "基准应用已失效，采纳当前",
                          f"原 ProgId {bl_uc_progid} 没有打开命令，"
                          f"改用当前 {cur_uc_progid}，仅同步基准")
            except Exception as _ax:
                log_event(ext, "UserChoice", "系统归一同步失败", repr(_ax))

        bl_prog_id = None
        for key in ("userchoice_progid", "hkcu_ext", "hkcr_ext", "hklm_ext"):
            item = bl.get(key)
            if item and item.get("value"):
                bl_prog_id = item["value"]
                break

        cur_prog_id = current_prog_id
        # 修复(2026-11-16)：同上，大小写差异不算"换成了新 ProgId"，否则会凭空
        # 生成一条 new_progid_command 差异，触发恢复/弹窗。
        # 0.8.18-fix1：基线没有 ProgId、但当前新出现外部应用关联时，也要走
        # 这里补报 new_progid_command；旧条件要求 bl_prog_id 为真，恰好把
        # “从无到有”的命令植入漏掉。
        if cur_prog_id and (not bl_prog_id or str(cur_prog_id).lower() != str(bl_prog_id).lower()) \
                and (bl_prog_id or _new_unbaselined_assoc):
            # 0.8.8：比对前先修两边 ProgId 的注册完整性。否则"缺 open 命令"的应用
            # 会被 Windows 判异常并重置，把真实差异掩盖成"系统自己改回去"。
            try:
                for _p in (cur_prog_id, bl_prog_id):
                    if _p and not _is_windows_appx_progid(_p) and not _progid_is_usable(_p):
                        self.ensure_progid_open_command(_p, f"检测 {ext} 时的完整性检查")
            except Exception:
                pass
            for root_name, reg_path in (
                ("HKCU", f"Software\\Classes\\{cur_prog_id}\\shell\\open\\command"),
                ("HKCR", f"{cur_prog_id}\\shell\\open\\command"),
                ("HKLM", f"SOFTWARE\\Classes\\{cur_prog_id}\\shell\\open\\command"),
            ):
                root = _get_root(root_name)
                if root is None:
                    continue
                if root_name == "HKCR" and _priv.hkcu_is_remapped():
                    cmd_val, _ = read_hkcr_effective(reg_path, "")
                else:
                    cmd_val, _ = reg_read_value(root, reg_path, "")
                if cmd_val is not None:
                    mismatches.append(("new_progid_command", f"(基准:{bl_prog_id})",
                                       f"{root_name} {cur_prog_id} -> {cmd_val}", None))

        return mismatches

    def _values_equal(self, v1, v2, t1, t2, ignore_case=True):
        """比较两个注册表值是否相等。
        修复(A6)：同值不同类型（如 REG_SZ vs REG_EXPAND_SZ 混用导致的打开行为
        差异）此前不视为不一致——现当两类型均可判定且不同时判为不一致。
        REG_SZ(1)/REG_EXPAND_SZ(2) 均属字符串型，语义等价，不算差异。"""
        if v1 is None and v2 is None:
            return True
        if v1 is None or v2 is None:
            return False
        # 修复(A6)：类型不一致检测（字符串类内部等价）
        try:
            _t1 = int(t1) if t1 is not None else None
            _t2 = int(t2) if t2 is not None else None
            if _t1 is not None and _t2 is not None and _t1 != _t2:
                _str_types = {1, 2}  # REG_SZ / REG_EXPAND_SZ
                if not ((_t1 in _str_types) and (_t2 in _str_types)):
                    return False
        except Exception:
            pass
        # 字符串比较（忽略末尾空字符差异）
        if isinstance(v1, str) and isinstance(v2, str):
            _a = v1.rstrip('\x00')
            _b = v2.rstrip('\x00')
            # ProgId / 路径在 Windows 语义上不区分大小写，按字节比会让"只是大小写
            # 不同"的关联被判成篡改 → 反复恢复。UserChoice Hash 是 Base64，必须
            # 区分大小写，调用方对 userchoice_hash 传 ignore_case=False。
            if ignore_case:
                return _a.lower() == _b.lower()
            return _a == _b
        return v1 == v2

    def _rebuild_userchoice_with_hash(self, ext, progid, attempts=3):
        """按 Windows 校验规则真正重建 UserChoice：删旧键 → 写 ProgId → 算 Hash → 写 Hash。

        修复(2026-11-16)：原实现只保证"算 Hash 那一刻"与 ProgId 同一分钟，写完 Hash
        之后不再复核——Windows 校验用的是 UserChoice 键自身的 LastWriteTime，
        写 Hash 这一步本身可能跨分钟。一旦跨分钟，Hash 的时间戳与键时间戳不在同一
        分钟，Windows 判定无效并删除整个 UserChoice 键（用户的选择就此丢失）。
        现改为"写 ProgId → 按当前分钟算 Hash（uc_minute_to_ft100）→ 写 Hash →
        复核分钟未变"，跨分钟就重试（最多 attempts 轮，每轮先删键重写）。
        返回 (ok, detail)；任一步失败返回 False，由调用方回退。
        """
        if not progid:
            return False, "无目标ProgId"
        try:
            _uhkcu = hkcu_interactive_handle()
            _uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
            _last = "未知"
            for _attempt in range(max(1, int(attempts))):
                # 旧键里可能残留失效 Hash，先删掉重建，避免干扰后续校验
                try:
                    reg_delete_key(_uhkcu, _uc_path)
                except Exception:
                    pass
                if not reg_write_value(_uhkcu, _uc_path, "ProgId", progid, winreg.REG_SZ):
                    return False, "写ProgId失败"
                # 以 ProgId 写入后的这一分钟为准（键的 LastWriteTime 由写入动作决定）
                _minute = int(time.time() // 60)
                _ft = uc_minute_to_ft100(_minute)
                _hash = compute_userchoice_hash(ext, progid, _ft) if _ft else None
                if not _hash:
                    return False, "算Hash失败"
                if not reg_write_value(_uhkcu, _uc_path, "Hash", _hash, winreg.REG_SZ):
                    return False, "写Hash失败"
                # 复核：写 Hash 这一步若跨过分钟边界，键的 LastWriteTime 已进入新分钟，
                # 刚写入的 Hash 必然无效——直接删键重来，不能"回了 True 等系统删"。
                _after_minute = int(time.time() // 60)
                if _after_minute != _minute:
                    _last = f"写Hash跨分钟({_minute}->{_after_minute})"
                    continue
                _p, _pt = reg_read_value(_uhkcu, _uc_path, "ProgId")
                _h, _ht = reg_read_value(_uhkcu, _uc_path, "Hash")
                if _p != progid or not _h:
                    return False, "回读不符"
                if str(_h) != str(_hash):
                    return False, "回读Hash与写入不一致"
                return True, f"已重建(ProgId={progid}, 同分钟写入Hash)"
            return False, _last
        except Exception as e:
            return False, f"异常({e})"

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

        # P1-3：baseline 里的 command 值不是可信输入。恢复前先做一次
        # 全量预检，任何一项不可信就整条拒绝恢复，避免"先写 ext 默认、
        # 再写 command"时留下半恢复状态。
        _trusted_pub = (self.baseline.config or {}).get("trusted_publishers", []) or []
        _unsafe_items = []
        try:
            _hkcu_guard = hkcu_interactive_handle()
        except Exception:
            _hkcu_guard = HKCU
        for _k in ("hkcr_command", "hkcu_command", "hklm_command"):
            _it = bl.get(_k)
            if isinstance(_it, dict) and _it.get("read_ok", True) and _it.get("value") is not None:
                _ok, _why = is_trusted_association_command(
                    _it.get("value"), trusted_publishers=_trusted_pub)
                if not _ok:
                    _unsafe_items.append(f"{self.ITEM_LABELS.get(_k, _k)}:{_why}")
        for _k in ("hkcr_ext", "hkcu_ext", "hklm_ext"):
            _it = bl.get(_k)
            if isinstance(_it, dict) and _it.get("read_ok", True) and _it.get("value"):
                _ok, _why = is_safe_lock_target_value(
                    _it.get("value"), hkcu_root=_hkcu_guard,
                    trusted_publishers=_trusted_pub)
                if not _ok:
                    _unsafe_items.append(f"{self.ITEM_LABELS.get(_k, _k)}:{_why}")
        if _unsafe_items:
            log_event(ext, "恢复", "拒绝", "命令不安全: "
                      + "; ".join(_unsafe_items)[:500])
            return 0, max(1, len(_unsafe_items)), [
                "基准中的打开命令不安全，已取消恢复"
            ]

        # 0.8.8：恢复前先保证基准 ProgId 自身是可用的应用注册。
        # 若基准 ProgId 缺 open 命令（被旧版误删/应用升级后丢失），恢复写回去
        # 也会被 Windows 判为异常应用并重置——先把它的 open 命令按规则补回。
        try:
            _bl_prog = None
            for _k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext"):
                _it = bl.get(_k)
                if isinstance(_it, dict) and _it.get("value"):
                    _bl_prog = str(_it["value"])
                    break
            if _bl_prog and not _is_windows_appx_progid(_bl_prog) and not _progid_is_usable(_bl_prog):
                self.ensure_progid_open_command(_bl_prog, f"恢复 {ext} 前的完整性检查")
        except Exception:
            pass

        success = 0
        fail = 0
        details = []
        userchoice_recovered = False
        _fe_cleaned = False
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
        # 修复(A5)：invalid_association 为仅报告项（关联缺失/卸载），
        # 不得进入恢复集合（恢复侧无对应基准项会误计失败）
        recover_set = {m[0] for m in mismatches if m[0] != "invalid_association"}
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
            if key == "invalid_association":
                # 修复(A5)：仅报告项（关联缺失/无效），不参与恢复，也不计成功/失败
                continue
            if key == "new_progid_command":
                # 真正删除新 ProgId 的命令值（xmp.* 独立 ProgId 键），否则该差异
                # 永不消除→每次检测都报→恢复循环+监控卡死。cur_val 形如
                # "HKCR xmp.ass -> cmd" / "HKLM xmp.ass -> cmd"
                _nm = next((m for m in mismatches if m[0] == "new_progid_command"), None)
                _parsed = False
                if _nm and _nm[2]:
                    try:
                        _head = str(_nm[2]).split(" -> ", 1)[0]
                        _rt_s, _pid = _head.split(" ", 1)
                        _rt = {"HKCR": HKCR, "HKLM": HKLM,
                               "HKCU": hkcu_interactive_handle()}.get(_rt_s.strip())
                        _pid = _pid.strip()
                        if _rt is not None and _pid:
                            _cmd_path = f"{_pid}\\shell\\open\\command"
                            # 0.8.8：只删"死链"ProgId 的命令；真实应用的命令属于
                            # 应用自身，删掉会让 Windows 判它异常并重置默认打开方式。
                            if not _progid_is_dead(_pid):
                                details.append(
                                    f"新ProgId命令:已保留({_rt_s.strip()} {_pid} 非死链)")
                                _parsed = True
                            else:
                                try:
                                    winreg.DeleteValue(winreg.OpenKey(_rt, _cmd_path, 0, winreg.KEY_SET_VALUE), "")
                                    details.append(f"新ProgId命令:已删除({_rt_s.strip()} {_pid})")
                                    success += 1
                                except OSError:
                                    details.append(f"新ProgId命令:删除失败({_pid})")
                                    fail += 1
                            if _parsed:
                                continue
                    except Exception:
                        _parsed = False
                if not _parsed:
                    details.append("新ProgId命令:无法定位，跳过(随ProgId恢复失效)")
                continue

            if key in ("userchoice_progid", "userchoice_hash"):
                if not userchoice_recovered:
                    userchoice_recovered = True
                    bl_progid = bl.get("userchoice_progid", {})
                    bl_hash = bl.get("userchoice_hash", {})
                    if not (bl_progid.get("read_ok", True) and bl_hash.get("read_ok", True)):
                        # 基准 UserChoice 读取失败（盲区）：基准认为"无 UserChoice"。
                        # 此时若当前存在 UserChoice（检测已报），说明是"从无到有"的
                        # 关联劫持（如迅雷 xmp 植入）——直接删除当前 UserChoice 键回退
                        # ext 默认（HKCR=基准 ProgId），而不是盲目写入可能错误的基准值，
                        # 也避免"跳过恢复"导致差异永久存在→监控循环卡死。
                        del_ok, del_method = force_delete_userchoice(ext)
                        if del_ok:
                            success += 2
                            details.append(f"UserChoice:基线盲区,已删除当前劫持键({del_method})")
                        else:
                            fail += 2
                            details.append(f"UserChoice:删除失败({del_method})")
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
                        # 2026-11-15 修订：先尝试用"当前时间戳重算 Hash"真正重建 UserChoice。
                        # 2026-11-14 P1-4 当时因自算 Hash 六例全不命中而放弃写回、只删键回退，
                        # 副作用是每次"恢复"都把用户选的默认应用抹成系统默认。
                        # h0 算法已修正并命中 Mozilla 参考向量，故改为：
                        #   能重建就重建（ProgId 与 Hash 同一分钟写完）
                        #   重建失败才回退到"删键 + 类根默认"
                        if self._uc_manual.get(ext):
                            # 已确认系统拒绝本机写入的 Hash：重建只会再次删掉键，
                            # 每轮重试等于反复抹除用户选择。改为如实报失败+提示人工。
                            fail += 2
                            details.append(
                                "UserChoice:已降级(系统拒绝接受自算Hash)，"
                                "需在系统设置中重新选择默认应用")
                            continue
                        target_progid = (bl_progid.get("value")
                                         or (bl.get("hkcr_ext", {}) or {}).get("value")
                                         or (bl.get("hkcu_ext", {}) or {}).get("value")
                                         or (bl.get("hklm_ext", {}) or {}).get("value"))
                        rebuilt, rebuild_detail = self._rebuild_userchoice_with_hash(ext, target_progid)
                        if rebuilt:
                            # 修复(2026-11-26 P1)：不再视为终态。登记待存活确认，
                            # 由 check_extension 跨周期核对键是否被系统删除。
                            self._uc_pending()[ext] = (target_progid, time.time())
                            self._uc_manual.pop(ext, None)
                            success += 2
                            details.append(f"UserChoice:{rebuild_detail}(待存活确认)")
                        else:
                            del_ok, del_method = force_delete_userchoice(ext)
                            # 修复(2026-11-16)：淡化为"删键+类根默认"不等于恢复成功。
                            # 删键后用户在"设置→默认应用"里的原选择已永久丢失，
                            # 只能靠用户在系统里重新选择；原实现记 success 并让
                            # check_extension 因 hkcr_default==基准而 continue，
                            # 于是该扩展名从此"看起来一致"、再也不会被重建。
                            self._uc_pending().pop(ext, None)
                            self._uc_manual[ext] = target_progid
                            log_event(ext, "UserChoice", "重建失败",
                                      f"重建 UserChoice 失败，已回退到 {target_progid}，"
                                      "请在系统设置中重新选择默认应用")
                            if del_ok:
                                fail += 2
                                details.append(
                                    f"UserChoice:重建失败({rebuild_detail})/"
                                    f"已改为删除UserChoice({del_method})/"
                                    f"用户原选择已丢失，需手动重选")
                            else:
                                fail += 2
                                details.append(
                                    f"UserChoice:重建失败({rebuild_detail})/删除失败({del_method})")
                # === FileExts 残留清理 ===
                # UserChoice 删除/写回后，Windows 双击解析会回退到
                # FileExts\<ext>\OpenWithList 的 MRU（最近使用记录，如 NOTEPAD.EXE）
                # 或 OpenWithProgids 残留条目（如 json_auto_file），导致
                # "注册表已恢复一致、深层扫描无异常，但双击仍打开篡改程序"
                # （10-16 实锤：恢复后 FileExts\.json\OpenWithList 仍有
                #  NOTEPAD.EXE + OPSTcontroller.exe，双击=记事本）。
                if _fe_cleaned:
                    # recover_set 里 userchoice_progid / userchoice_hash 往往同时存在，
                    # 清理只需执行一次（此前两条 key 各删一遍，重复删键+重复写日志）
                    continue
                _fe_cleaned = True
                try:
                    _fe_base = f"{USERCHOICE_BASE}\\{ext}"
                    _cleaned_fe = []
                    # 修复(A2)：FileExts 在交互用户蜂巢，须用交互句柄删除
                    _fe_hkcu = hkcu_interactive_handle()
                    if reg_delete_key(_fe_hkcu, _fe_base + "\\OpenWithList"):
                        _cleaned_fe.append("OpenWithList已清")
                    if reg_delete_key(_fe_hkcu, _fe_base + "\\OpenWithProgids"):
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

            # 修复(缺陷#5/F1)：恢复路径白名单——只允许文件关联保护相关位置。
            # 即使 baseline.json 被篡改塞入 Run 键等任意路径（完整性校验被绕过），
            # 借 TI/SYSTEM 令牌的恢复也写不出去（阻断持久化提权链）。
            # 白名单按基准中记录的根名称判断，而不是传入打开注册表时的句柄。
            # TI/SYSTEM 下 HKCU 是 HKEY_USERS\\<SID> 的重映射句柄，句柄值与
            # HKEY_CURRENT_USER 不同；直接传 root 会把合法 HKCU Classes 路径误拒。
            _whitelist_root = str(root_name).upper()
            if _whitelist_root not in ("HKCR", "HKCU", "HKLM"):
                _whitelist_root = _key_root_name(key) or _whitelist_root
            if not is_baseline_path_allowed(_whitelist_root, path):
                fail += 1
                details.append(f"{self.ITEM_LABELS.get(key, key)}:路径不在白名单({path!r})，拒绝恢复")
                continue

            if target_val is None and target_type is None:
                del_ok = reg_delete_value(root, path, name)
                extra_del = ""
                if del_ok and str(root_name) == "HKCR" and _priv.hkcu_is_remapped():
                    # 修复(A2)：用户级 HKCU 覆盖须用交互句柄
                    if reg_delete_value(hkcu_interactive_handle(), "Software\\Classes\\" + path, name):
                        extra_del = "(含用户HKCU)"
                if del_ok:
                    success += 1
                    details.append(f"{self.ITEM_LABELS.get(key, key)}:已删除{extra_del}")
                else:
                    fail += 1
                    details.append(f"{self.ITEM_LABELS.get(key, key)}:删除失败")
            else:
                # P1-3：写 command 前再校验一次（预检与写入之间可能被改；
                # 也覆盖直接调用 recover_extension 的路径）。
                if key in ("hkcr_command", "hkcu_command", "hklm_command"):
                    _cmd_ok, _cmd_why = is_trusted_association_command(
                        target_val,
                        trusted_publishers=(self.baseline.config or {}).get(
                            "trusted_publishers", []) or [])
                    if not _cmd_ok:
                        fail += 1
                        details.append(
                            f"{self.ITEM_LABELS.get(key, key)}:拒绝写入({_cmd_why})")
                        log_event(ext, "恢复", "拒绝", f"{key}: {_cmd_why}")
                        continue
                write_ok = reg_write_value(root, path, name, target_val, target_type)
                extra_note = ""
                if write_ok and str(root_name) == "HKCR" and _priv.hkcu_is_remapped():
                    # TI 下 HKCR 不含用户 HKCU\Software\Classes 覆盖；
                    # 同步写/删用户 HKCU 保证恢复值真实生效
                    user_path = "Software\\Classes\\" + path
                    # 修复(A2)：用户级覆盖须用交互句柄
                    if reg_write_value(hkcu_interactive_handle(), user_path, name, target_val, target_type):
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
                # 2026-11-28 / 0.8.8：只有判定为"真残留"（不是真实应用、不是 AppX、
                # 声明的可执行文件在磁盘上根本不存在）才允许删它的 open 命令。
                # 旧判据"与基准不同即删"会毁掉画图这种完整注册的应用，进而被
                # Windows 判为异常应用并重置默认打开方式。
                if not _progid_is_dead(cur_progid_after):
                    log_event(ext, "残留ProgId命令", "跳过",
                              f"{cur_progid_after} 仍可用，保留其注册表命令")
                else:
                    # 修复(2026-11-15 I17)：HKCR 是 HKLM/HKCU 的合并视图，对其删除会
                    # 落到不确定的显式 hive（可能改到全局关联）。只处理两个显式 hive；
                    # HKCU 走交互用户句柄，与其它恢复路径保持同一口径。
                    for root_name, reg_path in (
                        ("HKCU", f"Software\\Classes\\{cur_progid_after}\\shell\\open\\command"),
                        ("HKLM", f"SOFTWARE\\Classes\\{cur_progid_after}\\shell\\open\\command"),
                    ):
                        root = _get_root(root_name)
                        if root is None or root_name == "HKCR":
                            continue
                        if root_name == "HKCU":
                            root = hkcu_interactive_handle()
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
        # P1-3：locked_defaults 来自 config（用户可写），在 TI 写回前必须
        # 校验目标 exe 在受信任目录、或 ProgId 的 open 命令可信。此前只做
        # 路径形态校验，改 config 就能把任意 exe 注册成机器级关联。
        try:
            _safe_target, _target_why = is_safe_lock_target_value(
                raw_target, hkcu_root=hkcu_interactive_handle(),
                trusted_publishers=(self.baseline.config or {}).get(
                    "trusted_publishers", []) or [])
        except Exception as _e:
            _safe_target, _target_why = False, f"校验异常({_e})"
        if not _safe_target:
            log_event(ext, "锁定恢复", "拒绝",
                      f"锁定目标未通过安全校验: {raw_target!r}: {_target_why}")
            return 0, 1, [f"锁定目标未通过安全校验({_target_why})，已拒绝写入"]
        progid_target = _lock_target_to_progid(lock_progid)
        if progid_target != raw_target:
            try:
                app_cmd = rf"Applications\{os.path.basename(raw_target)}\shell\open\command"
                with winreg.CreateKeyEx(HKCR, app_cmd, 0, KEY_SET_VALUE_64) as k:
                    winreg.SetValueEx(k, None, 0, winreg.REG_SZ,
                                      f'"{raw_target}" "%1"')
                with winreg.CreateKeyEx(hkcu_interactive_handle(),
                                        f"Software\\Classes\\{app_cmd}",
                                        0, KEY_SET_VALUE_64) as k:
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
                    hkcu_interactive_handle(),
                    f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "ProgId")[0]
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
        #     修复(2026-11-15 I17)：改用交互用户 HKCU 句柄，与函数内其它路径同一
        #     hive 口径（此前裸 winreg.HKCU 在重映射/TI 场景会写到错误的 hive）。
        try:
            uc_cls = f"Software\\Classes\\{ext}"
            _hkcu_ov = hkcu_interactive_handle()
            with winreg.CreateKeyEx(_hkcu_ov, uc_cls, 0, KEY_SET_VALUE_64) as k:
                winreg.SetValueEx(k, None, 0, winreg.REG_SZ, lock_progid)
            success += 1
            details.append("HKCU覆盖:已设为锁定应用")
        except OSError as e:
            fail += 1
            details.append(f"HKCU覆盖:写入失败({e})")
        # 2c) 清理用户级覆盖残留的 shell\open\command 默认值
        #     修复(2026-11-15 I17)：此前用 _del_tree 递归删除
        #     HKCU\Software\Classes\<ext>\shell 整棵子树，会连带删掉用户自己的
        #     shell 动词与"用…打开"扩展项，属破坏性操作。现只删
        #     shell\open\command 的默认值（锁定应用被旧命令绕过的唯一那一处），
        #     且走交互用户 HKCU 句柄，不动其它值或子键。
        try:
            uc_cmd = f"Software\\Classes\\{ext}\\shell\\open\\command"
            _hkcu_cmd = hkcu_interactive_handle()
            _ck = reg_open(_hkcu_cmd, uc_cmd, KEY_SET_VALUE_64)
            if _ck is not None:
                try:
                    winreg.DeleteValue(_ck, "")
                    details.append("HKCU命令:已清理残留命令值")
                finally:
                    try:
                        winreg.CloseKey(_ck)
                    except OSError:
                        pass
            else:
                details.append("HKCU命令:无残留")
        except Exception as e:
            logger.warning(f"锁定恢复: {ext} 清理 HKCU 命令值异常: {e}")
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
            if self.baseline.update_extension(ext, reason="锁定同步"):
                details.append("基准:已同步锁定态")
            else:
                fail += 1
                details.append("基准:同步失败(快照或保存失败，已回滚)")
        except Exception as e:
            fail += 1
            details.append(f"基准:同步失败({e})")
        return success, fail, details

    def scan_all(self):
        """
        全量扫描所有受保护扩展名。
        返回 dict: ext -> mismatches list
        单扩展名检查异常时跳过并记日志，不中断整体扫描（保证备份当前/深层扫描
        必定能完成并给用户结果反馈，不会因个别扩展名读取异常而"卡住/无反馈"）。
        """
        results = {}
        exts = self.baseline.get_protected_extensions()
        for ext in exts:
            try:
                mismatches = self.check_extension(ext)
                if mismatches:
                    results[ext] = mismatches
            except Exception as e:
                log_event("SYSTEM", "扫描", "跳过", f"{ext} 检查异常: {e}")
                continue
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
            has_uc = reg_read_value(hkcu_interactive_handle(), f"{USERCHOICE_BASE}\\{ext}\\UserChoice", "ProgId")[0] is not None
            prog_id = get_prog_id(ext)
            has_cmd = False
            if prog_id:
                if _priv.hkcu_is_remapped():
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
        """扫描「确定无效」的关联。返回 [(ext, reason), ...]

        修复(2026-11-15)：原实现 issues 从不 append，且循环体内每条检查都以
        `continue` 收尾 → 函数恒返回 []，"无效关联"整类检测根本不存在；
        deep_scan 却据此向界面宣布"深层扫描完成，未发现异常"。
        现只报告两类可确定判定的问题：
          1) UserChoice 的 ProgId 在 HKCR（含 TI 下的用户配置单元）找不到；
          2) 该 ProgId 的 shell\\open\\command 值为空字符串。
        不把"软件已卸载导致键缺失"算异常（用户原则：当前没有实际关联=正常），
        AppX 动态 ProgId（__ / AppX / Microsoft. 前缀）跳过以免误报。"""
        issues = []
        targets = [ext] if ext else self.baseline.get_protected_extensions()
        for ext_name in targets:
            try:
                bl = self.baseline.baseline.get(ext_name, {}) or {}
                if not bl:
                    continue
                uc_item = bl.get("userchoice_progid")
                prog = uc_item.get("value") if isinstance(uc_item, dict) else uc_item
                if not prog or not isinstance(prog, str):
                    continue
                low = prog.strip().lower()
                if low.startswith("__") or low.startswith("appx") or low.startswith("microsoft."):
                    continue
                if not _progid_registered(prog):
                    issues.append((ext_name, f"UserChoice 指向不存在的 ProgId: {prog}"))
                    continue
                cmd = _progid_open_command(prog)
                if cmd is not None and not str(cmd).strip():
                    issues.append((ext_name, f"ProgId[{prog}] 的 shell\\open\\command 为空值"))
            except Exception as e:
                log_event("SYSTEM", "扫描", "跳过", f"{ext_name} 无效关联检查异常: {e}")
        return issues


def _progid_registered(prog):
    """ProgId 是否真实存在：HKCR 合并视图 + TI 下的交互用户配置单元。
    修复(2026-11-15)：TI 进程的 HKCR 不含用户级 ProgId（HKCU 指向 .DEFAULT），
    只看 HKCR 会把正常的用户级 ProgId 误判为"不存在"。"""
    try:
        _k = winreg.OpenKey(HKCR, prog, 0, winreg.KEY_READ)
        _k.Close()
        return True
    except OSError:
        pass
    try:
        if _priv.hkcu_is_remapped():
            _h = hkcu_interactive_handle()
            _k = winreg.OpenKey(_h, "Software\\Classes\\" + str(prog), 0, winreg.KEY_READ)
            _k.Close()
            return True
    except Exception:
        pass
    return False


def _progid_open_command(prog):
    """取 ProgId 的 shell\\open\\command 值；读不到返回 None（不代表空值）"""
    try:
        if _priv.hkcu_is_remapped():
            _v, _ = read_hkcr_effective(f"{prog}\\shell\\open\\command", "")
            if _v is not None:
                return _v
        _v, _ = reg_read_value(HKCR, f"{prog}\\shell\\open\\command", "")
        return _v
    except Exception:
        return None


    # ---------------- 自启动锁定（与扩展名保护共用基准/弹窗语义） ----------------
    def check_autostart(self):
        """采集当前自启动项并与配置中的自启动基准对比，返回 (current, diffs)。"""
        auto = self.baseline.get_autostart_config()
        base = auto.get("baseline") or {}
        current = _autostart.snapshot_autostart()
        diffs = _autostart.diff_autostart(base, current)
        return current, diffs

    def restore_autostart_diff(self, diff):
        """按基准恢复一条自启动差异；返回 (ok, detail)。"""
        ok, detail = _autostart.restore_autostart_diff(diff)
        try:
            log_event("AUTOSTART", f"恢复{int(diff.get('kind') == 'removed') and '已删除项' or '自启动'}",
                      "成功" if ok else "失败",
                      f"{diff.get('category','')} | {diff.get('name','')} | {detail}")
        except Exception:
            pass
        return ok, detail

    def restore_autostart_diffs(self, diffs):
        """批量恢复并统计成功/失败，返回 (ok_count, fail_count, details)。"""
        ok_n = fail_n = 0
        details = []
        for d in diffs or []:
            ok, msg = self.restore_autostart_diff(d)
            if ok:
                ok_n += 1
            else:
                fail_n += 1
            details.append(f"{d.get('category','')}|{d.get('name','')}: {msg}")
        return ok_n, fail_n, details

    def accept_autostart_diffs(self, diffs):
        """用户同意自启动更改，纳入自启动基准并保存。"""
        return self.baseline.accept_autostart_diffs(diffs)


class _TimedAllowSet(dict):
    """带过期的"用户已同意"集合（ext -> 到期时间）。
    dict 语义保留，供原有 `in` / `add` 调用方无感替换。"""

    def __init__(self, ttl=300.0):
        super().__init__()
        self.ttl = float(ttl)

    def add(self, ext, snapshot=None):
        """登记同意。snapshot=同意时各被改键的当前值（{key: current}）。
        只认同"这批值"：之后被改成别的值不再算已同意（修复 R-01）。"""
        snap = None
        if snapshot is not None:
            snap = {str(k): (None if v is None else str(v)) for k, v in snapshot.items()}
        self[ext] = (time.time() + self.ttl, snap)

    def __contains__(self, ext):
        ent = self.get(ext)
        if ent is None:
            return False
        exp = ent[0] if isinstance(ent, tuple) else ent
        if time.time() > exp:
            self.pop(ext, None)
            return False
        return True

    def covers(self, ext, current):
        """current 中每个键的当前值都与同意时快照一致才算覆盖。
        空/无快照的旧条目按扩展名放行（兼容既有调用）。"""
        if ext not in self:
            return False
        ent = self.get(ext)
        snap = ent[1] if isinstance(ent, tuple) else None
        if not snap:
            return True
        for k, v in (current or {}).items():
            if snap.get(str(k)) != (None if v is None else str(v)):
                return False
        return True

    def purge(self):
        now = time.time()
        for ext, ent in list(self.items()):
            exp = ent[0] if isinstance(ent, tuple) else ent
            if now > exp:
                self.pop(ext, None)


class MonitorThread(threading.Thread):
    GRACE_PERIOD_SECONDS = 10  # 启动后宽限期：只检测不恢复，给用户备份机会
    # 修复(缺陷#4)：吸收状态最长保留时长。恢复后被系统归一(UWP动态ProgId/Hash重算)
    # 的"已接受不一致"若永久吸收，将形成静默盲区（值停在攻击者写入态也不再检测）。
    # 超过该时长强制转常规处理：走恢复→验证→(仅UserChoice时)Hash降级闭环。
    # 修复(2026-11-16)：吸收窗从 180s 收到 45s。_absorbed 记录的是"恢复后系统
    # 归一产生的同签名状态"，原 180s 叠加 30s 自写窗，同一签名最多可静默 210s；
    # 若恢复其实并未落地（Hash 写回被系统删除），这段静默就等于对篡改失明。
    # 45s 足够覆盖 UWP 归一/商店重算 Hash 的延迟，又不会长期盲视。
    ABSORB_MAX_AGE = 45.0  # 秒

    def __init__(self, engine, baseline_mgr, popup_callback, log_callback, root=None,
                 process_enforcer=None, grace=True):
        super().__init__(daemon=True)
        self.engine = engine
        self.baseline = baseline_mgr
        self.popup_callback = popup_callback
        self.log_callback = log_callback
        self.root = root
        self.app = popup_callback.__self__ if hasattr(popup_callback, "__self__") else None  # MainWindow 实例引用
        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        # 运行模式暂停（设置页"暂停保护"）：与临时暂停分开，切回正常时必须能恢复
        self._mode_pause_event = threading.Event()
        # #4 事件驱动监控：预初始化（通知线程启动失败时主循环退化为纯轮询）
        self._reg_change_evt = threading.Event()
        self._notify_stop = threading.Event()
        self._notify_threads = []
        self._last_deep_scan = time.time()
        self._last_hkcu_check = 0
        # 修复(2026-11-15)：深层扫描发现的可疑新扩展名（仅登记，不写入基准）
        self._suspicious_new_exts = []
        # 修复(2026-11-14 P1-5)：宽限期只在"程序真正启动/用户点备份"时给一次。
        # 看门狗重启线程不应重置宽限期——否则一次卡死重启就让保护静默降级 10 秒，
        # 日志里"卡死重启"紧跟"启动宽限期9秒"就是这个 bug。
        self._grace_until = (time.time() + self.GRACE_PERIOD_SECONDS) if grace else 0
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
        self._last_autostart_check = 0
        self._autostart_last_sig = None
        self._autostart_last_sig_ts = 0.0
        self._autostart_grace_logged = set()
        self._notify_extra_seconds = 0  # 批量篡改触发后弹窗额外时长（秒）
        self.last_cycle_ts = time.time()  # 监控周期心跳：主线程看门狗据此检测监控线程是否卡死/死亡
        # P2-6：记录“一轮全量检测”的实际耗时，避免把 POLL_INTERVAL=2s
        # 误读成“任何篡改 2 秒内必被发现”。实际最坏发现延迟≈本轮耗时+等待间隔。
        self.last_cycle_duration = 0.0
        self.last_cycle_count = 0
        self._last_slow_cycle_log = 0.0
        # 程序自身写入吸收：恢复/写回会触发注册表通知→再次被检测为"更改"，
        # 且 UWP 动态 ProgId 会被系统归一成新 ProgId、Hash 必然重算——
        # 若不做吸收，同一篡改会在恢复后反复弹窗（"我就改了一次，弹这么多"）。
        # _self_write_until: ext -> 程序写入后的吸收窗口到期时间
        # _absorbed: ext -> (time, mismatch签名)，恢复被系统归一后的已接受状态（值再变才清除）
        self._self_write_until = {}
        self._absorbed = {}
        # 修复(缺陷#2)：恢复后"用户视角"确认状态（供调用方如实报告）
        # ext -> "confirmed"(本地+用户视角均确认) / "degraded"(用户视角未生效已降级)
        #        / "unknown"(AppX盲区/无法判定，未获用户视角确认)
        self._uc_confirm_state = {}
        # 修复(2026-11-16)：UserChoice 重建失败、退化为"删键+类根默认"时登记于此。
        # 该退化会永久丢掉用户在"设置→默认应用"里的原选择，绝不能记成恢复成功；
        # 登记后 check_extension 仍如实报差异，恢复侧只提示"需手动重选"不再反复重建。
        # 修复(2026-11-14 P0-3)：同一份差异的重复处理抑制。
        # 恢复失败/被 Windows 拒绝时差异不会消失，原实现每轮都会重新恢复+锁定，
        # 形成"工具自己疯狂操作"的观感；这里对"内容完全相同的差异"在窗口期内
        # 只处理一次，窗口后允许一次重试（不会永久失去保护）。
        self._handle_sig = {}  # ext -> (签名, 时间)
        self.HANDLE_DEDUP_SECONDS = 45.0
        # 最近一次解锁的底层错误明细：release_extension_locks 原先把
        # unlock_all_protected_keys 的 details 丢掉，日志只剩“失败重试：”空原因。
        self._last_unlock_details = {}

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
        TI/SYSTEM下HKCU可能因配置单元卸载/重连而失效，导致保护静默失效。
        修复(2026-11-15)：原实现 `if not HKCU_REMAPPED: return` 读的是本模块
        的 star-import 副本（导入时为 False、永不更新）→ 自愈逻辑从未执行。
        现改为动态查询 privilege 模块状态。"""
        if not _priv.hkcu_is_remapped():
            return  # 非TI模式不需要重映射
        try:
            # 验证：读取交互用户Volatile Environment的USERNAME
            # 修复(A2)：必须读交互用户句柄（star-import 的 HKCU 在 TI 重映射后
            # 仍是 SYSTEM .DEFAULT，恒读不到 USERNAME→每30秒误报映射失效并重映射）
            val, _ = reg_read_value(hkcu_interactive_handle(), "Volatile Environment", "USERNAME")
            if val and len(val) > 0:
                return  # 映射正常
        except Exception:
            pass
        # 映射失效，尝试重映射
        self.log_callback("警告：HKCU映射失效，正在重新映射...", "warn")
        if remap_hkcu_to_interactive_user():
            self.log_callback("HKCU重新映射成功", "success")
            # 修复(2026-11-16)：重映射后必须重启注册表通知线程，否则两条 HKCU
            # 监视仍挂在 SYSTEM 配置单元上，用户级篡改只能等 2 秒兜底轮询。
            self._restart_reg_notify()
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
            # 修复(2026-11-16)：两个 HKCU 子树此前用 star-import 的 HKCU 常量，
            # TI/SYSTEM 下它指向 SYSTEM 配置单元（.DEFAULT），用户级的
            # Software\\Classes 与 FileExts 变更根本不会通知到主循环——
            # 事件驱动监控只剩 HKLM 一条腿。改为启动时解析交互用户句柄。
            _notify_hkcu = hkcu_interactive_handle()
            roots = [
                (_notify_hkcu, "Software\\Classes"),
                (_notify_hkcu,
                 "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts"),
                (HKLM, "SOFTWARE\\Classes"),
            ]
            _stop_evt = self._notify_stop
            _wake_evt = self._reg_change_evt
            for _root, _sub in roots:
                try:
                    _t = threading.Thread(target=self._reg_notify_worker,
                                          args=(_root, _sub, _stop_evt, _wake_evt),
                                          daemon=True)
                    _t.start()
                    self._notify_threads.append(_t)
                except Exception:
                    continue
        except Exception:
            pass

    def _reg_notify_worker(self, root, sub, stop_evt, wake_evt):
        """单个子树的注册表通知循环：键变化 → 设置唤醒事件。

        修复(2026-11-16)：
          1) 停止/唤醒事件改为按线程传入，重映射后重启通知线程时旧线程能被
             可靠唤醒退出（此前读 self._notify_stop 动态属性，重启后旧线程会
             永远看着新事件不退出，残留一条对旧蜂巢的监视）。
          2) 打开方式由 CreateKeyEx 改为 OpenKey：监视一个不存在的子树不应
             反过来在注册表里创建它（CreateKeyEx 会建键，等于产生副作用）。
          3) 改为**异步通知 + 事件等待**：同步模式（fAsynchronous=False）的
             RegNotifyChangeKeyValue 会一直阻塞到该子树真的发生变化，
             stop_evt.set() 根本唤不醒它——stop() 与重映射重启时旧线程
             永远残留（每重启一次就漏一条线程和一次对旧蜂巢的监视）。
             现在用 CreateEvent + WaitForSingleObject(1s) 分片等待，
             停止信号最迟 1 秒生效。"""
        h_event = _CreateEventW(None, False, False, None)
        if not h_event:
            return
        try:
            while not stop_evt.is_set():
                try:
                    hkey = winreg.OpenKey(root, sub, 0,
                                          winreg.KEY_READ | KEY_NOTIFY)
                except Exception:
                    # 子树不可打开（无此键/权限不足）：等待后重试，不崩溃
                    stop_evt.wait(3)
                    continue
                try:
                    _ResetEvent(h_event)
                    ret = _RegNotifyChangeKeyValue(int(hkey), True, REG_NOTIFY_FILTER,
                                                   h_event, True)
                    if ret != 0:
                        stop_evt.wait(0.5)
                        continue
                    while not stop_evt.is_set():
                        if _WaitForSingleObject(h_event, 1000) == 0:
                            break
                    if stop_evt.is_set():
                        break
                    # 通知到变化：唤醒主循环；稍等防忙循环（变化密集时主循环自行节流）
                    wake_evt.set()
                    stop_evt.wait(0.1)
                finally:
                    try:
                        winreg.CloseKey(hkey)
                    except Exception:
                        pass
        finally:
            try:
                _CloseHandle(h_event)
            except Exception:
                pass

    def _restart_reg_notify(self):
        """HKCU 重映射后重启通知线程：旧线程监视的是 SYSTEM 配置单元，必须换成
        交互用户蜂巢才能收到用户级关联变更。旧线程靠各自的 stop 事件退出。"""
        _old_stop = getattr(self, "_notify_stop", None)
        _old_threads = list(getattr(self, "_notify_threads", []) or [])
        try:
            if _old_stop is not None:
                _old_stop.set()
            self._reg_change_evt.set()
        except Exception:
            pass
        for _t in _old_threads:
            try:
                _t.join(timeout=0.5)
            except Exception:
                pass
        try:
            self._start_reg_notify()
        except Exception:
            pass

    def run(self):
        logger.info("监控线程启动")
        # 修复(A8)：主循环收进 _run_inner，外层 try/finally 保证无论正常/异常
        # 退出都执行 ACL 解锁收尾（此前异常逸出循环会跳过 _unlock_all，
        # 留下注册表 ACL 锁让用户永久无法改默认应用）
        try:
            self._run_inner()
        finally:
            try:
                self._unlock_all()
            except Exception:
                pass
            logger.info("监控线程停止(收尾完成)")

    def _run_inner(self):
        # 修复(F7/#11)：启动时扫描并解除上次运行残留的注册表 ACL 锁。
        # 锁定状态只存于内存（_locked_exts）；若上次运行被硬杀/监控线程死亡，
        # 键保持 ACL 锁定（仅SYSTEM/TI可写），用户将永久无法改默认应用。
        try:
            self._scan_and_unlock_stale_locks()
        except Exception:
            pass
        # 2026-11-28：先修复被旧版"残留 ProgId 清理"误删的系统应用 open 命令
        # （本机 PBrush 的 open 命令就没了，导致选"画图"被 Windows 判异常并重置）。
        try:
            _apps = self.engine.repair_app_registration()
            if _apps:
                self.log_callback(
                    f"启动检查：已补回 {len(_apps)} 个应用的 open 命令: {', '.join(_apps)}", "warn")
        except Exception as e:
            logger.error(f"应用注册修复异常: {e}")
        # 2026-11-28：0.8.10 的字体自愈没有同步基准，升级后会把 .ttf/.ttc 再报一次；
        # 只按可确认签名同步这两项，避免"修完又弹"。
        try:
            _font_fixed = self.engine.repair_legacy_font_heal()
            if _font_fixed:
                self.log_callback(f"基准修复：已同步 {_font_fixed} 个字体关联", "warn")
        except Exception as e:
            logger.error(f"字体基准修复异常: {e}")
        # 2026-11-28：监控开始前修复"空壳 ProgId"基准（如 PBrush 无 open command），
        # 否则运行期任何改动都会被旧逻辑静默采纳，用户永远收不到弹窗。
        try:
            _fixed = self.engine.repair_dead_baseline()
            if _fixed:
                self.log_callback(f"启动检查：已修复 {_fixed} 个失效基准项", "warn")
        except Exception as e:
            logger.error(f"基准修复异常: {e}")
        # #4 事件驱动监控：启动注册表通知线程（失败自动退化为纯轮询）
        try:
            self._start_reg_notify()
        except Exception:
            pass
        while not self._stop_event.is_set():
            self.last_cycle_ts = time.time()  # 心跳：每轮周期更新
            # 修复(2026-11-16)：不再每轮清空同意集合（那让同意只活 2 秒），
            # 改为按 TTL(300s) 过期清理。
            try:
                # 修复(2026-11-17 P3)：同意集合挂在 ProtectionEngine 上
                # （self.engine），MonitorThread 没有该属性，原写法 AttributeError
                # 被 except 吞掉，过期同意条目永不物理清理。
                self.engine.allowed_this_cycle.purge()
            except Exception:
                pass
            mode = self.baseline.config.get("operation_mode", "normal")
            if mode in ("quiet", "game", "demo"):
                # 旧运行模式值（临时免打扰/游戏/演示）兼容回退并入静默模式
                mode = "silent"
                self.baseline.config["operation_mode"] = mode
            if mode == "paused":
                # 2026-11-28（审查 S2）：运行模式暂停用独立事件，避免和"备份期间
                # 临时暂停"（monitor.pause()）共用一个事件——切回 normal 时清掉
                # 本事件即可恢复扫描，不会误清临时暂停。
                self._mode_pause_event.set()
            else:
                self._mode_pause_event.clear()
                # 审查 P2-01：不能在这里清 _pause_event——它是"备份期间临时暂停"
                # 专用，静默模式每轮把它清掉会让备份时监控继续扫描。
            if self._pause_event.is_set() or self._mode_pause_event.is_set():
                time.sleep(1)
                continue

            try:
                _cycle_started = time.time()
                self._monitor_cycle()
                self.last_cycle_duration = time.time() - _cycle_started
                # P2-6：轮询间隔不是发现延迟。全量一轮超过 3 个轮询间隔时
                # 明确记录实际耗时，供用户/审查判断是否需要分区或降低规模。
                if (self.last_cycle_duration > max(5.0, POLL_INTERVAL * 3)
                        and time.time() - self._last_slow_cycle_log > 60):
                    self._last_slow_cycle_log = time.time()
                    log_event("SYSTEM", "监控周期", "偏慢",
                              f"本轮 {self.last_cycle_count} 项耗时 "
                              f"{self.last_cycle_duration:.1f}s；发现延迟≈本轮耗时+"
                              f"{POLL_INTERVAL}s 轮询，不等于 {POLL_INTERVAL}s")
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
                # 修复(A8)：周期任务异常隔离——异常不得逸出主循环
                try:
                    self._auto_unlock_check()
                except Exception as e:
                    logger.error(f"自动解锁检查异常: {e}")
                    log_event("SYSTEM", "自动解锁", "异常", str(e)[:200])
                self._last_unlock_check = time.time()

            # 定期猎杀黑名单进程（每10秒）
            if time.time() - self._last_hunt_check >= 10:
                try:
                    self._hunt_blacklisted()
                except Exception as e:
                    logger.error(f"猎杀黑名单异常: {e}")
                    log_event("SYSTEM", "猎杀黑名单", "异常", str(e)[:200])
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

        # 解锁收尾已由 run() 的 try/finally 统一保证（修复A8）
        # 主循环正常结束（收到停止信号）
        logger.info("监控主循环退出")

    def _scan_and_unlock_stale_locks(self):
        r"""启动时只清理"本程序确实留下过的锁"（0.8.10，审查 P0-01）。

        旧实现对基准内所有扩展名无条件 unlock_all_protected_keys，等于每次启动都把
        `.exe/.dll/.lnk` 等系统关联键的 DACL 重写成 BU/BA 完全控制——保护器反而
        在扩大系统写权限。现改为：
          1) 只处理 config["lock_journal"]（本程序加锁时记录）与 persistent_tracker 的清单；
          2) 系统/可执行类扩展名一律跳过；
          3) locked_defaults 与全局锁记录的扩展名反向重新上锁，其余清单项解锁；
          4) 清单为空就完全不动注册表。
        """
        try:
            bl_map = {str(k).lower(): k for k in self.engine.baseline.baseline.keys()}
        except Exception:
            bl_map = {}
        if not bl_map:
            return
        try:
            cfg = self.engine.baseline.config or {}
            _locked = cfg.get("locked_defaults", {}) or {}
            _locked = {str(k).lower(): v for k, v in _locked.items()}
            _global = cfg.get("global_lock_exts", []) or []
            _journal = cfg.get("lock_journal", {}) or {}
        except Exception:
            _locked, _global, _journal = {}, [], {}
        keep_locked = {str(e).lower() for e in list(_locked.keys()) + list(_global)}
        candidates = set(str(e).lower() for e in _journal.keys())
        try:
            candidates |= set(str(e).lower() for e in self.persistent_tracker.get_locked_exts())
        except Exception:
            pass
        skipped = sorted(e for e in candidates if e in LOCK_UNLOCKABLE_EXTS)
        if skipped:
            log_event("SYSTEM", "启动残留锁", "跳过",
                      f"跳过系统扩展: {', '.join(skipped[:8])}")
        candidates = {e for e in candidates if e not in LOCK_UNLOCKABLE_EXTS}
        if not candidates:
            return
        ok_total = 0
        fail_total = 0
        relock_ok = 0
        relock_total = 0
        relock_ext_ok = 0
        relock_ext_total = 0
        # 0.8.15：同批被释放的扩展名互相引用不算数，否则共享 ProgId 谁都解不掉；
        # 仍被 keep_locked 引用的 ProgId 则必须保留（R-02）。
        releasing = {e for e in candidates if e not in keep_locked}
        self.engine.begin_journal_batch()
        try:
            for _key in sorted(candidates):
                ext = bl_map.get(_key, _key)
                try:
                    bl = self.engine.baseline.baseline.get(ext, {})
                    prog_id = _get_prog_id_from_baseline(bl) if isinstance(bl, dict) else None
                    if _key in keep_locked:
                        # 0.8.15：锁定目标优先用 locked_defaults 里记录的那个应用，
                        # 而不是 baseline 当前值——用户锁的是 A、基准已变 B 时，
                        # 按 baseline 重锁会把 B 锁上，A 反而没保护。
                        _target_pid = _locked.get(_key) or prog_id
                        _ok, _total, _dets = lock_all_protected_keys(ext, _target_pid)
                        relock_ok += _ok
                        relock_total += _total
                        relock_ext_total += 1
                        if _ok > 0:
                            relock_ext_ok += 1
                        self.engine.flush_journal_batch()
                        continue
                    # 修复(0.8.15/R-01)：release_extension_locks 会先按清单里记录的
                    # 旧 ProgId 解锁，再补当前 baseline 的 ProgId，旧 ACL 不再失联。
                    ok_cnt, total, _skip = self.engine.release_extension_locks(
                        ext, prog_id, force=False, ignore_exts=(releasing - {_key}))
                    ok_total += ok_cnt
                    fail_total += total
                except Exception:
                    pass
        finally:
            self.engine.end_journal_batch()
        if ok_total > 0:
            log_event("SYSTEM", "启动残留锁", "解锁",
                      f"{ok_total}/{fail_total} 个位置已解锁")
            self.log_callback(f"启动检查：已解锁 {ok_total} 个注册表位置", "info")
        if relock_ext_total > 0:
            # 修复(0.8.15/R-08)：扩展名数与位置数分开报，避免"2100 个位置"
            # 被读成"2100 个扩展名"。
            log_event("SYSTEM", "启动锁定", "重新上锁",
                      f"扩展名 {relock_ext_ok}/{relock_ext_total}，"
                      f"位置 {relock_ok}/{relock_total}")
            self.log_callback(
                f"启动检查：重新上锁 {relock_ext_ok}/{relock_ext_total} 个扩展名，"
                f"{relock_ok}/{relock_total} 个位置", "info")

    def _auto_unlock_check(self):
        """检查并自动解锁到期的锁定键"""
        locked_before = len(self.persistent_tracker.get_locked_exts())
        to_unlock = self.persistent_tracker.check_auto_unlock()
        if to_unlock:
            self.log_callback(f"{len(to_unlock)} 个扩展名的锁定已到期，正在解锁...", "info")
            log_event("SYSTEM", "自动解锁", "开始", f"{len(to_unlock)}个: {', '.join(to_unlock[:5])}")
        for ext in to_unlock:
            # 修复(0.8.15/R-01/R-02)：按清单记录的 ProgId 解锁，共享 ProgId 保留。
            ok_cnt, total, _skip = self.engine.release_extension_locks(ext)
            dets = "; ".join(_skip) if _skip else ""
            if not dets:
                dets = str(getattr(self.engine, "_last_unlock_details", {}).get(ext, "") or "")
            if ok_cnt == 0 and _skip:
                # 共享 ProgId：ACL 仍被其它锁定项需要，按引用计数保留；不是失败，也不再重试
                log_event(ext, "全位置解锁", "保留共享锁", dets[:120])
                self.log_callback(f"  {ext} 的锁仍被其它锁定项共用，已保留", "info")
                continue
            if ok_cnt == 0:
                # 修复(2026-12-06)：同一扩展名连续失败达到上限后停止重试，
                # 并把底层 ACL 错误原因写清楚，避免无限刷“30秒后重试：”。
                _will_retry = self.persistent_tracker.retry_lock(ext, 30)
                _why = dets[:160] if dets else "底层 ACL 解锁未返回错误详情"
                if not _will_retry:
                    log_event(ext, "全位置解锁", "停止重试",
                              f"连续失败达到上限；{_why}")
                    self.log_callback(
                        f"  {ext} 解锁连续失败，已停止重试：{_why}", "error")
                    continue
                log_event(ext, "全位置解锁", "失败重试",
                          f"{_why}，30秒后重试")
                self.log_callback(f"  {ext} 解锁失败，30秒后重试：{_why}", "warn")
                continue
            try:
                self.persistent_tracker.clear_unlock_fail(ext)
            except Exception:
                pass
            status = f"{ok_cnt}/{total}位置" if ok_cnt > 0 else f"失败({dets})"
            self.log_callback(f"  {ext} 已解锁 {status}，10 秒内加强监测", "info")
            log_event(ext, "全位置解锁", "自动", status)
        # 如果没有锁定的键了，进入持续模式冷却（30秒后确认无篡改再关闭）
        if not self.persistent_tracker.get_locked_exts():
            if self._persistent_mode and self._persistent_cooldown_until == 0:
                self._persistent_cooldown_until = time.time() + 30
                self.log_callback("持续篡改防护进入冷却期，30 秒后自动解除", "info")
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
        r"""退出时解锁所有"本程序确实加过锁"的键（0.8.10，审查 P1-01）。

        旧实现只遍历 persistent_tracker，全局锁与聚合同意设置的 ACL 不在其中，
        所以日志说"已解除全部"其实没解干净。现按加锁清单 + tracker + 全局锁记录
        合并处理，并跳过系统/可执行类扩展名。返回实际解锁位置数。
        """
        cfg = {}
        try:
            cfg = self.engine.baseline.config or {}
        except Exception:
            pass
        exts = set()
        try:
            exts |= {str(e).lower() for e in self.persistent_tracker.get_locked_exts()}
        except Exception:
            pass
        try:
            exts |= {str(e).lower() for e in (cfg.get("lock_journal", {}) or {}).keys()}
            exts |= {str(e).lower() for e in (cfg.get("global_lock_exts", []) or [])}
            exts |= {str(e).lower() for e in (cfg.get("locked_defaults", {}) or {}).keys()}
        except Exception:
            pass
        try:
            bl_map = {str(k).lower(): k for k in self.engine.baseline.baseline.keys()}
        except Exception:
            bl_map = {}
        # 修复(0.8.15/R-01)：退出时按清单里记录的 ProgId 解锁（含旧格式/旧 ProgId），
        # 不再只认 baseline 当前值；批量期间清单只落盘一次。
        targets = [bl_map.get(_key, _key) for _key in sorted(exts)
                   if _key not in LOCK_UNLOCKABLE_EXTS]
        return self.engine.release_batch_locks(targets, force=True)

    def _hunt_blacklisted(self):
        """定期猎杀黑名单进程：找到正在运行的黑名单进程，强终止后拉出黑名单"""
        try:
            blacklist = self.process_enforcer.get_blacklist()
            if not blacklist:
                return  # 黑名单为空，跳过
            self.log_callback(f"检查黑名单进程，共 {len(blacklist)} 项", "info")
            log_event("PROCESS", "黑名单检查", "开始", f"黑名单={len(blacklist)}项")
            results = self.process_enforcer.hunt_blacklisted_processes()
            if not results:
                self.log_callback("未发现运行中的黑名单进程", "info")
                log_event("PROCESS", "猎杀轮询", "无目标", "")
            for name, terminated, method, is_red in results:
                red_tag = "[红名单]" if is_red else ""
                if terminated:
                    self.log_callback(f"已终止: {name}，{method}{red_tag}", "warn")
                    log_event("PROCESS", "强终止", "成功", f"{name} via {method}{red_tag}")
                elif "温和档跳过" in str(method):
                    # 更改1：温和档不强杀，仅记录待手动终止（写明原因）
                    self.log_callback(f"{name} 正在运行，当前为温和模式，未自动终止，需手动确认{red_tag}", "info")
                    log_event("PROCESS", "强终止", "跳过", f"{name} {method}{red_tag}")
                else:
                    self.log_callback(f"终止失败: {name}，{method}{red_tag}", "error")
                    log_event("PROCESS", "强终止", "失败", f"{name} via {method}{red_tag}")
        except Exception as e:
            logger.error(f"猎杀黑名单异常: {e}")
            self.log_callback(f"检查黑名单进程异常: {e}", "error")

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
            self.log_callback(f"启动宽限期 {remaining} 秒，期间只检测不恢复。如需以当前状态为基准，请点击「备份当前」。")

        exts = self.baseline.get_protected_extensions()
        self.last_cycle_count = len(exts)
        locked_count = 0
        checked_count = 0
        for ext in exts:
            if self._stop_event.is_set():
                return
            # 修复(2026-11-14 P1-5)：循环内也刷新心跳。原先只在每轮开头更新
            # last_cycle_ts，1284 项一轮超过 30 秒（冷环境实测 10.5 秒/更大规模更久，
            # 恢复流程更慢）时主线程看门狗会误判"监控线程卡死"并重启线程，
            # 重启又把宽限期重置成 10 秒 → 日志里"卡死重启"紧跟"宽限期9秒"。
            self.last_cycle_ts = time.time()
            # 锁定中的扩展名：仍需检测（锁定可能不完全成功，如UserChoice键没锁住）
            # 检测到更改则静默恢复，不弹窗
            is_locked = self.persistent_tracker.is_locked(ext)
            if is_locked:
                locked_count += 1
            checked_count += 1
            # 修复：单个扩展名的检测/处置抛异常时，此前会冒到 _run_inner 让整轮
            # 扫描中断——排在该扩展名之后的几百个扩展名当轮全部漏检；若这个异常
            # 是确定性复现的（某个键值类型异常、句柄失效），后面的扩展名等于
            # 永久不再被检测。改为按扩展名隔离并留痕。
            try:
                mismatches = self.engine.check_extension(ext)
            except Exception as _ce:
                log_event(ext, "检测", "异常", f"检测抛出异常，本轮跳过: {_ce}")
                continue
            if mismatches:
                # 程序自身写入吸收：恢复/写回后系统归一 UWP 动态 ProgId、重算 Hash，
                # 检测结果与基准仍不一致。只要"不一致签名"未再变化，即视为程序写入
                # 的后果而非新篡改——静默吸收，避免"改一次弹多次"的恢复循环。
                try:
                    _sig = self._mismatch_signature(mismatches)
                    _abs = self._absorbed.get(ext)
                    if _sig is not None and _abs is not None and _abs[1] == _sig:
                        # 修复(缺陷#4)：吸收不得无限期——同一签名长时间未再变化，
                        # 说明"程序写入→系统归一"已尘埃落定；若恢复并未真正落地
                        # （如Hash写回被Windows删除），继续吸收=对攻击者写入态静默失明。
                        # 超过 ABSORB_MAX_AGE 即强制转常规处理，进入恢复/降级闭环。
                        if time.time() - _abs[0] > self.ABSORB_MAX_AGE:
                            self._absorbed.pop(ext, None)
                            log_event(ext, "恢复", "忽略超时",
                                      f"同一差异持续超过 {int(self.ABSORB_MAX_AGE)} 秒，不再忽略，改为正常恢复")
                        else:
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
                        self.log_callback(f"[宽限期] {ext} 检测到变化: {'; '.join(detail_parts)}{tamperer}")
                elif is_locked:
                    # 锁定中检测到更改：说明锁定不完全生效，静默恢复
                    try:
                        s, f, dets, verified = self._recover_with_verify(ext, mismatches, max_retries=3)
                    except Exception as _re:
                        log_event(ext, "恢复", "异常", f"锁定中恢复抛出异常，本轮跳过: {_re}")
                        continue
                    if verified:
                        log_event(ext, "恢复", "成功", "锁定中自动恢复" + self._uc_verdict_suffix(ext))
                    else:
                        # 修复(缺陷#3)：锁定路径恢复验证未通过且仅UserChoice不一致时，
                        # 同样进入 Hash 降级闭环（删UserChoice+HKCR默认写回），
                        # 不得静默吸收/只记日志
                        self._maybe_degrade_only_uc(ext, mismatches)
                        log_event(ext, "恢复", "失败", f"锁定中恢复失败: {';'.join(dets) if dets else '未知'}")
                elif self.app is not None and getattr(self.app, "_pending_ask", None) is not None and ext in self.app._pending_ask:
                    # ask_first 弹窗正在等待用户决定：跳过本轮处理（不累积持续篡改计数、
                    # 不静默恢复），避免用户在点"单次同意"前被误判持续篡改并锁定
                    pass
                else:
                    try:
                        self._handle_change(ext, mismatches)
                    except Exception as _he:
                        log_event(ext, "处置", "异常", f"处置抛出异常，本轮跳过: {_he}")

            else:
                # 修复(2026-11-16)：本扩展名已回到基准态，清掉上次差异签名。
                # 原实现只在"值没变"时跳过累计，签名永不清理——攻击者改到 X、
                # 恢复后再改回同一个 X，签名与上次完全相同，record_change 直接
                # 提前返回，单扩展名/批量持续篡改判定永远不触发（等于对"复现式"
                # 篡改失明）。
                try:
                    self.persistent_tracker.reset_ext_signature(ext)
                except Exception:
                    pass
                # 回到基准态后，"程序自写吸收"记录也应失效：否则攻击者稍后写入
                # 与吸收记录完全相同的签名时，会命中 _absorbed 被静默放过。
                try:
                    self._absorbed.pop(ext, None)
                except Exception:
                    pass

        # 每10秒输出一次锁定状态统计
        if locked_count > 0 and time.time() - self._last_lock_stats_log >= 10:
            self._last_lock_stats_log = time.time()
            # list() 快照：锁定巡检/恢复流程可能并发修改 _unlocked_exts，
            # 直接迭代会抛 RuntimeError: dictionary changed size during iteration
            high_freq = [e for e in list(self.persistent_tracker._unlocked_exts)
                         if self.persistent_tracker.is_in_high_freq(e)]
            self.log_callback(f"[防护状态] 锁定中:{locked_count} 高频观察:{len(high_freq)} 已检测:{checked_count}", "info")
            log_event("SYSTEM", "防护状态", "统计", f"锁定={locked_count}，观察={len(high_freq)}，已检测={checked_count}")

        # 自启动锁定：每 5 秒扫描一次注册表/服务/计划任务/启动文件夹
        try:
            if time.time() - self._last_autostart_check >= 5:
                self._last_autostart_check = time.time()
                self._autostart_cycle(in_grace)
        except Exception as _ae:
            logger.error(f"自启动检查异常: {_ae}")

    def _autostart_cycle(self, in_grace=False):
        """自启动锁定监控：与扩展名同样支持宽限期/静默恢复/弹窗确认。"""
        cfg = self.baseline.config
        auto = self.baseline.get_autostart_config()
        if not auto.get("enabled", True):
            return
        base = auto.get("baseline") or {}
        # 旧版本配置升级后首次运行：以当前状态初始化一次自启动基准
        if not base:
            changed, n = self.baseline.ensure_autostart_baseline()
            if changed:
                self.log_callback(f"自启动基准已建立，共 {n} 项", "success")
            base = self.baseline.get_autostart_baseline()
            if not base:
                return
        current = _autostart.snapshot_autostart()
        diffs = _autostart.diff_autostart(base, current)
        if not diffs:
            self._autostart_last_sig = None
            self._autostart_grace_logged.clear()
            return
        # 同一批差异在 20 秒内只派发一次弹窗/恢复，避免监控轮询重复刷屏
        try:
            sig = tuple((d.get("id"), d.get("kind"),
                         json.dumps(d.get("current") and d["current"].get("snapshot"), sort_keys=True, ensure_ascii=False),
                         json.dumps(d.get("baseline") and d["baseline"].get("snapshot"), sort_keys=True, ensure_ascii=False))
                        for d in diffs)
        except Exception:
            sig = tuple((d.get("id"), d.get("kind")) for d in diffs)
        now = time.time()
        if sig == self._autostart_last_sig and now - self._autostart_last_sig_ts < 20:
            return
        self._autostart_last_sig = sig
        self._autostart_last_sig_ts = now

        if in_grace:
            for d in diffs:
                k = (d.get("id"), d.get("kind"))
                if k not in self._autostart_grace_logged:
                    self._autostart_grace_logged.add(k)
                    self.log_callback(f"[宽限期] 自启动{d.get('kind')}: {_autostart.describe_diff(d).splitlines()[0]}",
                                      "warn")
            return
        mode = cfg.get("operation_mode", "normal")
        if mode == "paused":
            self.log_callback(f"自启动保护已暂停，检测到 {len(diffs)} 项自启动变化但不处理", "warn")
            return
        show_popup = cfg.get("show_popup", True)
        popup_paused = False
        try:
            if self.app is not None:
                popup_paused = time.time() < getattr(self.app, "_popup_paused_until", 0)
        except Exception:
            popup_paused = False
        if mode in ("quiet", "game", "demo", "silent") or not show_popup or popup_paused:
            self._autostart_restore_now(diffs, "静默模式/弹窗关闭")
            return
        # 弹窗确认（由主窗口 UI 线程展示；超时自动恢复基准）
        try:
            if self.app is not None and hasattr(self.app, "_on_autostart_diffs"):
                self.app._on_autostart_diffs(diffs)
                return
        except Exception as e:
            logger.error(f"自启动弹窗派发失败: {e}")
        self._autostart_restore_now(diffs, "无法弹窗")

    def _autostart_restore_now(self, diffs, reason=""):
        """立即恢复一批自启动差异并写防护记录。"""
        ok_n, fail_n, details = self.engine.restore_autostart_diffs(diffs)
        for d in diffs:
            try:
                changes = [{"item": f"{d.get('category','')}/{d.get('name','')}",
                            "old": (d.get('baseline') or {}).get('value', ''),
                            "new": (d.get('current') or {}).get('value', '')}]
                self.app.change_history.add_record(
                    f"自启动:{d.get('name','')}", "自启动更改", changes,
                    "auto_blocked" if fail_n == 0 else "auto_blocked",
                    "success" if fail_n == 0 else "partial",
                    source={"process_name": "自启动锁定"})
            except Exception:
                pass
        self.log_callback(
            f"自启动变化 {len(diffs)} 项已按基准恢复，成功{ok_n}项，失败{fail_n}项，{reason}" +
            (f"：{'; '.join(details[:2])}" if fail_n else ""),
            "success" if fail_n == 0 else "error")
        return ok_n, fail_n, details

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
                self.log_callback(f"深层扫描发现 {len(report_only)} 个无效关联或缺失项，仅记录，不自动恢复")
            if real_tamper:
                self.log_callback(f"深层扫描发现 {len(real_tamper)} 个扩展名不一致")
                for ext, mismatches in real_tamper.items():
                    if in_grace:
                        self.log_callback(f"[宽限期] {ext}: {len(mismatches)} 项不一致")
                    else:
                        self._handle_change(ext, mismatches)
        if new_exts:
            self.log_callback(f"深层扫描发现 {len(new_exts)} 个可疑新扩展名: {', '.join(new_exts[:10])}")
            # 修复(2026-11-15)：原实现直接 update_extension 把可疑新扩展名写入基准，
            # 攻击者批量注册新扩展名关联反而被固化为"正常"。现只登记为待确认项，
            # 基准保持不变；用户确认后再用「备份当前」等入口纳入。
            self._suspicious_new_exts = sorted(set(new_exts))
            self.log_callback("新扩展名未加入基准。如需加入，请使用「备份当前」。", "warn")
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
        verify_points = [0.2, 0.8]  # 秒；原[0.3,1.5,3.0]串行验证在批量恢复(20+扩展名)
                                     # 时拖死监控线程(30秒无响应判定卡死自动重启)，缩短验证间隔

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
                # 不参与验证判定，避免系统默认程序(如照片AppX)对抗时无限重试刷屏；
                # invalid_association 为仅报告项（关联缺失/卸载），同样不参与判定
                remaining_real = [m for m in remaining
                                  if m[0] not in ("new_progid_command", "invalid_association")]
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

        # === 报告2建议2：Shell 实际解析校验（消除"只比对 ProgId 字符串就报成功"）===
        # 注册表 7 位置回读一致，不等于 Shell 真的采纳了恢复后的 ProgId（如 UserChoice
        # Hash 失效被 Shell 忽略、HKCR 合并视图下写了但未生效）。用 AssocQueryStringW
        # 问 Shell 实际解析的可执行文件路径，与基线 ProgId 解析出的 exe 路径比对：
        # 采纳→保持；未采纳→转降级路径 (handle_uc_hash_expiry：删 UserChoice + HKCR
        # 默认写回 + OpenWithProgids 补基准)。比对失败/读不到不阻断主流程。
        if verified:
            try:
                _exp_bl = self.engine.baseline.baseline.get(ext, {}) or {}
                _exp_progid = ((_exp_bl.get("userchoice_progid", {}) or {}).get("value")
                               or (_exp_bl.get("hkcr_ext", {}) or {}).get("value"))
                _shell_exe = shell_resolved_progid(ext)
                # 审查 S3：TI/SYSTEM 进程的 AssocQueryStringW 解析的是 SYSTEM 的
                # 用户配置，对交互用户的 per-user 应用必然"解析不到/解析错"，
                # 会误判"未采纳"并删除用户有效的 UserChoice。TI 下跳过本步，
                # 交给下方 interactive_verify_ext（交互用户子进程）终验。
                if _priv.hkcu_is_remapped():
                    _shell_exe = None
                    log_event(ext, "恢复", "Shell校验",
                              "跳过，改用当前用户验证")
                if _shell_exe and _exp_progid:
                    # 期望 ProgId → 实际 exe 路径；解析失败（如 AppX ProgId 无
                    # shell\open\command）则无法判定，不降级（避免误删有效关联）
                    _exp_exe = progid_to_path(_exp_progid)
                    if _exp_exe:
                        # 命令值可能含 %SystemRoot% 等环境变量，Shell 返回的是展开路径，
                        # 必须 expandvars + strip 后比较，否则 %SystemRoot%\... vs C:\windows\...
                        # 形态不同导致误判"未采纳"
                        _exp_exe = os.path.expandvars(str(_exp_exe)).strip()
                        if _shell_exe.strip().lower() == _exp_exe.lower():
                            log_event(ext, "恢复", "Shell校验",
                                      f"通过，exe={_shell_exe}")
                        else:
                            log_event(ext, "恢复", "Shell校验",
                                      f"未采纳，实际={_shell_exe}，期望={_exp_exe}，改用备用恢复")
                            if not self.engine.handle_uc_hash_expiry(ext):
                                verified = False
                                total_fail += 1
                                all_details.append("Shell未采纳且系统回退核验失败")
                    else:
                        log_event(ext, "恢复", "Shell校验",
                                  f"无法判定，{_exp_progid} 没有 exe 路径，仅记录")
                        if any(k in ("userchoice_progid", "userchoice_hash")
                               for k, _, _, _ in mismatches):
                            # 修复(2026-11-26 P3)：无法判定 ≠ 已验证。含 UserChoice
                            # 差异时必须降级为 unknown，否则调用方仍会输出
                            # "恢复成功(已验证)"，把未确认当成已确认。
                            self._uc_confirm_state[ext] = "unknown"
                else:
                    log_event(ext, "恢复", "Shell校验",
                              f"无法判定，实际={_shell_exe}，期望={_exp_progid}，仅记录")
                    if any(k in ("userchoice_progid", "userchoice_hash")
                           for k, _, _, _ in mismatches):
                        self._uc_confirm_state[ext] = "unknown"
            except Exception as _e:
                log_event(ext, "恢复", "Shell校验", f"校验异常: {_e}")

        # === 独立进程二次检测（交互用户视角终验）===
        # TI 下读 HKCU 为重映射句柄、HKCR 为合并视图，与用户实际所见存在
        # 视角差异。派发一个以交互用户 token 运行的只读子进程（--verify-ext）
        # 重新读取 7 位置，确认"恢复"在用户视角真实生效。
        # 修复(缺陷#2)：把"用户视角"升级为决策源（此前仅记录日志）——
        #   1) 用户视角明确不一致（恢复未在用户侧落地）→ 转 Hash 降级，
        #      不得继续报"成功(已验证)"
        #   2) 无法判定（AppX 动态 ProgId / 用户侧读取失败）→ 状态标记
        #      unknown，调用方如实报告"恢复完成但用户视角未确认"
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
                if _vexp is None and _vuc_v is None and _vuc_ok:
                    _vverdict = "通过(均无UserChoice)"
                elif (_vexp is not None and _vuc_ok and _vuc_v is None):
                    # 修复(2026-11-14 P1-4)：本工具的恢复策略是删除 UserChoice，
                    # 由类根默认生效。此时用户视角"无 UserChoice"是预期结果，
                    # 只要用户视角的有效默认 ProgId = 基准 ProgId 就算通过；
                    # 否则会把正确状态误判"未通过"并降级重试。
                    _vdef = (_vitems.get("hkcr_ext", {}) or {}).get("value")
                    if _vdef and str(_vdef).lower() == str(_vexp).lower():
                        _vverdict = "通过(已删UserChoice,类根默认=基准)"
                    else:
                        _vverdict = "未通过"
                elif (_vexp is not None and _vuc_ok
                      and str(_vuc_v).lower() == str(_vexp).lower()):
                    _vverdict = "通过"
                elif _vexp is not None and _vuc_ok:
                    _vverdict = "未通过"
                else:
                    _vverdict = "无法判定"
                log_event(ext, "恢复", "二次检测",
                          f"用户视角UserChoice={_vuc_v} 期望={_vexp} 结果={_vverdict}")
                if not verified:
                    self._uc_confirm_state[ext] = "unknown"
                elif _vverdict.startswith("通过"):
                    self._uc_confirm_state[ext] = "confirmed"
                elif _vverdict == "未通过":
                    # 仅当存在期望 UserChoice（本次恢复确实涉及 UserChoice 写回）
                    # 时才降级；期望本就为 None 的恢复（如仅修 hkcr_ext）不适用
                    self._uc_confirm_state[ext] = "degraded"
                    log_event(ext, "恢复", "二次检测",
                              "当前用户下未生效，改用备用恢复")
                    try:
                        if not self.engine.handle_uc_hash_expiry(ext):
                            self._uc_confirm_state[ext] = "unknown"
                            verified = False
                            total_fail += 1
                            all_details.append("当前用户下未生效，系统回退核验失败")
                    except Exception as _de:
                        self._uc_confirm_state[ext] = "unknown"
                        verified = False
                        total_fail += 1
                        all_details.append(f"系统回退异常: {_de}")
                        log_event(ext, "恢复", "二次检测", f"回退失败: {_de}")
                else:
                    # 无法判定（AppX 动态 ProgId / 用户侧读取失败）
                    self._uc_confirm_state[ext] = "unknown"
            else:
                log_event(ext, "恢复", "二次检测",
                          "独立验证超时，改用本地读回验证")
                if verified:
                    self._uc_confirm_state[ext] = "unknown"
        except Exception:
            if verified:
                self._uc_confirm_state[ext] = "unknown"

        # 程序自身写入标记：恢复写注册表会触发通知→再次被检测为"更改"。
        # 标记吸收窗口，_monitor_cycle 对未再变化的同一签名静默吸收，
        # 消除"恢复→系统归一→又弹窗→又恢复"的循环（UWP 动态 ProgId / Hash 重算）。
        try:
            self.mark_self_write(ext)
        except Exception:
            pass

        return total_success, total_fail, all_details, verified

    def _maybe_degrade_only_uc(self, ext, mismatches):
        """修复(缺陷#3)：恢复验证未通过且不一致仅限 UserChoice 时，
        计入失败计数，达到阈值即转 Hash 降级（删 UserChoice + HKCR 默认写回 +
        OpenWithProgids 补基准）。供锁定/持续/批量短路等原本只记日志、
        不降级的调用路径使用，杜绝"写回失败被静默吸收、值停在攻击者写入态"。"""
        try:
            if not mismatches:
                return
            only_uc = all(k in ("userchoice_progid", "userchoice_hash")
                          for k, _, _, _ in mismatches)
            if not only_uc:
                return
            if self.engine.record_uc_failure(ext):
                if self.engine.handle_uc_hash_expiry(ext):
                    log_event(ext, "恢复", "Hash过期",
                              "仅 UserChoice 不一致，已回退到系统默认")
                    self.log_callback(
                        f"{ext} 的 UserChoice Hash 已过期，已回退到系统默认关联")
                else:
                    self._uc_confirm_state[ext] = "unknown"
                    log_event(ext, "恢复", "Hash过期", "系统回退核验失败，保留原基准")
                    self.log_callback(
                        f"{ext} 回退未能核验，原基准已保留，请检查权限和注册表状态", "error")
        except Exception as _e:
            log_event(ext, "恢复", "回退异常", repr(_e))

    def _uc_verdict_suffix(self, ext):
        """修复(缺陷#2)：恢复成功消息的"用户视角"诚实后缀。
        返回 ""（用户视角已确认/未检测）/"（用户视角未确认）"/
        "（用户视角未生效，已转降级）"。"""
        st = self._uc_confirm_state.get(ext)
        if st == "unknown":
            return "，未确认"
        if st == "degraded":
            return "，已改用备用恢复"
        return ""

    def _strict_strike(self, ext, progid):
        """已废弃：严格模式不得在检测阶段自动终止进程。

        0.8.18-fix2：进程终止只能由 UI 在用户明确点击「取消/全部拒绝」后
        调用 ProcessEnforcer；这里保留空实现，防止旧路径或外部调用绕过确认。
        """
        return []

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
                log_event(ext, "恢复", "成功", f"已恢复到锁定目标 {lock_target}" + self._uc_verdict_suffix(ext))
                self.log_callback(f"{ext} 已恢复到锁定目标: {lock_target}")
            else:
                # 修复(缺陷#3)：锁定目标恢复失败且仅UserChoice不一致 → 转Hash降级
                self._maybe_degrade_only_uc(ext, mismatches)
                log_event(ext, "恢复", "失败", f"恢复到锁定目标失败: {';'.join(dets) if dets else '未知'}")
                self.log_callback(f"{ext} 恢复到锁定目标失败: {'; '.join(dets) if dets else '未知'}", "warn")
            return
        # 检查本周期是否同意过"这批值"：改成别的值不算已同意（修复 R-01）
        _cur_vals = {m[0]: m[2] for m in mismatches}
        if self.engine.allowed_this_cycle.covers(ext, _cur_vals):
            return

        # 修复(2026-11-14 P0-3)：同一份差异（key+基准值+当前值完全一致）在
        # HANDLE_DEDUP_SECONDS 内只处理一次。此前恢复失败会每 2 秒重来一遍，
        # 叠加"2 轮判持续篡改"，就是用户看到的疯狂恢复/锁 ACL/弹窗。
        try:
            _sig = tuple(sorted((str(m[0]), str(m[1]), str(m[2])) for m in mismatches))
            _prev = self._handle_sig.get(ext)
            _now = time.time()
            if _prev and _prev[0] == _sig and (_now - _prev[1]) < self.HANDLE_DEDUP_SECONDS:
                return
            self._handle_sig[ext] = (_sig, _now)
        except Exception:
            pass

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
                log_event(ext, "恢复", "成功", "持续篡改自动恢复" + self._uc_verdict_suffix(ext))
            else:
                # 修复(缺陷#3)：持续模式路径恢复失败且仅UserChoice不一致 → 转Hash降级
                self._maybe_degrade_only_uc(ext, mismatches)
                log_event(ext, "恢复", "失败", "持续模式恢复验证未通过")
                enforce_progid = None if (cur_progid and cur_progid.startswith("__")) else cur_progid
                _persist_level = str(self.baseline.config.get("process_strike_level", "gentle"))
                # 严格模式也不在这里自动终止：持续篡改没有用户确认入口，
                # 只降权/冻结，避免误杀正常应用的后台注册进程。
                _persist_action = "freeze" if _persist_level != "strict" else "untrusted"
                results = self.process_enforcer.enforce(enforce_progid, action=_persist_action)
                for name, action, ok_action, reason in results:
                    self.log_callback(f"  {action} {name}: {'成功' if ok_action else '失败'}", "warn")
            return  # 持续模式不弹窗

        # 批量篡改：同一ProgId改多个扩展名 → 强终止进程 + 锁定所有相关扩展名 + 持续模式
        if is_batch and cur_progid:
            # 该分组已判定过批量篡改（首轮已锁定/打击/弹窗）：后续新扩展名进入时
            # 不再重复触发完整流程（避免"改一次弹 20 多个"），仅静默恢复当前扩展名。
            # 修复(A1/P0-深度单项)：record_change 不再提前把 cur_progid 加入
            # _batch_progids（原逻辑导致首个触发阈值的扩展名刚判定就被当作
            # "已处理"短路，完整批量流程[打击/强锁定/弹窗]永远不执行）。
            # 现改为在下方完整流程跑完后才登记，首个扩展名走完整批量处理。
            if cur_progid in self.persistent_tracker._batch_progids:
                s, f, dets, verified = self._recover_with_verify(ext, mismatches, max_retries=3)
                if verified:
                    log_event(ext, "恢复", "成功", "批量分组自动恢复" + self._uc_verdict_suffix(ext))
                    self.log_callback(f"{ext} 已恢复", "info")
                else:
                    # 修复(缺陷#3)：批量短路路径恢复失败且仅UserChoice不一致 → 转Hash降级
                    self._maybe_degrade_only_uc(ext, mismatches)
                    log_event(ext, "恢复", "失败", f"批量分组恢复失败: {';'.join(dets) if dets else '未知'}")
                    self.log_callback(f"{ext} 恢复失败: {'; '.join(dets) if dets else '未知'}", "warn")
                return
            batch_exts = self.persistent_tracker.get_batch_exts(cur_progid)
            # 修复 R-01：不再"任一扩展名同意 → 整批免检"。当前扩展名已在上方
            # 按"同值同意"放过；其余扩展名必须各自检测，不能被批量连带跳过。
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
            self.log_callback(f"⚠ 检测到批量篡改：{tamperer} 一次修改了 {len(batch_exts)} 个扩展名的默认打开方式，已加强保护", "warn")
            log_event("ALL", "批量篡改", "检测到", f"分组={cur_progid}，扩展名={len(batch_exts)}" + (f" 篡改者={name}" if name else ""))
            # 进程打击：虚拟分组ID不用于匹配进程，只打击黑名单
            enforce_progid = None if cur_progid.startswith("__") else cur_progid
            # 进程打击：严格模式直接终止；温和模式保持 Untrusted 降权。
            # 0.8.18-fix1：旧版此处固定 untrusted，用户把强度设为“严格”后
            # 仍然只降权/冻结，日志看起来“没有打击”。
            _strike_level = str(self.baseline.config.get("process_strike_level", "gentle"))
            if _strike_level == "strict":
                self.log_callback(
                    "  严格模式：批量检测完成，未自动终止进程",
                    "info")
            # 严格模式在用户拒绝前也只降权，不自动终止。
            _strike_action = "untrusted"
            results = self.process_enforcer.enforce(enforce_progid, action=_strike_action)
            for name, action, ok, reason in results:
                status = "成功" if ok else "失败"
                self.log_callback(f"  已降权: {name} {action} {status}，{reason}", "warn")
                log_event("PROCESS", action, status, f"{name}，{reason}")
            # 冻结进程：严格模式已经终止，不再重复冻结（否则会刷一条“冻结失败”）
            if (not self.baseline.config.get("persistent_no_kill", False)
                    and _strike_level != "strict"):
                results2 = self.process_enforcer.enforce(enforce_progid, action="freeze")
                for name, action, ok, reason in results2:
                    status = "成功" if ok else "失败"
                    self.log_callback(f"  已冻结: {name} {status}，{reason}", "warn")
            # 强锁定所有被该ProgId篡改过的扩展名（ACL+System完整性标签）
            lock_count = 0
            lock_positions = 0
            for e in batch_exts:
                self.persistent_tracker.force_persistent(e)
                if self.persistent_tracker.should_lock(e):
                    # 获取基准中的ProgId用于锁定command键
                    bl = self.engine.baseline.baseline.get(e, {})
                    prog_id = _get_prog_id_from_baseline(bl)
                    ok_cnt, total, dets = lock_all_protected_keys(e, prog_id)
                    if total:
                        lock_positions = total
                    if ok_cnt > 0:
                        lock_count += 1
                        self.persistent_tracker.mark_locked(e)
                    log_event(e, "全位置强锁定", f"{ok_cnt}/{total}", f"批量篡改触发, {dets}")
            self.log_callback(
                f"  已锁定 {lock_count}/{len(batch_exts)} 个扩展名，共 {lock_positions} 个位置", "info")
            # 弹窗时长+8秒
            self._notify_extra_seconds = 8
            # 修复(A1)：完整批量流程跑完后才登记分组为"已处理"，
            # 保证首个触发阈值的扩展名完整执行打击/锁定/弹窗
            self.persistent_tracker._batch_progids.add(cur_progid)
            return  # 批量篡改已处理，不继续弹窗

        # 单扩展名持续篡改：先恢复，再锁定注册表键 + 进程打击，静默不弹窗
        # 高频观察期内再次篡改：立即重新锁定（无需再积累3次）
        in_high_freq = self.persistent_tracker.is_in_high_freq(ext)
        if in_high_freq and ext not in self.persistent_tracker._persistent_exts:
            # 高频观察期内再次篡改：先补登记，should_lock 才能命中
            self.persistent_tracker.force_persistent(ext)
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
            self.log_callback(f"⚠ {ext} 被反复修改，已临时锁定。如果是正常操作，请先点「停止保护」，调整后再点「备份当前」。", "warn")
            log_event(ext, "持续篡改", "检测到", f"{reason}" + (f" 篡改者={name}" if name else ""))
            # 先恢复被篡改的值
            s, f, dets, verified = self._recover_with_verify(ext, mismatches, max_retries=3)
            if verified:
                log_event(ext, "恢复", "成功", "持续篡改已恢复")
            else:
                log_event(ext, "恢复", "失败", f"持续篡改恢复失败: {';'.join(dets) if dets else '未知'}")
            # 强锁定 UserChoice + 三处 command（ACL+System完整性标签）+ 关联扩展名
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
            self.log_callback(f"  {ext} 已临时锁定{lock_status}{rel_info}", "info")
            log_event(ext, "全位置强锁定", lock_status + rel_info, dets)
            self.persistent_tracker.mark_locked(ext)
            # 进程打击：严格模式也不在持续路径自动终止。该路径是静默锁定，
            # 没有「取消/全部拒绝」可点，自动杀进程会误伤正常应用的批量注册。
            # 只做 Untrusted 降权（受 automatic_process_actions 开关约束）。
            enforce_progid = None if (cur_progid and cur_progid.startswith("__")) else cur_progid
            _strike_level = str(self.baseline.config.get("process_strike_level", "gentle"))
            _strike_action = "untrusted"
            results = self.process_enforcer.enforce(enforce_progid, action=_strike_action)
            for name, action, ok_action, reason in results:
                status = "成功" if ok_action else "失败"
                self.log_callback(f"  进程降权: {name} {action}{status}，{reason}", "warn")
                log_event("PROCESS", action, status, f"{name}({reason})")
            if _strike_level == "strict":
                self.log_callback(
                    f"  严格模式：{ext} 持续篡改已记录，已锁定，未终止进程",
                    "info")
            return  # 持续篡改静默处理，不弹窗

        # 冷却期内：静默恢复+验证，不弹窗
        if self.engine.is_in_cooldown(ext):
            s, f, dets, verified = self._recover_with_verify(ext, mismatches)
            only_uc = all(k in ("userchoice_progid", "userchoice_hash") for k, _, _, _ in mismatches)
            if verified:
                self.engine.reset_uc_failure(ext)
                log_event(ext, "恢复", "成功", "冷却期自动恢复" + self._uc_verdict_suffix(ext))
            elif only_uc and self.engine.record_uc_failure(ext):
                self.engine.handle_uc_hash_expiry(ext)
                log_event(ext, "恢复", "Hash过期", "冷却期内 Hash 过期，已回退到系统默认")
                self.log_callback(f"{ext} 的 UserChoice Hash 已过期，已回退到系统默认关联")
            else:
                self.engine.clear_cooldown(ext)
                if f == 0:
                    log_event(ext, "恢复", "失败", "冷却期验证未通过,已解除冷却")
                else:
                    log_event(ext, "恢复", "失败", f"冷却期内仍不一致: {';'.join(dets)}，已解除冷却")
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

        # 0.8.18-fix2：严格模式不再在检测时自动终止进程。
        # 正常软件批量注册关联时，检测到进程并不等于用户要拒绝；
        # 必须等用户明确点「拒绝/全部拒绝」后，由 UI 层调用 ProcessEnforcer
        # 终止匹配进程，避免把正常应用直接杀掉。
        if new_progid:
            try:
                _lvl = str(self.baseline.config.get("process_strike_level", "gentle"))
            except Exception:
                _lvl = "gentle"
            if _lvl == "strict":
                self.log_callback(
                    "严格模式：已记录篡改，将在你点击「取消/全部拒绝」后终止进程",
                    "info")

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
            log_event(ext, "恢复", "成功", "自动恢复" + self._uc_verdict_suffix(ext))
            self.log_callback(f"{ext} 已恢复到基准" + self._uc_verdict_suffix(ext))
            self.engine.set_cooldown(ext)
        elif only_uc and self.engine.record_uc_failure(ext):
            self.engine.handle_uc_hash_expiry(ext)
            log_event(ext, "恢复", "Hash过期", "UserChoice Hash已过期,自动回退到HKCR系统默认关联")
            self.log_callback(f"{ext} 的 UserChoice Hash 已过期，已回退到系统默认关联。建议重新设置默认程序后更新基准。")
            self.engine.set_cooldown(ext)
        elif f == 0:
            log_event(ext, "恢复", "成功", "已恢复但验证未通过")
            self.log_callback(f"{ext} 已恢复，但验证未通过")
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


def lock_userchoice_strong(ext):
    """强锁定：ACL仅SYSTEM/TI + System完整性标签。
    返回 (success, message)"""
    reg_path = _get_uc_registry_path(ext)
    # 第一步：ACL强锁定
    ok1, msg1 = lock_userchoice_key(ext)
    # 第二步：设置System完整性标签
    ok2, msg2 = set_registry_integrity_label(reg_path, "system")
    # 修复(2026-11-16)：此前只要"完整性标签"成功就返回 True，即使在 ACL
    # 失败的情况下——调用方据此报告"已强锁定"，而真正拦住 UserChoice 写入的
    # Deny ACE 并不存在（用户/普通管理员照样能改默认应用）。ACL 是主锁，
    # 完整性标签只作补充：ACL 失败一律如实报失败。
    if ok1 and ok2:
        return True, "强锁定(ACL+System完整性)"
    elif ok1:
        return True, f"ACL锁定成功, 完整性标签失败({msg2})"
    else:
        _label_state = "成功" if ok2 else ("失败(" + str(msg2) + ")")
        return False, "ACL锁定失败({})，完整性标签{}".format(msg1, _label_state)


def _get_all_protected_reg_paths(ext, prog_id=None):
    """获取扩展名保护位置的注册表键路径（PowerShell格式）。
    返回 [(key_name, reg_path), ...]：UserChoice 1 条 + （有 ProgId 时）三处
    shell\\open\\command，共 4 条。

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
        if _priv.hkcu_is_remapped():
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


_LOCK_JOURNAL_SINK = None


def set_lock_journal_sink(fn):
    """注册"加锁清单"记录回调（0.8.10，审查 P0-01/P1-01/P1-02）。

    任何 ACL 加锁/解锁都必须留下(扩展名, ProgId)记录，启动清锁和退出解锁
    只处理清单里的键，绝不遍历整个基准去重写 DACL——否则会把 .exe/.dll 这类
    系统关联键的写权限主动放宽。
    """
    global _LOCK_JOURNAL_SINK
    _LOCK_JOURNAL_SINK = fn


def _notify_lock_journal(ext, prog_id, locked, ok_cnt, sddl_map=None):
    try:
        if _LOCK_JOURNAL_SINK is not None:
            _LOCK_JOURNAL_SINK(ext, prog_id, bool(locked), int(ok_cnt), sddl_map)
    except TypeError:
        # 兼容旧测试/旧回调的 4 参数签名（P1-2 之前注册的 sink）。
        try:
            if _LOCK_JOURNAL_SINK is not None:
                _LOCK_JOURNAL_SINK(ext, prog_id, bool(locked), int(ok_cnt))
        except Exception:
            pass
    except Exception:
        pass


def _journal_progids(entry):
    """取出清单条目里记录的 ProgId 列表（兼容 0.8.12 的 {"progid": x} 单值格式）。"""
    if not isinstance(entry, dict):
        return []
    vals = entry.get("progids")
    if isinstance(vals, (list, tuple, set)):
        out = [str(v) for v in vals if v]
    else:
        single = entry.get("progid")
        out = [str(single)] if single else []
    uniq = []
    for v in out:
        if v.lower() not in [u.lower() for u in uniq]:
            uniq.append(v)
    return uniq


# 0.8.15（审查 R-07）：退出时监控线程可能还在 _recover_with_verify 里，5 秒 join 超时后
# 主线程开始解锁，后台线程恢复完成又会加锁。置位后 lock_all_protected_keys 直接拒绝。
_LOCKS_DISABLED = False


def set_locks_disabled(flag):
    """退出流程专用：禁止新的 ACL 加锁，保证"先停线程、再解锁"的语义。"""
    global _LOCKS_DISABLED
    _LOCKS_DISABLED = bool(flag)


def locks_disabled():
    return _LOCKS_DISABLED


def _sddl_looks_like_opst_lock(sddl):
    """判断读到的 SDDL 是否已经是本程序的加锁态（不是原始 ACL）。

    旧版本遗留的锁没有 journal 留底；再次加锁时若把当前"锁态"当成原始
    ACL 存下来，解锁只会恢复成锁态。识别本程序写入的 Deny 0x200006 +
    System 完整性标签，避免这种假回滚。"""
    s = str(sddl or "")
    return "0x00020006" in s and "S-1-16-16384" in s


def lock_all_protected_keys(ext, prog_id=None):
    """锁定扩展名的关键保护位置（ACL仅SYSTEM/TI + System完整性标签）。
    实际范围以 _get_all_protected_reg_paths() 为准：UserChoice 一处 + ProgId
    的三处 command（无 ProgId 时只有 UserChoice 一处），**不含 .ext 根键**。
    使用ctypes直接设置ACL，不依赖PowerShell。
    P1-2：加锁前逐个位置读取原始 SDDL，随 lock_journal 持久化，供解锁原样恢复。
    返回 (success_count, total, details)"""
    if _LOCKS_DISABLED:
        return 0, 0, "exiting: locks disabled"
    paths = _get_all_protected_reg_paths(ext, prog_id)
    success = 0
    details = []
    sddl_map = {}
    for key_name, reg_path in paths:
        root, sub_key = _parse_ps_reg_path(reg_path)
        if root is None:
            details.append(f"{key_name}:PATH_PARSE_FAIL")
            continue
        # 先留底再改：失败时不影响原 ACL；成功时 map 里是加锁前的真实描述符。
        try:
            _orig_sddl = _priv.get_registry_acl_sddl(root, sub_key)
        except Exception:
            _orig_sddl = None
        ok, msg = set_registry_acl_ctypes(root, sub_key, lock=True)
        if ok:
            success += 1
            details.append(f"{key_name}:OK")
            if _orig_sddl and not _sddl_looks_like_opst_lock(_orig_sddl):
                sddl_map[str(reg_path)] = str(_orig_sddl)
        else:
            details.append(f"{key_name}:{msg[:40]}")
    if success > 0:
        _notify_lock_journal(ext, prog_id, True, success, sddl_map)
    return success, len(paths), "; ".join(details)


def unlock_all_protected_keys(ext, prog_id=None, sddl_map=None):
    """解锁与 lock_all_protected_keys 相同范围的位置（恢复原始ACL+完整性标签）。
    使用ctypes直接设置ACL。
    P1-2：sddl_map 是本程序加锁前保存的 {注册表路径: 原始SDDL}；命中时
    按原始描述符恢复，不再写死 BU/BA 完全控制的宽松 ACL。
    注意：prog_id 为 None 时路径里只有 UserChoice 一处，ProgId 的三处 command
    不在本次范围内（调用方需按清单记录的 ProgId 另行解锁）。
    返回 (success_count, total, details)"""
    paths = _get_all_protected_reg_paths(ext, prog_id)
    success = 0
    details = []
    restored_map = {}
    for key_name, reg_path in paths:
        root, sub_key = _parse_ps_reg_path(reg_path)
        if root is None:
            details.append(f"{key_name}:PATH_PARSE_FAIL")
            continue
        _orig_sddl = None
        if isinstance(sddl_map, dict):
            _orig_sddl = sddl_map.get(str(reg_path)) or sddl_map.get(reg_path)
        ok, msg = set_registry_acl_ctypes(root, sub_key, lock=False,
                                          original_sddl=_orig_sddl)
        if ok:
            success += 1
            details.append(f"{key_name}:OK" + ("(已恢复原ACL)" if _orig_sddl else "(保守ACL)"))
            if _orig_sddl:
                restored_map[str(reg_path)] = str(_orig_sddl)
        else:
            details.append(f"{key_name}:{msg[:40]}")
    # 只在全部位置都成功时清账：部分失败若清掉 journal，会丢失未恢复位置的
    # 原始 SDDL 线索，下次启动再也无法按原 ACL 回滚。
    if success > 0 and success == len(paths):
        _notify_lock_journal(ext, prog_id, False, success, restored_map)
    return success, len(paths), "; ".join(details)


class PersistentTracker:
    """严格追踪持续篡改（修复A9：文档与实现常量一致，运行行为以常量为准）：
    - 同一扩展名 SINGLE_WINDOW=20 秒内被改到非基准值 ≥ SINGLE_THRESHOLD=2 次
      → 单扩展名持续篡改
    - 同一ProgId在 BATCH_WINDOW=60 秒内篡改 ≥ BATCH_THRESHOLD=8 个不同扩展名
      → 批量篡改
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
        self._unlock_fail_count = {}  # ext -> 连续解锁失败次数（达到上限停止重试）
        # 修复(2026-11-14 P0)：差异签名表属于"持续篡改追踪器"，
        # 此前只加在 ProtectionEngine.__init__，record_change 里访问即
        # AttributeError，监控每轮抛异常 → 一条篡改都检测不到。
        self._ext_last_sig = {}  # ext -> 上次记录的差异签名

    def reset_ext_signature(self, ext):
        """扩展名已回到基准态：丢弃上次差异签名，使再次出现的同签名重新计数"""
        try:
            self._ext_last_sig.pop(ext, None)
        except Exception:
            pass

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
        # 修复(2026-11-14 P0-3)：先按"差异值签名"判重。值一个字节都没变时不再
        # 追加（否则 2 秒一轮 → 4 秒就满足 SINGLE_THRESHOLD=2 → 误判持续篡改），
        # 只有差异内容真的变了才累计，避免恢复失败后的死循环式升级打击。
        _sig = tuple(sorted((str(m[0]), str(m[1]), str(m[2])) for m in mismatches))
        if self._ext_last_sig.get(ext) == _sig:
            return False, False, cur_progid
        self._ext_last_sig[ext] = _sig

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
                # 修复(A1/P0-深度单项)：此处不再登记 _batch_progids！
                # 原实现导致首个触发阈值的扩展名在 _handle_change 中刚判定为
                # is_batch 就被"该分组已处理"短路，完整批量流程永不执行。
                # 登记改由 _handle_change 在完整批量处理跑完后进行。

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
        self._unlock_fail_count.pop(ext, None)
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
        """标记为已锁定，按时长常量决定（修复 2026-11-15 I18）：
        前两次 LOCK_DURATION_1=60 秒，第 3 次起 LOCK_DURATION_2=300 秒。
        原 docstring 写"25秒/60秒"与常量 60/300 不符，会误导排查锁定时长。"""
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

    MAX_UNLOCK_RETRIES = 3

    def retry_lock(self, ext, seconds=30):
        """解锁失败后重新入队；连续失败达到 MAX_UNLOCK_RETRIES 后停止重试。

        返回 True 表示已重新入队，False 表示达到上限（调用方应输出错误原因）。
        不递增 _lock_count，避免把“解锁重试”误当成升级锁定。
        """
        try:
            n = self._unlock_fail_count.get(ext, 0) + 1
            self._unlock_fail_count[ext] = n
            if n > self.MAX_UNLOCK_RETRIES:
                self._locked_exts.pop(ext, None)
                self._persistent_exts.discard(ext)
                return False
            self._locked_exts[ext] = time.time() + seconds
            self._persistent_exts.add(ext)
            return True
        except Exception:
            return False

    def clear_unlock_fail(self, ext):
        self._unlock_fail_count.pop(ext, None)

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
        # list() 快照：监控线程与 UI 线程会并发锁定/解锁，直接迭代会抛
        # RuntimeError: dictionary changed size during iteration
        return [ext for ext in list(self._locked_exts) if self.is_locked(ext)]

    def get_batch_progids(self):
        return list(self._batch_progids)


__all__ = [
    'MonitorThread',
    'PersistentTracker',
    'ProtectionEngine',
    '_APPX_KNOWN',
    '_appx_friendly_name',
    '_tamperer_autoallow_name',
    '_wl_boundary',
    '_get_all_protected_reg_paths',
    '_get_prog_id_from_baseline',
    '_human_change_text',
    'human_change_text',
    'human_change_body',
    'human_item_label',
    'HUMAN_ITEM_LABELS',
    '_lock_target_to_progid',
    '_parse_ps_reg_path',
    'assoc_friendly_name',
    'identify_tamperer',
    'lock_all_protected_keys',
    'lock_userchoice_strong',
    'set_locks_disabled',
    'locks_disabled',
    'shell_resolved_progid',
    'unlock_all_protected_keys',
]

