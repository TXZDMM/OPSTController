"""OPSTcontroller 检测/恢复/分层防御（ProtectionEngine/MonitorThread/PersistentTracker/全局锁定编排）。"""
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
import privilege as _priv  # 修复(2026-11-15)：HKCU 重映射状态必须动态读取，见 privilege.hkcu_is_remapped()
from baseline import *
from process import *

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
        # 修复(2026-11-14 P0-3)：同一份"未变化"的差异不重复累计篡改次数。
        # 原实现每轮无条件 append，监控 2 秒一轮，同一差异 2 轮（约 4 秒）就被
        # 判成"持续篡改"→升级打击+批量锁 ACL+弹窗（用户什么都没做，工具自己
        # 疯狂操作、被火绒拦截）。
        self._ext_last_sig = {}  # ext -> 上次记录的差异签名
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

                changed = False
                for key in ("userchoice_progid", "userchoice_hash"):
                    item = bl.get(key)
                    if isinstance(item, dict) and item.get("value") is not None:
                        item["value"] = None
                        item["type"] = None
                        changed = True
                if changed:
                    self.baseline.save()
                log_event(ext, "UserChoice", "系统回退已验证",
                          f"ProgId={target_progid}; 删除方式={delete_method}; "
                          "原用户级默认选择未恢复")
            except Exception as exc:
                log_event(ext, "UserChoice", "回退异常", repr(exc))
                return False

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
        current_prog_id = get_prog_id(ext)
        # 基线记录的"有效 ProgId"（用于判断镜像位置差异是否需要上报）
        _bl_prog_early = None
        for _k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext"):
            _it = bl.get(_k)
            if isinstance(_it, dict) and _it.get("value"):
                _bl_prog_early = _it["value"]
                break
        uc_path = f"{USERCHOICE_BASE}\\{ext}\\UserChoice"
        # UserChoice 必须用交互用户句柄读：star import 的 HKCU 在 TI 重映射后仍是
        # SYSTEM 的 .DEFAULT（无 FileExts），读不到用户真实 UserChoice（10-17 实锤）
        _uhkcu = hkcu_interactive_handle()
        cur_uc_progid = reg_read_value(_uhkcu, uc_path, "ProgId")[0]
        cur_uc_hash = reg_read_value(_uhkcu, uc_path, "Hash")[0]
        uc_is_system_default = (
            uc_baseline_none and cur_uc_progid is not None
            and hkcr_default is not None and cur_uc_progid == hkcr_default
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
                uc_is_normal_choice = (cur_uc_progid == _bl_assoc)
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

        mismatches = []
        # 修复(A2)：hash 豁免比对也必须读交互用户句柄；star-import 的 HKCU
        # 在 TI 重映射后指向 SYSTEM .DEFAULT，读到 None 会让该豁免永远不生效
        cur_uc_progid_for_hash = reg_read_value(hkcu_interactive_handle(), uc_path, "ProgId")[0]
        uc_progid_matches = (cur_uc_progid_for_hash == bl_uc_progid)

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

            if (uc_is_system_default or uc_is_normal_choice or uc_is_current_assoc) and key in ("userchoice_progid", "userchoice_hash"):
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
                if cur_val == hkcr_default or (current_prog_id and cur_val == current_prog_id):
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
            if not self._values_equal(bl_val, cur_val, bl_type, cur_type):
                mismatches.append((key, bl_val, cur_val, cur_type))

        bl_prog_id = None
        for key in ("userchoice_progid", "hkcu_ext", "hkcr_ext", "hklm_ext"):
            item = bl.get(key)
            if item and item.get("value"):
                bl_prog_id = item["value"]
                break

        cur_prog_id = current_prog_id
        if cur_prog_id and bl_prog_id and cur_prog_id != bl_prog_id:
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

    def _values_equal(self, v1, v2, t1, t2):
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
                        _rt = {"HKCR": HKCR, "HKLM": HKLM, "HKCU": HKCU}.get(_rt_s.strip())
                        _pid = _pid.strip()
                        if _rt is not None and _pid:
                            _cmd_path = f"{_pid}\\shell\\open\\command"
                            try:
                                winreg.DeleteValue(winreg.OpenKey(_rt, _cmd_path, 0, winreg.KEY_SET_VALUE), "")
                                details.append(f"新ProgId命令:已删除({_rt_s.strip()} {_pid})")
                                success += 1
                            except OSError:
                                details.append(f"新ProgId命令:删除失败({_pid})")
                                fail += 1
                            _parsed = True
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
                        # 修复(2026-11-14 P1-4，决定性)：不再写回自算 Hash 的 UserChoice。
                        # 实测：用本机 6 个 Windows 已采纳的 UserChoice 反算，工具的
                        # _compute_userchoice_hash_core 在 ±600 秒逐秒扫描下 6/6 全部
                        # 未命中——写回的 Hash 不被 Windows 接受，Shell 解析时该键被
                        # 忽略/删除，实际打开方式不变；而工具只比对 ProgId 字符串，
                        # 于是报告"已自动恢复"（用户："没有恢复，错误！"）。
                        # 可行且可验证的路径：删除 UserChoice（Windows 无条件接受），
                        # 回退到本轮同时恢复的类根默认（HKCR/HKCU/HKLM ext = 基准 ProgId）。
                        del_ok, del_method = force_delete_userchoice(ext)
                        if del_ok:
                            success += 2
                            uc_parts = [f"已删除UserChoice({del_method})",
                                        "回退类根默认为基准ProgId"]
                            details.append("UserChoice:" + "/".join(uc_parts))
                        else:
                            fail += 2
                            uc_parts = [f"删除失败({del_method})"]
                            details.append("UserChoice:" + "/".join(uc_parts))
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
            self.baseline.update_extension(ext, reason="锁定同步")
            details.append("基准:已同步锁定态")
        except Exception as e:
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


class MonitorThread(threading.Thread):
    GRACE_PERIOD_SECONDS = 10  # 启动后宽限期：只检测不恢复，给用户备份机会
    # 修复(缺陷#4)：吸收状态最长保留时长。恢复后被系统归一(UWP动态ProgId/Hash重算)
    # 的"已接受不一致"若永久吸收，将形成静默盲区（值停在攻击者写入态也不再检测）。
    # 超过该时长强制转常规处理：走恢复→验证→(仅UserChoice时)Hash降级闭环。
    ABSORB_MAX_AGE = 180.0  # 秒；约6个常规监控周期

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
        self._notify_extra_seconds = 0  # 批量篡改触发后弹窗额外时长（秒）
        self.last_cycle_ts = time.time()  # 监控周期心跳：主线程看门狗据此检测监控线程是否卡死/死亡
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
        # 修复(2026-11-14 P0-3)：同一份差异的重复处理抑制。
        # 恢复失败/被 Windows 拒绝时差异不会消失，原实现每轮都会重新恢复+锁定，
        # 形成"工具自己疯狂操作"的观感；这里对"内容完全相同的差异"在窗口期内
        # 只处理一次，窗口后允许一次重试（不会永久失去保护）。
        self._handle_sig = {}  # ext -> (签名, 时间)
        self.HANDLE_DEDUP_SECONDS = 45.0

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
        # #4 事件驱动监控：启动注册表通知线程（失败自动退化为纯轮询）
        try:
            self._start_reg_notify()
        except Exception:
            pass
        while not self._stop_event.is_set():
            self.last_cycle_ts = time.time()  # 心跳：每轮周期更新
            # 修复(2026-11-15 L12)：allowed_this_cycle 的语义是"本周期用户已同意"。
            # 原实现只靠 UI 的 after(10000) 清除，10 秒（跨多个轮询周期）内发生
            # 的真实新篡改会被当作"已允许"直接跳过询问与恢复。现改为每轮扫描
            # 开始即清空，同意只对发起它的那一轮生效。
            try:
                self.allowed_this_cycle.clear()
            except Exception:
                pass
            mode = self.baseline.config.get("operation_mode", "normal")
            if mode in ("quiet", "game", "demo"):
                # 旧运行模式值（临时免打扰/游戏/演示）兼容回退并入静默模式
                mode = "silent"
                self.baseline.config["operation_mode"] = mode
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
        """修复(F7/#11)：启动时扫描残留 ACL 锁并解锁。
        对基准全部扩展名的保护位置（UserChoice + command）执行解锁；
        仅在实际解除到锁时记日志（解锁在无特权环境下会失败，属预期，不刷屏）。"""
        try:
            exts = list(self.engine.baseline.baseline.keys())
        except Exception:
            exts = []
        if not exts:
            return
        ok_total = 0
        fail_total = 0
        for ext in exts:
            try:
                bl = self.engine.baseline.baseline.get(ext, {})
                prog_id = _get_prog_id_from_baseline(bl)
                ok_cnt, total, _dets = unlock_all_protected_keys(ext, prog_id)
                ok_total += ok_cnt
                fail_total += total
            except Exception:
                pass
        if ok_total > 0:
            log_event("SYSTEM", "启动残留锁", "解锁",
                      f"{ok_total}/{fail_total} 位置已解除（上次运行残留的ACL锁）")
            self.log_callback(f"启动检查：已解除上次运行残留的 {ok_total} 个注册表ACL锁位置", "info")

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
            if ok_cnt == 0:
                # 修复(B2)：解锁失败不得丢失重试状态——重新入队 30 秒后重试，
                # 避免残留 ACL 锁（用户永久无法改默认应用）
                self.persistent_tracker.retry_lock(ext, 30)
                log_event(ext, "全位置解锁", "失败重试", f"{dets[:120]}（30秒后重试）")
                self.log_callback(f"  {ext} 解锁失败，30秒后重试: {dets[:80]}", "warn")
                continue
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
                elif "温和档跳过" in str(method):
                    # 更改1：温和档不强杀，仅记录待手动终止（写明原因）
                    self.log_callback(f"[黑名单轮询] {name} 在运行，温和档暂不自动终止（需手动确认后终止）{red_tag}", "info")
                    log_event("PROCESS", "强终止", "跳过", f"{name} {method}{red_tag}")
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
            mismatches = self.engine.check_extension(ext)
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
                            log_event(ext, "恢复", "吸收过期",
                                      f"同一不一致签名持续>{int(self.ABSORB_MAX_AGE)}s，"
                                      f"不再吸收，转常规恢复/降级判定")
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
                        self.log_callback(f"[宽限期] {ext} 检测到不一致: {'; '.join(detail_parts)}{tamperer}（未恢复）")
                elif is_locked:
                    # 锁定中检测到更改：说明锁定不完全生效，静默恢复
                    s, f, dets, verified = self._recover_with_verify(ext, mismatches, max_retries=3)
                    if verified:
                        log_event(ext, "恢复", "成功", "锁定中静默恢复(已验证)" + self._uc_verdict_suffix(ext))
                    else:
                        # 修复(缺陷#3)：锁定路径恢复验证未通过且仅UserChoice不一致时，
                        # 同样进入 Hash 降级闭环（删UserChoice+HKCR默认写回），
                        # 不得静默吸收/只记日志
                        self._maybe_degrade_only_uc(ext, mismatches)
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
            # 修复(2026-11-15)：原实现直接 update_extension 把可疑新扩展名写入基准，
            # 攻击者批量注册新扩展名关联反而被固化为"正常"。现只登记为待确认项，
            # 基准保持不变；用户确认后再用「备份当前」等入口纳入。
            self._suspicious_new_exts = sorted(set(new_exts))
            self.log_callback("上述新扩展名未纳入保护基准（避免把可疑写入固化为正常）；如需纳入请使用「备份当前」。", "warn")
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
                                      f"通过 实际exe={_shell_exe} 期望exe={_exp_exe}")
                        else:
                            log_event(ext, "恢复", "Shell校验",
                                      f"未采纳 实际exe={_shell_exe} 期望exe={_exp_exe}(ProgId={_exp_progid})，转降级路径")
                            if not self.engine.handle_uc_hash_expiry(ext):
                                verified = False
                                total_fail += 1
                                all_details.append("Shell未采纳且系统回退核验失败")
                    else:
                        log_event(ext, "恢复", "Shell校验",
                                  f"无法判定(期望ProgId={_exp_progid}无exe路径)，仅记录不降级")
                else:
                    log_event(ext, "恢复", "Shell校验",
                              f"无法判定(实际={_shell_exe} 期望={_exp_progid})，仅记录不降级")
            except Exception as _e:
                log_event(ext, "恢复", "Shell校验", f"校验异常(不阻断): {_e}")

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
                elif _vexp is not None and _vuc_ok and _vuc_v == _vexp:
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
                              "用户视角未生效→转Hash降级(删UserChoice+HKCR写回)")
                    try:
                        if not self.engine.handle_uc_hash_expiry(ext):
                            self._uc_confirm_state[ext] = "unknown"
                            verified = False
                            total_fail += 1
                            all_details.append("用户视角未生效且系统回退核验失败")
                    except Exception as _de:
                        self._uc_confirm_state[ext] = "unknown"
                        verified = False
                        total_fail += 1
                        all_details.append(f"系统回退异常: {_de}")
                        log_event(ext, "恢复", "二次检测", f"降级失败: {_de}")
                else:
                    # 无法判定（AppX 动态 ProgId / 用户侧读取失败）
                    self._uc_confirm_state[ext] = "unknown"
            else:
                log_event(ext, "恢复", "二次检测",
                          "独立进程派发失败/超时(已由本地读回验证兜底)")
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
                              "恢复验证未通过且仅UserChoice不一致，系统回退已核验")
                    self.log_callback(
                        f"{ext} UserChoice Hash 已过期/写回失败，系统回退已核验")
                else:
                    self._uc_confirm_state[ext] = "unknown"
                    log_event(ext, "恢复", "Hash过期", "系统回退核验失败，保留原基准")
                    self.log_callback(
                        f"{ext} UserChoice 回退未能核验，原基准保留，请检查权限和注册表状态", "error")
        except Exception as _e:
            log_event(ext, "恢复", "降级异常", repr(_e))

    def _uc_verdict_suffix(self, ext):
        """修复(缺陷#2)：恢复成功消息的"用户视角"诚实后缀。
        返回 ""（用户视角已确认/未检测）/"（用户视角未确认）"/
        "（用户视角未生效，已转降级）"。"""
        st = self._uc_confirm_state.get(ext)
        if st == "unknown":
            return "（用户视角未确认）"
        if st == "degraded":
            return "（用户视角未生效，已转降级）"
        return ""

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
                log_event(ext, "恢复", "成功", f"锁定强制恢复(锁定目标={lock_target})" + self._uc_verdict_suffix(ext))
                self.log_callback(f"{ext} 已按锁定目标强制恢复: {lock_target}（锁定中，不弹窗）")
            else:
                # 修复(缺陷#3)：锁定目标恢复失败且仅UserChoice不一致 → 转Hash降级
                self._maybe_degrade_only_uc(ext, mismatches)
                log_event(ext, "恢复", "失败", f"锁定恢复未通过: {';'.join(dets) if dets else '未知'}")
                self.log_callback(f"{ext} 锁定强制恢复未通过: {'; '.join(dets) if dets else '未知'}", "warn")
            return
        # 检查是否本周期已同意
        if ext in self.engine.allowed_this_cycle:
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
                log_event(ext, "恢复", "成功", "持续模式静默恢复(已验证)" + self._uc_verdict_suffix(ext))
            else:
                # 修复(缺陷#3)：持续模式路径恢复失败且仅UserChoice不一致 → 转Hash降级
                self._maybe_degrade_only_uc(ext, mismatches)
                log_event(ext, "恢复", "失败", "持续模式恢复验证未通过")
                enforce_progid = None if (cur_progid and cur_progid.startswith("__")) else cur_progid
                results = self.process_enforcer.enforce(enforce_progid, action="freeze")
                for name, action, ok_action, reason in results:
                    self.log_callback(f"  升级打击: {name} {action}({'成功' if ok_action else '失败'})", "warn")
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
                    log_event(ext, "恢复", "成功", "批量分组已处理,静默恢复(已验证)" + self._uc_verdict_suffix(ext))
                    self.log_callback(f"{ext} 已静默恢复（该批量分组此前已处理，不重复弹窗）", "info")
                else:
                    # 修复(缺陷#3)：批量短路路径恢复失败且仅UserChoice不一致 → 转Hash降级
                    self._maybe_degrade_only_uc(ext, mismatches)
                    log_event(ext, "恢复", "失败", f"批量分组静默恢复未通过: {';'.join(dets) if dets else '未知'}")
                    self.log_callback(f"{ext} 静默恢复未通过: {'; '.join(dets) if dets else '未知'}", "warn")
                return
            batch_exts = self.persistent_tracker.get_batch_exts(cur_progid)
            # 检查用户是否同意过其中任意一个扩展名
            any_allowed = any(e in self.engine.allowed_this_cycle for e in batch_exts)
            if any_allowed:
                self.log_callback(f"批量篡改: {cur_progid} 篡改{len(batch_exts)}个扩展名，但用户已同意其中之一，跳过强制锁定", "info")
                log_event("ALL", "批量篡改", "跳过", f"用户已同意, 分组={cur_progid}")
                # 用户已同意，对所有相关扩展名标记为已同意，跳过本次处理；
                # 同时登记分组为"已处理"，剩余扩展名静默跳过
                for e in batch_exts:
                    self.engine.allowed_this_cycle.add(e)
                self.persistent_tracker._batch_progids.add(cur_progid)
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
                # 修复(A1)：完整批量流程跑完后才登记分组为"已处理"，
                # 保证首个触发阈值的扩展名完整执行打击/锁定/弹窗
                self.persistent_tracker._batch_progids.add(cur_progid)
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
                log_event(ext, "恢复", "成功", "冷却期静默恢复(已验证)" + self._uc_verdict_suffix(ext))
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
            log_event(ext, "恢复", "成功", "默认保护基准(已验证)" + self._uc_verdict_suffix(ext))
            self.log_callback(f"{ext} 已恢复到基准（已验证）" + self._uc_verdict_suffix(ext))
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
        # 修复(2026-11-14 P0)：差异签名表属于"持续篡改追踪器"，
        # 此前只加在 ProtectionEngine.__init__，record_change 里访问即
        # AttributeError，监控每轮抛异常 → 一条篡改都检测不到。
        self._ext_last_sig = {}  # ext -> 上次记录的差异签名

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

    def retry_lock(self, ext, seconds=30):
        """修复(B2)：解锁失败后重新入队待重试（不递增锁定次数，避免升级锁定时长）"""
        try:
            self._locked_exts[ext] = time.time() + seconds
            self._persistent_exts.add(ext)
        except Exception:
            pass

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
    'shell_resolved_progid',
    'unlock_all_protected_keys',
]
