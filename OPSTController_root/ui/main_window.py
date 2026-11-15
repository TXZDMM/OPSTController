"""OPSTcontroller 主窗口 MainWindow（各页面为其内部 _pages 帧，保守不拆类）。"""
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# （由 extension_protector.py 保守拆分而来；本模块为自动生成分层文件）
import winreg
import json
import os
import sys
import time
import queue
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
from tkinter import ttk, scrolledtext, messagebox, filedialog
from common import *
from privilege import *
import privilege as _priv  # 修复(2026-11-15)：HKCU 重映射状态动态读取
from baseline import *
from process import *
from engine import *
from ui.dialogs import *

# 模块级导入自检：SetupDialog/NotificationToast/BatchNotificationToast 等 UI 组件
# 依赖 dialogs 模块，漏导入会在首启向导/篡改通知时 NameError 崩溃（10-17 P0）。
# 导入失败时在模块加载期直接暴露，而不是运行到弹窗/向导时才炸。
for _REQUIRED_DIALOG_SYM in ("SetupDialog", "NotificationToast",
                             "BatchNotificationToast", "_show_running_changer_dialog"):
    if _REQUIRED_DIALOG_SYM not in globals():
        raise ImportError(
            f"ui.dialogs 未导出符号 {_REQUIRED_DIALOG_SYM}，"
            f"请检查 ui/dialogs.py 的 __all__（当前 = {getattr(__import__('ui.dialogs', fromlist=['__all__']), '__all__', '未知')}）")


def _result_of_recover(s, f):
    """把 (成功数, 失败数) 折算成历史记录的结果等级。
    修复(2026-11-15 L14)：原判定 `"success" if f == 0` 在 s=0/f=0（什么都没
    恢复）时同样记 success，"历史"里大量"成功阻止"其实是空操作；部分恢复才应记
    partial。"""
    if s <= 0:
        return "fail"
    return "success" if f <= 0 else "partial"


def _validate_baseline_data(data):
    """严格校验基准数据结构（首启导入与文件加载共用）。

    返回有效扩展名数量；结构不合法时抛出 ValueError（含具体原因）。
    与 _load_baseline_from_file 原校验规则保持一致：
      - data 必须是非空 dict
      - key 必须以 "." 开头
      - 每项必须是非空 dict 且包含 hkcr_ext
      - 每个字段必须是含 root/path/name/value/type 五要素的 dict
    修复(C6)：此前首启 import 分支只做 dict 非空检查，把这份严格校验
    统一到两处使用，避免弱校验的坏基准在后续恢复/验证中静默失效。"""
    if not isinstance(data, dict) or len(data) == 0:
        raise ValueError("文件格式不正确：不是有效的基准数据。")
    required_keys = {"root", "path", "name", "value", "type"}
    valid_exts = 0
    for ext, items in data.items():
        if not isinstance(ext, str) or not ext.startswith("."):
            raise ValueError(f"文件格式不正确：扩展名'{ext}'无效。")
        if not isinstance(items, dict):
            raise ValueError(f"文件格式不正确：{ext}的数据不是字典。")
        if "hkcr_ext" not in items:
            raise ValueError(f"文件格式不正确：{ext}缺少hkcr_ext项。")
        for item_key, item_val in items.items():
            if not isinstance(item_val, dict) or not required_keys.issubset(item_val.keys()):
                raise ValueError(f"文件格式不正确：{ext}的{item_key}项字段缺失。")
        valid_exts += 1
    if valid_exts == 0:
        raise ValueError("文件中没有有效的扩展名数据。")
    return valid_exts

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
        self._suppress_until = {}  # ext -> 时间戳：同意后被系统改回的短期静默（防"同意→又弹"死循环）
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
        # 修复(2026-11-15 用户要求)：删除原「主线程无响应看门狗」。
        # 原逻辑在主线程长时间任务（停止保护 join 13s、全局锁定逐键设 ACL、
        # 首启等待用户选择等）时判定「无响应」并 Popen --restart + 自杀，
        # 用户正常操作会被强制重启甚至首启循环。现改为仅巡检监控线程存活，
        # 只重启监控线程，不再重启主程序。
        self._monitor_check_after = None
        self._monitor_restarting = False
        self._process_protected = False
        # 批量弹窗合并
        self._batch_queue = {}  # tamperer -> [(ext, mismatches, recover_result), ...]
        self._batch_timer = None
        self._batch_popup_active = False
        self._popup_paused_until = 0  # 暂停弹窗直到的时间戳
        self._global_lock_mode = False  # 全局锁定模式
        self._global_lock_worker_running = False  # 全局锁定后台任务占用中
        # 共享进程打击器：监控线程与设置页黑名单管理共用同一实例（同一黑名单文件）
        try:
            _bl_p = os.path.join(USERDATA_DIR, "process_blacklist.json")
            _hist_p = os.path.join(USERDATA_DIR, "process_blacklist_history.json")
            self.process_enforcer = ProcessEnforcer(_bl_p, _hist_p)
            # 配置缺省必须关闭后台进程处置，旧配置中只有 strike_level 不代表同意自动处置。
            self.process_enforcer._automatic_actions = bool(
                (self.baseline_mgr.config or {}).get("automatic_process_actions", False))
            # #1 进程打击强度从配置同步（默认 gentle：非黑名单进程只降权不强杀）
            try:
                _strike_lvl = (self.baseline_mgr.config or {}).get("process_strike_level", "gentle")
                self.process_enforcer._strike_level = _strike_lvl if _strike_lvl in ("gentle", "strict") else "gentle"
            except Exception:
                pass
            # 修复(2026-11-15 I2)：把用户白名单同步给进程处置器，
            # 避免白名单程序在后台自动处置中被降权/冻结/终止
            try:
                self.process_enforcer.set_whitelist(
                    (self.baseline_mgr.config or {}).get("whitelist_programs", []))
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
        # 线程看门狗无法安全地销毁 Tk 窗口；停止后台工作并请求主循环退出，
        # 由 run() 中的 mainloop 自然返回完成协作式关闭。
        try:
            self.root.after(0, self.root.quit)
        except Exception:
            pass

    def _minimize_to_taskbar(self):
        """最小化到任务栏（后台常驻，无托盘图标；需唤出请再次运行程序）"""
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
                          ("history", "防护记录"), ("tools", "异常诊断"),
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
                return
            # 列表里没选中任何项：把搜索框里的文字当作手输兜底（用户讨厌手输，
            # 但列表里没有的小众程序必须能加；由调用方做名称校验并给提示）
            _txt = search_var.get().strip()
            if _txt:
                try:
                    target_callback(_txt)
                    win.destroy()
                except Exception:
                    win.destroy()

        search_var.trace_add("write", _refresh)
        listbox.bind("<Double-Button-1>", lambda _e: _confirm())
        entry.bind("<Return>", lambda _e: _confirm())
        self._mk_button(ops, "确定添加", _confirm, kind="primary").pack(side="left", padx=(0, 8))
        self._mk_button(ops, "取消", win.destroy).pack(side="left")
        tk.Label(win, text="小提示：列表里找不到时，直接在搜索框输入程序名再点「确定添加」即可",
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["bg"],
                 anchor="w").pack(fill="x", padx=16, pady=(2, 0))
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
        # 状态页固定填满布局（用户反馈 2026-10-17）：整页不进入滚动容器，
        # 内容随窗口自适应伸缩、占满即止，绝不出现整页滚动条；
        # 日志多时仅保护输出框内部滚动。
        body = tk.Frame(page, bg=self.C["bg"])
        body.pack(fill="both", expand=True, padx=8, pady=(8, 8))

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
                                                       relief="flat", bd=0, height=14,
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
        # 检查更新：修复(2026-11-15 I12)：此前入口被禁用，但 _check_update /
        # _update_result / _version_gt 整套逻辑仍在，形成"界面看不见的死功能"，
        # 也让 update_url 配置无从生效。现恢复入口为可用状态：默认更新源为
        # GitHub raw，失败时明确提示网络要求与 update_url 覆盖方式。
        _chk_btn = self._mk_button(op_col, "检查更新", lambda: self._check_update(True), kind="primary")
        op_btns.append(_chk_btn)
        # 主界面底部操作按钮：原「全局锁定」按钮按用户要求改为「停止保护」
        # （全局锁定/解除全局锁定功能保留在「异常修复」工具面板中）
        # 修复(2026-11-15 I4)：保存引用并与侧栏「停止保护」同步灰置，
        # 未启动保护时不再可点、不再输出"已停止"的假象。
        self._global_lock_btn = None
        self._bottom_stop_btn = self._mk_button(op_col, "停止保护", self._stop_protection, kind="danger")
        try:
            self._bottom_stop_btn.config(state="disabled")
        except Exception:
            pass
        op_btns.append(self._bottom_stop_btn)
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
        """把一条程序加入白名单列表（校验 + 去重 + 自动保存）。
        校验目的不是"禁止手输"，而是拦住明显不是程序名的输入（如「1」「桌面」），
        并给出人能看懂的提示——静默丢弃才会让用户觉得"点了没反应"。
        """
        try:
            v = str(name or "").strip().strip('"')
            if not v:
                self._append_log("没有可添加的程序：请点「添加」选择程序文件（.exe）或快捷方式（.lnk）", "warn")
                return False
            # 输入是路径（手输了完整路径/拖进来的 exe）→ 解析成程序名
            if re.search(r"[\\/]", v) or v.lower().endswith((".exe", ".lnk")):
                v = self._prog_name_from_exe(self._resolve_shortcut_target(v))
            if len(v) < 2:
                self._append_log(f"「{v}」太短，不是有效程序名。请点「添加」选择程序文件，或用「从本机程序选择」挑选", "warn")
                return False
            if re.search(r"[\\/:*?\"<>|]", v):
                self._append_log(f"「{v}」含非法字符，请填写程序名而不是路径", "warn")
                return False
            if not re.search(r"[A-Za-z\u4e00-\u9fff]", v):
                self._append_log(f"「{v}」不像程序名（需包含字母或中文）。若列表里找不到，请点「从本机程序选择」", "warn")
                return False
            exists = [listbox.get(i) for i in range(listbox.size())]
            if any(str(x).lower() == v.lower() for x in exists):
                self._append_log(f"白名单里已有「{v}」，未重复添加", "info")
                return False
            listbox.insert(tk.END, v)
            self._append_log(f"已添加白名单程序: {v}", "success")
            self._save_settings_if_ready()
            return True
        except Exception as e:
            self._append_log(f"添加白名单程序失败: {e}", "error")
            return False

    def _prog_input_to_entry(self, text):
        """把用户输入解析成一条白名单项（人话版）：
        1) 完整路径 / 带引号路径 → 解析快捷方式并取程序名
        2) 命中本机已安装程序（精确或唯一包含）→ 用识别库的友好名
        3) 其余看起来像程序名的文本 → 原样使用（手输兜底）
        返回 (ok, name, note)。"""
        raw = str(text or "").strip().strip('"')
        if not raw:
            return False, "", "输入为空"
        if re.search(r"[\\/]", raw) or raw.lower().endswith((".exe", ".lnk", ".bat", ".cmd")):
            target = self._resolve_shortcut_target(raw)
            return True, self._prog_name_from_exe(target), f"来自路径 {target}"
        try:
            cands = list(self._enumerate_installed_programs())
        except Exception:
            cands = []
        low = raw.lower()
        exact = [n for n, _p in cands if str(n).lower() == low]
        if exact:
            return True, exact[0], "匹配到已安装程序"
        part = [n for n, _p in cands if low in str(n).lower()]
        if len(part) == 1:
            return True, part[0], "唯一匹配到已安装程序"
        if len(part) > 1:
            # 多个同名候选：优先返回排序第一并提示可用选择器精确挑
            return True, sorted(part, key=len)[0], f"有 {len(part)} 个相似程序，已取最接近的一个"
        return True, raw, "按输入的程序名添加"

    def _pick_program_file(self, listbox):
        """白名单程序「从文件选择」：弹出系统文件对话框，选桌面快捷方式(.lnk)
        或程序(.exe/.bat/.cmd/.url)，自动解析 .lnk 目标并提取程序名加入白名单。
        用户要求：白名单禁止手动输入，添加必须走文件/程序选择，避免伪造名称。"""
        try:
            # 记住上次浏览目录（首次默认用户主目录），不要写死桌面——
            # 用户的程序可能在 D:\、U 盘、下载目录，固定桌面等于逼人手动搬文件。
            _init_dir = getattr(self, "_last_prog_dir", "") or os.path.expanduser("~")
            if not os.path.isdir(_init_dir):
                _init_dir = os.path.expanduser("~")
            path = filedialog.askopenfilename(
                parent=self.root,
                title="选择要加入白名单的程序或快捷方式",
                filetypes=[("程序与快捷方式", "*.exe *.lnk *.bat *.cmd *.url"),
                           ("所有文件", "*.*")],
                initialdir=_init_dir)
            if not path:
                return
            self._last_prog_dir = os.path.dirname(path)
            target = self._resolve_shortcut_target(path)
            name = self._prog_name_from_exe(target)
            self._add_prog_to_listbox(listbox, name)
            if name:
                self._append_log(
                    f"已从文件选择加入白名单: {os.path.basename(path)} → {name}（{target}）", "success")
        except Exception as e:
            self._append_log(f"从文件选择添加白名单失败: {e}", "error")

    def _resolve_shortcut_target(self, path):
        """解析 .lnk 快捷方式指向的目标路径（WScript.Shell COM）。
        非 .lnk 直接返回原路径；解析失败返回原路径并告警。"""
        try:
            if not str(path).lower().endswith(".lnk"):
                return path
            # PowerShell 单引号转义：路径中的 ' 翻倍，防止注入
            _esc = str(path).replace("'", "''")
            ps = ("$s=(New-Object -ComObject WScript.Shell).CreateShortcut('"
                  + _esc + "');Write-Output $s.TargetPath")
            r = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                     capture_output=True, text=True, timeout=10)
            out = (r.stdout or "").strip().splitlines()
            if out and out[0].strip():
                return out[0].strip()
            self._append_log(f"快捷方式解析失败（目标为空），已按原名加入: {path}", "warn")
        except Exception as e:
            self._append_log(f"快捷方式解析异常（已按原名加入）: {e}", "warn")
        return path

    def _prog_name_from_exe(self, exe_path):
        """从可执行文件路径提取白名单名称：
        优先用识别库关键词反查友好名（与「谁更改了什么」提示一致），
        识别不到则回退进程名（含 .exe，如 chrome.exe）。"""
        try:
            base = os.path.basename(str(exe_path).strip().strip('"'))
            stem = base.rsplit(".", 1)[0] if "." in base else base
            low = stem.lower()
            for kw, name in _get_sorted_map():
                kwl = kw.lower()
                if len(kwl) <= 3:
                    if _kw_boundary(low, kwl):
                        return name
                elif kwl in low:
                    return name
        except Exception:
            pass
        return base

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

    def _kill_blacklisted_now(self):
        """更改1：用户手动确认后，强杀当前正在运行的黑名单进程。
        温和档下自动轮询不强杀，仅在此处弹确认框写明原因后执行。"""
        try:
            pe = getattr(self, "process_enforcer", None)
            if not pe:
                return
            bl = pe.get_blacklist()
            if not bl:
                messagebox.showinfo(APP_NAME, "黑名单为空，没有需要终止的进程")
                return
            # 先找出正在运行的黑名单进程，把名单列进确认框写明原因
            procs = pe.enumerate_processes()
            running = []
            for pid, name, path, _ in procs:
                nl = name.lower()
                if path in pe._blacklist or nl in pe._blacklist:
                    if nl not in ("system", "registry", "smss.exe", "csrss.exe",
                                  "wininit.exe", "services.exe", "lsass.exe",
                                  "svchost.exe", "explorer.exe"):
                        running.append((name, path))
            if not running:
                messagebox.showinfo(APP_NAME, "黑名单进程当前未在运行")
                return
            detail = "\n".join(f"  · {n}（{p or n}）" for n, p in running[:10])
            if len(running) > 10:
                detail += f"\n  …等共 {len(running)} 个"
            if not messagebox.askyesno(APP_NAME,
                    f"即将强终止以下 {len(running)} 个黑名单进程：\n{detail}\n\n"
                    f"强终止会直接结束其进程，请确认这些确属篡改关联的恶意程序。\n"
                    f"确定继续？"):
                return
            results = pe.hunt_blacklisted_processes(auto_terminate=True)
            ok_cnt = sum(1 for _, ok, _, _ in results if ok)
            self._append_log(f"手动终止黑名单进程完成：成功 {ok_cnt}/{len(results)}", "info")
            for n, ok, m, red in results:
                tag = "[红名单]" if red else ""
                self._append_log(f"  {n}: {'已终止(' + m + ')' if ok else '终止失败(' + m + ')'}{tag}", "warn" if ok else "error")
            self._refresh_blacklist_ui()
        except Exception as e:
            self._append_log(f"终止黑名单进程异常: {e}", "error")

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
        self._mk_page_header(page, "异常诊断", "只检测、不自动改系统；结果用「查看输出」看")
        content = self._mk_scroll_container(page)

        self._repair_status_var = tk.StringVar(value="就绪 · 点「开始检测」跑一遍，再点每行的「查看输出」看结果；本页不会修改你的系统")
        status_bar = tk.Frame(content, bg=self.C["card"], height=34)
        status_bar.pack(fill="x", pady=(4, 8))
        status_bar.pack_propagate(False)
        tk.Label(status_bar, textvariable=self._repair_status_var, font=("微软雅黑", 9),
                 fg=self.C["text2"], bg=self.C["card"], anchor="w").pack(fill="x", padx=12)

        # 用户要求(2026-11-14)：异常修复页删除“修复”按钮，改为“查看输出”。
        # 原 4 个常用修复按钮（一键检查并修复/解除全部锁定/重置黑名单/导出诊断报告）
        # 已移除——本页只做诊断，不替用户改注册表、不解锁、不清配置。
        # 对应方法保留在代码中，仅供下方「高级用户：查看详细工具」的显式入口使用。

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

        # 高级用户：查看详细工具（折叠，默认收起）——保留原全部细粒度修复按钮
        adv_tools_var = tk.BooleanVar(value=False)
        adv_tools_frame = tk.Frame(content, bg=self.C["bg"])
        def _toggle_adv_tools():
            if adv_tools_var.get():
                adv_tools_frame.pack(fill="x", pady=(6, 2))
            else:
                adv_tools_frame.pack_forget()
        tk.Checkbutton(content, text="高级用户：查看详细工具", variable=adv_tools_var,
                       command=_toggle_adv_tools,
                       font=("微软雅黑", 9, "bold"), bg=self.C["bg"], fg=self.C["text2"],
                       selectcolor=self.C["bg"], activebackground=self.C["bg"],
                       activeforeground=self.C["text"], highlightthickness=0, bd=0,
                       anchor="w").pack(fill="x", pady=(10, 0))

        def add_section(title):
            sec = tk.LabelFrame(adv_tools_frame, text="", bg=self.C["card"], bd=0,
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
            made = []
            for i, (text, command) in enumerate(buttons):
                r, c = divmod(i, 2)
                b = make_button(grid, text, _wrap_jump(command))
                b.grid(row=r, column=c, sticky="ew", padx=3, pady=3)
                made.append(b)
            return made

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
        _sec6 = place_buttons(add_section("六、其他 / 辅助工具"), [
            ("历史版本管理", self._show_history),
            ("锁定模式 / 解除锁定", self._repair_global_lock),
            ("重置启动宽限期", self._repair_reset_grace),
            ("用户视角检查", self._manual_verify_view),
        ])
        # 修复(2026-11-15 I5)：该入口文字原为固定"锁定模式 / 解除锁定"，
        # 点过一次后界面不反映当前究竟是锁定还是解锁。保存引用供状态同步。
        try:
            self._global_lock_entry_btn = _sec6[1]
        except Exception:
            self._global_lock_entry_btn = None
        try:
            self._refresh_global_lock_btn()
        except Exception:
            pass

    def _repair_unlock_all(self):
        """解除全部锁定：清除所有 Deny ACL 与锁定计数（常用修复按钮②）"""
        self._repair_unlock_registry(confirm=False)
        self._repair_clear_lock_count()

    def _repair_reset_blacklist(self):
        """重置黑名单：清空黑名单 / 红名单 / 嫌疑计数（常用修复按钮③）"""
        self._repair_clear_blacklist()
        self._repair_clear_strike_history()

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
        # 运行模式收敛为 3 种（正常/暂停保护/静默模式）；旧 config 里的
        # 临时免打扰/游戏/演示值兼容回退并入静默模式，不报错
        _raw_mode = cfg.get("operation_mode", "normal")
        if _raw_mode in ("normal", "paused", "silent"):
            _init_mode = _raw_mode
        elif _raw_mode in ("quiet", "game", "demo"):
            _init_mode = "silent"
        else:
            _init_mode = "normal"
        mode_var = tk.StringVar(value=_init_mode)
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
        # 修复(C5)：直接键入数值时不触发 command，需回车/失焦才落盘保存
        block_spin.bind("<Return>", lambda _e: save_settings())
        block_spin.bind("<FocusOut>", lambda _e: save_settings())
        tk.Label(body, text="范围 1-180 秒；关闭弹窗时此值强制为 1 秒",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w").pack(fill="x")
        _row(body, "运行模式:", lambda r: self._mk_radio_row(r, mode_var,
             [("normal", "正常"), ("paused", "暂停保护"), ("silent", "静默模式")]))
        tk.Label(body, text="正常：检测到更改弹窗确认；暂停保护：临时停用检测；静默模式：自动阻止且不弹窗",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w", justify="left").pack(fill="x")

        # 高级设置折叠区（默认收起）：批量弹窗模式 / 日志清理 / 进程打击细节
        adv_var = tk.BooleanVar(value=False)
        adv_frame = tk.Frame(body, bg=dark["card"])
        def _toggle_adv():
            if adv_var.get():
                adv_frame.pack(fill="x", pady=(8, 0))
            else:
                adv_frame.pack_forget()
        tk.Checkbutton(body, text="高级设置（批量弹窗 / 日志清理 / 进程打击细节）",
                       variable=adv_var, command=_toggle_adv,
                       font=("微软雅黑", 9), bg=dark["card"], fg=dark["text2"],
                       selectcolor=dark["card"], activebackground=dark["card"],
                       activeforeground=dark["text"], highlightthickness=0, bd=0,
                       anchor="w").pack(fill="x", pady=(10, 0))
        _row(adv_frame, "批量弹窗模式:", lambda r: self._mk_radio_row(r, batch_popup_var,
             [("single", "单个(队列)"), ("simultaneous", "同时(堆叠)")]))
        tk.Label(adv_frame, text="单个：一次弹一个，超时自动阻止后下一个缩短为6秒；同时：所有弹窗同时弹出",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w", justify="left").pack(fill="x")
        _check(adv_frame, "每次启动清空日志", clearlog_var)
        _check(adv_frame, "持续/批量篡改时不终止进程（仅锁定注册表）", nokill_var)
        # 保护全部扩展名（高级一次性操作）：确认后才执行全量扫描
        prot_all_row = tk.Frame(adv_frame, bg=dark["card"])
        prot_all_row.pack(fill="x", pady=(8, 0))
        self._mk_button(prot_all_row, "保护全部扩展名（一次性全量扫描）",
                        self._protect_all_extensions, small_adapt=True).pack(anchor="w")
        tk.Label(adv_frame, text="把系统当前所有扩展名重新全量扫描并纳入保护；首启建基准已自动覆盖全部，仅在新装大量软件后需要时手动执行",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w", justify="left").pack(fill="x")

        # ===== 节2：基准 =====
        sec2, body2 = self._mk_card(content, "基准")
        hist_var = tk.IntVar(value=cfg.get("history_versions", MAX_HISTORY_VERSIONS))
        hist_spin = _row(body2, "基准保留版本数:", lambda r: tk.Spinbox(r, from_=1, to=20,
             textvariable=hist_var, width=6, bg=dark["btn"], fg=dark["text"],
             buttonbackground=dark["btn"], relief="flat", highlightthickness=0))
        # 修复(C5)：直接键入数值时不触发 command，需回车/失焦才落盘保存
        hist_spin.bind("<Return>", lambda _e: save_settings())
        hist_spin.bind("<FocusOut>", lambda _e: save_settings())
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
        def add_whitelist_prog():
            """「添加」= 系统文件对话框（.exe/.lnk），快捷方式自动解析目标。
            修复(2026-11-15 用户要求)：白名单不接受手输程序名——原输入框可写入
            任意文本（"chrome" 即入库，也可伪造名称），输入框与手输路径已删除；
            添加统一走文件选择，程序名由真实文件/快捷方式解析得出。"""
            self._pick_program_file(prog_listbox)
        def del_whitelist_prog():
            sel = prog_listbox.curselection()
            if sel:
                prog_listbox.delete(sel[0])
                save_settings()
        prog_ops = tk.Frame(body4, bg=dark["card"])
        prog_ops.pack(fill="x", pady=(4, 0))
        self._mk_button(prog_ops, "添加（选择文件…）", add_whitelist_prog,
                        small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(prog_ops, "从本机程序选择", lambda: self._pick_program(
            lambda name: self._add_prog_to_listbox(prog_listbox, name)),
            small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(prog_ops, "删除选中", del_whitelist_prog, width=10, small_adapt=True).pack(side="left")
        tk.Label(body4, text="添加方式：点「添加」选择程序文件（.exe）或桌面快捷方式（.lnk 会自动解析出目标程序）；也可用「从本机程序选择」浏览已安装程序。白名单不接受手动输入程序名。",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], justify="left", wraplength=560).pack(fill="x", pady=(4, 0))

        # ===== 节4.5：进程黑名单 =====
        sec4b, body4b = self._mk_card(content, "进程黑名单")
        tk.Label(body4b, text="可将检测到的关联进程加入黑名单；后台进程处置默认关闭",
                 font=("微软雅黑", 9, "bold"), fg=dark["text2"], bg=dark["card"], anchor="w").pack(fill="x")
        _auto_actions_var = tk.BooleanVar(
            value=bool(cfg.get("automatic_process_actions", False)))

        def _set_automatic_process_actions():
            enabled = bool(_auto_actions_var.get())
            cfg["automatic_process_actions"] = enabled
            if self.process_enforcer is not None:
                self.process_enforcer._automatic_actions = enabled
            self.baseline_mgr.save_config()
            self._append_log(
                "后台进程处置已启用（按下方策略执行）" if enabled
                else "后台进程处置已关闭；继续检测并记录，不修改其他进程状态",
                "warn" if enabled else "info")

        tk.Checkbutton(
            body4b, text="允许后台自动处置关联进程（降权 / 冻结 / 强制结束）",
            variable=_auto_actions_var, command=_set_automatic_process_actions,
            font=("微软雅黑", 9), bg=dark["card"], fg=dark["text2"],
            selectcolor=dark["card"], activebackground=dark["card"],
            activeforeground=dark["text"], highlightthickness=0, bd=0,
            anchor="w").pack(fill="x", pady=(4, 0))
        tk.Label(body4b, text="默认关闭。关闭时只检测并记录；开启后才允许后台执行处置。下方手动终止仍需单独确认。",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w",
                 justify="left", wraplength=560).pack(fill="x")
        # #1 进程打击强度开关（gentle=非黑名单进程只降权不强杀，strict=原行为）
        try:
            _strike_var = tk.StringVar(value=cfg.get("process_strike_level", "gentle"))
            _strike_row = tk.Frame(body4b, bg=dark["card"])
            _strike_row.pack(fill="x", pady=(4, 0))
            tk.Label(_strike_row, text="处置策略（启用后台处置时）", font=("微软雅黑", 9),
                     fg=dark["text2"], bg=dark["card"]).pack(side="left")
            def _set_strike(_v=None):
                _lv = _strike_var.get()
                try:
                    cfg["process_strike_level"] = _lv
                    if self.process_enforcer is not None:
                        self.process_enforcer._strike_level = _lv
                    # 修复(C4)：此前只改内存不落盘，重启后打击强度回退为默认
                    self.baseline_mgr.save_config()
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
            tk.Label(body4b, text="温和：非黑名单嫌疑进程仅降权；严格：按原逻辑执行已启用的处置动作",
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
        self._mk_button(bl_ops, "清空黑名单", self._clear_blacklist_ui, width=10, small_adapt=True).pack(side="left", padx=(0, 8))
        # 更改1：温和档下自动轮询不强杀，用户需手动确认后才终止运行中的黑名单进程
        self._mk_button(bl_ops, "终止运行中的黑名单进程", self._kill_blacklisted_now,
                        small_adapt=True).pack(side="left")
        tk.Label(body4b, text="提示：黑名单仅由手动加入保存于文件中，重启后仍然生效；温和档下发现黑名单进程不会自动终止，需点上方按钮确认后才终止",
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
            try:
                _hist_v = int(hist_var.get())
            except Exception:
                _hist_v = cfg.get("history_versions", MAX_HISTORY_VERSIONS)
            if _hist_v < 1: _hist_v = 1
            elif _hist_v > 20: _hist_v = 20
            cfg["history_versions"] = _hist_v
            cfg["default_permission"] = new_perm
            cfg["autostart"] = autostart_var.get()
            cfg["show_popup"] = popup_var.get()
            cfg["operation_mode"] = mode_var.get() if mode_var.get() in ("normal", "paused", "silent") else "normal"
            cfg["audit_level"] = audit_level_var.get() if audit_level_var.get() in AUDIT_LEVELS else "normal"
            self.change_history.set_audit_level(cfg["audit_level"])
            try:
                _save_timeout = int(block_var.get())
            except Exception:
                _save_timeout = cfg.get("block_timeout", 10)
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
                if messagebox.askyesno(APP_NAME, f"运行权限已自动保存为[{new_label}]。\n\n是否立即重启程序使设置生效？"):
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
        # 修复(2026-11-15 L10)：启动主线程 UI 投递泵（每 50ms 清理队列）
        try:
            self.root.after(50, self._ui_pump)
        except Exception:
            pass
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
        self._append_log("按钮说明：启动保护=开启实时监控 | 停止保护=暂停监控 | 备份当前=以当前状态保存基准 | 深层扫描=全量校验 | 异常诊断=检测并查看输出(不改系统) | 设置=配置选项", "info")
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
        # 启动监控线程存活巡检（主线程低频自检，只重启监控线程，不重启程序）
        # 修复(2026-11-15)：原看门狗在此处启动，会把"首启等待用户选择/长任务"
        # 误判为主线程无响应并自动重启（首启循环）。巡检改为 20 秒后首次执行。
        try:
            self._monitor_check_after = self.root.after(20000, self._monitor_health_check)
        except Exception:
            pass

        # 自动开启保护
        if self.baseline_mgr.is_initialized():
            self.root.after(500, self._start_protection)
        # 初始按钮状态按监控真实状态刷新（未启动时"停止保护"灰置，启动后可用）
        self._update_protect_buttons()

    def _show_setup(self):
        self._append_log("首次运行，需要校准基准...", "warn")
        # ① 运行环境检测：列出可能修改文件关联的正在运行的程序，建议先关闭；
        #    可跳过，不阻断启动
        try:
            changers = _detect_running_relation_changers()
            if changers:
                self._append_log(f"检测到 {len(changers)} 个可能修改文件关联的运行中程序，建议先关闭", "warn")
                _show_running_changer_dialog(self.root, changers)
        except Exception as e:
            self._append_log(f"运行环境检测已跳过: {e}", "warn")
        dialog = SetupDialog(self.root, None)
        choice = dialog.show()
        if choice is None:
            self._append_log("未选择基准方式，程序将退出。", "error")
            self.root.after(500, self.root.quit)
            return
        if choice == "skip":
            # 用户跳过首启校准：程序继续启动（不建立基准、不自动开保护），
            # 稍后可在「设置」中手动建立基准
            self._append_log("已跳过基准校准，可稍后在「设置」中手动建立基准。", "warn")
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
                # 修复(C6)：与 _load_baseline_from_file 使用同一套严格校验
                # （此前仅检查 dict 非空，格式错误的基准被直接接受，
                #  快照结构缺失会在后续恢复/验证中引发静默失效）
                valid_n = _validate_baseline_data(data)
                if valid_n <= 0:
                    raise ValueError("文件格式不正确")
                self.baseline_mgr.baseline = data
                self.baseline_mgr.save()
                self.baseline_mgr.config["initialized"] = True
                self.baseline_mgr.config["baseline_mode"] = "default"
                self.baseline_mgr.save_config()
                self._append_log(f"已导入基准: {os.path.basename(path)} ({valid_n}个扩展名)", "success")
                self._on_setup_done(valid_n)
            except Exception as e:
                self._append_log(f"导入失败: {e}", "error")
                messagebox.showerror(APP_NAME, f"导入失败: {e}")
                self.root.after(500, self.root.quit)
            return

        mode_text = '目前方式' if choice == 'current' else '默认方式'
        if choice == 'default':
            self._append_log("以系统默认方式创建基准...", "info")
        self._append_log(f"正在创建基准（模式: {mode_text}，后台执行，请稍候）...", "info")

        # ③ 后台建立 + 界面进度反馈：弹出进度条窗口实时显示扫描进度，完成/失败时关闭
        prog_win = tk.Toplevel(self.root)
        prog_win.title("正在建立保护基准")
        prog_win.transient(self.root)
        prog_win.attributes("-topmost", True)
        pw, ph = 420, 160
        prog_win.geometry(f"{pw}x{ph}")
        prog_win.update_idletasks()
        pxs = (prog_win.winfo_screenwidth() - pw) // 2
        pys = (prog_win.winfo_screenheight() - ph) // 2
        prog_win.geometry(f"{pw}x{ph}+{pxs}+{pys}")
        tk.Label(prog_win, text="正在扫描系统扩展名并建立基准，请稍候...",
                 font=("微软雅黑", 10)).pack(pady=(16, 4))
        prog_label = tk.Label(prog_win, text="准备中...", font=("微软雅黑", 9), fg="#666")
        prog_label.pack()
        prog_bar = ttk.Progressbar(prog_win, length=360, mode="determinate")
        prog_bar.pack(pady=8)
        self._setup_prog_win = prog_win
        self._setup_prog_bar = prog_bar
        self._setup_prog_label = prog_label

        def progress_cb(done, total):
            def _upd():
                try:
                    self._setup_prog_bar["maximum"] = max(total, 1)
                    self._setup_prog_bar["value"] = done
                    self._setup_prog_label.config(text=f"进度: {done}/{total}")
                except Exception:
                    pass
            self.root.after(0, _upd)
            self.root.after(0, lambda: self._append_log(f"基准创建进度: {done}/{total}", "info"))

        def do_create():
            try:
                count = self.baseline_mgr.create_baseline(choice, progress_cb=progress_cb)
                self.root.after(0, lambda: self._on_setup_done(count))
            except Exception as e:
                def _fail():
                    self._close_setup_progress()
                    self._append_log(f"基准创建失败: {e}", "error")
                self.root.after(0, _fail)

        threading.Thread(target=do_create, daemon=True).start()

    def _close_setup_progress(self):
        """关闭首启基准建立进度条窗口（幂等，无窗口时静默）"""
        try:
            w = getattr(self, "_setup_prog_win", None)
            if w is not None:
                w.destroy()
        except Exception:
            pass
        self._setup_prog_win = None

    def _on_setup_done(self, count):
        self._close_setup_progress()
        self._append_log(f"保护已开启，共保护 {count} 个扩展名。", "success")
        self._refresh_status()
        # 首次启动：等待5秒让后台软件（如PotPlayer）完成关联注册，然后自动同步基准
        self._append_log("首次启动：等待5秒让系统稳定后自动同步基准...", "info")
        self.root.after(5000, self._first_run_auto_backup)

    def _protect_all_extensions(self):
        """高级设置：保护全部扩展名（一次性全量扫描）。
        执行前必须弹确认（文案一字不差），用户确认后才在后台线程全量扫描。"""
        if not messagebox.askyesno(APP_NAME,
            "扫描 1283 个扩展名约需 10 秒、误报概率更高，确认继续？"):
            return
        self._append_log("开始全量扫描保护全部扩展名...", "info")

        def _do():
            try:
                count = self.baseline_mgr.create_baseline("current")
                self.root.after(0, lambda: self._append_log(
                    f"保护全部扩展名完成，共 {count} 个扩展名。", "success"))
                self.root.after(0, self._refresh_status)
            except Exception as e:
                self.root.after(0, lambda: self._append_log(f"全量扫描失败: {e}", "error"))
        threading.Thread(target=_do, daemon=True).start()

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
            # 修复(2026-11-15 D9)：默认 automatic_process_actions=False 时后台只
            # 记录不改动疑似进程，但界面上毫无说明，用户会以为"已经在处理了"。
            if (self.monitor is not None and self.monitor.is_alive()
                    and not cfg.get("automatic_process_actions", False)):
                hints.append("👤 进程处置：仅记录（可在设置页开启自动处置）")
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
            # 修复(2026-11-15 I4)：底部操作栏的「停止保护」此前 state 恒 normal，
            # 未启动保护时点它会走 monitor is None 分支、仍打印"实时保护已停止"。
            _bs = getattr(self, "_bottom_stop_btn", None)
            if _bs is not None:
                _bs.config(state="normal" if running else "disabled")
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

    def _dismiss_all_popups(self, reason=""):
        """关闭所有通知弹窗并清空待弹队列，不触发超时恢复、不写历史。
        用于停止保护/备份吸收/程序退出：此前只停监控线程，弹窗继续留在屏幕上
        倒计时，60 秒后照样恢复，用户看到"已经停了它还在动"。"""
        closed = 0
        for toast in list(getattr(self, "active_toasts", []) or []):
            try:
                toast._closed = True
                toast.close_reason = "dismissed"
                toast.win.destroy()
                closed += 1
            except Exception:
                pass
        try:
            self.active_toasts.clear()
        except Exception:
            pass
        queued = len(getattr(self, "_popup_queue", []) or [])
        try:
            self._popup_queue.clear()
        except Exception:
            pass
        self._popup_queue_active = False
        try:
            self._pending_ask.clear()
        except Exception:
            pass
        try:
            if getattr(self, "_batch_queue", None):
                queued += len(self._batch_queue)
                self._batch_queue.clear()
            self._batch_popup_active = False
        except Exception:
            pass
        if closed or queued:
            self._append_log(f"已关闭 {closed} 个弹窗、清空 {queued} 个待弹项（{reason}）", "info")

    def _dismiss_toasts_for(self, exts, reason=""):
        """只关闭指定扩展名的弹窗（备份吸收后调用），不触发超时恢复。"""
        targets = {str(e).lower() for e in (exts or []) if e}
        if not targets:
            return
        closed = 0
        for toast in list(getattr(self, "active_toasts", []) or []):
            try:
                if str(getattr(toast, "ext", "")).lower() not in targets:
                    continue
                toast._closed = True
                toast.close_reason = "dismissed"
                toast.win.destroy()
                self.active_toasts.remove(toast)
                closed += 1
            except Exception:
                pass
        removed_q = 0
        try:
            q = getattr(self, "_popup_queue", None)
            if q:
                keep = [it for it in q if str(it[0]).lower() not in targets]
                removed_q = len(q) - len(keep)
                q[:] = keep
        except Exception:
            pass
        if closed or removed_q:
            self._append_log(
                f"已关闭 {closed} 个已更新扩展名的弹窗、移除 {removed_q} 个待弹项（{reason}）", "info")

    def _stop_protection(self):
        """停止保护。修复(2026-11-15 I13)：join 改到后台线程执行。
        原实现主线程 join 3+10 秒，点击后界面完全无响应。
        现立即返回、先灰置按钮并提示"正在停止"，监控线程后台收尾，
        完成后回主线程刷新按钮与状态。"""
        # 停保护同时把弹窗收掉：只停线程时弹窗还在屏上倒计时，超时后仍会恢复
        self._dismiss_all_popups("停止保护")
        if self.monitor:
            mon = self.monitor
            try:
                mon.stop()
            except Exception as e:
                self._append_log(f"停止监控失败: {e}", "error")
            try:
                self.btn_start.config(state="disabled")
                self.btn_stop.config(state="disabled")
                _bs = getattr(self, "_bottom_stop_btn", None)
                if _bs is not None:
                    _bs.config(state="disabled")
                self._update_status("正在停止保护…")
                self._append_log("正在停止保护（后台收尾中，界面不会卡住）…", "info")
            except Exception:
                pass
            threading.Thread(target=self._stop_protection_bg, args=(mon,),
                             daemon=True).start()
            return
        # 未运行：给出真实提示，不再输出"已停止"的假象（I4）
        self._append_log("当前没有运行中的保护，无需停止。", "warn")
        self._update_protect_buttons()
        self._refresh_home_hints()

    def _stop_protection_bg(self, mon):
        """后台等待监控线程收尾（最长约13秒），再回主线程刷新。
        收尾超时则保持引用（防双监控线程并发扫描/恢复），
        线程自然退出后由健康巡检与按钮刷新兜底恢复。"""
        try:
            mon.join(timeout=3)
            if mon.is_alive():
                mon.join(timeout=10)
        except Exception:
            pass
        still_alive = bool(mon.is_alive())

        def _done():
            try:
                if still_alive:
                    self._append_log("监控线程收尾超过13秒仍未退出（可能卡在系统调用），"
                                     "将保持等待状态，请稍候自动恢复", "error")
                    log_event("SYSTEM", "监控", "停止超时",
                              "join 13s 后监控线程仍在收尾，保持引用防双线程")
                    self.monitor = mon
                else:
                    self.monitor = None
                    self._append_log("实时保护已停止。", "warn")
                self._update_protect_buttons()
                self._refresh_home_hints()
            except Exception:
                pass

        try:
            self.root.after(0, _done)
        except Exception:
            pass

    def _recover_async(self, ext, mismatches, tag, ok_text=None, fail_text=None):
        """后台线程把扩展名恢复为基准关联（不弹窗、不冻结 UI）。
        修复(2026-11-15)：恢复链路含 interactive_verify_ext 子进程（最长约10秒），
        此前在 Tk 回调/主线程同步执行会冻结界面；且静默分支此前根本不恢复。
        返回是否已派发（False 表示监控线程不可用，调用方需自行清理状态）。"""
        mon = self.monitor
        if mon is None:
            self._append_log(f"{ext} 需要恢复（{tag}），但监控线程不可用，本次跳过", "warn")
            return False
        _ok = ok_text or f"{ext} 已恢复为基准关联（{tag}）"
        _fail = fail_text or f"{ext} 恢复未通过验证（{tag}）"

        def _worker():
            try:
                s, f, dets, verified = mon._recover_with_verify(ext, mismatches)
            except Exception as e:
                self._append_log(f"{ext} 恢复异常（{tag}）: {e}", "error")
                log_event(ext, "恢复", "异常", f"{tag}: {e}")
                return
            if verified:
                try:
                    self.engine.set_cooldown(ext)
                except Exception:
                    pass
                self._append_log(_ok, "success")
                log_event(ext, "恢复", "成功", tag)
            else:
                self._append_log(f"{_fail}: {'; '.join(dets) if dets else '未知原因'}", "error")
                log_event(ext, "恢复", "失败", f"{tag}: {'; '.join(dets) if dets else '未知'}")

        threading.Thread(target=_worker, daemon=True).start()
        return True

    def _handle_timeout_recovery(self, toast):
        """安全处理超时恢复：改为后台线程执行。
        修复(2026-11-15)：此前在主线程同步调用 _recover_with_verify（内含最长约
        10 秒的独立验证子进程），界面会整段冻结，连续超时还拖死主循环。
        返回值改为「是否已派发恢复」，调用方（on_close）不依赖其结果。"""
        ext = getattr(toast, "ext", None)
        if not ext or not getattr(toast, "ask_first", False) or getattr(toast, "close_reason", None) != "timeout":
            return False
        if self._pending_ask is not None:
            try:
                self._pending_ask.discard(ext)
            except Exception:
                pass
        if self.monitor is None:
            self._append_log(f"{ext} 已关闭但监控对象不存在，跳过超时恢复。", "warn")
            return False
        return bool(self._recover_async(
            ext, getattr(toast, "mismatches", []), "先询问弹窗超时自动恢复",
            ok_text=f"{ext} 弹窗超时未处理，已自动恢复为基准关联。"))

    def _monitor_health_check(self):
        """主线程低频巡检监控线程（每20秒一次）。
        修复(2026-11-15)：取代原「主线程无响应看门狗」——只负责发现并重启
        「监控线程」，永不重启主程序。主线程上的长任务（停止保护 join、
        全局锁定逐键设 ACL、弹出模态框、首启等用户选择）不再被误判为无响应。
        阈值放到 180 秒：1284 项全量扫描 + 恢复验证子进程可能单轮超过 90 秒。"""
        if self._exiting:
            return
        try:
            mon = self.monitor
            need = None
            if mon is not None:
                if not mon.is_alive():
                    need = "监控线程已退出，保护已静默失效"
                else:
                    _idle = time.time() - float(getattr(mon, "last_cycle_ts", time.time()) or 0)
                    if _idle > 180:
                        need = f"监控线程 {_idle:.0f} 秒无心跳"
            if need and not self._monitor_restarting:
                self._monitor_restarting = True
                self._append_log(f"{need}，正在后台重启监控线程...", "warn")
                log_event("SYSTEM", "监控", "异常", need)
                threading.Thread(target=self._restart_monitor_bg,
                                 args=(need,), daemon=True).start()
        except Exception:
            pass
        try:
            if not self._exiting:
                self._monitor_check_after = self.root.after(20000, self._monitor_health_check)
        except Exception:
            pass

    def _restart_monitor_bg(self, reason):
        """后台线程内重启监控：_restart_monitor 的 join 最长 13 秒，不能占主线程"""
        try:
            self._restart_monitor(reason)
        finally:
            self._monitor_restarting = False

    def _restart_monitor(self, reason):
        """重启监控线程（幂等）：安全停止旧线程后重新创建。
        修复(2026-10-17)：① join 超时（恢复验证子进程最长约10秒）时不得
        新建线程——旧线程未退出就新建会造成双监控并发扫描/恢复；
        ② 新线程必须传递 process_enforcer（此前缺失导致看门狗重启后
        与设置页黑名单实例不同步）。"""
        try:
            old = self.monitor
            if old is not None:
                old._stop_event.set()
                try:
                    old._notify_stop.set()
                    old._reg_change_evt.set()
                except Exception:
                    pass
                old.join(timeout=3)
                if old.is_alive():
                    old.join(timeout=10)
                if old.is_alive():
                    self._append_log(f"监控线程旧实例收尾超时（{reason}），暂不重启以免双监控，稍后自动重试", "warn")
                    log_event("SYSTEM", "监控", "重启推迟", f"原因={reason}，旧线程13s未退出")
                    return
            self.monitor = MonitorThread(
                self.engine, self.baseline_mgr,
                popup_callback=self._show_notification,
                log_callback=self._append_log,
                root=self.root,
                process_enforcer=self.process_enforcer,
                grace=False  # 重启不是"启动"：不再重置宽限期
            )
            self.monitor.start()
            self._update_protect_buttons()
            self._append_log(f"监控线程已重启（原因：{reason}）", "warn")
            log_event("SYSTEM", "监控", "重启", f"原因={reason}")
        except Exception as e:
            self._append_log(f"监控线程重启失败: {e}", "error")
            log_event("SYSTEM", "监控", "重启失败", str(e))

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
        # 取消监控巡检定时器（不再有看门狗线程）
        try:
            if self._monitor_check_after is not None:
                self.root.after_cancel(self._monitor_check_after)
                self._monitor_check_after = None
        except Exception:
            pass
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
        try:
            self.root.destroy()
        except Exception:
            pass

    def _backup_current(self):
        """以当前状态备份为新基准，支持对比选择部分更新。"""
        if not self.baseline_mgr.is_initialized():
            messagebox.showwarning(APP_NAME, "请先创建基准！")
            return
        # 单例：选择窗口已打开时不再开第二个（此前每点一次都新建 Toplevel，
        # 叠加成多层窗口，且旧窗口确认后仍留在屏幕上）
        _sel = getattr(self, "_backup_selector_win", None)
        if _sel is not None:
            try:
                if _sel.winfo_exists():
                    self._append_log("基准对比窗口已打开，请先在窗口里确认或取消。", "warn")
                    _sel.lift()
                    _sel.focus_force()
                    return
            except Exception:
                pass
            self._backup_selector_win = None
        if getattr(self, "_backup_scan_running", False):
            self._append_log("备份扫描正在进行中，请稍候...", "warn")
            return
        self._backup_scan_running = True
        self._append_log("正在扫描当前状态与基准的差异（后台进行，请稍候）...", "info")

        def _scan():
            try:
                inconsistencies, new_exts = self.engine.deep_scan()
            except Exception as e:
                self._backup_scan_running = False
                self.root.after(0, lambda: self._append_log(f"备份扫描异常: {e}", "error"))
                return
            self.root.after(0, lambda: self._backup_scan_done(inconsistencies, new_exts))
        threading.Thread(target=_scan, daemon=True).start()

    def _backup_scan_done(self, inconsistencies, new_exts):
        """备份扫描完成回调：只把真正可更新的差异列出来。"""
        try:
            # 与监控口径统一：纯“关联缺失”只报告（程序卸载/注册表缺失），
            # 不算篡改差异，也不该出现在“可勾选更新”的列表里
            report_only = 0
            for ext in list(inconsistencies.keys()):
                mm = inconsistencies.get(ext) or []
                if mm and all(m[0] == "invalid_association" for m in mm):
                    inconsistencies.pop(ext, None)
                    report_only += 1
            if report_only:
                self._append_log(
                    f"另有 {report_only} 个扩展名只是关联缺失（对应程序可能已卸载），"
                    "不计入差异、不参与更新。", "info")
            if not inconsistencies and not new_exts:
                self._backup_scan_running = False
                self._append_log("扫描完成：当前状态与基准完全一致，无需更新。", "success")
                messagebox.showinfo(APP_NAME, "当前状态与基准完全一致，无需更新。")
                return
            self._append_log(
                f"扫描完成：发现 {len(inconsistencies)} 个扩展名有差异、"
                f"{len(new_exts)} 个新扩展名，弹出选择窗口可勾选更新。", "success")
            self._show_backup_selector(inconsistencies, new_exts)
        except Exception as e:
            self._backup_scan_running = False
            self._append_log(f"备份扫描结果处理失败: {e}", "error")

    def _show_backup_selector(self, inconsistencies, new_exts):
        """基准对比选择窗口（单例）：用户勾选要更新的扩展名。"""
        old = getattr(self, "_backup_selector_win", None)
        if old is not None:
            try:
                if old.winfo_exists():
                    old.lift()
                    old.focus_force()
                    return
            except Exception:
                pass
        win = tk.Toplevel(self.root)
        win.title("基准对比 - 选择更新项")
        win.geometry("680x560")
        win.transient(self.root)
        win.grab_set()
        self._backup_selector_win = win
        self._backup_scan_running = True  # 保持到窗口关闭，防止叠开第二个

        def close_selector(keep_guard=False):
            try:
                win.grab_release()
            except Exception:
                pass
            try:
                win.destroy()
            except Exception:
                pass
            self._backup_selector_win = None
            if not keep_guard:
                self._backup_scan_running = False

        win.protocol("WM_DELETE_WINDOW", close_selector)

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
            try:
                headline = human_change_text(ext, mismatches, None)
                detail = f"{headline}  ({human_change_body(mismatches, limit=3)})"
            except Exception:
                detail = ext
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
            close_selector(keep_guard=True)  # 更新期间仍禁止再开第二个对比窗口
            # 暂停监控
            was_running = self.monitor and self.monitor.is_alive()
            if was_running and self.monitor is not None:
                self.monitor.pause()
                time.sleep(0.5)
            self._append_log(f"正在更新 {len(selected)} 个扩展名的基准...", "info")

            def do_partial_backup():
                try:
                    count = self.baseline_mgr.update_selected_extensions(selected)
                    self.root.after(0, lambda: self._on_backup_done(count, was_running, selected))
                except Exception as e:
                    self.root.after(0, lambda: self._on_backup_failed(str(e), was_running))

            threading.Thread(target=do_partial_backup, daemon=True).start()

        tk.Button(bottom, text="确认更新选中项", command=confirm_backup, font=("微软雅黑", 10, "bold"),
                  bg="#27ae60", fg="white", width=15).pack(side="right", padx=5)
        tk.Button(bottom, text="取消", command=close_selector, font=("微软雅黑", 10), width=8).pack(side="right", padx=5)

    def _on_backup_done(self, count, was_running, selected=None):
        self._backup_scan_running = False
        self._refresh_status()
        self._append_log(f"备份完成，共 {count} 个扩展名。", "success")
        # 这些扩展名的基准已被吸收，屏幕上对应的弹窗必须一起收掉，
        # 否则备份完成后弹窗还在，用户会以为“窗口没关/备份没生效”
        if selected:
            self._dismiss_toasts_for(selected, "基准已更新")
        if was_running and self.monitor is not None:
            self.monitor.resume()
            self._append_log("监控已恢复。", "info")
        messagebox.showinfo(APP_NAME,
            f"备份完成，共保护 {count} 个扩展名。\n\n"
            "如需停止保护，请点击主界面右侧的「停止保护」按钮。\n"
            "保护运行期间，关闭主窗口程序会继续在后台守护。")

    def _on_backup_failed(self, error, was_running):
        self._backup_scan_running = False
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
                text.insert("end", f"  检测项：{human_item_label(key)}\n")
                if key == "userchoice_hash":
                    # 校验值是 Windows 自己签的 base64 串，显示出来用户也读不懂
                    text.insert("end", "  说明：Windows 重新签名了默认应用校验值，"
                                       "应用本身未必改变\n")
                elif key == "invalid_association":
                    text.insert("end", f"  说明：{extra or '关联缺失，对应程序可能已卸载'}\n")
                else:
                    text.insert("end", f"  基准值：{bl_val}\n")
                    text.insert("end", f"  当前值：{cur_val}\n")
                text.insert("end", "\n")
            text.tag_config("header", foreground="#58a6ff", font=("Consolas", 9, "bold"))
            text.config(state="disabled")
            try:
                detail_win._wheel_text = text  # 滚轮只滚动本窗口，不带动主界面
            except Exception:
                pass

            tk.Button(detail_win, text="关闭", font=("微软雅黑",9), width=12,
                      command=detail_win.destroy).pack(pady=8)

        def mismatch_summary(ext, mismatches):
            """一行人类可读摘要：不出现 ProgId 原始串 / Hash 原文。"""
            try:
                text = human_change_text(ext, mismatches, None)
                body = human_change_body(mismatches, limit=2)
                return text if not body else f"{text}（{body}）"
            except Exception:
                return ext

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
            tk.Label(row_frame, text=mismatch_summary(ext, mismatches), font=("微软雅黑", 8), bg=bg,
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
                        f.write(f"[{ext}]\n")
                        for key, bl_val, cur_val, extra in mismatches:
                            f.write(f"  - {key}: 基准={bl_val} → 当前={cur_val}")
                            if extra:
                                f.write(f" ({extra})")
                            f.write("\n")
                        f.write("\n")
                    if new_exts:
                        f.write("[新扩展名]\n")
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
        """切换全局锁定模式。
        修复(2026-11-15 I14)：锁定/解锁要逐个扩展名设 ACL（1284 项量级，
        同步执行可达数十秒），原在 Tk 回调里跑会冻结整个界面。现统一放到
        后台线程执行，完成后回主线程更新模式/状态/日志。"""
        if getattr(self, "_global_lock_worker_running", False):
            self._append_log("全局锁定/解锁正在处理中，请等待当前任务完成。", "warn")
            return
        if self._global_lock_mode:
            # 已锁定 → 请求解锁（需要确认）
            if not messagebox.askyesno(APP_NAME,
                "[解锁确认]\n\n"
                "当前处于全局锁定模式，所有扩展名注册表键均被ACL保护。\n"
                "解锁后，任何程序都可以修改文件关联。\n\n"
                "确定要解除全局锁定吗？"):
                return
            self._global_lock_worker_running = True
            self._update_status("正在解除全局锁定…")
            self._append_log("正在解除全局锁定（后台执行，界面保持响应）…", "info")

            def _do_unlock():
                res = {}
                try:
                    res["unlocked"] = self._unlock_all_extensions()
                    res["fail"] = getattr(self, "_lock_fail_count", (0, []))
                except Exception as e:
                    res["err"] = e
                try:
                    self.root.after(0, lambda: self._global_unlock_done(res))
                except Exception:
                    pass

            threading.Thread(target=_do_unlock, daemon=True).start()
            return
        # 未锁定 → 进入锁定模式
        if not messagebox.askyesno(APP_NAME,
            "[锁定确认]\n\n"
            "全局锁定将对所有已备份扩展名的注册表键设置ACL保护，\n"
            "仅允许SYSTEM/TI写入，阻止普通程序和管理员修改文件关联。\n\n"
            "锁定后如需安装新软件或修改默认打开方式，请先解锁。\n\n"
            "确定要启用全局锁定吗？"):
            return
        self._global_lock_worker_running = True
        self._update_status("正在启用全局锁定…")
        self._append_log("正在锁定全部扩展名（后台执行，界面保持响应）…", "info")

        def _do_lock():
            res = {}
            try:
                res["locked"] = self._lock_all_extensions()
                res["fail"] = getattr(self, "_lock_fail_count", (0, []))
                res["part"] = getattr(self, "_lock_partial_count", (0, []))
            except Exception as e:
                res["err"] = e
            try:
                self.root.after(0, lambda: self._global_lock_done(res))
            except Exception:
                pass

        threading.Thread(target=_do_lock, daemon=True).start()

    def _global_lock_done(self, res):
        """全局锁定完成（主线程收尾；后台线程绝不再碰界面）"""
        self._global_lock_worker_running = False
        err = res.get("err")
        if err is not None:
            self._append_log(f"全局锁定异常: {err}", "error")
            log_event("SYSTEM", "全局锁定", "异常", str(err))
            self._update_status("锁定未生效")
            self._refresh_global_lock_btn()
            self._refresh_home_hints()
            return
        locked_count = int(res.get("locked") or 0)
        # 只有真正锁上至少一个才进入"锁定模式"
        self._global_lock_mode = bool(locked_count)
        _fail, _fexts = res.get("fail") or (0, [])
        _part, _pexts = res.get("part") or (0, [])
        _suffix = ""
        if _fail:
            _suffix += f"（{_fail} 个完全失败: {'、'.join(_fexts[:5])}）"
        if _part:
            _suffix += f"（{_part} 个部分成功: {'、'.join(_pexts[:5])}）"
        if locked_count == 0:
            self._append_log(f"全局锁定未生效：没有任何扩展名被成功锁定{_suffix}", "error")
        else:
            self._append_log(f"全局锁定已启用，{locked_count} 个扩展名已锁定{_suffix}",
                             "success" if not (_fail or _part) else "warn")
        self._update_status("全局锁定中" if locked_count else "锁定未生效")
        self._refresh_global_lock_btn()
        self._refresh_home_hints()

    def _global_unlock_done(self, res):
        """解除全局锁定完成（主线程收尾）"""
        self._global_lock_worker_running = False
        err = res.get("err")
        if err is not None:
            self._append_log(f"解除全局锁定异常: {err}", "error")
            log_event("SYSTEM", "全局锁定", "解锁异常", str(err))
            self._update_status("正常监控中")
            self._refresh_global_lock_btn()
            self._refresh_home_hints()
            return
        unlocked = int(res.get("unlocked") or 0)
        self._global_lock_mode = False
        self._append_log(f"全局锁定已解除（实际解锁 {unlocked} 个扩展名）", "success")
        self._update_status("正常监控中")
        self._refresh_global_lock_btn()
        self._refresh_home_hints()

    def _refresh_global_lock_btn(self):
        """全局锁定按钮文字/配色随当前状态实时切换。
        修复(2026-11-15 I5)：主界面按钮已按用户要求改为「停止保护」，
        此处同时同步「异常修复」工具页入口文字，让当前是锁定还是解锁可见。"""
        try:
            _on = bool(getattr(self, "_global_lock_mode", False))
            btn = getattr(self, "_global_lock_btn", None)
            if btn is not None:
                if _on:
                    btn.config(text="解除全局锁定",
                               bg="#c0392b", fg="white",
                               activebackground="#e74c3c", activeforeground="white")
                else:
                    btn.config(text="全局锁定",
                               bg=self.C["btn"], fg=self.C["text"],
                               activebackground=self.C["nav_sel"], activeforeground=self.C["text"])
            _entry = getattr(self, "_global_lock_entry_btn", None)
            if _entry is not None:
                _entry.config(text="解除全局锁定（当前：已锁定）" if _on
                              else "全局锁定（当前：未锁定）")
        except Exception:
            pass

    def _lock_all_extensions(self):
        """锁定所有基准中的扩展名注册表键，返回真实锁定成功的数量。
        修复(2026-11-15)：此前丢弃 lock_all_protected_keys 的 (success,total)，
        个别扩展名 0/7 成功也计入成功，界面会报「已锁定 N 个」而实际一个都没锁。
        现按真实返回值分三档统计：全成功 / 部分成功 / 全失败。"""
        exts = list(self.baseline_mgr.baseline.keys())
        locked = 0
        partial = 0
        failed = 0
        failed_exts = []
        partial_exts = []
        for ext in exts:
            try:
                # 修复(Q1)：snap 的项是 {"value":..,"type":..} 字典，直接
                # snap.get(...) 会把 dict 当 ProgId 传给锁键函数导致路径失效；
                # 必须经 _get_prog_id_from_baseline 提取字符串值（10-17 实锤）
                snap = self.baseline_mgr.baseline.get(ext, {})
                prog_id = _get_prog_id_from_baseline(snap) if isinstance(snap, dict) else None
                ok_cnt, total, _dets = lock_all_protected_keys(ext, prog_id)
                if ok_cnt <= 0:
                    failed += 1
                    if len(failed_exts) < 8:
                        failed_exts.append(ext)
                elif ok_cnt < total:
                    partial += 1
                    if len(partial_exts) < 8:
                        partial_exts.append(f"{ext}({ok_cnt}/{total})")
                    locked += 1
                else:
                    locked += 1
            except Exception as e:
                failed += 1
                if len(failed_exts) < 8:
                    failed_exts.append(ext)
                logger.error(f"锁定 {ext} 失败: {e}")
        if failed or partial:
            logger.warning(f"全局锁定完成：成功 {locked}（其中部分成功 {partial}），失败 {failed}"
                           f"（失败项：{','.join(failed_exts)}；部分项：{','.join(partial_exts)}）")
        self._lock_fail_count = (failed, failed_exts)
        self._lock_partial_count = (partial, partial_exts)
        return locked

    def _unlock_all_extensions(self):
        """解锁所有扩展名注册表键，返回真实解锁成功的数量。
        修复(2026-11-15)：原先按「调用过就 +1」计数，0/7 成功也报「已解除 N 个」。"""
        exts = list(self.baseline_mgr.baseline.keys())
        unlocked = 0
        failed = 0
        failed_exts = []
        for ext in exts:
            try:
                # 修复(Q1)：同上，从基准提取 ProgId 字符串而非 dict
                snap = self.baseline_mgr.baseline.get(ext, {})
                prog_id = _get_prog_id_from_baseline(snap) if isinstance(snap, dict) else None
                ok_cnt, total, _dets = unlock_all_protected_keys(ext, prog_id)
                if ok_cnt > 0:
                    unlocked += 1
                else:
                    failed += 1
                    if len(failed_exts) < 8:
                        failed_exts.append(ext)
            except Exception as e:
                failed += 1
                if len(failed_exts) < 8:
                    failed_exts.append(ext)
                logger.error(f"解锁 {ext} 失败: {e}")
        if failed:
            self._append_log(f"已解除 {unlocked} 个扩展名的注册表锁定；{failed} 个失败"
                             f"（{'、'.join(failed_exts)}…）", "warn")
        else:
            self._append_log(f"已解除 {unlocked} 个扩展名的注册表锁定", "info")
        self._lock_fail_count = (failed, failed_exts)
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
        """执行单个修复动作，统一日志与状态反馈。
        修复(Q5)：此前忽略 fn 返回值，即使动作未实际执行（如追踪器为 None、
        集合本就为空）也一律报"已完成"——现按返回值区分：
          - 返回 (True, msg) / True   → 已完成 + msg
          - 返回 (False, msg) / False → 未执行/无效果 + msg
          - 返回 None                 → 兼容旧调用，默认报已完成"""
        try:
            r = fn()
            if isinstance(r, tuple) and len(r) == 2 and isinstance(r[0], bool):
                ok, msg = r
                if ok:
                    self._repair_set_status(f"{title} · 已完成" + (f"（{msg}）" if msg else ""))
                    self._append_log(f"[异常修复] {title} 已完成" + (f"（{msg}）" if msg else ""), "success")
                else:
                    self._repair_set_status(f"{title} · 未执行" + (f"（{msg}）" if msg else ""))
                    self._append_log(f"[异常修复] {title} 未执行" + (f"（{msg}）" if msg else ""), "warn")
            elif r is False:
                self._repair_set_status(f"{title} · 无效果（无可处理状态）")
                self._append_log(f"[异常修复] {title} 无效果（无可处理状态）", "warn")
            elif isinstance(r, int) and r >= 0:
                self._repair_set_status(f"{title} · 已完成（处理 {r} 项）")
                self._append_log(f"[异常修复] {title} 已完成（处理 {r} 项）", "success")
            else:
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
        """① 解除所有扩展名的注册表锁定（清除 Deny ACL 恢复可写）。
        修复(Q6)：注册表逐键解锁较慢，改后台线程执行，避免卡死 UI；
        完成后经 root.after 回主线程更新状态。"""
        if confirm and not messagebox.askyesno(APP_NAME, "确定要解除所有扩展名的注册表锁定吗？\n\n将清除所有被锁定扩展名在 UserChoice 等键上的 Deny ACL，恢复可写状态。"):
            return
        self._repair_set_status("正在解除注册表锁定（后台执行）…")

        def _worker():
            count = 0
            failed = 0
            for ext in list(self.baseline_mgr.baseline.keys()):
                try:
                    # 修复(Q1)：从基准提取 ProgId 字符串（snap 项为 dict）
                    snap = self.baseline_mgr.baseline.get(ext, {})
                    prog_id = _get_prog_id_from_baseline(snap) if isinstance(snap, dict) else None
                    ok_cnt, total, _ = unlock_all_protected_keys(ext, prog_id)
                    if ok_cnt > 0:
                        count += 1
                    else:
                        failed += 1
                except Exception as e:
                    failed += 1
                    logger.error(f"解锁 {ext} 失败: {e}")
            pt = self._repair_pt()
            if pt:
                pt._locked_exts.clear()
            if self._global_lock_mode:
                self._global_lock_mode = False
            self.root.after(0, lambda: self._repair_unlock_done(count, failed))

        def _repair_unlock_done(count, failed):
            self._repair_set_status(f"已解除 {count} 个扩展名的注册表锁定" + (f"（{failed} 个失败）" if failed else ""))
            self._append_log(f"[异常修复] 已解除 {count} 个扩展名的注册表锁定" + (f"，{failed} 个失败" if failed else ""),
                             "warn" if failed else "success")

        try:
            import threading
            threading.Thread(target=_worker, daemon=True).start()
        except Exception as e:
            self._repair_set_status(f"解锁任务启动失败: {e}")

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

    # ============ 一键检查并修复（常用修复主按钮） ============
    def _repair_all(self, win=None):
        """一键检查并修复：依次执行注册表锁定/篡改追踪/引擎/弹窗状态等全部修复"""
        if not messagebox.askyesno(APP_NAME,
            "[一键检查并修复]\n\n"
            "将依次执行：\n"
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
        messagebox.showinfo(APP_NAME, "一键检查并修复完成！\n\n各异常状态已重置，保护已恢复正常。")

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
            # 修复(Q7)：状态规范化——"失败/不可用/未知"等降级文案一律视为异常，
            # 此前仅排除"未知"，"NSudo不可用，无法提权到TI/SYSTEM"等会被误判为正常
            _degraded_markers = ("未知", "失败", "不可用", "未提权", "普通用户")
            priv_ok = (bool(priv_txt)
                       and not any(_m in priv_txt for _m in _degraded_markers)
                       and "TI/SYSTEM" in priv_txt)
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
                txt.insert(tk.END, f"\n\n存在 {len(mismatch_keys)} 项不一致，可到「扩展名」页更新基准，或到「异常诊断」页查看输出")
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
                _mism_real = [m for m in _mism
                              if m[0] not in ("new_progid_command", "invalid_association")]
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
                    if str(root_name) == "HKCR" and _priv.hkcu_is_remapped():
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
                label = human_item_label(key)
                bl_val = bl_item.get("value")
                if bl_item.get("read_ok", True) is False:
                    detail.insert("end", f"● {label}\n  基准：读取失败（权限不足/重映射盲区）\n", "warn")
                    continue
                cur_val, cur_type = read_cur(key, bl_item)
                # 校验值原文是 Windows 签的 base64 串，用户读不懂，只给一致/不一致
                _hash_item = (key == "userchoice_hash")
                bl_txt = "（系统校验值，不显示原文）" if _hash_item else ("（无）" if bl_val is None else str(bl_val))
                cur_txt = "（系统校验值，不显示原文）" if _hash_item else ("（无）" if cur_val is None else str(cur_val))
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
        """一键备份配置：打包 config/baseline/识别库/黑名单/防护记录 到用户选择的 zip"""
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
            # 修复(C2)：补入黑名单/黑名单历史文件（此前漏备份，恢复后黑名单丢失，
            # 被打击程序不再受控）。program_names.json 为可再生成识别库，仍纳入。
            for name in ("config.json", "baseline.json", "program_names.json",
                         "change_history.json", "process_blacklist.json",
                         "process_blacklist_history.json", "protector.log"):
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
        """从备份 zip 恢复配置（先备份当前，再解压覆盖；提示重启生效）。
        修复(C1)：备份包内路径为 userdata/xxx，此前直接 extractall(USERDATA_DIR)
        会解压到 userdata/userdata/xxx，恢复"成功"但文件未落在生效位置——改为
        按 userdata/ 前缀剥离后写入 USERDATA_DIR，并跳过 backup_info.txt 等非数据项。
        修复(C7)：更严格校验——拒绝符号链接/硬链接条目、拒绝超大条目与超量条目。"""
        try:
            import zipfile
            import posixpath as _pp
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
                infos = z.infolist()
                # 条目上限防护（防解压炸弹）
                if len(infos) > 10000:
                    raise IOError("备份包条目过多，疑似异常，已中止恢复")
                names = z.namelist()
                if not any(n.endswith("config.json") for n in names):
                    raise IOError("该备份包不包含 config.json，不是有效的配置备份")
                # 路径穿越防护：拒绝绝对路径与 .. 逃逸，只允许 userdata/ 前缀
                restored = 0
                skipped = 0
                for info in infos:
                    n = info.filename
                    if n.startswith("/") or ".." in _pp.normpath(n).split("/"):
                        raise IOError(f"备份包含非法路径条目: {n}，已中止恢复")
                    # 解压炸弹防护：单条目过大
                    if info.file_size > 256 * 1024 * 1024:
                        raise IOError(f"备份包含超大条目: {n}，已中止恢复")
                    # 仅恢复 userdata/ 下的数据项（跳过 backup_info.txt 等说明文件）
                    if not n.startswith("userdata/"):
                        skipped += 1
                        continue
                    rel = n[len("userdata/"):]
                    if not rel:
                        continue
                    target = os.path.join(USERDATA_DIR, rel.replace("/", os.sep))
                    # 防嵌套逃逸（剥前缀后仍含 .. 视为非法）
                    norm_rel = _pp.normpath(rel)
                    if norm_rel.startswith("..") or _pp.isabs(norm_rel):
                        raise IOError(f"备份包含非法路径条目: {n}，已中止恢复")
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with z.open(info) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    restored += 1
                if restored == 0:
                    raise IOError("备份包中没有可恢复的 userdata 数据项")
            # 恢复后重载内存配置与基准
            try:
                self.baseline_mgr.load()
                self._refresh_locked_ext_list()
                self._cfg_refresh_overview()
            except Exception as e:
                logger.warning(f"恢复后重载配置失败: {e}")
            self._cfg_status.config(
                text=f"已从备份恢复配置（恢复{restored}项，跳过说明文件{skipped}项），建议重启程序使全部设置生效（当前内存已重载）", fg=self.C["success"])
            self._append_log(f"已从备份恢复配置: {path}（恢复{restored}项）", "success")
        except Exception as e:
            self._cfg_status.config(text=f"恢复失败: {e}", fg=self.C["error"])
            messagebox.showerror(APP_NAME, f"恢复失败: {e}")

    def _cfg_export_lists(self):
        """导出白名单/黑名单/锁定配置为 JSON（用于迁移）。
        修复(C3)：黑名单真实来源是 process_blacklist.json（ProcessEnforcer 实例），
        此前只导出 config.blacklist_programs（历史残留字段），导入导出两套数据源
        不一致导致黑名单迁移丢失——现合并两处来源导出。"""
        try:
            cfg = self.baseline_mgr.config or {}
            black_progs = list(cfg.get("blacklist_programs", []) or [])
            # 合并 process_blacklist.json 中的真实黑名单
            try:
                _bl_path = os.path.join(USERDATA_DIR, "process_blacklist.json")
                if os.path.exists(_bl_path):
                    with open(_bl_path, "r", encoding="utf-8") as _f:
                        _bl_data = json.load(_f)
                    if isinstance(_bl_data, dict):
                        for _b in (_bl_data.get("blacklist", []) or []):
                            if _b not in black_progs:
                                black_progs.append(_b)
            except Exception:
                pass
            payload = {
                "export_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "app_version": APP_VERSION,
                "whitelist_exts": cfg.get("whitelist_exts", []),
                "whitelist_programs": cfg.get("whitelist_programs", []),
                "blacklist_programs": black_progs,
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
        """导入白名单/黑名单/锁定配置 JSON（合并导入，不删除现有项）。
        修复(C3)：除写入 config.blacklist_programs 外，同步写入
        process_blacklist.json（ProcessEnforcer 的真实数据源），
        保证导入后设置页/监控/猎杀即刻生效。"""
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
            for key in ("whitelist_exts", "whitelist_programs"):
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
            # 黑名单：config 字段 + process_blacklist.json 双写
            black_vals = payload.get("blacklist_programs", []) or []
            cur_bl = cfg.setdefault("blacklist_programs", [])
            for v in black_vals:
                if v not in cur_bl:
                    cur_bl.append(v)
            if black_vals and getattr(self, "process_enforcer", None) is not None:
                try:
                    for v in black_vals:
                        self.process_enforcer._blacklist.add(v)
                    self.process_enforcer._save()
                except Exception:
                    pass
            self.baseline_mgr.save_config()
            self._cfg_refresh_overview()
            self._cfg_status.config(
                text=f"导入完成（合并方式）: 白名单扩展名{len(cfg.get('whitelist_exts', []))}个 / 白名单程序{len(cfg.get('whitelist_programs', []))}个 / 黑名单{len(cur_bl)}个 / 锁定{len(locked)}个",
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
        # 严格校验：复用 _validate_baseline_data（与首启导入同一套规则）
        try:
            valid_exts = _validate_baseline_data(data)
        except ValueError as _ve:
            messagebox.showerror(APP_NAME, str(_ve))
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
            # 修复(2026-11-15 L10)：统一走 _ui_post，Tk 不可用时退队列而非丢回调
            self._ui_post(lambda: self._show_notification(
                ext, mismatches, recover_result, extra_timeout, ask_first))
            return

        # 持续篡改模式：静默恢复到基准（保留篡改历史以便后续升级强锁），不弹窗
        if self.monitor is not None and self.monitor.persistent_tracker.is_persistent(ext):
            self._append_log(f"{ext} 处于持续篡改观察中，静默恢复且不弹窗", "warn")
            self._recover_async(ext, mismatches, "持续篡改观察")
            return

        mode = self.baseline_mgr.config.get("operation_mode", "normal")
        if mode == "paused":
            # 用户主动暂停保护：不做恢复（避免"我暂停了它还在动"的困惑），仅记录
            self._append_log(f"{ext} 暂停保护模式已启用，检测到更改但不恢复、不提醒。", "warn")
            return
        if mode in ("quiet", "game", "demo", "silent"):
            # 修复(2026-11-15)：这些模式此前只写一条"继续静默阻止"日志就 return，
            # 篡改值原样保留，实际什么都没阻止。现真正静默恢复到基准（后台线程）。
            self._append_log(f"{ext} 当前运行模式={mode}，静默恢复到基准（不弹窗）", "warn")
            self._recover_async(ext, mismatches, f"运行模式={mode}")
            return

        # 检查是否弹窗
        show_popup = self.baseline_mgr.config.get("show_popup", True)
        if not show_popup:
            self._append_log(f"{ext} 检测到更改，静默恢复到基准（弹窗已关闭）", "warn")
            self._recover_async(ext, mismatches, "弹窗已关闭")
            return

        # 检查是否暂停弹窗（用户点过"关闭1分钟"，语义=1分钟内静默阻止）
        if time.time() < self._popup_paused_until:
            self._append_log(f"{ext} 弹窗暂停中，静默恢复到基准", "warn")
            self._recover_async(ext, mismatches, "弹窗暂停")
            return

        # 白名单检查：白名单扩展名或白名单程序 → 自动允许
        whitelist_exts = self.baseline_mgr.config.get("whitelist_exts", [])
        whitelist_programs = self.baseline_mgr.config.get("whitelist_programs", [])
        # 识别篡改者
        _tamperer_for_whitelist = None
        _tamperer_cur_val = None
        for key, bl_val, cur_val, _ in mismatches:
            if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and cur_val:
                _tamperer_cur_val = cur_val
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
            pass  # 修复(2026-11-15 L12)：同意仅当轮生效，由监控线程每轮清空
            return
        # 检查程序白名单
        # 修复(2026-11-15 I3)：此前「ProgId 显示名整词命中」(_wl_allow) 即放行，
        # 且与 exe 命中是 or 关系——攻击者注册显示名撞白名单的 ProgId 即可绕过。
        # 现唯一放行依据是「ProgId 的 command 实际指向的 exe 命中白名单」；
        # 显示名命中只用于日志说明，不再单独构成放行。
        _wl_exe_name = ""
        _wl_stem = ""
        try:
            if _tamperer_cur_val:
                _p2p = progid_to_path(_tamperer_cur_val)
                if _p2p:
                    _wl_exe_name = os.path.basename(str(_p2p).strip().strip('"'))
                    _wl_stem = _wl_exe_name.rsplit(".", 1)[0] if "." in _wl_exe_name else _wl_exe_name
        except Exception:
            _wl_exe_name = ""
            _wl_stem = ""
        _wl_normset = set()
        try:
            for _it in (whitelist_programs or []):
                _sv = str(_it or "").strip().strip('"').lower()
                if not _sv:
                    continue
                _wl_normset.add(_sv)
                _wl_base = os.path.basename(_sv.replace("/", "\\"))
                if _wl_base:
                    _wl_normset.add(_wl_base)
                    if "." in _wl_base:
                        _wl_normset.add(_wl_base.rsplit(".", 1)[0])
        except Exception:
            _wl_normset = set()
        _wl_exe_hit = bool(_wl_exe_name and _wl_normset and (
            _wl_exe_name.lower() in _wl_normset
            or (_wl_stem and _wl_stem.lower() in _wl_normset)))
        _wl_name_hint = False
        try:
            _wl_show = _tamperer_autoallow_name(_tamperer_cur_val)
            _wl_name_hint = bool(_wl_show and _tamperer_for_whitelist
                                 and _wl_show == _tamperer_for_whitelist)
        except Exception:
            _wl_name_hint = False
        if _wl_exe_hit:
            self.baseline_mgr.update_extension(ext)
            self.engine.clear_cooldown(ext)
            self.engine.allowed_this_cycle.add(ext)
            if self.monitor is not None:
                self.monitor.persistent_tracker.clear_ext_history(ext)
            self._append_log(f"{ext} 被白名单程序[{_wl_exe_name}]更改，自动允许", "success")
            return
        if _wl_name_hint:
            self._append_log(
                f"{ext} 篡改者[{_tamperer_for_whitelist}]显示名命中白名单，"
                f"但其可执行文件不是白名单程序，不自动放行（防 ProgId 命名伪造）", "warn")
        _tamperer_for_whitelist = None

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
                # 修复(2026-11-15 L13)：原 `items[0][1] and None` 是恒为 None（或空列表）
                # 的脏表达式，纯属笔误；篡改者名由下方循环从未被改值推断。
                tamperer_name = None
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
                    label = human_item_label(key)
                    changes.append({"item": label, "old": str(bl_val), "new": str(cur_val)})
                s, f, _ = recover_result
                result = _result_of_recover(s, f)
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
                    label = human_item_label(key)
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
                    label = human_item_label(key)
                    changes.append({"item": label, "old": str(bl_val), "new": str(cur_val)})
                s, f, _ = recover_result
                result = _result_of_recover(s, f)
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
                # 同意后被系统（商店/系统默认应用）改回：短期不再弹窗，只静默恢复，
                # 避免"同意→15秒后又弹→再同意"的死循环
                _su = self._suppress_until.get(ext, 0)
                if _su and _su > time.time():
                    self._append_log(
                        f"{ext} 刚被系统改回，{int(_su - time.time())}秒内静默恢复、不再弹窗", "info")
                    if self.monitor is not None:
                        def _suppressed_recover(_ext=ext, _mm=mismatches):
                            try:
                                self.monitor._recover_with_verify(_ext, _mm)
                            except Exception:
                                pass
                        threading.Thread(target=_suppressed_recover, daemon=True).start()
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
            label = human_item_label(key)
            changes_for_history.append({"item": label, "old": str(bl_val), "new": str(cur_val)})

        def on_consent(extension):
            # 修复(F4/#8)：同意前 TOCTOU 重验——弹窗展示后到点击同意之间值若被
            # 再次改写，固化=把攻击者二次写入的值固化成基准。重读当前值，与
            # 弹窗展示的 cur_val 不一致时不固化基准、不解除锁定，转监控继续处理。
            try:
                if self.monitor is not None and mismatches:
                    _shown = {(k, str(v)) for k, b, v, _ in mismatches
                              if k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and v}
                    if _shown:
                        _now_mm = self.monitor.engine.check_extension(extension)
                        _now = {(k, str(v)) for k, b, v, _ in _now_mm
                                if k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and v}
                        if _now != _shown:
                            self._append_log(
                                f"{extension} 同意时值已再次变化，本次同意不生效"
                                f"（防 TOCTOU 固化攻击值），监控将继续处理", "warn")
                            log_event(extension, "更改", "同意失效",
                                      "TOCTOU:弹窗展示后值已变化，未固化基准")
                            try:
                                self._popup_count[extension] = self._popup_count.get(extension, 0) + 1
                            except Exception:
                                pass
                            return
            except Exception:
                pass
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
            pass  # 修复(2026-11-15 L12)：同意仅当轮生效，由监控线程每轮清空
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
                        # 同意后 10 秒内又被改回（Windows/商店强制回写）：
                        # 不再弹窗轰炸，改成 5 分钟静默恢复
                        if _vd == "未通过":
                            self._suppress_until[_ext] = time.time() + 300
                            log_event(_ext, "更改", "系统改回",
                                      "同意后被系统改回，5分钟内静默恢复、不再弹窗")
                            if self.monitor is not None:
                                try:
                                    _mm = self.monitor.engine.check_extension(_ext)
                                    self._recover_async(_ext, _mm, "同意后被系统改回")
                                except Exception:
                                    pass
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
                # 监控线程可能已在停止流程中被置空；这里必须安全兜底，否则
                # 用户关闭通知后仍能触发 NoneType 访问并把保护链路打断。
                self._handle_timeout_recovery(toast)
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
                result = _result_of_recover(s, f)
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
                    # 同 on_close 竞态修复：先恢复再移除待弹窗标记；如果监控线程已断开，
                    # 仅清理待询问标记，不再访问已销毁的 monitor。
                    if self.monitor is None:
                        if self._pending_ask is not None:
                            self._pending_ask.discard(extension)
                        self._append_log(f"{extension} 关闭弹窗前监控已停止，已跳过自动恢复。", "warn")
                    else:
                        # 修复(2026-11-15)：恢复改后台线程，避免 Tk 回调里同步跑
                        # 最长约10秒的验证子进程把界面冻住
                        if self._pending_ask is not None:
                            self._pending_ask.discard(extension)
                        self._recover_async(extension, toast.mismatches, "弹窗暂停1分钟",
                                            ok_text=f"{extension} 已恢复为基准关联（弹窗暂停1分钟）。")
                except Exception as e:
                    self._append_log(f"{extension} 暂停时恢复异常: {e}", "error")
            self._append_log(f"{extension} 弹窗已关闭1分钟，期间静默阻止", "warn")
            log_event(extension, "弹窗", "暂停1分钟", "用户选择关闭弹窗1分钟")

        def on_forever(extension):
            """永久关闭：该扩展名永久忽略（加入白名单），不再弹窗与阻止
            修复(F4/#8)：同 on_consent——永久忽略同样会固化基准，先做
            TOCTOU 重验，值已变化则不固化（避免把二次写入的攻击值白名单化）。"""
            try:
                if self.monitor is not None and mismatches:
                    _shown = {(k, str(v)) for k, b, v, _ in mismatches
                              if k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and v}
                    if _shown:
                        _now_mm = self.monitor.engine.check_extension(extension)
                        _now = {(k, str(v)) for k, b, v, _ in _now_mm
                                if k in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and v}
                        if _now != _shown:
                            self._append_log(
                                f"{extension} 永久忽略时值已再次变化，本次忽略不生效"
                                f"（防 TOCTOU），监控将继续处理", "warn")
                            log_event(extension, "更改", "永久忽略失效",
                                      "TOCTOU:弹窗展示后值已变化，未白名单化")
                            return
            except Exception:
                pass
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

    def _ui_post(self, fn):
        """把回调安全投递到主线程执行（修复 2026-11-15 L10）。
        非主线程优先用 root.after(0, ...)（Tk 事实标准做法）；若 Tk 暂不可用
        （窗口销毁中/解释器退出）则退回内部队列，由主线程 _ui_pump 取出执行，
        避免回调被静默丢弃，也避免子线程直接触碰控件。"""
        if threading.current_thread() is threading.main_thread():
            try:
                fn()
            except Exception:
                pass
            return
        try:
            self.root.after(0, fn)
            return
        except Exception:
            pass
        try:
            _q = getattr(self, "_ui_queue", None)
            if _q is None:
                _q = queue.Queue()
                self._ui_queue = _q
            _q.put(fn)
        except Exception:
            pass

    def _ui_pump(self):
        """主线程定时器：执行 _ui_queue 中未能通过 after 投递的回调（每 50ms）"""
        _q = getattr(self, "_ui_queue", None)
        if _q is not None:
            for _ in range(200):
                try:
                    _fn = _q.get_nowait()
                except Exception:
                    break
                try:
                    _fn()
                except Exception:
                    pass
        try:
            self.root.after(50, self._ui_pump)
        except Exception:
            pass

    def _append_log(self, msg, level="info"):
        # 线程安全：非主线程统一经 _ui_post 投递到主线程（修复 2026-11-15 L10）
        if threading.current_thread() is not threading.main_thread():
            self._ui_post(lambda: self._append_log(msg, level))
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


__all__ = [
    'MainWindow',
]
