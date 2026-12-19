"""OPSTcontroller 主窗口 MainWindow（各页面为其内部 _pages 帧，保守不拆类）。"""
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# （由 extension_protector.py 保守拆分而来；本模块为自动生成分层文件）
import winreg
import json
import copy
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
from engine import _progid_is_usable  # 2026-11-28：下划线符号不进 star-import
from engine import set_locks_disabled  # 0.8.15：退出期禁止新增加锁（R-07）
import autostart as _autostart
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
        self._setup_dialog_open = False
        self._baseline_setup_pending = False
        self._lock_unlockable_exts = LOCK_UNLOCKABLE_EXTS
        self.baseline_mgr = BaselineManager()
        self.change_history = ChangeHistoryManager(USER_DATA_DIR)
        self.change_history.set_audit_level(self.baseline_mgr.config.get("audit_level", "detailed"))
        self.engine = ProtectionEngine(self.baseline_mgr)
        self.monitor = None
        self.active_toasts = []  # 当前活动的通知列表
        self._popup_queue = []   # 单个模式下的弹窗队列：[(ext, mismatches, recover_result, extra_timeout, ask_first), ...]
        self._autostart_pending = {}
        self._pending_autostart_ids = set()
        self._autostart_toast = None
        self._popup_queue_active = False  # 队列是否正在处理（有弹窗显示中）
        self._popup_last_reason = None    # 上一个弹窗关闭原因："consent"/"timeout"
        self._popup_timeout_reset_after = None  # 2s短超时恢复到正常配置的计时器
        self._pending_ask = set()  # 先询问模式：正在等待用户决定的扩展名集合（防重复弹窗）
        self._recovering = set()   # 已派发后台恢复的扩展名（防并发写同一注册表项）
        self._recovering_lock = threading.Lock()
        self._popup_count = {}  # ext -> 连续弹窗未同意次数（弹窗骚扰上限）
        # 规格(2026-11-20)：重复修改判定——"确认并恢复后，同一扩展名再次被改"累计
        self._consent_seen = {}    # ext -> 曾确认过（1）
        self._repeat_count = {}    # ext -> 确认后再次被篡改的次数
        self._agg_toast = None     # 第 5 个及以后的弹窗统一收纳进这个聚合弹窗
        self._agg_map = {}         # ext -> (mismatches, recover_result, tamperer)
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
        # 0.8.10（审查 P1-02）：全局锁定状态必须从 config 恢复，否则重启后
        # UI 显示"未锁定"而实际 ACL 仍在（或反过来），状态与实际不一致。
        self._global_lock_mode = bool(
            (getattr(self, "baseline_mgr", None) and
             (self.baseline_mgr.config or {}).get("global_lock_enabled", False)) or False)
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
        # 启动异常提示（规格 §四.2：仅异常类，走应用内通知，不弹模态框）
        try:
            self.root.after(300, self._startup_notices)
        except Exception:
            pass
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
                    self._append_log("收到退出信号，正在关闭...", "warn")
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
            self.baseline_mgr.save_config()  # persist-best-effort：退出路径，失败也已无处提示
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
        # 全局「启动保护 / 停止保护」：放在顶部标题栏，切到任何页面都能看到。
        # 原按钮只在「状态」页右栏，用户反馈找不到启动入口。
        _hbtn = dict(font=("微软雅黑", 9, "bold"), fg="#FFFFFF", relief="flat",
                     bd=0, padx=12, pady=3, cursor="hand2")
        self._header_stop_btn = tk.Button(
            header, text="停止保护", command=self._stop_protection,
            bg="#8E3B36", activebackground="#A3453E", state="disabled", **_hbtn)
        self._header_start_btn = tk.Button(
            header, text="启动保护", command=self._start_protection,
            bg="#2F7D5A", activebackground="#39946B", **_hbtn)
        self._header_stop_btn.pack(side="right", padx=(0, 8), pady=10)
        self._header_start_btn.pack(side="right", padx=(0, 8), pady=10)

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
        # 规格(2026-11-20)：完整移除「异常修复」菜单项及其下属子功能
        for key, text in [("home", "状态"), ("exts", "扩展名·默认应用"),
                          ("autostart", "自启动锁定"),
                          ("history", "防护记录"),
                          ("settings", "设置·配置与备份"), ("about", "关于")]:
            item = self._make_nav_item(nav, key, text)
            item.pack(fill="x", padx=8, pady=2)

        nav_bottom = tk.Frame(nav, bg=self.C["nav"])
        nav_bottom.pack(side="bottom", fill="x", pady=14)
        tk.Label(nav_bottom, text="关闭窗口 = 后台常驻",
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["nav"],
                 anchor="w", padx=16).pack(fill="x")
        tk.Label(nav_bottom, text="完全退出：设置页最上方「完全退出程序」按钮",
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
        # 扩展名默认应用已合并为同一张卡片（锁定工具与受保护默认应用列表）
        self._build_page_exts(content)
        self._build_page_autostart(content)
        self._build_page_history(content)
        # 规格(2026-11-20)：异常修复页整页不再构建（菜单项已移除）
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
        if key == "autostart":
            self._autostart_load()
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
            self._append_log("当前权限不足，进程自我保护不可用", "warn")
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
        tk.Label(win, text="搜索并选择程序，双击或点击确定",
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
        tk.Label(win, text=f"共 {len(ordered)} 个候选，包含本机已安装程序和当前运行进程",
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
        out_head = tk.Frame(out_card, bg=self.C["card"])
        out_head.pack(fill="x", padx=16, pady=(10, 2))
        tk.Label(out_head, text="保护输出", font=("微软雅黑", 11, "bold"),
                 fg=self.C["text"], bg=self.C["card"], anchor="w"
                 ).pack(side="left")
        tk.Button(out_head, text="清屏", command=self._clear_log_display,
                  font=("微软雅黑", 8), fg=self.C["text2"], bg=self.C["btn"],
                  activebackground=self.C["btn_hover"], activeforeground=self.C["text"],
                  relief="flat", bd=0, padx=10, pady=2, cursor="hand2"
                  ).pack(side="right")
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
        # 规格(2026-11-20 §四.1)：更新入口及相关实现已整体移除
        # 主界面底部只保留基准/扫描/历史入口；「停止保护」已固定在顶部标题栏，
        # 底部不再重复放置，避免同一功能出现两个入口。
        self._global_lock_btn = None
        self._flow_wrap(op_col, op_btns, gap=6)

    # ---------- 页面：扩展名 ----------
    def _build_page_exts(self, parent):
        page = tk.Frame(parent, bg=self.C["bg"])
        self._pages["exts"] = page
        self._mk_page_header(page, "扩展名·默认应用", "锁定扩展名默认打开方式 · 配置自动保存")
        body = self._mk_scroll_container(page)

        # ============ 单扩展名锁定 + 受保护默认应用列表（合并为一张卡片） ============
        lock_card, lock_cb = self._mk_card(
            body, "扩展名默认应用锁定",
            "输入扩展名或从列表选择，锁定/解除锁定默认打开方式；下方列出全部受保护扩展名")

        self._ext_info_var = tk.StringVar(value="保护扩展名：—\n基准模式：—\n基准时间：—")
        tk.Label(lock_cb, textvariable=self._ext_info_var, font=("微软雅黑", 9),
                 fg=self.C["text2"], bg=self.C["card"], anchor="w", justify="left"
                 ).pack(fill="x", pady=(0, 4))

        # ---- 顶部：目标扩展名 + 锁定操作 ----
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
                                            values=_common_exts, font=("微软雅黑", 9), width=22)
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

        # ---- 当前程序信息 + 锁定按钮 ----
        core = tk.Frame(lock_cb, bg=self.C["card"])
        core.pack(fill="x", pady=4)
        left_ops = tk.Frame(core, bg=self.C["card"])
        left_ops.pack(side="left", padx=(0, 12))
        self._mk_button(left_ops, "锁定为当前程序", self._lock_ext_pick_current,
                        kind="primary").pack(fill="x", pady=2)
        self._mk_button(left_ops, "锁定为其他程序", self._lock_ext_pick_other).pack(fill="x", pady=2)
        info = tk.Frame(core, bg=self.C["card"], highlightbackground=self.C["card_border"],
                        highlightthickness=1)
        info.pack(side="left", fill="both", expand=True)
        tk.Label(info, text="当前选中程序", font=("微软雅黑", 8), fg=self.C["text3"],
                 bg=self.C["card"], anchor="w").pack(fill="x", padx=10, pady=(5, 0))
        self._lock_cur_name = tk.Label(info, text="未选择程序", font=("微软雅黑", 11, "bold"),
                                       fg=self.C["text"], bg=self.C["card"], anchor="w")
        self._lock_cur_name.pack(fill="x", padx=10, pady=(1, 2))
        tk.Label(info, text="程序路径", font=("微软雅黑", 8), fg=self.C["text3"],
                 bg=self.C["card"], anchor="w").pack(fill="x", padx=10)
        self._lock_cur_path = tk.Label(info, text="", font=("微软雅黑", 8),
                                       fg=self.C["text2"], bg=self.C["card"],
                                       anchor="w", justify="left")
        self._lock_cur_path.pack(fill="x", padx=10, pady=(1, 5))
        self._lock_full_path = ""
        self._lock_cur_path.bind("<Enter>", self._lock_tooltip_show)
        self._lock_cur_path.bind("<Leave>", self._lock_tooltip_hide)
        self._lock_tooltip_win = None

        # ---- 嵌入受保护扩展名的默认应用列表（统计/搜索/列表/解绑） ----
        self._build_page_defapps(lock_cb, embed=True)

        # 底部状态提示（复用默认应用列表已创建的状态标签）
        self._lock_ext_status = getattr(self, "_defapps_status", None)
        if self._lock_ext_status is None:
            self._lock_ext_status = tk.Label(lock_cb, text="", font=("微软雅黑", 9),
                                             fg=self.C["text2"], bg=self.C["card"],
                                             anchor="w", justify="left")
            self._lock_ext_status.pack(fill="x", pady=(2, 4))
        self._defapps_status = self._lock_ext_status
        self._lock_row_map = {}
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
                self._lock_cur_path.config(text="系统默认打开方式，未锁定")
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
                self._lock_cur_path.config(text="商店应用，无文件路径")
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
                self._lock_ext_status.config(text="请先输入目标扩展名，例如 .txt", fg=self.C["warn"])
                return
            if ext.lower() in self._lock_unlockable_exts:
                self._lock_ext_status.config(
                    text=f"扩展名 {ext} 属于系统/可执行类，不支持锁定", fg=self.C["error"])
                return
            progid = get_prog_id(ext)
            if not progid:
                self._lock_ext_status.config(
                    text=f"扩展名 {ext} 当前为系统默认，没有自定义打开方式，"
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
                self._lock_ext_status.config(text="请先输入目标扩展名，例如 .txt", fg=self.C["warn"])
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
            self._lock_ext_status.config(text="扩展名格式错误，应以 . 开头", fg=self.C["warn"])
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
        # P1-3：锁定目标会成为 TI 写回的机器级关联，入口处先按同一口径校验，
        # 避免保存一个运行期必然被 _recover_locked 拒绝的目标。
        try:
            _safe_t, _why_t = is_safe_lock_target_value(
                path, hkcu_root=hkcu_interactive_handle(),
                trusted_publishers=(self.baseline_mgr.config or {}).get(
                    "trusted_publishers", []) or [])
        except Exception as _e:
            _safe_t, _why_t = False, f"校验异常({_e})"
        if not _safe_t:
            self._lock_ext_status.config(
                text=f"锁定目标不可信，已拒绝: {_why_t}", fg=self.C["error"])
            return
        try:
            cfg = self.baseline_mgr.config
            old_config = copy.deepcopy(cfg)
            locked = cfg.setdefault("locked_defaults", {})
            is_update = ext in locked
            if is_update and str(locked[ext]).lower() == path.lower():
                self._lock_ext_status.config(
                    text=f"{ext} 已锁定为 {self._lock_target_name(path)}，无需重复锁定",
                    fg=self.C["warn"])
                return
            locked[ext] = path
            if not self.baseline_mgr.save_config(previous_config=old_config):
                raise OSError("锁定配置保存失败，已回滚，未应用锁定")
            # 修复(2026-11-17 P2)：基准同步挪到"锁定已落实"之后，避免把未落实锁定的
            # 当前状态写成新基准（原来顺序相反）。
            # 修复(2026-11-17 P2)：MainWindow 并没有 _recover_locked 方法，真正实现是
            # ProtectionEngine._recover_locked；原来调用必然 AttributeError 被吞，
            # 锁定从未真正落地，紧接着却把"未落实锁定的当前状态"写成新基准，
            # 监控从此无差异可比。现改为经 engine 调用，并把基准同步挪到锁定之后。
            try:
                if self.engine is None:
                    raise RuntimeError("引擎未启动，锁定立即应用跳过")
                _ok, fcnt, det = self.engine._recover_locked(ext, path)
                if fcnt:
                    logger.warning(f"锁定 {ext} 立即应用部分失败: "
                                   f"{'; '.join(d for d in det if '失败' in d or '异常' in d)}")
            except Exception as e:
                logger.warning(f"锁定 {ext} 立即应用异常: {e}")
            try:
                if not self.baseline_mgr.update_extension(ext, reason="锁定设置"):
                    raise RuntimeError("基准保存失败，已回滚旧基准")
            except Exception as e:
                logger.warning(f"锁定 {ext} 后同步基准失败: {e}")
                self._lock_ext_status.config(
                    text=f"锁定已应用，但基准同步失败: {e}", fg=self.C["error"])
                self._append_log(f"锁定 {ext} 后同步基准失败: {e}", "error")
                return
            self._refresh_locked_ext_list()
            name = self._lock_target_name(path)
            verb = "已更新锁定目标" if is_update else "已锁定"
            self._lock_ext_status.config(
                text=f"{verb} {ext} → {name}，路径: {path}",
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
        """兼容旧列表选中回调（新界面使用 Treeview）。"""
        return

    def _refresh_locked_ext_list(self):
        """锁定列表由 `_build_page_defapps` 的 Treeview 统一刷新。"""
        try:
            if hasattr(self, "_defapps_tv"):
                self._defapps_load()
        except Exception:
            pass

    def _lock_ext_read_current(self):
        """读取输入扩展名当前的默认打开方式"""
        ext = self._lock_ext_entry.get().strip().lower()
        if not ext.startswith("."):
            self._lock_ext_status.config(text="请输入扩展名，以 . 开头，例如 .txt", fg=self.C["warn"])
            return
        try:
            progid = get_prog_id(ext)
            if progid:
                name, _ = identify_tamperer(progid)
                self._lock_ext_status.config(
                    text=f"扩展名 {ext} 当前默认: {progid}" + (f"（{name}）" if name else ""),
                    fg=self.C["text2"])
            else:
                self._lock_ext_status.config(text=f"扩展名 {ext} 当前为系统默认，无 UserChoice 记录", fg=self.C["text2"])
        except Exception as e:
            self._lock_ext_status.config(text=f"读取失败: {e}", fg=self.C["error"])

    def _lock_ext_default(self):
        """锁定输入扩展名当前的默认打开方式：写入文件配置并同步基准"""
        ext = self._lock_ext_entry.get().strip().lower()
        if not ext.startswith("."):
            self._lock_ext_status.config(text="请输入扩展名，例如 .txt", fg=self.C["warn"])
            return
        try:
            progid = get_prog_id(ext)
            if not progid:
                self._lock_ext_status.config(
                    text=f"扩展名 {ext} 没有可锁定的默认应用，请先在系统中设置默认打开方式", fg=self.C["warn"])
                return
            # P1-3：与 _recover_locked 同口径，拒绝不可信的 ProgId/命令。
            try:
                _safe_t, _why_t = is_safe_lock_target_value(
                    progid, hkcu_root=hkcu_interactive_handle(),
                    trusted_publishers=(self.baseline_mgr.config or {}).get(
                        "trusted_publishers", []) or [])
            except Exception as _e:
                _safe_t, _why_t = False, f"校验异常({_e})"
            if not _safe_t:
                self._lock_ext_status.config(
                    text=f"默认应用不可信，已拒绝锁定: {_why_t}", fg=self.C["error"])
                return
            cfg = self.baseline_mgr.config
            old_config = copy.deepcopy(cfg)
            locked = cfg.setdefault("locked_defaults", {})
            is_update = ext in locked
            if is_update:
                if locked[ext].lower() == progid.lower():
                    self._lock_ext_status.config(
                        text=f"{ext} 已锁定为 {progid}，无需重复锁定", fg=self.C["warn"])
                    return
            locked[ext] = progid
            if not self.baseline_mgr.save_config(previous_config=old_config):
                raise OSError("锁定配置保存失败，已回滚")
            # 同步基准：锁定值成为恢复目标
            try:
                if not self.baseline_mgr.update_extension(ext, reason="锁定设置"):
                    raise RuntimeError("基准保存失败，已回滚旧基准")
            except Exception as e:
                logger.warning(f"锁定 {ext} 后同步基准失败: {e}")
                self._lock_ext_status.config(
                    text=f"配置已保存，但基准同步失败: {e}", fg=self.C["warn"])
                self._refresh_locked_ext_list()
                self._append_log(f"锁定 {ext} → {progid} 配置已保存，基准同步失败: {e}", "warn")
                return
            self._refresh_locked_ext_list()
            name, _ = identify_tamperer(progid)
            verb = "已更新锁定目标" if is_update else "已锁定"
            self._lock_ext_status.config(
                text=f"{verb} {ext} → {progid}，{name or '未知软件'}", fg=self.C["success"])
            self._append_log(f"{verb}扩展名默认应用: {ext} → {progid}", "success")
        except Exception as e:
            self._lock_ext_status.config(text=f"锁定失败: {e}", fg=self.C["error"])

    def _lock_ext_unlock(self):
        """解除选中的扩展名锁定项"""
        ext = None
        if getattr(self, "_defapps_row", None):
            ext = self._defapps_row[0]
        if not ext:
            self._lock_ext_status.config(text="请先在列表中选中要解除锁定的扩展名", fg=self.C["warn"])
            return
        try:
            cfg = self.baseline_mgr.config
            old_config = copy.deepcopy(cfg)
            locked = cfg.get("locked_defaults", {}) or {}
            if ext in locked:
                del locked[ext]
                if not self.baseline_mgr.save_config(previous_config=old_config):
                    raise OSError("解锁配置保存失败，已回滚")
                # 解锁后同步基准为当前实际关联，恢复普通保护
                try:
                    if not self.baseline_mgr.update_extension(ext, reason="锁定解锁"):
                        raise RuntimeError("基准保存失败")
                except Exception as e:
                    logger.warning(f"解锁 {ext} 后同步基准失败: {e}")
                    self._lock_ext_status.config(
                        text=f"解锁配置已保存，但基准同步失败: {e}", fg=self.C["warn"])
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
            old_config = copy.deepcopy(cfg)
            locked = cfg.get("locked_defaults", {}) or {}
            if not locked:
                self._lock_ext_status.config(text="当前没有已锁定的扩展名", fg=self.C["text2"])
                return
            exts = list(locked.keys())
            locked.clear()
            if not self.baseline_mgr.save_config(previous_config=old_config):
                raise OSError("解锁配置保存失败，已回滚")
            synced = self.baseline_mgr.update_selected_extensions(exts)
            sync_fail = [] if synced == len(exts) else [f"整批基准保存失败({synced}/{len(exts)})"]
            self._refresh_locked_ext_list()
            if sync_fail:
                self._lock_ext_status.config(
                    text=f"已解锁 {len(exts)} 个扩展名，{len(sync_fail)} 个基准同步失败: {'; '.join(sync_fail[:3])}",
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
                self._append_log("没有可添加的程序：请点「添加」选择程序文件或快捷方式", "warn")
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
                self._append_log(f"「{v}」不是程序名。若列表里找不到，请点「从本机程序选择」", "warn")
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
                    f"已加入白名单: {name}，目标 {target}", "success")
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
            self._append_log(f"快捷方式没有目标，已按原文件名加入: {path}", "warn")
        except Exception as e:
            self._append_log(f"快捷方式解析失败，已按原文件名加入: {e}", "warn")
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

    def _persist_config(self, what="配置", previous_config=None):
        """保存配置并如实反馈结果。
        修复(0.8.13)：BaselineManager.save_config 失败时只返回 False、不抛异常，
        原来这些入口用 try/except 兜，签名失败也会照样记「已保存」。"""
        try:
            ok = self.baseline_mgr.save_config(previous_config=previous_config)
        except Exception as e:
            logger.error(f"{what}保存异常: {e}")
            ok = False
        if not ok:
            self._append_log(f"{what}保存失败，重启后会恢复旧内容", "error")
            try:
                self._notify_inapp(f"{what}保存失败，详情见日志", "error")
            except Exception:
                pass
        return ok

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
                # 修复(0.8.14)：_save 失败原来被吞掉，界面仍报「已添加」；
                # 现按落盘结果如实提示（内存态已生效，重启后会丢失）。
                try:
                    _bl_saved = bool(pe._save())
                except Exception as _bl_e:
                    logger.error(f"黑名单保存异常: {_bl_e}")
                    _bl_saved = False
                if _bl_saved:
                    self._append_log(f"已添加进程黑名单: {item}", "warn")
                else:
                    self._append_log(f"已添加进程黑名单: {item}，名单保存失败，重启后失效", "error")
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
                _bl_saved = bool(pe._save())
            except Exception as _bl_e:
                logger.error(f"黑名单保存异常: {_bl_e}")
                _bl_saved = False
            if _bl_saved:
                self._append_log(f"已移除进程黑名单: {item}", "info")
            else:
                self._append_log(f"已移除进程黑名单: {item}，名单保存失败，重启后恢复", "error")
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
                    _bl_saved = bool(pe._save())
                except Exception as _bl_e:
                    logger.error(f"黑名单保存异常: {_bl_e}")
                    _bl_saved = False
                if _bl_saved:
                    self._append_log("进程黑名单已清空", "info")
                else:
                    self._append_log("进程黑名单已清空，名单保存失败，重启后恢复旧名单", "error")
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
                self._append_log(f"  {n}: {'已终止 ' + m if ok else '终止失败 ' + m}{tag}", "warn" if ok else "error")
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
        log_head = tk.Frame(log_wrap, bg=self.C["bg"])
        log_head.pack(fill="x", pady=(0, 6))
        tk.Label(log_head, text="仅清空当前显示，protector.log 日志文件不变",
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["bg"],
                 anchor="w").pack(side="left")
        tk.Button(log_head, text="清屏", command=self._clear_log_display,
                  font=("微软雅黑", 8), fg=self.C["text2"], bg=self.C["btn"],
                  activebackground=self.C["btn_hover"], activeforeground=self.C["text"],
                  relief="flat", bd=0, padx=10, pady=2, cursor="hand2"
                  ).pack(side="right")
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
    def _wl_note_runtime_add(self, ext):
        """记录"运行期程序自己加进白名单"的扩展名（弹窗永久忽略/静音/永久关闭）。

        审查 S4：此前 save_settings 用 config 里的旧列表做合并，用户在设置页
        "删除选中"后旧项又被合并回来，等于删不掉。改法是从此只合并运行期新增项，
        删除时同时移出 config 和这个集合，删除才真正生效。
        """
        try:
            v = str(ext).lower()
            if not v.startswith("."):
                v = "." + v
            if not hasattr(self, "_wl_runtime_added"):
                self._wl_runtime_added = set()
            self._wl_runtime_added.add(v)
        except Exception:
            pass

    def _wl_add_runtime(self, exts):
        """运行期加入扩展名白名单；保存失败时完整回滚并返回 False。"""
        old_config = copy.deepcopy(self.baseline_mgr.config)
        wl = self.baseline_mgr.config.setdefault("whitelist_exts", [])
        old_wl = list(wl)
        added = []
        try:
            for e in (exts or ()):
                if not any(str(x).lower() == str(e).lower() for x in wl):
                    wl.append(e)
                    added.append(e)
                self._wl_note_runtime_add(e)
            if not self.baseline_mgr.save_config(previous_config=old_config):
                raise OSError("配置保存失败")
            lb = getattr(self, "_wl_ext_listbox", None)
            if lb is not None and lb.winfo_exists():
                existing = [lb.get(i).lower() for i in range(lb.size())]
                for e in (exts or ()):
                    if str(e).lower() not in existing:
                        lb.insert(tk.END, str(e))
            return True
        except Exception as e:
            wl[:] = old_wl
            runtime = getattr(self, "_wl_runtime_added", set())
            for e in added:
                v = str(e).lower()
                if not v.startswith("."):
                    v = "." + v
                runtime.discard(v)
            self._append_log(f"白名单保存失败，已回滚：{e}", "error")
            return False

    def _merge_keep_cfg(self, lb, cfg_list):
        """合并 Listbox 当前内容与"运行期新增"白名单（弹窗永久忽略等尚未刷新到页面的项）。
        注意：不能把 config 里的整份旧列表并回来，否则设置页"删除选中"会被旧值复活（S4）。"""
        seen = []
        try:
            for i in range(lb.size()):
                v = lb.get(i)
                if v and v not in seen:
                    seen.append(v)
        except Exception:
            pass
        runtime = list(getattr(self, "_wl_runtime_added", set()) or [])
        for v in runtime:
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
        # 2026-11-28（用户要求）：把「完全退出程序」从页面最底部移到最上面，
        # 固定不随内容滚动，避免"要退出还得先滚到底"。
        exit_row = tk.Frame(page, bg=self.C["bg"])
        exit_row.pack(fill="x", padx=18, pady=(8, 0))
        exit_btn = tk.Button(exit_row, text="完全退出程序",
                             font=("微软雅黑", 9, "bold"),
                             command=self._exit_program, relief="flat",
                             bg="#c0392b", fg="white", activebackground="#e74c3c",
                             activeforeground="white", cursor="hand2",
                             padx=18, pady=6)
        exit_btn.pack(side="left")
        tk.Label(exit_row, text="完全退出后监控停止，开机自启的实例将不再保护扩展名",
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["bg"],
                 anchor="w").pack(side="left", padx=(10, 0))
        content = self._mk_scroll_container(page)

        cfg = self.baseline_mgr.config
        dark = self.C

        # ===== 节1：提醒 =====
        sec, body = self._mk_card(content, "常规 • 防护提醒与通知")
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
        _check(body, "检测到更改时弹窗通知，取消则自动阻止", popup_var)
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
        tk.Label(body, text="正常：检测到更改时弹窗确认；暂停保护：暂停检测；静默模式：自动阻止",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w", justify="left").pack(fill="x")

        # 高级设置折叠区（默认收起）：批量弹窗模式 / 日志清理 / 进程打击细节
        adv_var = tk.BooleanVar(value=False)
        adv_frame = tk.Frame(body, bg=dark["card"])
        def _toggle_adv():
            if adv_var.get():
                adv_frame.pack(fill="x", pady=(8, 0))
            else:
                adv_frame.pack_forget()
        tk.Checkbutton(body, text="高级设置：批量弹窗、日志清理、进程处置",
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
        _check(adv_frame, "持续或批量篡改时不终止进程，仅锁定注册表", nokill_var)
        # 保护全部扩展名（高级一次性操作）：确认后才执行全量扫描
        prot_all_row = tk.Frame(adv_frame, bg=dark["card"])
        prot_all_row.pack(fill="x", pady=(8, 0))
        self._mk_button(prot_all_row, "保护全部扩展名",
                        self._protect_all_extensions, small_adapt=True).pack(anchor="w")
        tk.Label(adv_frame, text="把系统当前所有扩展名重新全量扫描并纳入保护；首启建基准已自动覆盖全部，仅在新装大量软件后需要时手动执行",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w", justify="left").pack(fill="x")

        # ===== 节3：权限 =====
        sec3, body3 = self._mk_card(content, "保护 • 运行权限")
        perm_var = tk.StringVar(value=cfg.get("default_permission", "t"))
        audit_level_var = tk.StringVar(value=cfg.get("audit_level", "detailed"))
        _row(body3, "默认权限级别:", lambda r: self._mk_radio_row(r, perm_var,
             [("user", "普通用户"), ("administrator", "管理员"), ("system", "SYSTEM"), ("t", "TI(推荐)")]))
        tk.Label(body3, text="低于 TI 权限可能导致 UserChoice 恢复失败，保护不生效",
                 font=("微软雅黑", 8), fg=dark["error"], bg=dark["card"], anchor="w").pack(fill="x")
        # 2026-11-28（用户反馈"设置里少了设置项、记录太简"）：记录级别此前只在
        # 「关于」页可选，设置页看不到；现补回设置页（与关于页共用同一变量）。
        _row(body3, "记录级别:", lambda r: self._mk_radio_row(
            r, audit_level_var,
            [("minimal", "极简"), ("normal", "普通"),
             ("detailed", "详细"), ("full", "完整")]))
        tk.Label(body3, text="极简=仅扩展名、操作和结果；普通=增加篡改程序名；"
                             "详细=增加进程路径与命令行，推荐；完整=增加数字签名、父进程与新旧值",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"],
                 anchor="w", justify="left", wraplength=560).pack(fill="x")
        a_ops = tk.Frame(body3, bg=dark["card"])
        a_ops.pack(fill="x", pady=6)
        self._mk_button(a_ops, "导出审计日志", self._export_audit_log, small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(a_ops, "查看运行日志", lambda: self._select_nav("log"), small_adapt=True).pack(side="left")
        tk.Label(body3, text="审计日志记录：进程名/路径/命令行/数字签名/父进程/时间/注册表路径/旧值/新值",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], anchor="w").pack(fill="x")

        # ===== 节2：基准 =====
        sec2, body2 = self._mk_card(content, "保护 • 基准与版本")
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

        # ===== 节4：白名单 =====
        sec4, body4 = self._mk_card(content, "保护 • 扩展名白名单")
        tk.Label(body4, text="白名单扩展名：允许任意程序修改这些扩展名",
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
                val = ext_listbox.get(sel[0])
                ext_listbox.delete(sel[0])
                # S4：删除要立即从 config 与运行期新增集合中移除，再保存；
                # 否则 save_settings 的合并会把旧项又加回来，删除形同虚设。
                try:
                    norm = str(val).lower()
                    keep = [e for e in (cfg.get("whitelist_exts", []) or [])
                            if str(e).lower() != norm]
                    cfg["whitelist_exts"] = keep
                    if hasattr(self, "_wl_runtime_added"):
                        self._wl_runtime_added.discard(norm)
                    self.baseline_mgr.config["whitelist_exts"] = keep
                    if self._persist_config("白名单扩展名移除"):
                        self._append_log(f"已移除白名单扩展名: {val}", "success")
                except Exception as e:
                    self._append_log(f"移除白名单失败: {e}", "error")
                save_settings()
        ext_ops = tk.Frame(body4, bg=dark["card"])
        ext_ops.pack(fill="x")
        self._mk_button(ext_ops, "添加", add_whitelist_ext, width=8, small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(ext_ops, "删除选中", del_whitelist_ext, width=10, small_adapt=True).pack(side="left")

        tk.Label(body4, text="白名单程序：允许这些程序修改任意扩展名",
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
        self._mk_button(prog_ops, "添加文件", add_whitelist_prog,
                        small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(prog_ops, "从本机程序选择", lambda: self._pick_program(
            lambda name: self._add_prog_to_listbox(prog_listbox, name)),
            small_adapt=True).pack(side="left", padx=(0, 8))
        self._mk_button(prog_ops, "删除选中", del_whitelist_prog, width=10, small_adapt=True).pack(side="left")
        tk.Label(body4, text="点「添加」选择程序文件或桌面快捷方式，也可用「从本机程序选择」浏览已安装程序。白名单不接受手动输入程序名。",
                 font=("微软雅黑", 8), fg=dark["text3"], bg=dark["card"], justify="left", wraplength=560).pack(fill="x", pady=(4, 0))

        # ===== 节4.5：进程黑名单 =====
        sec4b, body4b = self._mk_card(content, "保护 • 进程黑名单")
        tk.Label(body4b, text="可将检测到的关联进程加入黑名单；后台进程处置默认关闭",
                 font=("微软雅黑", 9, "bold"), fg=dark["text2"], bg=dark["card"], anchor="w").pack(fill="x")
        _auto_actions_var = tk.BooleanVar(
            value=bool(cfg.get("automatic_process_actions", False)))

        def _set_automatic_process_actions():
            enabled = bool(_auto_actions_var.get())
            cfg["automatic_process_actions"] = enabled
            if self.process_enforcer is not None:
                self.process_enforcer._automatic_actions = enabled
            if not self._persist_config("后台进程处置开关"):
                # 修复(0.8.14)：原来只回退控件和运行期对象，cfg 里仍留着新值，
                # 下一次任意设置保存会把它一起写进磁盘——用户看到"保存失败"，
                # 重启后后台处置却已悄悄开启。内存配置也要回退。
                cfg["automatic_process_actions"] = not enabled
                _auto_actions_var.set(not enabled)
                if self.process_enforcer is not None:
                    self.process_enforcer._automatic_actions = not enabled
                return
            self._append_log(
                "已启用后台进程处置" if enabled
                else "已关闭后台进程处置，仅检测记录",
                "warn" if enabled else "info")

        tk.Checkbutton(
            body4b, text="允许后台自动处置关联进程，可降权、冻结或强制结束",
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
            tk.Label(_strike_row, text="处置策略", font=("微软雅黑", 9),
                     fg=dark["text2"], bg=dark["card"]).pack(side="left")
            def _set_strike(_v=None):
                _lv = _strike_var.get()
                try:
                    _prev_lv = cfg.get("process_strike_level", "gentle")
                    cfg["process_strike_level"] = _lv
                    if self.process_enforcer is not None:
                        self.process_enforcer._strike_level = _lv
                    # 修复(C4)：此前只改内存不落盘，重启后打击强度回退为默认
                    # 修复(0.8.13)：签名失败只返回 False，不检查就等于假成功
                    if not self._persist_config("进程打击强度"):
                        cfg["process_strike_level"] = _prev_lv
                        _strike_var.set(_prev_lv)
                        if self.process_enforcer is not None:
                            self.process_enforcer._strike_level = _prev_lv
                        return
                    self._append_log(f"进程处置强度已设为 {'严格' if _lv == 'strict' else '温和'}", "info")
                except Exception:
                    pass
            tk.Radiobutton(_strike_row, text="温和，默认", variable=_strike_var, value="gentle",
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

        # ===== 最底部：完全退出按钮已移到设置页顶部（2026-11-28 用户要求） =====

        def _save_settings_unlocked(ask_perm=False):
            # 修复(0.8.14)：autostart_var 等控件绑定了 trace -> save_settings，
            # 回退复选框/单选框状态时会重入本函数并再写一次盘；用抑制开关挡住。
            if getattr(self, "_suppress_settings_autosave", False):
                return
            # P2-1：每次保存都取当前 config 对象，不能沿用页面构建时捕获的
            # 旧引用；监控线程保存失败回滚时会整体替换 self.baseline_mgr.config。
            cfg = self.baseline_mgr.config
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
            cfg["audit_level"] = audit_level_var.get() if audit_level_var.get() in AUDIT_LEVELS else "detailed"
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
            # 修复(0.8.13)：save_config 签名失败只返回 False、不抛异常，
            # 原来只 catch 异常，于是签名失败照样往下走并记「已自动保存」。
            _saved_ok = self._persist_config("设置")
            # 修复(0.8.14)：add/remove_from_autostart 返回 bool，原实现丢弃返回值，
            # 写 HKCU\Run 被拒时界面照样「设置已自动保存」，复选框与实际状态相反。
            _as_want = bool(autostart_var.get())
            _as_now = bool(is_autostart_set())
            if _as_want != _as_now:
                _as_ok = False
                try:
                    _as_ok = bool(add_to_autostart() if _as_want else remove_from_autostart())
                except Exception as _as_e:
                    logger.error(f"开机自启动设置异常: {_as_e}")
                if not _as_ok:
                    self._append_log(
                        "开机自启动设置失败：注册表写入被拒绝，重启后仍维持原状态", "error")
                    self._suppress_settings_autosave = True
                    try:
                        autostart_var.set(bool(is_autostart_set()))
                    except Exception:
                        pass
                    finally:
                        self._suppress_settings_autosave = False
            if _saved_ok:
                self._append_log("设置已自动保存", "success")

        def save_settings(ask_perm=False):
            # P2-1：与监控线程 _record_lock_journal 共用 BaselineManager 的
            # 可重入锁，避免设置页逐项赋值时被深拷贝回滚覆盖。
            _lock = getattr(self.baseline_mgr, "_lock", None)
            if _lock is None:
                return _save_settings_unlocked(ask_perm)
            with _lock:
                return _save_settings_unlocked(ask_perm)

        def _restart_app():
            try:
                if self.monitor is not None:
                    self.monitor.stop()
                try:
                    self.baseline_mgr.save()  # persist-best-effort：重启前最后一次落盘
                except Exception:
                    pass
                import subprocess
                exe_path = sys.executable if getattr(sys, 'frozen', False) else os.path.abspath(sys.argv[0])
                subprocess.Popen([exe_path, '--restart'], shell=False)
                _final_exit(0)
            except Exception as e:
                messagebox.showerror(APP_NAME, f"重启失败: {e}\n请手动重启程序。")

            # 修复(2026-11-17)：_restart_app 原定义在调用点之后（嵌套函数），
            # 这里 self._restart_app() 既不是局部名也不是方法 → AttributeError，
            # "立即重启生效"实际永远不生效。改为先定义后调用。
            # 权限变更：询问是否立即重启生效（每次变化仅询问一次）
            if new_perm != old_perm and ask_perm and self._last_perm_prompted != new_perm:
                self._last_perm_prompted = new_perm
                perm_labels = {"user": "普通用户", "administrator": "管理员", "system": "SYSTEM", "t": "TI"}
                new_label = perm_labels.get(new_perm, new_perm)
                if messagebox.askyesno(APP_NAME, f"运行权限已自动保存为[{new_label}]。\n\n是否立即重启程序使设置生效？"):
                    _restart_app()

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
                             "保护扩展名相关的注册表键，包括 HKCR、HKCU UserChoice、HKLM 等 7 项位置。\n"
                             "支持基准校准、自动恢复与全局锁定。",
                 font=("微软雅黑", 9), fg=self.C["text2"], bg=self.C["card"],
                 anchor="w", justify="left").pack(fill="x", pady=(6, 0))
        home_link = tk.Label(body1, text="基准说明：见程序目录中的 CHANGELOG.md",
                             font=("微软雅黑", 9), fg=self.C["info"], bg=self.C["card"],
                             anchor="w", cursor="hand2")
        home_link.pack(fill="x", pady=(4, 0))
        home_link.bind("<Button-1>", lambda _e: self._open_baseline_download())

        # ===== 节2：保护级别（记录级别） =====
        sec2, body2 = self._mk_card(content, "保护级别")
        tk.Label(body2, text="记录级别：决定审计日志中每条记录的详细程度",
                 font=("微软雅黑", 9, "bold"), fg=self.C["text2"],
                 bg=self.C["card"], anchor="w").pack(fill="x", pady=(0, 4))
        audit_var = getattr(self, "_audit_level_var", None)
        if audit_var is None:
            _cfg_lv = self.baseline_mgr.config.get("audit_level", "detailed")
            if _cfg_lv not in ("minimal", "normal", "detailed", "full"):
                _cfg_lv = "detailed"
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
            "保护强度分级：\n"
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
                             "从识别库中匹配主流软件，包括浏览器、播放器、办公软件等，\n"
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
            self._append_log("未能取得 TrustedInstaller/SYSTEM 权限，当前按实际权限运行。", "warn")

        # 启动提示
        if is_autostart_set():
            self._append_log("已添加到开机自启", "success")
        else:
            self._append_log("未开启开机自启", "warn")
        self._append_log("关闭窗口后程序继续在后台运行；完全退出请运行 停止OPSTcontroller.bat。", "info")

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
            self._refresh_status()
            if getattr(self, "start_minimized", False):
                # 开机自启/后台启动不弹模态框，避免无人值守时卡在对话框
                self._append_log("尚未建立基准。请手动启动程序并创建基准。", "warn")
            else:
                # 0.8.16：延迟到主窗口完成映射后再弹，避免首启对话框被主窗口遮挡，
                # 也避免紧跟其他提示框时被回车/空格误触；首屏第一眼就是基准校准。
                self.root.after(250, self._show_setup)
        else:
            self._refresh_status()
            self._append_log("程序已启动，基准已加载。", "info")
            self._append_log(f"保护扩展名数量: {len(self.baseline_mgr.get_protected_extensions())}", "info")
        # 进程自我保护（仅TI/SYSTEM权限下生效；失败时已自动降级仅写DACL）
        if self.ti_elevated:
            ok, msg = protect_self_process()
            if ok:
                self._process_protected = True
                self._append_log("进程自我保护已启用", "success")
                self._set_selfprotect_label(True, msg)
            else:
                self._process_protected = False
                self._append_log(f"进程自我保护启用失败: {msg}", "warn")
                self._set_selfprotect_label(False, msg)
        else:
            self._append_log("当前权限不足，进程自我保护不可用。", "warn")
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
        if getattr(self, "_setup_dialog_open", False):
            return
        self._append_log("首次运行，需要校准基准...", "warn")
        # ① 运行环境检测：仅记录日志，不再抢在基准对话框之前弹窗。
        #    修复(0.8.16 用户反馈)：原先连续弹两个模态框，用户看到的是"运行环境检测"，
        #    关闭它后基准框可能被主窗口遮挡或按键误触"跳过"，表现为"从没提示建基准"。
        try:
            changers = _detect_running_relation_changers()
            if changers:
                self._append_log(f"检测到 {len(changers)} 个可能修改文件关联的运行中程序，建议先关闭", "warn")
        except Exception as e:
            self._append_log(f"运行环境检测已跳过: {e}", "warn")
        dialog = SetupDialog(self.root, None)
        self._setup_dialog_open = True
        try:
            choice = dialog.show()
        finally:
            self._setup_dialog_open = False
        if choice is None:
            self._append_log("未选择基准方式，程序将退出。", "error")
            self.root.after(500, self.root.quit)
            return
        if choice == "skip":
            # 用户确认跳过后才走到这里：程序继续启动（不建立基准、不自动开保护），
            # 稍后可在「设置」中手动建立基准
            self._append_log("已跳过基准校准，可稍后在「设置」中手动建立基准。", "warn")
            self._refresh_status()
            return

        self._baseline_setup_pending = True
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
                self._baseline_setup_pending = False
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
                valid_n, dropped = self.baseline_mgr.import_baseline(data, mode="import")
                self._append_log(
                    f"已导入基准: {os.path.basename(path)}，{valid_n} 个扩展名"
                    + (f"，忽略 {dropped} 个无效项" if dropped else ""), "success")
                # P1-1：导入的基准是用户明确选择，不能再被 5 秒后的
                # create_baseline("current") 静默覆盖。只启动保护。
                self._on_setup_done(valid_n, auto_sync=False)
            except Exception as e:
                self._baseline_setup_pending = False
                self._append_log(f"导入失败: {e}", "error")
                messagebox.showerror(APP_NAME, f"导入失败: {e}")
                self.root.after(500, self.root.quit)
            return

        mode_text = '目前方式' if choice == 'current' else '默认方式'
        if choice == 'default':
            self._append_log("以系统默认方式创建基准...", "info")
        self._append_log(f"正在创建基准，模式：{mode_text}...", "info")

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
                # P1-1：只有"目前方式"允许一次启动后同步；默认方式/导入
                # 都不能再被 current 重建覆盖。
                self.root.after(0, lambda: self._on_setup_done(
                    count, auto_sync=(choice == "current")))
            except Exception as e:
                def _fail():
                    self._baseline_setup_pending = False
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

    def _on_setup_done(self, count, auto_sync=False):
        self._baseline_setup_pending = False
        self._close_setup_progress()
        self._append_log(f"保护已开启，共保护 {count} 个扩展名。", "success")
        self._refresh_status()
        if auto_sync:
            # P1-1：只有"以目前方式"这一条路径允许启动后同步一次。
            # 默认方式/导入的基准是用户明确选择，不能被 current 重建覆盖。
            # 同步完成前不启动保护，避免把 800ms~5s 之间的篡改写进基准。
            self._append_log("5 秒后自动同步一次基准...", "info")
            self.root.after(5000, self._first_run_auto_backup)
            return
        # 建完基准直接把保护接上，避免用户以为"校准完成=已在保护"
        if not (self.monitor and self.monitor.is_alive()):
            self.root.after(800, self._start_protection)

    def _protect_all_extensions(self):
        """高级设置：保护全部扩展名。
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
        """首次启动专用（仅"目前方式"）：启动后同步一次基准。
        P1-1：不再在完成回调里排第二次 current 重建；默认/导入路径也
        不会进入这里。"""
        self._append_log("正在同步当前关联状态...", "info")
        def do_backup():
            try:
                count = self.baseline_mgr.create_baseline("current")
                self.root.after(0, lambda: self._on_first_run_backup_done(count))
            except Exception as e:
                self.root.after(0, lambda: self._append_log(f"首次同步失败: {e}", "error"))
                self.root.after(0, lambda: self.root.after(500, self._start_protection))
        threading.Thread(target=do_backup, daemon=True).start()

    def _on_first_run_backup_done(self, count):
        self._append_log(f"基准同步完成，共保护 {count} 个扩展名。", "success")
        self._append_log("提示：如遇其他软件反复篡改关联，可在 设置-关于 中反馈。", "info")
        self._refresh_status()
        # 同步完成后才启动保护，避免保护开启后的篡改被这次重建洗白。
        if not (self.monitor and self.monitor.is_alive()):
            self.root.after(500, self._start_protection)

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
                    hints.append(f"⏸ 弹窗暂停中，剩余约 {left} 秒）")
            except Exception:
                pass
            # 审查 P1-06：线程存活必须是第一优先级——paused/silent 的提示曾用 elif
            # 排在前面，监控线程已经停止时仍显示"静默/已暂停"，把"没在保护"说成"在保护"。
            _alive = self.monitor is not None and self.monitor.is_alive()
            if not _alive:
                hints.append("⏹ 实时保护已停止：仅记录不阻止，请点击「启动保护」")
            else:
                if getattr(self, "_global_lock_mode", False):
                    hints.append("🔒 全局锁定已启用，已保护全部扩展名")
                _op_mode = cfg.get("operation_mode", "normal")
                if _op_mode == "paused":
                    hints.append("⏸ 保护已暂停：监控仍在运行但不做任何检测")
                elif _op_mode == "silent":
                    hints.append("🔇 静默模式：检测到更改时自动阻止")
            # 修复(2026-11-15 D9)：默认 automatic_process_actions=False 时后台只
            # 记录不改动疑似进程，但界面上毫无说明，用户会以为"已经在处理了"。
            if (self.monitor is not None and self.monitor.is_alive()
                    and not cfg.get("automatic_process_actions", False)):
                hints.append("👤 进程处置：仅记录，可在设置页开启自动处置")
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
            _hs = getattr(self, "_header_start_btn", None)
            _hp = getattr(self, "_header_stop_btn", None)
            if _hs is not None:
                _hs.config(state="disabled" if running else "normal")
            if _hp is not None:
                _hp.config(state="normal" if running else "disabled")
            if running:
                self.status_label.config(text="● 状态：保护中", fg="#2ecc71")
            elif self.baseline_mgr.is_initialized():
                self.status_label.config(text="● 状态：已停止", fg="#e74c3c")
        except Exception:
            pass

    def _start_protection(self):
        if not self.baseline_mgr.is_initialized():
            # 0.8.16：不再只弹一句"请先创建基准"后无路可走；直接询问并打开校准向导，
            # 保证用户每次尝试启动保护都能看到建基准入口。
            if getattr(self, "_setup_dialog_open", False):
                return
            if messagebox.askyesno(
                    APP_NAME,
                    "尚未建立保护基准，实时保护无法启动。\n\n是否现在创建基准？"):
                self._show_setup()
            if not self.baseline_mgr.is_initialized():
                if getattr(self, "_baseline_setup_pending", False):
                    self._append_log("基准正在创建，完成后将自动启动保护。", "info")
                else:
                    self._append_log("启动保护已取消：尚未建立基准。", "warn")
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
        try:
            if getattr(self, "_autostart_toast", None) is not None:
                self._autostart_toast.dismiss()
                self._autostart_toast = None
            self._autostart_pending.clear()
            self._pending_autostart_ids.clear()
        except Exception:
            pass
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
            self._append_log(f"已关闭 {closed} 个弹窗，清空 {queued} 个待弹出项: {reason}", "info")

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
                f"已关闭 {closed} 个弹窗，移除 {removed_q} 个待弹出项: {reason}", "info")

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
                self._update_status("正在停止保护…")
                self._append_log("正在停止保护...", "info")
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
                    self._append_log("监控线程超过 13 秒仍未退出，将继续等待", "error")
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
            self._append_log(f"{ext} 需要恢复，但监控线程不可用，已跳过", "warn")
            return False
        with self._recovering_lock:
            if ext in self._recovering:
                self._append_log(f"{ext} 已有恢复任务在执行，已合并本次请求", "info")
                return True
            self._recovering.add(ext)
        _ok = ok_text or f"{ext} 已恢复默认关联"
        _fail = fail_text or f"{ext} 恢复失败"

        def _worker():
            try:
                try:
                    s, f, dets, verified = mon._recover_with_verify(ext, mismatches)
                except Exception as e:
                    self._append_log(f"{ext} 恢复异常: {e}", "error")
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
            finally:
                with self._recovering_lock:
                    self._recovering.discard(ext)

        try:
            threading.Thread(target=_worker, daemon=True).start()
        except Exception:
            with self._recovering_lock:
                self._recovering.discard(ext)
            raise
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
            self._append_log(f"{ext} 已关闭，监控未运行，跳过恢复。", "warn")
            return False
        return bool(self._recover_async(
            ext, getattr(toast, "mismatches", []), "弹窗超时",
            ok_text=f"{ext} 弹窗超时，已恢复默认关联。"))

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
                    self._append_log(f"监控线程收尾超时: {reason}，稍后重试", "warn")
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
            self._append_log(f"监控线程已重启: {reason}", "warn")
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
                # 审查 P1-01：必须等监控线程真正退出再解锁。它可能正处在
                # _recover_with_verify（最长约 10 秒）里，主线程先解锁会被它再次加锁。
                self.monitor.join(timeout=5)
                if self.monitor.is_alive():
                    # 修复(0.8.15 / 审查 R-07)：线程可能卡在 _recover_with_verify（最长约 10s），
                    # 5 秒 join 超时后它会继续跑并可能再次加锁。先禁止新增加锁，再解锁；
                    # 解锁后再等一次，若它又锁回去就再解一遍并留告警。
                    try:
                        set_locks_disabled(True)
                    except Exception:
                        pass
                    logger.warning("退出时监控线程未在5秒内结束，已禁止新增加锁后再解锁")
            except Exception:
                pass
        # 2026-11-28（审查 S1）：daemon 线程被 os._exit 终止时 finally 不会执行，
        # 必须在这里同步解锁，否则 Deny ACL 残留会让下次启动/卸载都被拒绝访问。
        if self.monitor is not None:
            try:
                # 审查 P1-01：_unlock_all 已改为覆盖 加锁清单 + tracker + 全局锁
                _n = self.monitor._unlock_all()
                self._append_log(f"已解除 {_n} 个注册表锁定位置。", "info")
            except Exception as e:
                self._append_log(f"退出解锁失败: {e}", "error")
                logger.error(f"退出解锁失败: {e}")
            # 修复(0.8.15/R-07)：再给后台线程 2 秒；仍存活则复检一次锁，避免"解完又被锁上"。
            try:
                if self.monitor.is_alive():
                    self.monitor.join(timeout=2)
                    if self.monitor.is_alive():
                        _n2 = self.monitor._unlock_all()
                        logger.warning(f"退出复检：监控线程仍在运行，已再次解锁 {_n2} 个位置")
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
            self.baseline_mgr.save()  # persist-best-effort：退出路径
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
        self._append_log("正在对比当前状态与基准...", "info")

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
                    f"另有 {report_only} 个扩展名的关联缺失，不计入差异。", "info")
            if not inconsistencies and not new_exts:
                self._backup_scan_running = False
                self._append_log("扫描完成：当前状态与基准完全一致，无需更新。", "success")
                messagebox.showinfo(APP_NAME, "当前状态与基准完全一致，无需更新。")
                return
            self._append_log(
                f"扫描完成：发现 {len(inconsistencies)} 个扩展名有差异，"
                f"{len(new_exts)} 个新扩展名，请在窗口中选择要更新的项。", "success")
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
        tk.Button(bottom_frame, text="全部忽略并关闭", font=("微软雅黑",9), width=14,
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
                if self.baseline_mgr.update_extension(ext, reason="深层扫描-更新基准"):
                    update_count += 1
                    self._append_log(f"  {ext}: 已更新为当前基准", "info")
                else:
                    self._append_log(f"  {ext}: 基准保存失败，未计入成功", "error")
            elif act == "add":
                if self.baseline_mgr.update_extension(ext, reason="深层扫描-纳入保护"):
                    add_count += 1
                    self._append_log(f"  {ext}: 已纳入保护", "info")
                else:
                    self._append_log(f"  {ext}: 快照或保存失败，未纳入保护", "error")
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
        self._append_log("开始深层扫描...", "info")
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
        self._append_log(f"深层扫描完成，耗时 {elapsed:.0f} 秒", "info")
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
            self._append_log("正在解除全局锁定...", "info")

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
        self._append_log("正在锁定全部扩展名...", "info")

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
            _suffix += f"；{_fail} 个失败: {'、'.join(_fexts[:5])}"
        if _part:
            _suffix += f"；{_part} 个部分成功: {'、'.join(_pexts[:5])}"
        if locked_count == 0:
            self._append_log(f"全局锁定失败，没有扩展名被锁定{_suffix}", "error")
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
        self._append_log(f"已解除全局锁定，解锁 {unlocked} 个扩展名", "success")
        self._update_status("正常监控中")
        self._refresh_global_lock_btn()
        self._refresh_home_hints()

    def _refresh_global_lock_btn(self):
        """同步「异常修复」工具页的全局锁定入口文字/配色。
        主界面底部不再放全局锁定/停止保护按钮，此处只维护工具页入口。"""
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
                _entry.config(text="解除全局锁定，当前已锁定" if _on
                              else "全局锁定，当前未锁定")
        except Exception:
            pass

    def _lock_all_extensions(self):
        """锁定所有基准中的扩展名注册表键，返回真实锁定成功的数量。
        修复(2026-11-15)：此前丢弃 lock_all_protected_keys 的 (success,total)，
        个别扩展名 0/7 成功也计入成功，界面会报「已锁定 N 个」而实际一个都没锁。
        现按真实返回值分三档统计：全成功 / 部分成功 / 全失败。"""
        exts = list(self.baseline_mgr.baseline.keys())
        # 审查 S5：全局锁定必须复用单扩展锁定的排除规则，绝不 ACL 强锁
        # .exe/.dll/.lnk 等系统或可执行类扩展——锁住 exefile/lnkfile 的
        # open 命令会让资源管理器无法启动程序，属系统级风险。
        skipped = [e for e in exts if str(e).lower() in getattr(self, "_lock_unlockable_exts", set())]
        if skipped:
            exts = [e for e in exts if str(e).lower() not in getattr(self, "_lock_unlockable_exts", set())]
            logger.warning(f"全局锁定跳过不可锁扩展名 {len(skipped)} 个: {','.join(skipped[:10])}")
            try:
                self._append_log(
                    f"已跳过 {len(skipped)} 个系统扩展名，如 .exe、.dll、.lnk", "warn")
            except Exception:
                pass
        locked = 0
        locked_list = []
        partial = 0
        failed = 0
        failed_exts = []
        partial_exts = []
        # 修复(0.8.15/R-05)：数百个扩展名逐个 ACL 加锁时不再每个都深拷贝全量配置
        # + 原子写盘 + 签名；期间的清单变更先记内存，循环结束统一保存一次。
        self.engine.begin_journal_batch()
        try:
            for ext in exts:
                try:
                    # 修复(Q1)：snap 的项是 {"value":..,"type":..} 字典，直接
                    # snap.get(...) 会把 dict 当 ProgId 传给锁键函数导致路径失效；
                    # 必须经 _get_prog_id_from_baseline 提取字符串值（10-17 实锤）
                    snap = self.baseline_mgr.baseline.get(ext, {})
                    prog_id = _get_prog_id_from_baseline(snap) if isinstance(snap, dict) else None
                    ok_cnt, total, _dets = lock_all_protected_keys(ext, prog_id)
                    # 崩溃安全：批量期间每 25 条清单变更先落盘一次（R-05 的代价）
                    self.engine.flush_journal_batch()
                    if ok_cnt <= 0:
                        failed += 1
                        if len(failed_exts) < 8:
                            failed_exts.append(ext)
                    elif ok_cnt < total:
                        partial += 1
                        if len(partial_exts) < 8:
                            partial_exts.append(f"{ext}({ok_cnt}/{total})")
                        locked += 1
                        locked_list.append(ext)
                    else:
                        locked += 1
                        locked_list.append(ext)
                except Exception as e:
                    failed += 1
                    if len(failed_exts) < 8:
                        failed_exts.append(ext)
                    logger.error(f"锁定 {ext} 失败: {e}")
        finally:
            self.engine.end_journal_batch()
        if failed or partial:
            logger.warning(f"全局锁定完成：成功 {locked}（部分成功 {partial}），失败 {failed}"
                           f"，失败项：{','.join(failed_exts)}，部分项：{','.join(partial_exts)}")
        self._lock_fail_count = (failed, failed_exts)
        self._lock_partial_count = (partial, partial_exts)
        # 0.8.10（审查 P1-02）：持久化全局锁清单，重启后按清单保持锁定状态，
        # 且启动清锁只处理清单内扩展名。
        try:
            cfg = self.baseline_mgr.config
            cfg["global_lock_enabled"] = bool(locked_list)
            cfg["global_lock_exts"] = locked_list
            if not self._persist_config("全局锁清单"):
                self._append_log("锁定清单保存失败，重启后锁定可能失效", "warn")
        except Exception:
            pass
        return locked

    def _unlock_all_extensions(self):
        """解锁所有扩展名注册表键，返回真实解锁成功的数量。
        修复(2026-11-15)：原先按「调用过就 +1」计数，0/7 成功也报「已解除 N 个」。"""
        exts = list(self.baseline_mgr.baseline.keys())
        # 0.8.10（审查 P0-01）：全局解锁与单扩展解锁必须同一排除规则，
        # 不能去重写 .exe/.dll/.lnk 这些系统关联键的 DACL。
        skipped = [e for e in exts if str(e).lower() in getattr(self, "_lock_unlockable_exts", set())]
        if skipped:
            exts = [e for e in exts if str(e).lower() not in getattr(self, "_lock_unlockable_exts", set())]
            self._append_log(f"全局解锁已跳过 {len(skipped)} 个系统/可执行类扩展名", "warn")
        unlocked = 0
        failed = 0
        failed_exts = []
        # 修复(0.8.15/R-01/R-05)：只处理"清单/tracker/全局锁/单扩展锁定"里真正锁过的
        # 扩展名，并按清单记录的 ProgId 解锁；批量期间清单只落盘一次。
        try:
            _cfg = self.baseline_mgr.config
            _targets = set(str(e).lower() for e in (_cfg.get("lock_journal", {}) or {}).keys())
            _targets |= set(str(e).lower() for e in (_cfg.get("global_lock_exts", []) or []))
            _targets |= set(str(e).lower() for e in (_cfg.get("locked_defaults", {}) or {}).keys())
        except Exception:
            _targets = set()
        try:
            _pt = self.monitor.persistent_tracker if self.monitor else None
            if _pt is not None:
                _targets |= set(str(e).lower() for e in _pt.get_locked_exts())
        except Exception:
            pass
        _targets = {e for e in _targets
                    if e not in getattr(self, "_lock_unlockable_exts", set())}
        _released = set()
        self.engine.begin_journal_batch()
        try:
            for ext in sorted(_targets):
                try:
                    ok_cnt, total, _keep = self.engine.release_extension_locks(ext, force=True)
                    if ok_cnt > 0:
                        unlocked += 1
                        _released.add(ext)
                    elif total > 0:
                        failed += 1
                        if len(failed_exts) < 8:
                            failed_exts.append(ext)
                    else:
                        # 清单里有、ACL 其实早已不在：不算失败，记账一并清掉
                        _released.add(ext)
                except Exception as e:
                    failed += 1
                    if len(failed_exts) < 8:
                        failed_exts.append(ext)
                    logger.error(f"解锁 {ext} 失败: {e}")
        finally:
            self.engine.end_journal_batch()
        if failed:
            self._append_log(f"已解除 {unlocked} 个扩展名的锁定，{failed} 个失败: "
                             f"{'、'.join(failed_exts)}…", "warn")
        else:
            self._append_log(f"已解除 {unlocked} 个扩展名的锁定", "info")
        self._lock_fail_count = (failed, failed_exts)
        # 0.8.10：全局锁记录同步清空，避免重启后按旧清单重新上锁
        # 0.8.15（R-01 配套）：locked_defaults / lock_journal 里这些扩展名的记账也要清，
        # 否则启动清锁会把 locked_defaults 当"用户仍要锁定"再锁回去。
        try:
            cfg = self.baseline_mgr.config
            cfg["global_lock_enabled"] = False
            cfg["global_lock_exts"] = []
            _ld = cfg.get("locked_defaults", {}) or {}
            for e in list(_ld.keys()):
                if str(e).lower() in _released:
                    _ld.pop(e, None)
            _j = cfg.get("lock_journal", {}) or {}
            for e in list(_j.keys()):
                if str(e).lower() in _released:
                    _j.pop(e, None)
            if not self._persist_config("全局锁清单（解锁）"):
                self._append_log("解锁清单保存失败，重启后可能重新上锁", "warn")
        except Exception:
            pass
        return unlocked

    def _show_emergency_panel(self):
        """规格(2026-11-20)：异常修复页已整体移除，旧入口改为记录一条说明
        （外部调用方不会再触发不存在的页面切换）。"""
        self._append_log("异常修复页已移除", "info")

    def _repair_set_status(self, msg):
        """异常修复页已按规格移除，这里只写日志，不再更新页面控件。"""
        try:
            logger.info(f"[修复] {msg}")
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
                    self._append_log(f"{title} 已完成" + (f": {msg}" if msg else ""), "success")
                else:
                    self._repair_set_status(f"{title} · 未执行" + (f"（{msg}）" if msg else ""))
                    self._append_log(f"{title} 未执行" + (f": {msg}" if msg else ""), "warn")
            elif r is False:
                self._repair_set_status(f"{title} · 无可处理项")
                self._append_log(f"{title} 无可处理项", "warn")
            elif isinstance(r, int) and r >= 0:
                self._repair_set_status(f"{title} · 已处理 {r} 项")
                self._append_log(f"{title} 已处理 {r} 项", "success")
            else:
                self._repair_set_status(f"{title} · 已完成")
                self._append_log(f"{title} 已完成", "success")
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
        self._repair_set_status("正在解除注册表锁定...")

        def _worker():
            count = 0
            failed = 0
            # 修复(0.8.15/R-01)：只解"真正锁过"的扩展名，并按清单记录的 ProgId 解锁。
            try:
                _cfg = self.baseline_mgr.config
                targets = set(str(e).lower() for e in (_cfg.get("lock_journal", {}) or {}).keys())
                targets |= set(str(e).lower() for e in (_cfg.get("global_lock_exts", []) or []))
                targets |= set(str(e).lower() for e in (_cfg.get("locked_defaults", {}) or {}).keys())
            except Exception:
                targets = set()
            pt = self._repair_pt()
            if pt:
                targets |= set(str(e).lower() for e in pt.get_locked_exts())
            self.engine.begin_journal_batch()
            try:
                for ext in sorted(targets):
                    try:
                        ok_cnt, _total, _keep = self.engine.release_extension_locks(ext, force=True)
                        if ok_cnt > 0:
                            count += 1
                        elif _total > 0:
                            failed += 1
                    except Exception as e:
                        failed += 1
                        logger.error(f"解锁 {ext} 失败: {e}")
            finally:
                self.engine.end_journal_batch()
            pt = self._repair_pt()
            if pt:
                pt._locked_exts.clear()
            if self._global_lock_mode:
                self._global_lock_mode = False
            # 修复(2026-11-17)：_repair_unlock_done 是嵌套函数，self 上没有该属性，
            # 原 lambda 执行时 AttributeError（Tk 回调里被吞），界面永不更新。
            self.root.after(0, lambda: _repair_unlock_done(count, failed))

        def _repair_unlock_done(count, failed):
            self._repair_set_status(f"已解除 {count} 个扩展名的锁定" + (f"，{failed} 个失败" if failed else ""))
            self._append_log(f"已解除 {count} 个扩展名的锁定" + (f"，{failed} 个失败" if failed else ""),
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
                    # 修复(0.8.15/R-01/R-02)：按清单记录的 ProgId 解锁；共享 ProgId 保留 ACL
                    ok_cnt, _total, _keep = self.engine.release_extension_locks(e)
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
                # 修复(0.8.14)：_save 结果不再丢弃，写入失败时报「未落盘」而不是已完成
                if not pe._save():
                    return False, "名单已清空但保存失败，重启后可能恢复"
                return True, ""
            return False, "监控线程未运行，没有可清除的黑名单"
        self._repair_apply("清除进程黑名单", _do)

    def _repair_clear_strike_history(self):
        def _do():
            if self.monitor and self.monitor.process_enforcer:
                pe = self.monitor.process_enforcer
                pe._blacklist_history.clear()
                pe._suspect_count.clear()
                if not pe._save():
                    return False, "历史已清空但保存失败，重启后可能恢复"
                return True, ""
            return False, "监控线程未运行，没有可清除的历史"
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

    # ======================= 自启动锁定页 =======================
    def _build_page_autostart(self, parent):
        page = tk.Frame(parent, bg=self.C["bg"])
        self._pages["autostart"] = page
        self._mk_page_header(page, "自启动锁定",
                             "锁定启动项、服务、计划任务、启动文件夹等 · 按基准保留并检测新增/修改")
        body = self._mk_scroll_container(page)
        card, cb = self._mk_card(
            body, "开机自启动项",
            "首次建立基准后会持续监控：新增、修改、删除均弹窗确认；拒绝或超时按基准恢复")

        stats = tk.Frame(cb, bg=self.C["card"])
        stats.pack(fill="x", pady=(2, 8))
        self._autostart_stats = {}
        for label in ["基准项", "当前项", "与基准不一致", "基准时间"]:
            f = tk.Frame(stats, bg=self.C["card"])
            f.pack(side="left", padx=(0, 22))
            tk.Label(f, text=label, font=("微软雅黑", 8), fg=self.C["text3"],
                     bg=self.C["card"]).pack(anchor="w")
            v = tk.Label(f, text="—", font=("微软雅黑", 10, "bold"),
                         fg=self.C["accent"], bg=self.C["card"])
            v.pack(anchor="w")
            self._autostart_stats[label] = v

        bar = tk.Frame(cb, bg=self.C["card"])
        bar.pack(fill="x", pady=(0, 6))
        tk.Label(bar, text="类别:", font=("微软雅黑", 9), fg=self.C["text2"],
                 bg=self.C["card"]).pack(side="left")
        self._autostart_filter_var = tk.StringVar(value="全部")
        cbx = ttk.Combobox(bar, textvariable=self._autostart_filter_var,
                           values=["全部", "启动项", "服务", "计划任务",
                                   "启动文件夹", "公共启动文件夹", "组策略启动脚本",
                                   "组策略登录脚本", "启动开关", "系统登录"],
                           state="readonly", width=14, font=("微软雅黑", 9))
        cbx.pack(side="left", padx=(4, 12))
        cbx.bind("<<ComboboxSelected>>", lambda e: self._autostart_apply_filter())
        tk.Label(bar, text="搜索:", font=("微软雅黑", 9), fg=self.C["text2"],
                 bg=self.C["card"]).pack(side="left")
        self._autostart_search = tk.Entry(bar, font=("微软雅黑", 9), width=16,
                                          bg=self.C["btn"], fg=self.C["text"],
                                          insertbackground=self.C["text"], relief="flat")
        self._autostart_search.pack(side="left", padx=(4, 10))
        self._autostart_search.bind("<KeyRelease>", lambda e: self._autostart_apply_filter())
        self._mk_button(bar, "刷新", self._autostart_load, kind="primary").pack(side="right")
        self._mk_button(bar, "以当前为基准", self._autostart_update_baseline).pack(side="right", padx=(0, 6))
        self._mk_button(bar, "恢复全部为基准", self._autostart_restore_all).pack(side="right", padx=(0, 6))
        self._mk_button(bar, "导出清单", self._autostart_export).pack(side="right", padx=(0, 6))

        from tkinter import ttk as _ttk
        tv_frame = tk.Frame(cb, bg=self.C["card"])
        tv_frame.pack(fill="both", expand=True)
        cols = ("category", "name", "location", "status", "detail")
        self._autostart_tv = _ttk.Treeview(tv_frame, columns=cols, show="headings",
                                           style="Defapps.Treeview", height=14)
        for cid, (txt, w) in {
            "category": ("类别", 110), "name": ("名称", 200),
            "location": ("位置", 320), "status": ("状态", 80),
            "detail": ("内容", 320),
        }.items():
            self._autostart_tv.heading(cid, text=txt)
            self._autostart_tv.column(cid, width=w, anchor="w",
                                      stretch=(cid in ("name", "location", "detail")))
        self._autostart_tv.tag_configure("ok", foreground="#7ee787")
        self._autostart_tv.tag_configure("added", foreground="#58a6ff")
        self._autostart_tv.tag_configure("changed", foreground="#ffa657")
        self._autostart_tv.tag_configure("removed", foreground="#ff7b72")
        vsb = _ttk.Scrollbar(tv_frame, orient="vertical", command=self._autostart_tv.yview)
        self._autostart_tv.configure(yscrollcommand=vsb.set)
        self._autostart_tv.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self._autostart_tv.bind("<<TreeviewSelect>>", self._autostart_select)
        self._autostart_all_rows = []
        self._autostart_row_map = {}
        self._autostart_loading = False
        self._autostart_status = tk.Label(cb, text="等待扫描…", font=("微软雅黑", 9),
                                          fg=self.C["text3"], bg=self.C["card"],
                                          anchor="w", justify="left", wraplength=900)
        self._autostart_status.pack(fill="x", pady=(5, 2))
        self.root.after(120, self._autostart_load)

    def _autostart_scan_and_diff(self):
        base = self.baseline_mgr.get_autostart_baseline()
        cur = _autostart.snapshot_autostart()
        diffs = _autostart.diff_autostart(base, cur)
        return base, cur, diffs

    def _autostart_load(self):
        if not hasattr(self, "_autostart_tv"):
            return
        if getattr(self, "_autostart_loading", False):
            return
        self._autostart_loading = True
        try:
            self._autostart_status.config(text="正在扫描自启动项…", fg=self.C["text3"])
        except Exception:
            pass

        def work():
            try:
                base, cur, diffs = self._autostart_scan_and_diff()
                diff_map = {d["id"]: d for d in diffs}
                rows = []
                for idn in sorted(set(base.keys()) | set(cur.keys())):
                    b = base.get(idn)
                    c = cur.get(idn)
                    d = diff_map.get(idn)
                    item = c or b or {}
                    if d is None:
                        status, tag = "正常", "ok"
                        detail = (c or b or {}).get("value", "")
                    elif d["kind"] == "added":
                        status, tag = "新增", "added"
                        detail = (c or {}).get("value", "")
                    elif d["kind"] == "removed":
                        status, tag = "已删除", "removed"
                        detail = (b or {}).get("value", "")
                    else:
                        status, tag = "已修改", "changed"
                        detail = f"原：{(b or {}).get('value','')} → 现：{(c or {}).get('value','')}"
                    rows.append({
                        "id": idn,
                        "category": str(item.get("category", "")),
                        "name": str(item.get("name", "")),
                        "location": str(item.get("location", "")),
                        "status": status,
                        "detail": detail,
                        "tag": tag,
                    })
                auto_cfg = self.baseline_mgr.get_autostart_config()
                self._ui_post(lambda: self._autostart_apply_data(
                    rows, len(base), len(cur), len(diffs), auto_cfg.get("baseline_time", "")))
            except Exception as e:
                self._ui_post(lambda err=e: self._autostart_load_done(f"扫描失败: {err}", False))
        threading.Thread(target=work, daemon=True).start()

    def _autostart_apply_data(self, rows, nbase, ncur, ndiff, btime):
        self._autostart_all_rows = rows
        self._autostart_apply_filter()
        try:
            self._autostart_stats["基准项"].config(text=str(nbase))
            self._autostart_stats["当前项"].config(text=str(ncur))
            self._autostart_stats["与基准不一致"].config(
                text=str(ndiff), fg=self.C["error"] if ndiff else self.C["success"])
            self._autostart_stats["基准时间"].config(
                text=(btime or "未建立")[-14:] if btime else "未建立",
                font=("微软雅黑", 9, "bold"))
        except Exception:
            pass
        if nbase == 0:
            self._autostart_status.config(
                text="尚未建立自启动基准。点击「以当前为基准」保存当前自启动项，或重新创建扩展名基准时自动建立。",
                fg=self.C["warn"])
        elif ndiff == 0:
            self._autostart_status.config(text=f"当前 {ncur} 项自启动与基准完全一致", fg=self.C["success"])
        else:
            self._autostart_status.config(text=f"检测到 {ndiff} 项与基准不一致，将在保护启动后弹窗确认或恢复", fg=self.C["warn"])
        self._autostart_load_done("", True)

    def _autostart_apply_filter(self):
        if not hasattr(self, "_autostart_tv"):
            return
        cat = self._autostart_filter_var.get() if hasattr(self, "_autostart_filter_var") else "全部"
        kw = self._autostart_search.get().strip().lower() if hasattr(self, "_autostart_search") else ""
        rows = getattr(self, "_autostart_all_rows", []) or []
        if cat and cat != "全部":
            rows = [r for r in rows if r.get("category") == cat]
        if kw:
            rows = [r for r in rows if kw in (r.get("name", "") + " " + r.get("location", "") + " " + r.get("detail", "")).lower()]
        try:
            self._autostart_tv.delete(*self._autostart_tv.get_children())
            self._autostart_row_map = {}
            for i, r in enumerate(rows):
                iid = str(i)
                self._autostart_row_map[iid] = r
                self._autostart_tv.insert("", "end", iid=iid, values=(
                    r["category"], r["name"], r["location"], r["status"], r["detail"]),
                    tags=(r["tag"],))
        except Exception:
            pass

    def _autostart_select(self, _e=None):
        try:
            sel = self._autostart_tv.selection()
            if not sel:
                return
            r = self._autostart_row_map.get(sel[0])
            if r:
                self._autostart_status.config(
                    text=f"[{r['status']}] {r['category']} | {r['name']} | {r['location']} | {r['detail']}",
                    fg=self.C["warn"] if r["status"] != "正常" else self.C["text2"])
        except Exception:
            pass

    def _autostart_load_done(self, msg, ok):
        self._autostart_loading = False
        if msg and not ok:
            try:
                self._autostart_status.config(text=msg, fg=self.C["error"])
            except Exception:
                pass

    def _autostart_update_baseline(self):
        if not messagebox.askyesno(
                "以当前为基准",
                "将重新扫描系统当前全部自启动项，并把这些项保存为新的自启动基准。\n\n"
                "之后任何新增、修改、删除都会按新基准检测并弹窗确认。是否继续？"):
            return

        def work():
            try:
                snap = _autostart.snapshot_autostart()
                ok, n = self.baseline_mgr.update_autostart_baseline(snap, "手动更新自启动基准")
                self._ui_post(lambda: self._after_autostart_baseline(ok, n))
            except Exception as e:
                self._ui_post(lambda err=e: self._append_log(f"建立自启动基准失败: {err}", "error"))
        threading.Thread(target=work, daemon=True).start()

    def _after_autostart_baseline(self, ok, n):
        if ok:
            self._append_log(f"自启动基准已更新，共 {n} 项", "success")
            self._autostart_status.config(text=f"已保存自启动基准，共 {n} 项", fg=self.C["success"])
            self._autostart_load()
        else:
            self._append_log("自启动基准保存失败", "error")
            self._autostart_status.config(text="自启动基准保存失败，请查看日志", fg=self.C["error"])

    def _autostart_restore_all(self):
        if not messagebox.askyesno(
                "恢复全部为基准",
                "将扫描当前所有自启动项，并把新增/修改/删除的项全部恢复为自启动基准状态。\n\n是否继续？"):
            return

        def work():
            try:
                base, cur, diffs = self._autostart_scan_and_diff()
                if not diffs:
                    self._ui_post(lambda: self._autostart_status.config(
                        text="当前没有需要恢复的自启动变化", fg=self.C["success"]))
                    return
                ok_n, fail_n, details = self.engine.restore_autostart_diffs(diffs)
                for d in diffs:
                    try:
                        changes = [{"item": f"{d.get('category','')}/{d.get('name','')}",
                                    "old": (d.get('baseline') or {}).get('value', ''),
                                    "new": (d.get('current') or {}).get('value', '')}]
                        self.change_history.add_record(
                            f"自启动:{d.get('name','')}", "自启动更改", changes,
                            "auto_blocked" if fail_n == 0 else "auto_blocked",
                            "success" if fail_n == 0 else "partial",
                            source={"process_name": "自启动锁定"})
                    except Exception:
                        pass
                self._ui_post(lambda: self._after_autostart_restore(ok_n, fail_n, details))
            except Exception as e:
                self._ui_post(lambda err=e: self._append_log(f"恢复自启动失败: {err}", "error"))
        threading.Thread(target=work, daemon=True).start()

    def _after_autostart_restore(self, ok_n, fail_n, details):
        if fail_n:
            self._append_log(f"自启动恢复完成：成功 {ok_n}，失败 {fail_n}；{'; '.join(details[:3])}", "warn")
            self._autostart_status.config(text=f"恢复完成：成功 {ok_n}，失败 {fail_n}", fg=self.C["warn"])
        else:
            self._append_log(f"自启动已全部按基准恢复（{ok_n} 项）", "success")
            self._autostart_status.config(text=f"已恢复全部 {ok_n} 项自启动", fg=self.C["success"])
        self._autostart_load()

    def _autostart_export(self):
        path = filedialog.asksaveasfilename(
            title="导出自启动清单", defaultextension=".csv",
            initialfile="OPSTcontroller_自启动清单.csv",
            filetypes=[("CSV 文件", "*.csv"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            import csv
            rows = getattr(self, "_autostart_all_rows", []) or []
            with open(path, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.writer(f)
                w.writerow(["类别", "名称", "位置", "状态", "内容"])
                for r in rows:
                    w.writerow([r["category"], r["name"], r["location"], r["status"], r["detail"]])
            self._append_log(f"自启动清单已导出: {path}", "success")
        except Exception as e:
            messagebox.showerror("导出失败", str(e))

    # ---- 监控线程触发的自启动变化弹窗 ----
    def _on_autostart_diffs(self, diffs):
        if threading.current_thread() is not threading.main_thread():
            self._ui_post(lambda d=list(diffs): self._on_autostart_diffs(d))
            return
        if not diffs:
            return
        for d in diffs:
            try:
                self._autostart_pending[d.get("id")] = d
                self._pending_autostart_ids.add(d.get("id"))
            except Exception:
                pass
        self._autostart_load()
        if getattr(self, "_autostart_toast", None) is None:
            self._show_autostart_toast()

    def _show_autostart_toast(self):
        diffs = list(self._autostart_pending.values())
        if not diffs:
            return
        try:
            timeout = int(self.baseline_mgr.config.get("notification_timeout", 30) or 30)
        except Exception:
            timeout = 30
        timeout = max(8, min(timeout, 120))
        self._autostart_toast = AutostartToast(
            self.root, diffs,
            on_allow=self._autostart_allow,
            on_restore=self._autostart_restore,
            on_closed=self._autostart_toast_closed,
            timeout=timeout)

    def _autostart_clear_pending(self, diffs):
        for d in diffs or []:
            idn = d.get("id")
            self._autostart_pending.pop(idn, None)
            self._pending_autostart_ids.discard(idn)

    def _autostart_allow(self, diffs):
        self._autostart_clear_pending(diffs)
        def work():
            ok, n = self.baseline_mgr.accept_autostart_diffs(diffs)
            for d in diffs:
                try:
                    changes = [{"item": f"{d.get('category','')}/{d.get('name','')}",
                                "old": (d.get('baseline') or {}).get('value', ''),
                                "new": (d.get('current') or {}).get('value', '')}]
                    self.change_history.add_record(
                        f"自启动:{d.get('name','')}", "自启动更改", changes,
                        "user_consent", "同意并更新基准",
                        "success" if ok else "fail", source={"process_name": "自启动锁定"})
                except Exception:
                    pass
            def done():
                if ok:
                    self._append_log(f"已同意自启动变化并更新基准（{n} 项）", "success")
                    self._autostart_status.config(text=f"已允许本次变化，基准已更新（{n} 项）", fg=self.C["success"])
                else:
                    self._append_log("自启动基准更新失败", "error")
                self._autostart_load()
            self._ui_post(done)
        threading.Thread(target=work, daemon=True).start()

    def _autostart_restore(self, diffs, reason="reject"):
        self._autostart_clear_pending(diffs)
        def work():
            ok_n, fail_n, details = self.engine.restore_autostart_diffs(diffs)
            for d in diffs:
                try:
                    changes = [{"item": f"{d.get('category','')}/{d.get('name','')}",
                                "old": (d.get('baseline') or {}).get('value', ''),
                                "new": (d.get('current') or {}).get('value', '')}]
                    self.change_history.add_record(
                        f"自启动:{d.get('name','')}", "自启动更改", changes,
                        "auto_blocked" if fail_n == 0 else "auto_blocked",
                        "success" if fail_n == 0 else "partial",
                        source={"process_name": "自启动锁定"})
                except Exception:
                    pass
            def done():
                self._after_autostart_restore(ok_n, fail_n, details)
                if reason == "timeout":
                    self._append_log("自启动确认弹窗超时，已按基准自动恢复", "warn")
            self._ui_post(done)
        threading.Thread(target=work, daemon=True).start()

    def _autostart_toast_closed(self, _toast):
        self._autostart_toast = None
        if self._autostart_pending:
            try:
                self.root.after(150, self._show_autostart_toast)
            except Exception:
                pass

    def _build_page_history(self, parent):
        """页面：防护记录 —— 历史更改审计（统计概览 + 可搜索记录表格 + 详情/状态检查）"""
        page = tk.Frame(parent, bg=self.C["bg"])
        self._pages["history"] = page
        self._mk_page_header(page, "防护记录", "程序识别并处理的所有关联更改审计，自动保存在文件中")
        body = self._mk_scroll_container(page)

        # —— 统计概览 ——
        card, cb = self._mk_card(body, "统计概览", "实时汇总防护记录数据")
        self._hist_stat_var = tk.StringVar(value="统计计算中…")
        tk.Label(cb, textvariable=self._hist_stat_var, font=("微软雅黑", 9),
                 fg=self.C["text2"], bg=self.C["card"], anchor="w", justify="left"
                 ).pack(fill="x", pady=2)

        # —— 记录列表 ——
        list_card, list_cb = self._mk_card(body, "记录列表",
            "输入关键词过滤，支持扩展名或篡改者；单击行查看摘要，双击行对比该扩展名当前注册表状态")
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
                txt.insert(tk.END, "\n\n该扩展名不在当前基准中，可能已移除或是新扩展名")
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
                txt.insert(tk.END, f"\n{labels.get(key, key)}: {blv if blv is not None else '无'}{tag}")
            if mismatch_keys:
                txt.insert(tk.END, f"\n\n存在 {len(mismatch_keys)} 项不一致，可到「扩展名」页更新基准，或打开主窗口查看日志")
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
                    f"将同步基准；如有锁定，同时解除该扩展名的锁定。是否继续？"):
                return
            # 1) 如有锁定 → 解除（恢复普通保护）
            cfg = self.baseline_mgr.config
            old_config = copy.deepcopy(cfg)
            locked = cfg.get("locked_defaults", {}) or {}
            was_locked = ext in locked
            if was_locked:
                del locked[ext]
                if not self.baseline_mgr.save_config(previous_config=old_config):
                    raise OSError("撤销记录时解锁配置保存失败")
                self._append_log(f"撤销记录: 已解除 {ext} 的锁定", "info")
            # 2) 同步基准为当前实际关联（同意此次操作）
            if not self.baseline_mgr.update_extension(ext, reason="撤销记录-同意"):
                if was_locked:
                    self.baseline_mgr.config = old_config
                    self.baseline_mgr.save_config()  # persist-best-effort：回滚补偿
                raise OSError("基准保存失败，本次撤销未生效")
            # 3) 记录一次同意操作
            try:
                self.change_history.add_record(ext, tam, rec.get("changes") or {},
                                               "user_consent", "同意(撤销至记录)",
                                               source=rec.get("source"))
            except Exception as e:
                logger.warning(f"撤销记录后写入历史失败: {e}")
            self._refresh_history_table()
            self._hist_stat_var.set(f"已撤销 {ext} 的更改，已同意 {tam}，基准已同步")
            self._append_log(f"已撤销 {ext} 的更改: {tam}", "success")
        except Exception as e:
            self._hist_stat_var.set(f"撤销失败: {e}")

    def _history_clear(self):
        """清空全部防护记录"""
        if not messagebox.askyesno(APP_NAME, "确定清空全部防护记录？\n清空后不可恢复。"):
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
        """受保护扩展名的默认应用列表（嵌入扩展名合并卡片内，不再单独成卡）。"""
        if not embed:
            page = tk.Frame(parent, bg=self.C["bg"])
            self._pages["defapps"] = page
            self._mk_page_header(page, "默认应用",
                                 "查看每个扩展名当前由哪款软件打开，异常关联一键锁定")
            body = self._mk_scroll_container(page)
            card, cb = self._mk_card(body, "受保护扩展名的默认应用",
                "选择列表任意行，用上方按钮锁定/解除锁定默认打开方式；搜索框可按扩展名过滤")
        else:
            cb = parent
        self._defapps_stats = {}
        stats = tk.Frame(cb, bg=self.C["card"])
        stats.pack(fill="x", pady=(4, 8))
        for label in ["受保护总数", "已锁定", "商店应用", "关联异常"]:
            f = tk.Frame(stats, bg=self.C["card"])
            f.pack(side="left", padx=(0, 14))
            tk.Label(f, text=label, font=("微软雅黑", 8), fg=self.C["text3"],
                     bg=self.C["card"]).pack(anchor="w")
            v = tk.Label(f, text="—", font=("微软雅黑", 11, "bold"),
                         fg=self.C["accent"], bg=self.C["card"])
            v.pack(anchor="w")
            self._defapps_stats[label] = v
        # 工具栏：搜索 / 筛选 / 刷新 / 导出
        bar = tk.Frame(cb, bg=self.C["card"])
        bar.pack(fill="x", pady=(0, 6))
        tk.Label(bar, text="搜索扩展名:", font=("微软雅黑", 9),
                 fg=self.C["text2"], bg=self.C["card"]).pack(side="left")
        self._defapps_search = tk.Entry(bar, font=("微软雅黑", 9), width=14,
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
                           highlightthickness=0).pack(side="left", padx=(0, 4))
        self._mk_button(bar, "刷新", self._defapps_load, kind="primary").pack(side="right")
        self._mk_button(bar, "导出清单", self._defapps_export).pack(side="right", padx=(0, 8))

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
                                        style="Defapps.Treeview", height=12)
        for cid, (txt, w) in {"prog": ("扩展名", 110), "name": ("默认程序", 200),
                              "path": ("程序路径", 380), "status": ("状态", 90)}.items():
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

        ops = tk.Frame(cb, bg=self.C["card"])
        ops.pack(fill="x", pady=(6, 0))
        self._defapps_btns = {}
        b = self._mk_button(ops, "解除选中项锁定", self._defapps_unlock, kind="danger")
        b.configure(state="disabled")
        b.pack(side="left", padx=(0, 8))
        self._defapps_btns["unlock"] = b
        b = self._mk_button(ops, "扩展名详情", self._defapps_goto_detail)
        b.pack(side="left", padx=(0, 8))
        self._defapps_btns["goto"] = b
        tk.Label(ops, text="选中行后上方「锁定为当前程序/其他程序」直接作用于该扩展名",
                 font=("微软雅黑", 8), fg=self.C["text3"], bg=self.C["card"]).pack(side="right")
        self._defapps_row = None
        self._defapps_status = tk.Label(cb, text="加载中…", font=("微软雅黑", 9),
                                        fg=self.C["text3"], bg=self.C["card"], anchor="w")
        self._defapps_status.pack(fill="x", pady=(4, 0))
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
            self._defapps_status.config(text="加载中…正在扫描全部受保护扩展名")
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
                        path = "商店应用，无文件路径"
                else:
                    name, path = "系统默认", ""
                tag = "locked" if is_locked else ("appx" if is_appx else ("abnormal" if abn else ("normal" if not prog else "")))
                path_short = path if len(path) <= 60 else path[:28] + "…" + path[-28:]
                rows.append((ext, name, path_short, status, tag))
            total = len(bl)
            shown = len(rows)
            self._ui_post(lambda: self._defapps_apply_rows(
                rows, total, shown, n_lock, n_appx, n_abn))
        except Exception as e:
            self._ui_post(lambda e=e: self._defapps_status.config(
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
                if k == "unlock":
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
            # 选中行同步到上方输入框，上方锁定按钮直接作用于选中扩展名
            try:
                if hasattr(self, "_lock_ext_var"):
                    self._lock_ext_var.set(ext)
                    self._lock_ext_refresh_info()
            except Exception:
                pass
            btn_u = self._defapps_btns.get("unlock")
            if btn_u is not None:
                btn_u.configure(state="normal" if ext in locked else "disabled")
            btn_g = self._defapps_btns.get("goto")
            if btn_g is not None:
                btn_g.configure(state="normal")
        except Exception:
            pass

    def _defapps_lock_current(self):
        """锁定选中扩展名为当前默认程序"""
        try:
            if not self._defapps_row:
                return
            ext, prog, _ = self._defapps_row
            if not prog:
                self._defapps_status.config(text=f"{ext} 当前为系统默认，没有自定义程序，"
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
            old_config = copy.deepcopy(cfg)
            locked = cfg.get("locked_defaults", {}) or {}
            if ext not in locked:
                self._defapps_status.config(text=f"{ext} 当前未锁定", fg=self.C["warn"])
                return
            del locked[ext]
            if not self.baseline_mgr.save_config(previous_config=old_config):
                raise OSError("解锁配置保存失败，已回滚")
            if not self.baseline_mgr.update_extension(ext, reason="默认应用解锁"):
                raise OSError("解锁配置已保存，但基准同步失败；请重试或重新创建基准")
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
                lock_txt = "已锁定：用户锁定默认方式"
            elif prog_locked:
                lock_txt = "已锁定：程序锁定或持续篡改观察中"
            elif unlocked_ob:
                lock_txt = "已解锁：高频观察期"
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

            tk.Label(win, text=f"默认方式为基准：{bl_name}", font=("微软雅黑", 10),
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
                        # 修复(2026-11-16)：必须用交互用户句柄。TI/SYSTEM 下
                        # 裸 HKCU 指向 SYSTEM 的 .DEFAULT，FileExts 为空，
                        # 详情窗口会把用户真实存在的 UserChoice 显示成"无"，
                        # 与检测/恢复口径不一致。
                        v, t = reg_read_value(hkcu_interactive_handle(),
                                              uc_path_fixed, uc_name)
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
                    detail.insert("end", f"● {label}\n  基准：读取失败，权限不足或映射失败\n", "warn")
                    continue
                cur_val, cur_type = read_cur(key, bl_item)
                # 校验值原文是 Windows 签的 base64 串，用户读不懂，只给一致/不一致
                _hash_item = (key == "userchoice_hash")
                bl_txt = "系统校验值，不显示原文" if _hash_item else ("无" if bl_val is None else str(bl_val))
                cur_txt = "系统校验值，不显示原文" if _hash_item else ("无" if cur_val is None else str(cur_val))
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
                    detail.insert("end", "无更改记录\n", "info")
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
                    old_config = copy.deepcopy(self.baseline_mgr.config)
                    del locked_cfg[ext]
                    if not self.baseline_mgr.save_config(previous_config=old_config):
                        raise OSError("解锁配置保存失败，已回滚")
                    if not self.baseline_mgr.update_extension(ext, reason="详情页解锁"):
                        raise OSError("解锁配置已保存，但基准同步失败")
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
                                 "备份和恢复全部配置，导出导入名单以便迁移")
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
                f"基准规模      : {len(baseline)} 个扩展名，基准时间: {cfg.get('baseline_time', '无')}",
                f"单扩展名锁定  : {len(locked)} 个",
                f"白名单扩展名  : {len(wl_ext)} 个",
                f"白名单程序    : {len(wl_prog)} 个，{'、'.join(str(x) for x in wl_prog[:6])}{'…' if len(wl_prog) > 6 else ''}",
                f"黑名单程序    : {len(bl_prog)} 个",
                f"识别库        : {n_names} 条软件名称",
                f"运行模式      : {cfg.get('operation_mode', 'normal')}    弹窗: {'开' if cfg.get('show_popup', True) else '关'}",
                f"默认权限级别  : {cfg.get('default_permission', 't')}    审计级别: {cfg.get('audit_level', 'detailed')}",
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
            # P2-4：机器级数据（基准/配置/黑名单）和用户级数据（操作历史/
            # 日志）已分开存放。备份包仍统一用 userdata/ 前缀，恢复端按
            # 文件名判断落点；这样旧备份包也能恢复。
            machine_files = []
            user_files = []
            for name in ("config.json", "baseline.json", "program_names.json",
                         "process_blacklist.json",
                         "process_blacklist_history.json"):
                fp = os.path.join(MACHINE_DATA_DIR, name)
                if os.path.exists(fp):
                    machine_files.append(fp)
            for name in ("change_history.json", "protector.log"):
                fp = os.path.join(USER_DATA_DIR, name)
                if os.path.exists(fp):
                    user_files.append(fp)
            files = machine_files + user_files
            hist = os.path.join(MACHINE_DATA_DIR, "baseline_history")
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
        按 userdata/ 前缀剥离后写入 MACHINE_DATA_DIR（change_history/protector.log
        写 USER_DATA_DIR），并跳过 backup_info.txt 等非数据项。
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
                ud = MACHINE_DATA_DIR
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
                    _dest_root = MACHINE_DATA_DIR
                    _base_name = os.path.basename(rel)
                    if _base_name in ("change_history.json", "protector.log") or \
                            _base_name.startswith("protector.log."):
                        _dest_root = USER_DATA_DIR
                    target = os.path.join(_dest_root, rel.replace("/", os.sep))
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
                text=f"已从备份恢复配置，恢复 {restored} 项，跳过 {skipped} 项。重启程序后全部设置生效。", fg=self.C["success"])
            self._append_log(f"已从备份恢复配置: {path}，恢复 {restored} 项", "success")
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
                "trusted_publishers": cfg.get("trusted_publishers", []),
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
            # 第三方签名发布者：只接受 40 位十六进制 SHA-1 指纹
            cur_pub = cfg.setdefault("trusted_publishers", [])
            for v in payload.get("trusted_publishers", []) or []:
                s = str(v or "").strip().replace(" ", "").replace(":", "").upper()
                if len(s) == 40 and all(ch in "0123456789ABCDEF" for ch in s) \
                        and s not in cur_pub:
                    cur_pub.append(s)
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
                    # 修复(0.8.14)：黑名单落盘失败必须让导入整体失败，
                    # 否则界面显示「导入完成」而重启后拉黑记录消失。
                    if not self.process_enforcer._save():
                        raise OSError("黑名单文件写入失败")
                except Exception as _im_e:
                    raise OSError(f"导入黑名单失败：{_im_e}")
            if not self.baseline_mgr.save_config():
                raise OSError("名单与锁定配置保存失败，完整性签名未通过")
            self._cfg_refresh_overview()
            self._cfg_status.config(
                text=f"导入完成，合并方式: 白名单扩展名{len(cfg.get('whitelist_exts', []))}个 / 白名单程序{len(cfg.get('whitelist_programs', []))}个 / 黑名单{len(cur_bl)}个 / 锁定{len(locked)}个",
                fg=self.C["success"])
            self._append_log(f"已导入名单与锁定配置: {path}", "success")
        except Exception as e:
            self._cfg_status.config(text=f"导入失败: {e}", fg=self.C["error"])
            messagebox.showerror(APP_NAME, f"导入失败: {e}")

    def _show_settings(self):
        """设置对话框（兼容旧调用）：直接切换到主窗口「设置」页"""
        self._select_nav("settings")

    def _open_baseline_download(self):
        """显示基准说明（离线，不打开外部链接，避免发行包暴露项目地址）"""
        messagebox.showinfo(
            APP_NAME,
            "基准创建、备份与导入说明请查看程序目录中的 CHANGELOG.md；\n"
            "首次启动也可直接按向导建立基准，无需联网。")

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
            self._notify_inapp("文件读取失败，详情见日志", "error")
            messagebox.showerror(APP_NAME, f"文件读取失败: {e}")
            return
        # 校验并成组保存；任何失败都不得把初始化状态置为成功。
        try:
            valid_exts, dropped = self.baseline_mgr.import_baseline(data, mode="import")
        except (ValueError, OSError) as _ve:
            messagebox.showerror(APP_NAME, str(_ve))
            return
        self._refresh_status()
        self._append_log(f"已加载基准: {os.path.basename(path)}，{valid_exts} 个扩展名"
                         + (f"，忽略 {dropped} 个无效项" if dropped else ""), "success")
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

        # 同一扩展名已有后台恢复时不再派生弹窗/第二个恢复线程。
        with self._recovering_lock:
            if ext in self._recovering:
                return

        # 持续篡改模式：静默恢复到基准（保留篡改历史以便后续升级强锁），不弹窗
        if self.monitor is not None and self.monitor.persistent_tracker.is_persistent(ext):
            self._append_log(f"{ext} 持续被篡改，正在自动恢复", "warn")
            self._recover_async(ext, mismatches, "持续篡改观察")
            return

        mode = self.baseline_mgr.config.get("operation_mode", "normal")
        if mode == "paused":
            # 用户主动暂停保护：不做恢复（避免"我暂停了它还在动"的困惑），仅记录
            self._append_log(f"{ext} 已暂停保护，检测到更改但不处理。", "warn")
            return
        if mode in ("quiet", "game", "demo", "silent"):
            # 修复(2026-11-15)：这些模式此前只写一条"继续静默阻止"日志就 return，
            # 篡改值原样保留，实际什么都没阻止。现真正静默恢复到基准（后台线程）。
            self._append_log(f"{ext} 当前为静默模式，正在恢复默认关联", "warn")
            self._recover_async(ext, mismatches, f"运行模式={mode}")
            return

        # 检查是否弹窗
        show_popup = self.baseline_mgr.config.get("show_popup", True)
        if not show_popup:
            self._append_log(f"{ext} 检测到更改，正在恢复默认关联", "warn")
            self._recover_async(ext, mismatches, "弹窗已关闭")
            return

        # 检查是否暂停弹窗（用户点过"关闭1分钟"，语义=1分钟内静默阻止）
        if time.time() < self._popup_paused_until:
            self._append_log(f"{ext} 弹窗已暂停，正在恢复默认关联", "warn")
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
            if not self.baseline_mgr.update_extension(ext, reason="白名单自动允许"):
                self._append_log(f"{ext} 白名单放行后保存失败，下轮会重新检测。", "error")
                return
            self.engine.clear_cooldown(ext)
            self.engine.allowed_this_cycle.add(ext, {m[0]: m[2] for m in mismatches})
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
            if not self.baseline_mgr.update_extension(ext, reason="白名单程序自动允许"):
                self._append_log(f"{ext} 白名单放行后的基准保存失败；未写入内存许可，下轮将重新检测。", "error")
                return
            self.engine.clear_cooldown(ext)
            self.engine.allowed_this_cycle.add(ext, {m[0]: m[2] for m in mismatches})
            if self.monitor is not None:
                self.monitor.persistent_tracker.clear_ext_history(ext)
            self._append_log(f"{ext} 被白名单程序[{_wl_exe_name}]更改，自动允许", "success")
            return
        if _wl_name_hint:
            self._append_log(
                f"{ext} 的来源 {_tamperer_for_whitelist} 在白名单中，但程序文件不匹配，未自动放行", "warn")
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

        self._append_log(f"{ext} 已加入批量队列，来源 {tamperer_name}，当前 {len(self._batch_queue[tamperer_key])} 个", "info")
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
        # 用户反馈：多个弹窗时只保留主要 5 个窗口。批量弹窗也必须计入
        # active_toasts，否则会出现 4 个单窗 + 多个批量窗同时堆叠。
        if self._agg_toast is not None and not getattr(self._agg_toast, "_closed", False):
            self._agg_toast.add_items([(e, mm, tn) for e, mm, _rr in items for tn in (tamperer_name,)])
            for e, mm, rr in items:
                self._agg_map[e] = (mm, rr, tamperer_name)
            self._batch_popup_active = False
            return
        if len(self.active_toasts) >= 4:
            self._show_aggregate_popup(
                [(e, mm, tamperer_name) for e, mm, _rr in items], None)
            self._batch_popup_active = False
            return
        self._batch_popup_active = True
        self._append_log(f"批量弹窗：{tamperer_name} 更改了 {len(items)} 个扩展名", "warn")

        accepted_so_far = set()

        def on_block_all(tname, its, strike=False):
            rows = [(e, mm, rr, tname) for e, mm, rr in its]
            processed = self._process_change_items(rows, "auto_blocked", user_rejected=strike)
            self._batch_popup_active = False
            self._append_log(f"批量拒绝：已派发 {len(processed)}/{len(rows)} 项恢复", "warn")
            self._process_remaining_batch()
            return processed

        def on_allow_all(tname, its):
            rows = [(e, mm, rr, tname) for e, mm, rr in its]
            accepted = self._process_change_items(rows, "user_consent")
            accepted_so_far.update(accepted)
            if not accepted:
                return False
            # 状态清理和下一批调度统一由 closed 回调完成，避免重复派发。
            return True

        def on_forever_all(tname, its):
            rows = [(e, mm, rr, tname) for e, mm, rr in its]
            accepted = self._process_change_items(rows, "forever_ignore")
            accepted_so_far.update(accepted)
            return bool(accepted)

        def on_view_onebyone(tname, its):
            self._batch_popup_active = False
            # 加入单个弹窗队列
            for ext, mismatches, recover_result in its:
                # 修复：队列统一为 5 元组（ext, mismatches, result, extra, ask_first）
                self._popup_queue.append((ext, mismatches, recover_result, 0, False))
            if not self.active_toasts:
                self._process_popup_queue()

        def on_pause():
            self._batch_popup_active = False
            self._popup_paused_until = time.time() + 300
            self._append_log("弹窗已暂停 5 分钟，期间自动阻止", "warn")
            # 清空所有队列
            self._batch_queue.clear()
            self._popup_queue.clear()

        def on_close(tname, its, strike=False):
            # 关闭等同拒绝：必须真正派发恢复，不能只写历史。
            on_block_all(tname, its, strike=strike)

        # 规格(2026-11-20)：批量弹窗改用规格版（单应用多格式 → 取消/确认/分别确认）
        _spec_items = [(it[0], it[1], tamperer_name) for it in items]
        _constants = {}
        for it in items:
            _constants[it[0]] = it
        _repeat = False
        try:
            for it in items:
                if self._consent_seen.get(it[0]):
                    self._repeat_count[it[0]] = self._repeat_count.get(it[0], 0) + 1
                    if self._repeat_count[it[0]] >= 2:
                        _repeat = True
        except Exception:
            _repeat = False

        def _pick(exts):
            return [_constants[e] for e in exts if e in _constants]

        def _closed(_toast):
            try:
                if _toast in self.active_toasts:
                    self.active_toasts.remove(_toast)
            except Exception:
                pass
            self._batch_popup_active = False
            reason = getattr(_toast, "close_reason", "")
            if reason == "consent":
                self._append_log(f"批量弹窗：用户已同意 {len(items)} 项", "info")
                self._process_remaining_batch()
            elif reason in ("forever", "consent_partial"):
                # 分别确认/永久忽略只处理 accepted_so_far；其余项不能凭空消失。
                remaining = [it for it in items if it[0] not in accepted_so_far]
                if remaining:
                    on_close(tamperer_name, remaining)
                else:
                    self._batch_popup_active = False
                    self._process_remaining_batch()
            else:
                # 只有用户明确点「全部拒绝」才终止；超时关闭不终止。
                on_close(tamperer_name, items, strike=(reason == "reject"))

        toast = SpecInterceptToast(
            self.root, "multi", _spec_items,
            {
                "allow": lambda exts: on_allow_all(tamperer_name, _pick(exts)),
                "allow_one": lambda ext: on_allow_all(tamperer_name, _pick([ext])),
                "mute": lambda exts: on_forever_all(tamperer_name, _pick(exts)),
                "today": self._set_popup_pause_today,
                "forever": lambda exts: on_forever_all(tamperer_name, _pick(exts)),
                "show_main": self._show_main_window,
                "closed": _closed,
            },
            timeout=self.baseline_mgr.config.get("block_timeout", NOTIFY_TIMEOUT),
            repeat=_repeat)
        self.active_toasts.append(toast)

    def _set_popup_pause_today(self):
        """「今日关闭弹窗」：把弹窗暂停时间推到今天 23:59:59。"""
        try:
            import datetime as _dt
            now = _dt.datetime.now()
            end = now.replace(hour=23, minute=59, second=59, microsecond=0)
            self._popup_paused_until = end.timestamp()
            self._append_log(f"弹窗已按「今日关闭」暂停，至 {end.strftime('%H:%M')} 前不再弹出", "warn")
            log_event("SYSTEM", "弹窗", "今日关闭", end.strftime("%Y-%m-%d %H:%M:%S"))
        except Exception as e:
            self._append_log(f"今日关闭弹窗设置失败: {e}", "error")

    @staticmethod
    def _mismatch_signature(mismatches):
        """弹窗展示值的指纹：按 (键, 当前值, 值类型) 比对。

        修复(0.8.15 / 审查 R-03)：原实现试图读 item[3] 里的 "value"/"path"，
        但 item[3] 实际是注册表值类型（REG_SZ 等），两个字段恒为空——
        "同时比较命令值与路径"从未成立。现直接比较当前值与值类型，与
        engine.check_extension 的元组结构一致。"""
        result = {}
        for item in mismatches or ():
            if not isinstance(item, (tuple, list)) or len(item) < 3:
                continue
            key, _baseline, current = item[:3]
            vtype = item[3] if len(item) > 3 else None
            result[str(key)] = (repr(current), repr(vtype))
        return result

    def _toctou_check(self, ext, mismatches):
        """同意前 fail-closed 复核展示的全部差异，值变化或无法复核都拒绝固化。"""
        try:
            if self.monitor is None or not mismatches:
                raise RuntimeError("监控不可用或没有可复核的差异")
            shown = self._mismatch_signature(mismatches)
            now = self._mismatch_signature(self.monitor.engine.check_extension(ext))
            if now != shown:
                self._append_log(
                    f"{ext} 的值再次变化，本次未接受，继续监控", "warn")
                log_event(ext, "更改", "同意失效", "弹窗后值已变化，未更新基准")
                return False
            return True
        except Exception as e:
            self._append_log(f"{ext} 复核失败，本次未接受: {e}", "error")
            log_event(ext, "更改", "同意失效", f"复核失败，未固化基准: {e}")
            return False

    def _ensure_consent_target(self, ext, mismatches):
        """确认目标 ProgId 可打开文件；缺失 open 时仅按应用自身规则补回。"""
        try:
            target = ""
            for key, _old, value, _full in mismatches or ():
                if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and value:
                    target = str(value)
                    break
            if not target or _progid_is_usable(target):
                return True
            healed = bool(self.engine.ensure_progid_open_command(
                target, f"同意 {ext} 前的完整性检查"))
            if healed and _progid_is_usable(target):
                self._append_log(f"{ext}：{target} 的打开命令已按应用自身规则补回。", "info")
                return True
            self._append_log(
                f"{ext}：{target} 没有可用的打开命令，无法同意，请选择其他应用。", "warn")
            log_event(ext, "更改", "同意被拒", f"目标 ProgId {target} 无可用打开命令")
            return False
        except Exception as e:
            self._append_log(f"{ext} 目标程序检查失败: {e}", "error")
            return False

    def _strict_terminate_after_reject(self, rows):
        """用户明确点「拒绝/全部拒绝」后才终止匹配进程。

        严格模式不再在检测阶段自动终止：正常软件批量注册关联时，检测到
        进程并不等于用户要拒绝。这里只在用户拒绝后按当前篡改 ProgId 精确
        匹配进程，找不到就明确写日志，不扩大打击范围。
        """
        try:
            cfg = self.baseline_mgr.config or {}
            if not cfg.get("automatic_process_actions", False):
                return
            if str(cfg.get("process_strike_level", "gentle")) != "strict":
                return
            if cfg.get("persistent_no_kill", False):
                self._append_log("严格模式：已设置不终止进程，跳过终止操作", "info")
                return
        except Exception:
            return
        if self.process_enforcer is None:
            self._append_log("严格模式：进程处置不可用，跳过终止操作", "warn")
            return
        progids = []
        for _ext, mismatches, _rr, _tn in (rows or ()):
            for key, _bl, cur_val, _vtype in (mismatches or ()):
                if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and cur_val:
                    p = str(cur_val)
                    if p and not p.startswith("__") and p not in progids:
                        progids.append(p)
                    break
        if not progids:
            self._append_log("严格模式：用户已拒绝，但没有可匹配的 ProgId，未终止进程", "warn")
            return
        for progid in progids:
            try:
                results = self.process_enforcer.enforce(progid, action="terminate")
                if not results:
                    self._append_log(
                        f"严格模式：用户已拒绝，但未找到与 {progid} 匹配的运行进程", "warn")
                    continue
                for name, action, ok, reason in results:
                    status = "成功" if ok else "失败"
                    self._append_log(
                        f"  已终止: {name} {status}，{reason}",
                        "warn" if ok else "error")
                    try:
                        log_event("PROCESS", "用户拒绝后终止", status, f"{name}({progid})")
                    except Exception:
                        pass
            except Exception as e:
                self._append_log(f"终止进程异常: {progid}，{e}", "error")

    def _process_change_items(self, items, action, user_rejected=False):
        """批量弹窗唯一状态入口。

        items: (ext, mismatches, recover_result, tamperer)。返回成功处理的扩展名集合。
        同意：整批复核 + 一次原子基准保存；永久忽略 additionally 保存白名单。
        拒绝：立即派发后台恢复，不再只记录“已阻止”。
        user_rejected=True 时，仅在用户明确拒绝后执行严格模式的进程终止。
        """
        _all_rows = [it for it in (items or ()) if it]
        rows = [it for it in _all_rows if it[0] in self.baseline_mgr.baseline]
        _dropped = len(_all_rows) - len(rows)
        if _dropped > 0:
            # 修复(0.8.15/R-11)：过滤合理（未保护项不写基准），但要留痕，
            # 否则批量弹窗里混入已"删除保护"的扩展名时，用户点同意却毫无反应。
            _names = [str(it[0]) for it in _all_rows if it[0] not in self.baseline_mgr.baseline][:6]
            logger.warning(f"批量{action}：{_dropped} 个扩展名不在基准中，已跳过：{', '.join(_names)}")
            self._append_log(
                f"批量操作跳过 {_dropped} 个未保护扩展名：{'、'.join(_names)}", "warn")
        if not rows:
            return set()
        accepting = action in ("user_consent", "forever_ignore")
        if accepting:
            # 整批预检，任何一项失败都不保存，避免“部分同意但界面全部关闭”。
            for ext, mismatches, _rr, _tamperer in rows:
                if not self._toctou_check(ext, mismatches):
                    return set()
                if not self._ensure_consent_target(ext, mismatches):
                    return set()
            old_progids = {}
            for ext, _mm, _rr, _tn in rows:
                try:
                    old_snap = self.baseline_mgr.baseline.get(ext, {})
                    old_progids[ext] = (_get_prog_id_from_baseline(old_snap)
                                        if isinstance(old_snap, dict) else None)
                except Exception:
                    old_progids[ext] = None
            exts = [it[0] for it in rows]
            if self.baseline_mgr.update_selected_extensions(exts) != len(exts):
                self._append_log("批量基准保存失败，本次同意全部未生效，旧基准已回滚。", "error")
                return set()
            permanent_ok = True
            if action == "forever_ignore" and not self._wl_add_runtime(exts):
                permanent_ok = False
                # 当前更改已经成功采纳，但“永久”配置未保存；如实区分两种结果。
                self._append_log("当前更改已同意，但永久忽略配置保存失败；重启后仍会提醒。", "error")
            for ext, mismatches, _rr, tamperer in rows:
                self.engine.clear_cooldown(ext)
                self.engine.allowed_this_cycle.add(ext, {m[0]: m[2] for m in mismatches})
                self._pending_ask.discard(ext)
                if self.monitor is not None:
                    try:
                        self.monitor.persistent_tracker.clear_ext_history(ext)
                        self.monitor.persistent_tracker.clear_locked(ext)
                        bl = self.baseline_mgr.baseline.get(ext, {})
                        new_progid = (_get_prog_id_from_baseline(bl)
                                      if isinstance(bl, dict) else None)
                        old_progid = old_progids.get(ext)
                        # 修复(0.8.15/R-01/R-02)：清单旧 ProgId 一并处理；共享 ProgId 保留 ACL
                        ok_cnt, _total, _keep = self.engine.release_extension_locks(
                            ext, new_progid,
                            extra_progids=[old_progid] if old_progid else ())
                        if _keep:
                            self._append_log(
                                f"{ext} 的旧 ProgId 锁仍被其它锁定项共用，已保留："
                                f"{'; '.join(_keep)}", "warn")
                        self._forget_lock_records(ext)
                    except Exception as e:
                        self._append_log(f"{ext} 同意后解锁失败：{e}", "error")
                changes = [{"item": human_item_label(k), "old": str(b), "new": str(v)}
                           for k, b, v, _ in mismatches]
                self.change_history.add_record(
                    ext, tamperer, changes, action,
                    "success" if permanent_ok else "partial_whitelist_save_failed")
                self._consent_seen[ext] = 1
                self._repeat_count[ext] = 0
                self._popup_count.pop(ext, None)
            self._append_log(f"已同意 {len(rows)} 项更改，基准已保存。", "success")
            return {it[0] for it in rows}

        if user_rejected:
            # 必须在恢复前终止：恢复会清掉扩展名默认值/ProgId 命令，
            # 之后再按 ProgId 精确匹配就可能找不到目标进程。
            self._strict_terminate_after_reject(rows)
        processed = set()
        for ext, mismatches, _rr, tamperer in rows:
            dispatched = self._recover_async(ext, mismatches, "用户拒绝更改")
            self._pending_ask.discard(ext)
            changes = [{"item": human_item_label(k), "old": str(b), "new": str(v)}
                       for k, b, v, _ in mismatches]
            self.change_history.add_record(
                ext, tamperer, changes, "auto_blocked",
                "recovery_pending" if dispatched else "recovery_dispatch_failed")
            if dispatched:
                processed.add(ext)
        self._append_log(f"已拒绝 {len(rows)} 项更改，并派发 {len(processed)} 项后台恢复。", "warn")
        return processed

    def _agg_record(self, exts, action, user_rejected=False):
        rows = []
        for ext in exts:
            info = self._agg_map.get(ext)
            if info:
                mismatches, recover_result, tamperer = info
                rows.append((ext, mismatches, recover_result, tamperer))
        processed = self._process_change_items(rows, action, user_rejected=user_rejected)
        for ext in processed:
            self._agg_map.pop(ext, None)
        if not self._agg_map:
            self._agg_toast = None
        return processed

    def _show_aggregate_popup(self, items, recover_result=None):
        """第 5 个及以后的弹窗：批量聚合（多应用多格式），按钮 全部拒绝 / 全部同意。"""
        _spec = [(it[0], it[1], it[2]) for it in items]
        for ext, mismatches, tamperer in items:
            self._agg_map[ext] = (mismatches,
                                  recover_result if recover_result else (0, 0, []),
                                  tamperer)
        _repeat = any(bool(self._consent_seen.get(e)) for e in self._agg_map)

        def _allow(exts):
            accepted = self._agg_record(list(exts), "user_consent")
            if accepted:
                self._append_log(f"批量聚合：已同意并保存 {len(accepted)} 项", "info")
            return bool(accepted)

        def _closed(toast):
            try:
                if toast in self.active_toasts:
                    self.active_toasts.remove(toast)
            except Exception:
                pass
            # 全部同意/永久忽略成功时 map 已空；分别同意后的剩余项仍须恢复。
            _reason = getattr(toast, "close_reason", "")
            if _reason not in ("consent", "forever"):
                exts = list(self._agg_map)
                if exts:
                    # 只有明确点「全部拒绝」才终止进程；超时关闭不终止。
                    self._agg_record(exts, "auto_blocked", user_rejected=(_reason == "reject"))
                    self._append_log(f"批量聚合弹窗关闭，已为 {len(exts)} 项派发恢复", "warn")
            self._agg_map.clear()
            self._agg_toast = None

        toast = SpecInterceptToast(
            self.root, "agg", _spec,
            {
                "allow": _allow,
                "allow_one": _allow,
                "mute": lambda exts: bool(self._agg_record(list(exts), "forever_ignore")),
                "today": self._set_popup_pause_today,
                "forever": lambda exts: bool(self._agg_record(list(exts), "forever_ignore")),
                "show_main": self._show_main_window,
                "closed": _closed,
            },
            timeout=self.baseline_mgr.config.get("block_timeout", NOTIFY_TIMEOUT),
            repeat=_repeat)
        # 规格 §三.2：聚合弹窗占住最底部位置，上方 4 个独立弹窗整体上移一层
        try:
            _dy = int(getattr(toast, "HEIGHT", 150)) + 10
            for _t in self.active_toasts:
                if hasattr(_t, "shift_up"):
                    _t.shift_up(_dy)
        except Exception:
            pass
        self._agg_toast = toast
        self.active_toasts.append(toast)
        self._popup_queue_active = True

    def _startup_notices(self):
        """启动后的异常提示：配置加载异常 / 权限获取失败或受限（规格 §四.2）。"""
        try:
            if getattr(self.baseline_mgr, "_config_load_failed", False):
                self._notify_inapp("配置加载异常，已按默认配置运行", "error")
        except Exception:
            pass
        try:
            _detail = getattr(self, "privilege_failure_detail", None)
            _ti = bool(getattr(self, "ti_elevated", False))
            _st = str(getattr(self, "ti_status", "") or "")
            if _detail or ("失败" in _st) or ("不可用" in _st):
                self._notify_inapp("权限获取失败，部分保护功能受限", "error")
            elif not _ti:
                self._notify_inapp("部分功能受系统权限限制", "warn")
        except Exception:
            pass

    def _notify_inapp(self, text, level="error"):
        """应用内通知条（规格 §四.2）：右下角、宽度 ≤ 窗口 1/3、自动消失、
        点击收起并跳转日志页；仅用于异常/警告类结果提示。"""
        try:
            def _goto_log():
                try:
                    self._select_nav("log")
                except Exception:
                    self._select_nav("settings")
            InAppNotice(self.root, text, level=level, on_click=_goto_log)
        except Exception as e:
            logger.warning(f"应用内通知显示失败: {e}")

    def _forget_lock_records(self, ext):
        """同意/永久忽略后清掉该扩展名的"锁定"记录（R-01 配套）。

        只解 ACL 不清配置的话，locked_defaults/global_lock_exts 里还留着它，
        下次启动 keep_locked 会按旧 ProgId 重新上锁——用户以为改掉了，实际又被锁回。
        """
        changed = False
        try:
            cfg = self.baseline_mgr.config
            ld = cfg.get("locked_defaults", {}) or {}
            for _k in [k for k in list(ld.keys())
                       if str(k).lower() == str(ext).lower()]:
                ld.pop(_k, None)
                changed = True
            gl = cfg.get("global_lock_exts", []) or []
            _n = [e for e in gl if str(e).lower() != str(ext).lower()]
            if len(_n) != len(gl):
                cfg["global_lock_exts"] = _n
                changed = True
        except Exception:
            changed = False
        if changed:
            self._persist_config(f"清除 {ext} 的锁定记录")

    def _process_remaining_batch(self):
        """处理剩余的批量队列"""
        if self._batch_queue:
            self.root.after(300, self._flush_batch_queue)

    def _tamperer_of(self, mismatches):
        """从差异项中识别篡改者名称（失败返回 None）。"""
        try:
            for key, _bl_val, cur_val, _ in (mismatches or []):
                if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext") and cur_val:
                    name, _ = identify_tamperer(cur_val)
                    return name
        except Exception:
            pass
        return None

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
                        f"{ext} 刚被系统改回，{int(_su - time.time())} 秒内自动恢复", "info")
                    self._recover_async(ext, mismatches, "同意后被系统改回-抑制期")
                    return
                # 弹窗骚扰上限：同扩展名连续弹窗（用户均未同意）达阈值后
                # 自动转静默阻止（后台恢复+记录，不再弹窗打扰）。
                # 持续篡改对抗场景（外部程序反复改、用户不干预）下避免无限弹窗刷屏
                try:
                    if self._popup_count.get(ext, 0) >= self.POPUP_LIMIT:
                        self._append_log(f"{ext} 弹窗已连续 {self.POPUP_LIMIT} 次未处理，改为自动阻止", "warn")
                        log_event(ext, "弹窗", "静默", f"连续{self.POPUP_LIMIT}次未处理，改为自动阻止")
                        self._recover_async(ext, mismatches, "连续未同意后自动恢复")
                        self._pending_ask.discard(ext)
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
            # 所有差异统一复核；无法读取当前状态时拒绝固化，不再 fail-open。
            if not self._toctou_check(extension, mismatches):
                try:
                    self._popup_count[extension] = self._popup_count.get(extension, 0) + 1
                except Exception:
                    pass
                return False
            if not self._ensure_consent_target(extension, mismatches):
                try:
                    messagebox.showwarning(
                        "未采纳该默认应用",
                        "目标程序没有可用的打开命令，本次没有写入基准。\n"
                        "请改选一个能真正打开文件的应用。")
                except Exception:
                    pass
                return False
            # 审查 G2：更新基准前先记住旧 ProgId。旧 ProgId 的 command ACL 锁
            # 若不在这里解开，会永久残留（下次启动只按新 ProgId 扫描，永远清不到）。
            try:
                _old_snap = self.baseline_mgr.baseline.get(extension, {})
                _old_progid = _get_prog_id_from_baseline(_old_snap) if isinstance(_old_snap, dict) else None
            except Exception:
                _old_progid = None
            if not self.baseline_mgr.update_extension(extension):
                self._append_log(f"{extension} 基准保存失败，本次同意未生效，旧基准已保留。", "error")
                messagebox.showerror(APP_NAME, f"{extension} 的基准保存失败，本次同意未生效。\n请检查 userdata 目录是否可写。")
                return False
            self.engine.clear_cooldown(extension)
            self.engine.allowed_this_cycle.add(extension, {m[0]: m[2] for m in mismatches})
            if self.monitor is not None:
                self.monitor.persistent_tracker.clear_ext_history(extension)
                # 同意后必须解除锁定：清持续标记+锁定标记+解锁注册表ACL键，
                # 否则"用户都同意了还锁定"，且键被锁用户无法再更改
                try:
                    self.monitor.persistent_tracker.clear_locked(extension)
                    bl = self.baseline_mgr.baseline.get(extension, {})
                    prog_id = _get_prog_id_from_baseline(bl)
                    # 修复(0.8.15 / 审查 R-01/R-02)：一次调用同时处理"清单里记录的旧 ProgId"
                    # 与当前 ProgId；旧 ProgId 若仍被其它锁定扩展名共用（共享 ProgId，
                    # 如 .txt/.md 都指向 txtfile），保留 ACL 并记日志，不再连带解开别人的锁。
                    ok_cnt, total, _keep = self.engine.release_extension_locks(
                        extension, prog_id,
                        extra_progids=[_old_progid] if _old_progid else ())
                    if _keep:
                        self._append_log(
                            f"{extension} 的旧 ProgId 锁仍被其它锁定项共用，已保留："
                            f"{'; '.join(_keep)}", "warn")
                    if ok_cnt > 0:
                        self._append_log(f"已解除 {extension} 的锁定，{ok_cnt}/{total} 个位置，可自由更改。", "info")
                        log_event(extension, "解锁", "成功", f"用户同意后解除锁定 {ok_cnt}/{total}位置")
                    self._forget_lock_records(extension)
                except Exception as e:
                    self._append_log(f"解除 {extension} 锁定失败: {e}", "error")
            self.change_history.add_record(extension, tamperer_name, changes_for_history, "user_consent", "success")
            self._append_log(f"已同意 {extension} 的更改，基准已更新。", "warn")
            log_event(extension, "更改", "已同意", "用户单次同意")
            self._popup_last_reason = "consent"  # 用户同意→下一个弹窗恢复正常超时
            # 用户同意：弹窗骚扰计数清零（同一扩展名重新获得弹窗资格）
            try:
                self._popup_count.pop(extension, None)
            except Exception:
                pass
            # 规格(2026-11-20)：记录"已确认过"，供重复修改判定（确认后再次被改累计）
            try:
                self._consent_seen[extension] = 1
                self._repeat_count[extension] = 0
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
                                  f"用户侧 UserChoice={_vuc} 期望={_vexp} HKCR默认={_vhk} 结果={_vd}")
                        # 同意后 10 秒内又被改回（Windows/商店强制回写）：
                        # 不再弹窗轰炸，改成 5 分钟静默恢复
                        if _vd == "未通过":
                            try:
                                self._ui_post(lambda: self._notify_inapp(
                                    "修改未生效：系统已把默认应用改回", "warn"))
                            except Exception:
                                pass
                            self._suppress_until[_ext] = time.time() + 300
                            log_event(_ext, "更改", "系统改回",
                                      "同意后被系统改回，5 分钟内自动恢复")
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
            return True

        def on_close(toast):
            if toast in self.active_toasts:
                idx = self.active_toasts.index(toast)
                self.active_toasts.remove(toast)
                if popup_mode == "simultaneous":
                    # 关闭后，后面的弹窗向右移动填补空位
                    delta_x = NotificationToast.TOAST_WIDTH + 10
                    for t in self.active_toasts[idx:]:
                        t.move_right(delta_x)
            if toast.close_reason == "reject":
                # 用户明确点「取消/拒绝」：派发恢复，并仅在严格模式下终止匹配进程。
                try:
                    if self._pending_ask is not None:
                        self._pending_ask.discard(toast.ext)
                except Exception:
                    pass
                self._process_change_items(
                    [(toast.ext, toast.mismatches, recover_result, toast.tamperer_name)],
                    "auto_blocked", user_rejected=True)
                self._append_log(f"{toast.ext} 用户拒绝，已派发恢复。", "warn")
                if popup_mode == "single":
                    if self._popup_queue:
                        self.root.after(300, self._process_popup_queue)
                    else:
                        self._popup_queue_active = False
                return
            self._append_log(f"{toast.ext} 通知已关闭。", "info")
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
                # 审查 P2-04：计数必须按 24 小时衰减，否则几周前的几次超时会让
                # 提醒永久静默，用户以为程序失效。
                try:
                    _ts_map = getattr(self, "_popup_count_ts", None)
                    if _ts_map is None:
                        _ts_map = {}
                        self._popup_count_ts = _ts_map
                    _now = time.time()
                    _prev = float(_ts_map.get(toast.ext, 0) or 0)
                    if _prev and (_now - _prev) > 86400:
                        self._popup_count[toast.ext] = 0
                    _ts_map[toast.ext] = _now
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
                        self._recover_async(extension, toast.mismatches, "暂停弹窗",
                                            ok_text=f"{extension} 已恢复默认关联。")
                except Exception as e:
                    self._append_log(f"{extension} 暂停时恢复异常: {e}", "error")
            self._append_log(f"{extension} 弹窗已暂停 1 分钟，期间自动阻止", "warn")
            log_event(extension, "弹窗", "暂停1分钟", "用户选择关闭弹窗1分钟")

        def on_forever(extension):
            """永久关闭：该扩展名永久忽略（加入白名单），不再弹窗与阻止
            修复(F4/#8)：同 on_consent——永久忽略同样会固化基准，先做
            TOCTOU 重验，值已变化则不固化（避免把二次写入的攻击值白名单化）。"""
            if not self._toctou_check(extension, mismatches):
                return False
            if not self._ensure_consent_target(extension, mismatches):
                return False
            # 先记旧 ProgId，基准保存成功后再写白名单。
            try:
                _old_snap = self.baseline_mgr.baseline.get(extension, {})
                _old_progid = _get_prog_id_from_baseline(_old_snap) if isinstance(_old_snap, dict) else None
            except Exception:
                _old_progid = None
            if not self.baseline_mgr.update_extension(extension, reason="永久忽略"):
                self._append_log(f"{extension} 基准保存失败，未加入永久忽略。", "error")
                return False
            whitelist = self.baseline_mgr.config.get("whitelist_exts", [])
            permanent_ok = True
            if not any(str(e).lower() == extension.lower() for e in whitelist):
                if not self._wl_add_runtime([extension]):
                    permanent_ok = False
                    self._append_log("当前更改已保存，但永久白名单未保存；重启后仍会提醒。", "error")
            try:
                if ask_first and self._pending_ask is not None:
                    self._pending_ask.discard(extension)
            except Exception:
                pass
            self.engine.clear_cooldown(extension)
            self.engine.allowed_this_cycle.add(extension, {m[0]: m[2] for m in mismatches})
            if self.monitor is not None:
                self.monitor.persistent_tracker.clear_ext_history(extension)
                # 永久忽略=接受当前关联，同样解除锁定让用户可自由更改
                try:
                    self.monitor.persistent_tracker.clear_locked(extension)
                    bl = self.baseline_mgr.baseline.get(extension, {})
                    prog_id = _get_prog_id_from_baseline(bl) if isinstance(bl, dict) else None
                    # 修复(0.8.15/R-01/R-02)：清单旧 ProgId 一并处理，共享 ProgId 保留
                    ok_cnt, total, _keep = self.engine.release_extension_locks(
                        extension, prog_id,
                        extra_progids=[_old_progid] if _old_progid else ())
                    if _keep:
                        self._append_log(
                            f"{extension} 的旧 ProgId 锁仍被其它锁定项共用，已保留："
                            f"{'; '.join(_keep)}", "warn")
                    if ok_cnt > 0:
                        self._append_log(f"已解除 {extension} 的锁定，{ok_cnt}/{total} 个位置。", "info")
                        log_event(extension, "解锁", "成功", "永久忽略后解除锁定")
                    self._forget_lock_records(extension)
                except Exception as e:
                    self._append_log(f"解除 {extension} 锁定失败: {e}", "error")
            self.change_history.add_record(
                extension, tamperer_name, changes_for_history, "forever_ignore",
                "success" if permanent_ok else "partial_whitelist_save_failed")
            if permanent_ok:
                self._append_log(f"已永久忽略 {extension}，可在「设置→白名单」中恢复", "warn")
                log_event(extension, "更改", "永久忽略", "用户永久关闭弹窗")
            else:
                self._append_log(f"{extension} 的更改已接受，但永久忽略未保存，下次仍会提醒。", "error")
                log_event(extension, "更改", "永久忽略部分失败", "基准已保存，白名单保存失败")
            return True

        # 篡改者识别必须在聚合分支之前完成，否则聚合时 tamperer_name 未定义
        tamperer_name = self._tamperer_of(mismatches)

        # 规格(2026-11-20) 堆叠规则：
        #  <5 个：向上逐层堆叠（总高不超过屏幕 1/2）
        #  ＝5 个：不再新增独立弹窗，第 5 个及后续请求统一进「批量聚合弹窗」
        if popup_mode == "single":
            if self._agg_toast is not None and not getattr(self._agg_toast, "_closed", False):
                self._agg_toast.add_items([(ext, mismatches, tamperer_name)])
                self._agg_map[ext] = (mismatches, recover_result, tamperer_name)
                self._append_log(f"{ext} 已并入批量聚合弹窗", "info")
                return
            if len(self.active_toasts) >= 4:
                self._show_aggregate_popup([(ext, mismatches, tamperer_name)], recover_result)
                return

        # 计算超时时间
        if popup_mode == "single" and self._popup_last_reason == "timeout":
            timeout = 6  # 上一个超时自动阻止 → 下一个缩短为6秒（用户反馈2秒太短）
            self._append_log("上一个弹窗超时，本次等待时间缩短为 6 秒", "info")
        else:
            _cfg_timeout = self.baseline_mgr.config.get("block_timeout", NOTIFY_TIMEOUT)
            if _cfg_timeout < 1: _cfg_timeout = 1
            elif _cfg_timeout > 180: _cfg_timeout = 180
            timeout = _cfg_timeout + extra_timeout
            if extra_timeout > 0:
                self._append_log(f"检测到批量篡改，本次弹窗等待时间增加 {extra_timeout} 秒", "info")

        # 重复修改判定：确认并恢复后，同一扩展名再次被篡改
        repeat = False
        try:
            if self._consent_seen.get(ext):
                self._repeat_count[ext] = self._repeat_count.get(ext, 0) + 1
                repeat = self._repeat_count[ext] >= 2
        except Exception:
            repeat = False

        # 堆叠位置：向上累加已有弹窗高度，总高不超过屏幕 1/2
        y_offset = 0
        x_offset = 0
        if popup_mode == "simultaneous":
            # 修复(0.8.15 / 审查 R-06)：原来写死 460px（=1080p 的 24%），2K/4K 下
            # 弹窗实际宽 614/921px，后面的弹窗互相重叠遮挡。改为累加真实宽度。
            x_offset = sum(int(getattr(t, "WIDTH", 460)) + 10
                           for t in self.active_toasts)
        else:
            try:
                sw = self.root.winfo_screenwidth()
                sh = self.root.winfo_screenheight()
                for t in self.active_toasts:
                    y_offset += int(getattr(t, "HEIGHT", 120)) + 10
                # 弹窗高度已压缩到约 100-130px；允许 5 个窗口完整堆叠，
                # 不再用固定的“屏幕一半-160”把第 4/5 个压到互相重叠。
                y_offset = min(y_offset, max(0, int(sh * 0.65) - 120))
            except Exception:
                y_offset = 0

        toast = SpecInterceptToast(
            self.root, "single", [(ext, mismatches, tamperer_name)],
            {
                "allow": on_consent,
                "allow_one": on_consent,
                "mute": on_forever,
                "today": self._set_popup_pause_today,
                "forever": on_forever,
                "show_main": self._show_main_window,
                "closed": on_close,
                "ask_first": ask_first,
            },
            timeout=timeout, repeat=repeat, y_offset=y_offset, x_offset=x_offset)
        self.active_toasts.append(toast)
        self._popup_queue_active = True
        # 2026-11-28：用户报"检测到了但没有弹窗"。把弹窗实际几何/可见性写进日志，
        # 下次复现时能直接区分"没建窗"和"建了但没显示在屏幕上"。
        try:
            toast.win.after(400, lambda: self._log_toast_geom(ext, toast))
        except Exception:
            pass

    def _log_toast_geom(self, ext, toast):
        try:
            w = toast.win
            self._append_log(
                f"{ext} 弹窗已显示", "info")
            log_event(ext, "弹窗", "显示",
                      f"{w.winfo_width()}x{w.winfo_height()}@({w.winfo_rootx()},{w.winfo_rooty()}) "
                      f"mapped={bool(w.winfo_ismapped())}")
        except Exception:
            pass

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
        # 子线程只入队，由主线程 _ui_pump 执行；不跨线程调用 Tk（Tcl 非线程安全）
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

    def _clear_log_display(self):
        """只清空界面显示，不删除/截断日志文件，也不写防护历史。"""
        if threading.current_thread() is not threading.main_thread():
            try:
                self.root.after(0, self._clear_log_display)
            except Exception:
                pass
            return
        for name in ("status_output", "log_text"):
            box = getattr(self, name, None)
            if box is None:
                continue
            try:
                box.configure(state="normal")
                box.delete("1.0", "end")
                box.configure(state="disabled")
            except Exception:
                pass
        self._append_log("显示区已清空，protector.log 保留", "info")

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
