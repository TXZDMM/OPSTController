"""OPSTcontroller 对话框与通知 Toast。"""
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
from tkinter import ttk, scrolledtext, messagebox, font as tkfont
from common import *
from privilege import *


def _work_area():
    """返回主屏工作区 (left, top, right, bottom)。

    2026-11-28 实测：直接用 winfo_screenheight 贴底摆放，弹窗底边会压到任务栏下面
    （1152 逻辑高度、任务栏约 48px，36px 边距 → 底部被盖 12px），看起来像被裁掉
    一截。改用 SPI_GETWORKAREA 的工作区，任务栏/停靠栏之外才是可用区域。
    取不到就退回整屏，不影响功能。
    """
    try:
        import ctypes

        class _RECT(ctypes.Structure):
            _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                        ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

        _r = _RECT()
        if ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(_r), 0):
            if _r.right > _r.left and _r.bottom > _r.top:
                return _r.left, _r.top, _r.right, _r.bottom
    except Exception:
        pass
    return None


def _diag_callback_error(ctx, exc):
    """修复(C13)：Toast 回调异常不得静默吞——写入事件日志并向控制台输出，
    用户/诊断可追溯"单次同意/永久关闭"等操作是否真的生效。"""
    try:
        from common import log_event
        log_event("UI", ctx, "回调异常", repr(exc)[:200])
    except Exception:
        pass
    try:
        sys.stderr.write("[OPST] Toast回调 %s 异常: %r\n" % (ctx, exc))
    except Exception:
        pass
from baseline import *
from process import *
from engine import *
import autostart as _autostart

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
            title_text = human_change_text(self.ext, self.mismatches, self.tamperer_name)
        except Exception:
            title_text = f"[{self.tamperer_name}] 更改了 {self.ext}" if self.tamperer_name else f"{self.ext} 被更改"
        tk.Label(title_frame, text=title_text,
                 font=("微软雅黑", 11, "bold"), fg="#ecf0f1",
                 bg="#34495e", anchor="w", justify="left", wraplength=390
                 ).pack(side="left")
        self.timer_label = tk.Label(title_frame, text=f"{self.remaining}秒后默认阻止",
                                     font=("微软雅黑", 8), fg="#95a5a6", bg="#34495e")
        self.timer_label.pack(side="right")

        # 更改详情：只显示人类可读的"涉及位置"，不显示 UserChoice ProgId / Hash 原始值
        try:
            detail_text = human_change_body(self.mismatches)
        except Exception:
            detail_text = ""
        if detail_text:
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

        self.pause_min_btn = tk.Button(btn_row1, text="暂停提醒1分钟",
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
        tk.Label(bottom, text="单次同意=允许这次更改；暂停提醒1分钟=1分钟内不再弹窗，但仍会恢复为基准；永久关闭=该扩展名永久忽略",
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
        # 修复(2026-11-15 I10)：原先 update() 会同步抽取并处理全部 Tk 事件（含整屏
        # 重绘与其它窗口事件），在弹窗构造回调里阻塞 UI；update_idletasks 只处理
        # 待处理的空闲任务（布局/绘制），不进入事件循环。
        try:
            self.win.update_idletasks()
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
                # 滑入完成后设置窗口内焦点，确保按钮可点击
                # 修复(2026-11-15 I10)：去掉 focus_force()——它会把前台焦点从
                # 用户正在使用的程序抢走（提示窗是 overrideredirect，抢焦点后
                # 用户打字/游戏会被打断）。只做窗口内 focus_set，不抢系统焦点。
                try:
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
        except Exception as _e:
            _diag_callback_error("on_consent", _e)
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
        except Exception as _e:
            _diag_callback_error("on_pause_min", _e)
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
        except Exception as _e:
            _diag_callback_error("on_forever", _e)
        self._close()

    def _on_show_main(self):
        """点击打开主程序：显示主窗口，不关闭通知"""
        try:
            if self.on_show_main:
                self.on_show_main()
        except Exception as _e:
            _diag_callback_error("on_show_main", _e)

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
            # 修复(2026-11-15 I10)：update() 会同步处理全部待处理事件（阻塞并且
            # 可能在弹窗构造回调里重入），改为只处理空闲任务。
            self.win.update_idletasks()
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
        # 修复(2026-11-15 I11)：此前未包 try，回调内异常（如批量阻止恢复链路
        # 出错）会直接在 Tk 回调栈里抛出并被 Tk 的默认报告器吞掉，弹窗已销毁、
        # 用户看不到任何错误，批量项也不会继续处理。与同文件其它回调一致隔离。
        try:
            self.on_block_all(self.tamperer_name, self.items)
        except Exception as _e:
            _diag_callback_error("on_block_all", _e)

    def _on_allow_all(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except Exception:
            pass
        try:
            self.on_allow_all(self.tamperer_name, self.items)
        except Exception as _e:
            _diag_callback_error("on_allow_all", _e)

    def _on_view_onebyone(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except Exception:
            pass
        try:
            self.on_view_onebyone(self.tamperer_name, self.items)
        except Exception as _e:
            _diag_callback_error("on_view_onebyone", _e)

    def _on_pause(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except Exception:
            pass
        try:
            self.on_pause()
        except Exception as _e:
            _diag_callback_error("on_pause", _e)

    def _on_close_btn(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.win.destroy()
        except Exception:
            pass
        try:
            self.on_close(self.tamperer_name, self.items)
        except Exception as _e:
            _diag_callback_error("on_close(batch)", _e)

    def _on_show_main(self):
        """打开主程序（不关闭通知）"""
        try:
            if self.on_show_main:
                self.on_show_main()
        except Exception as _e:
            _diag_callback_error("on_show_main", _e)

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


def _show_running_changer_dialog(parent, changers):
    """首启向导①：模态提示对话框——列出可能修改文件关联的运行中程序，建议先关闭。
    只提供"继续"按钮，看完点继续即可，不阻断启动。
    修复(2026-10-17 用户反馈)：识别库已剔除驱动/硬件控制中心等用户无法关闭的
    程序；列表改为可滚动区（识别出再多的程序也不撑爆窗口），按钮固定在底部可见，
    不再被 UI 遮挡。"""
    win = tk.Toplevel(parent)
    win.title("运行环境检测")
    win.attributes("-topmost", True)
    win.transient(parent)
    box_w, box_h = 560, 600
    # 修复(2026-11-15)：高度按屏幕尺寸自适应（1366×768 / 高 DPI 下固定 600 会把
    # 底部按钮挤出屏幕），并允许调整大小；按钮改为先 pack 到底部，不再被列表挤压。
    _sh = win.winfo_screenheight()
    box_h = max(420, min(600, _sh - 160))
    win.geometry(f"{box_w}x{box_h}")
    win.minsize(520, 380)
    win.resizable(True, True)
    win.update_idletasks()
    x = (win.winfo_screenwidth() - box_w) // 2
    y = max(0, (win.winfo_screenheight() - box_h) // 2)
    win.geometry(f"{box_w}x{box_h}+{x}+{y}")

    tk.Label(win, text="检测到以下程序正在运行",
             font=("微软雅黑", 12, "bold")).pack(pady=(15, 3))
    tk.Label(win, text="它们可能修改文件关联，建议先关闭后再建立保护基准：",
             font=("微软雅黑", 9), fg="#555").pack()

    # 底部按钮区先占位：无论列表条目多少，按钮始终可见
    btn_bar = tk.Frame(win)
    btn_bar.pack(side="bottom", fill="x", pady=(0, 12))
    tk.Label(btn_bar, text="若暂时无法关闭也可继续，基准建立后会自动同步最新状态。",
             font=("微软雅黑", 8), fg="#999").pack()
    tk.Button(btn_bar, text="继续", font=("微软雅黑", 11), width=14,
              bg="#3498db", fg="white", command=win.destroy).pack(pady=(6, 0))

    # 可滚动列表区：固定高度（约10行），条目多时滚动，不撑爆窗口
    list_frame = tk.Frame(win)
    list_frame.pack(fill="both", expand=True, padx=25, pady=10)
    lb = tk.Listbox(list_frame, font=("微软雅黑", 10), relief="flat",
                    highlightthickness=0, selectbackground="#e8e8e8")
    vsb = tk.Scrollbar(list_frame, orient="vertical", command=lb.yview)
    lb.config(yscrollcommand=vsb.set)
    vsb.pack(side="right", fill="y")
    lb.pack(side="left", fill="both", expand=True)
    for disp, exe in changers:
        lb.insert(tk.END, f"· {disp}（{exe}）")
    if len(changers) > 15:
        lb.insert(tk.END, f"……等共 {len(changers)} 个")
    try:
        lb.see(0)
    except Exception:
        pass

    win.grab_set()
    win.focus_force()
    win.wait_window()


class SetupDialog:
    def __init__(self, parent, on_complete):
        self.on_complete = on_complete
        self.choice = None
        self._build_ui(parent)

    def _build_ui(self, parent):
        self.win = tk.Toplevel(parent)
        self.win.title(f"{APP_NAME} - 首次运行校准")
        # 修复(2026-11-15)：高度按屏幕自适应并允许调整大小。
        # 固定 640x600 在 1366×768 / 125% 缩放下会把底部「跳过」按钮挤出可视区。
        _sw, _sh = self.win.winfo_screenwidth(), self.win.winfo_screenheight()
        box_w = min(640, max(520, _sw - 160))
        box_h = min(600, max(460, _sh - 140))
        self.win.geometry(f"{box_w}x{box_h}")
        self.win.minsize(520, 460)
        self.win.resizable(True, True)
        self.win.attributes("-topmost", True)

        self.win.update_idletasks()
        x = max(0, (_sw - box_w) // 2)
        y = max(0, (_sh - box_h) // 2)
        self.win.geometry(f"{box_w}x{box_h}+{x}+{y}")

        tk.Label(self.win, text=f"欢迎使用 {APP_NAME}",
                 font=("微软雅黑", 16, "bold")).pack(pady=(22, 5))
        tk.Label(self.win, text="请选择基准校准方式：",
                 font=("微软雅黑", 11)).pack(pady=(0, 14))

        # 底部固定按钮区：必须在选项卡片之前 pack，否则空间不足时会被裁掉
        foot = tk.Frame(self.win)
        foot.pack(fill="x", side="bottom", pady=(0, 18))
        tk.Button(foot, text="跳过，稍后在设置中建立",
                  font=("微软雅黑", 10), width=28, fg="#555",
                  command=self._confirm_skip).pack()
        tk.Label(self.win, text="基准创建后可随时在主界面更新。基准保留5个历史版本。",
                 font=("微软雅黑", 8), fg="#999").pack(side="bottom", pady=(12, 8))

        # 选项1
        frame1 = tk.Frame(self.win, bd=1, relief="solid", padx=15, pady=12)
        frame1.pack(fill="x", padx=36, pady=5)
        tk.Label(frame1, text="① 以目前方式为基准",
                 font=("微软雅黑", 12, "bold"), fg="#2980b9").pack(anchor="w")
        tk.Label(frame1, text="将当前所有扩展名的打开方式作为保护基准。\n适合当前关联设置已是你想要的状态。",
                 font=("微软雅黑", 9), fg="#555", justify="left").pack(anchor="w", pady=(3, 0))
        self.btn_current = tk.Button(frame1, text="选择此方式", font=("微软雅黑", 10),
                                     bg="#3498db", fg="white", width=15,
                                     command=lambda: self._choose("current"))
        self.btn_current.pack(pady=(8, 0))

        # 选项2
        frame2 = tk.Frame(self.win, bd=1, relief="solid", padx=15, pady=12)
        frame2.pack(fill="x", padx=36, pady=5)
        tk.Label(frame2, text="② 以默认方式为基准",
                 font=("微软雅黑", 12, "bold"), fg="#27ae60").pack(anchor="w")
        tk.Label(frame2, text="清除所有用户自定义关联，以系统默认关联作为保护基准。\n将清除你所有默认应用设置，如默认浏览器、默认播放器，请谨慎\n可导入已有基准文件，或直接以系统默认创建。",
                 font=("微软雅黑", 9), fg="#c0392b", justify="left").pack(anchor="w", pady=(3, 0))
        tk.Button(frame2, text="选择此方式", font=("微软雅黑", 10),
                  bg="#27ae60", fg="white", width=15,
                  command=lambda: self._choose("default")).pack(pady=(8, 0))

        # 底部按钮区已在上方 pack（side="bottom"），此处不再重复创建

        self.win.protocol("WM_DELETE_WINDOW", self._on_close)
        self.win.grab_set()
        # 焦点给主选项而不是"跳过"：避免回车/空格直接把首启对话框跳掉
        self.win.after(120, self._focus_primary)

    def _focus_primary(self):
        try:
            self.win.deiconify()
            self.win.lift()
            self.win.focus_force()
            self.btn_current.focus_set()
        except Exception:
            pass

    def _confirm_skip(self):
        try:
            ok = messagebox.askyesno(
                APP_NAME,
                "确定跳过基准校准？\n\n不建立基准时实时保护无法启动，"
                "之后需要在「设置」中手动建立。",
                parent=self.win)
        except Exception:
            ok = False
        if ok:
            self._choose("skip")

    def _on_close(self):
        """点右上角关闭也要明确确认，不再静默当成"跳过"。"""
        self._confirm_skip()

    def _choose(self, mode):
        if mode == "skip":
            # 用户跳过校准：返回 "skip"，主窗口继续启动、不建立基准
            self.choice = "skip"
            self.win.destroy()
            return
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
        # 修复(2026-11-15)：尺寸按屏幕自适应，避免小屏/高缩放下按钮被裁
        _sw, _sh = self.win.winfo_screenwidth(), self.win.winfo_screenheight()
        box_w = min(500, max(460, _sw - 160))
        box_h = min(360, max(320, _sh - 140))
        self.win.geometry(f"{box_w}x{box_h}")
        self.win.minsize(460, 320)
        self.win.resizable(True, True)
        self.win.attributes("-topmost", True)
        self.win.transient(parent)
        self.win.grab_set()

        self.win.update_idletasks()
        x = max(0, (_sw - box_w) // 2)
        y = max(0, (_sh - box_h) // 2)
        self.win.geometry(f"{box_w}x{box_h}+{x}+{y}")

        tk.Label(self.win, text="选择默认基准的获取方式",
                 font=("微软雅黑", 13, "bold")).pack(pady=(22, 3))
        tk.Label(self.win, text="可导入已有的 .json 基准文件，或直接以系统默认关联创建",
                 font=("微软雅黑", 9), fg="#666").pack(pady=(0, 12))

        # 选项A：导入文件
        fa = tk.Frame(self.win, bd=1, relief="solid", padx=12, pady=8)
        fa.pack(fill="x", padx=28, pady=4)
        tk.Label(fa, text="A. 导入已下载的基准文件",
                 font=("微软雅黑", 10, "bold"), fg="#2980b9").pack(anchor="w")
        tk.Label(fa, text="选择下载好的 .json 基准文件导入",
                 font=("微软雅黑", 8), fg="#555").pack(anchor="w")
        tk.Button(fa, text="选择文件导入", font=("微软雅黑", 9),
                  width=14, command=lambda: self._pick("import")).pack(pady=(5, 0))

        # 选项B：系统默认
        fb = tk.Frame(self.win, bd=1, relief="solid", padx=12, pady=8)
        fb.pack(fill="x", padx=28, pady=4)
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


__all__ = [
    'AutostartToast',
    'BatchNotificationToast',
    'DefaultOptionDialog',
    'InAppNotice',
    'NotificationToast',
    'SetupDialog',
    'SpecInterceptToast',
    '_show_running_changer_dialog',
]


# ============================================================================
# 拦截弹窗（按《文件扩展名拦截弹窗 交互规则完整版》实现）
#   规格要点：
#   - 宽度随正文自适应，最大不超过屏幕宽度 1/2；内部横向 10 等份：
#     左侧 1 份 = 垂直倒计时进度条，右侧 9 份 = 内容区
#   - 按钮全部为纯文字按钮；底部固定：可点击「打开主程序」+ 「今日关闭弹窗」
#     「永久关闭弹窗」两个可勾选小字选项
#   - 按住弹窗拖动 → 收缩为小正方形（仅首条修改项核心名 + 取消/确认）；
#     停止拖动且无操作 3 秒后恢复完整弹窗；触发过拖动则倒计时 +3 秒
#   - 一改多 / 一重复改多：倒计时 ×2，按钮 取消 / 确认 / 分别确认
#   - 多改多 / 多重复改多：按钮 全部拒绝 / 全部同意
# ============================================================================
class SpecInterceptToast:
    """规格版拦截弹窗。

    kind: "single"（一改一/一重复改一）
          "multi" （一改多/一重复改多，同一应用改多个格式）
          "agg"   （多改多/多重复改多，多个应用/批量聚合）
    items: [(ext, mismatches, tamperer_name), ...]
    callbacks: dict，键 allow / block / allow_one / mute / today / forever /
               show_main / closed；值均为 callable。
    """

    MARGIN = 36
    MIN_WIDTH = 360
    DRAG_THRESHOLD = 6
    # 2026-11-28（用户反馈）：弹窗宽度不得超过屏幕 1/4，字号偏大、占屏太多
    WIDTH_SCREEN_RATIO = 4

    def __init__(self, parent, kind, items, callbacks, timeout=15, repeat=False,
                 y_offset=0, x_offset=0):
        self.kind = kind if kind in ("single", "multi", "agg") else "single"
        self.items = [it for it in (items or []) if it]
        self.callbacks = callbacks or {}
        self.repeat = bool(repeat)
        self.y_offset = int(y_offset)
        self.x_offset = int(x_offset)
        base = int(timeout or NOTIFY_TIMEOUT)
        self.timeout = base * 2 if self.kind in ("multi", "agg") else base
        self.remaining = self.timeout
        self._closed = False
        self.close_reason = None
        self._collapsed = False
        self._compact_win = None
        self._expand_job = None
        self._drag_origin = None
        self._drag_started = False
        self._no_ask_var = None
        # 兼容旧调用方读取的属性
        self.ext = self.items[0][0] if self.items else ""
        self.mismatches = self.items[0][1] if self.items else []
        self.tamperer_name = self.items[0][2] if self.items else None
        self.ask_first = bool(self.callbacks.get("ask_first", False))
        self._build_ui(parent)

    # ---------- 文案 ----------
    def _app_name(self):
        names = []
        for _ext, _mm, _tn in self.items:
            n = str(_tn or "").strip()
            if n and n not in names:
                names.append(n)
        if not names:
            return "未知程序"
        if len(names) <= 3:
            return "、".join(names)
        return "、".join(names[:3]) + "…"

    def _ext_list_text(self):
        exts = []
        for ext, _mm, _tn in self.items:
            e = str(ext or "")
            if e and e not in exts:
                exts.append(e)
        # 用户反馈：聚合弹窗把所有扩展名都铺在标题里，高度过高。
        # 只显示主要 5 个，其余用“等 N 项”概括；明细仍保留在 items 中供恢复。
        if len(exts) > 5:
            return "、".join(exts[:5]) + f" 等 {len(exts)} 项"
        return "、".join(exts)

    @staticmethod
    def _short_cmd(val):
        """把命令串压缩成可读的程序名，避免标题里塞整条 C:\\...\\xxx.exe "%1"。"""
        if not val:
            return "未设置"
        s = str(val).strip()
        try:
            if s.startswith('"'):
                end = s.find('"', 1)
                exe = s[1:end] if end > 0 else s.strip('"')
            else:
                m = re.search(r'^(.*?\.(?:exe|com|bat|cmd|scr|msc))(?=["\s,]|$)', s, re.I)
                exe = m.group(1) if m else ""
            if exe:
                return os.path.basename(exe.replace("/", "\\"))
        except Exception:
            pass
        return (s[:26] + "…") if len(s) > 28 else s

    def _old_new_text(self):
        """单/多/聚合文案的原方式与目标方式；聚合弹窗按第 n 项给出 原方式1/2…。"""
        olds, news = [], []
        for _ext, mm, _tn in self.items:
            for key, bl_val, cur_val, _ in (mm or []):
                if key in ("userchoice_progid", "hkcr_ext", "hkcu_ext", "hklm_ext"):
                    if cur_val:
                        _o = str(bl_val) if bl_val is not None else "未设置"
                        _n = str(cur_val)
                        if _o not in olds:
                            olds.append(_o)
                        if _n not in news:
                            news.append(_n)
                        break
                if key in ("hkcr_command", "hkcu_command", "hklm_command"):
                    # 2026-11-28：命令类差异原来不在这里处理，标题退化成
                    # “由 原方式 修改为 目标方式”，等于没说。改用程序名。
                    if cur_val or bl_val:
                        _o = self._short_cmd(bl_val)
                        _n = self._short_cmd(cur_val)
                        if _o not in olds:
                            olds.append(_o)
                        if _n not in news:
                            news.append(_n)
                        break
        if not news:
            return "原方式", "目标方式"
        if self.kind == "agg":
            old = "/".join(olds[:3]) or "原方式"
            new = "/".join(news[:3]) or "目标方式"
            return old, new
        return olds[0], news[0]

    def _title_text(self):
        app = self._app_name()
        old, new = self._old_new_text()
        verb = "正在重复将" if self.repeat else "正在将"
        if self.kind == "single":
            raw = f"{app} {verb} {self._ext_list_text()} 的打开方式由 {old} 修改为 {new}"
        elif self.kind == "multi":
            raw = (f"{app} {verb}以下文件格式的打开方式由 {old} 修改为 {new}\n"
                   f"{self._ext_list_text()}")
        else:
            apps = self._app_name()
            _tail = "" if self.repeat else "，支持自定义修改目标"
            raw = (f"{apps} 等多个程序，{verb} {self._ext_list_text()} 等文件的打开方式"
                   f"由 {old} 更改为 {new}{_tail}")
        return self._soft_wrap(raw)

    @staticmethod
    def _soft_wrap(text, run=12):
        """给超长 ASCII 串（AppX 包名/路径）插入零宽断行点。

        Tk 的 wraplength 只在词边界折行，`AppX43hnxtbyyps62...` 这种没有空格的长串
        会把 Label 撑宽，弹窗因此拉得比屏幕 1/4 还长（用户反馈"太长了不会换行"）。
        每 run 个字符插一个 \u200b，既不断字也不可见，只提供折行机会。"""
        out, buf = [], ""
        for ch in str(text):
            buf += ch
            if ch.isascii() and not ch.isspace():
                if len(buf) >= run:
                    out.append(buf + "\u200b")
                    buf = ""
            else:
                out.append(buf)
                buf = ""
        out.append(buf)
        return "".join(out)

    # ---------- 布局 ----------
    def _measure_width(self):
        # 2026-11-28（用户反馈"依旧丑"）：原来按标题文字宽度逐条测量，同一批弹窗
        # 宽度会是 486/489/494 这种参差数字，堆叠时边缘对不齐。改为固定取屏幕
        # 宽度的 24%（不超过 1/4 上限），再按 8px 对齐，所有弹窗同宽。
        try:
            screen_w = self.win.winfo_screenwidth()
        except Exception:
            screen_w = 1280
        max_w = max(self.MIN_WIDTH, int(screen_w / self.WIDTH_SCREEN_RATIO))
        want = int(screen_w * 0.24) // 8 * 8
        return min(max(self.MIN_WIDTH, want), max_w)

    def _build_ui(self, parent):
        self.win = tk.Toplevel(parent)
        self.win.overrideredirect(True)
        self.win.attributes("-topmost", True)
        self.win.attributes("-alpha", 1.0)
        self.win.configure(bg="#3a4758")  # 1px 描边色
        self.WIDTH = self._measure_width()

        # 外层 grid：左列 7px 竖向倒计时条，右列内容。
        # 2026-11-28（用户反馈"依旧丑"）：14px 红条仍显粗，改成 7px 细条；
        # 整体配色从饱和蓝灰改成近黑蓝，减少"工具感"。
        self.grid_frame = tk.Frame(self.win, bg="#1b232d")
        self.grid_frame.pack(fill="both", expand=True, padx=1, pady=1)
        self.grid_frame.grid_columnconfigure(0, minsize=7)
        self.grid_frame.grid_columnconfigure(1, weight=1)
        self.grid_frame.grid_rowconfigure(0, weight=1)

        self.progress_canvas = tk.Canvas(self.grid_frame, width=7,
                                         bg="#202936", highlightthickness=0, bd=0)
        self.progress_canvas.grid(row=0, column=0, sticky="nsew")
        self._progress_rect = self.progress_canvas.create_rectangle(0, 0, 0, 0, fill="#e0614f", width=0)

        self.content = tk.Frame(self.grid_frame, bg="#232c38")
        self.content.grid(row=0, column=1, sticky="nsew", padx=(10, 12), pady=8)

        title = self._title_text()
        self.title_label = tk.Label(self.content, text=title, font=("微软雅黑", 9, "bold"),
                                    fg="#f2f6fa", bg="#232c38", anchor="w", justify="left",
                                    wraplength=self.WIDTH - 40)
        self.title_label.pack(fill="x")

        # 第二行：倒计时（左）+ 打开主程序（右，弱化）
        meta = tk.Frame(self.content, bg="#232c38")
        meta.pack(fill="x", pady=(2, 0))
        self.timer_label = tk.Label(meta, text=f"{self.remaining} 秒后自动拒绝",
                                    font=("微软雅黑", 8), fg="#8fa1b3", bg="#232c38", anchor="w")
        self.timer_label.pack(side="left")
        self.show_main_link = tk.Label(meta, text="打开主程序", font=("微软雅黑", 8, "underline"),
                                       fg="#7fb3d5", bg="#232c38", cursor="hand2")
        self.show_main_link.pack(side="right")
        self.show_main_link.bind("<Button-1>", lambda e: self._on_show_main())

        # 第三行与第四行合并为一条底栏：左侧勾选项、右侧按钮。
        # 原实现按钮在上、勾选在下，右下方留一块空区，视觉上像没排完版。
        tk.Frame(self.content, bg="#34404f", height=1).pack(fill="x", pady=(5, 5))
        bottom = tk.Frame(self.content, bg="#232c38")
        bottom.pack(fill="x")

        opts = tk.Frame(bottom, bg="#232c38")
        opts.pack(side="left")
        self.today_var = tk.BooleanVar(value=False)
        self.forever_var = tk.BooleanVar(value=False)
        self._flag_labels = []
        self._mk_flag(opts, "今日不再提示", self.today_var, self._on_today_toggle)
        self._mk_flag(opts, "永久忽略", self.forever_var, self._on_forever_toggle,
                      padx=(12, 0))

        # 按钮组靠右，与勾选同一条基线
        action_box = tk.Frame(bottom, bg="#232c38")
        action_box.pack(side="right")
        if self.kind == "agg":
            self._mk_btn(action_box, "全部拒绝", self._on_cancel, danger=True)
            if self.repeat:
                self._mk_no_ask(action_box)
            self._mk_btn(action_box, "全部同意", self._on_consent, primary=True)
        else:
            self._mk_btn(action_box, "取消", self._on_cancel)
            if self.repeat:
                self._mk_no_ask(action_box)
            self._mk_btn(action_box, "确认", self._on_consent, primary=True)
            if self.kind == "multi":
                self._mk_btn(action_box, "分别确认", self._on_allow_one)

        self._bind_drag(self.win)
        self._bind_drag_tree(self.content)

        # 2026-11-28（用户反馈"高度也偏高、底部留白"）：先按最终宽度排版，再按内容实际高度定高。
        # 原实现直接量 winfo_reqheight：此时正文还没按最终宽度折行（标题被算成多行），
        # 量出的高度偏大，弹窗底部会留一大块空白。
        self.win.geometry(f"{self.WIDTH}x120")
        self.win.update_idletasks()
        # content 的 reqheight 已含上方 10px pady；窗口另加 1px 描边 + 上下各 1px
        self.HEIGHT = min(max(self.content.winfo_reqheight() + 18, 96), 260)
        sh = self.win.winfo_screenheight()
        sw = self.win.winfo_screenwidth()
        _wa = _work_area()
        if _wa:
            _wl, _wt, _wr, _wb = _wa
        else:
            _wl, _wt, _wr, _wb = 0, 0, sw, sh
        self.target_y = max(_wt + 8, _wb - self.HEIGHT - self.MARGIN - self.y_offset)
        self._target_x = max(_wl + self.MARGIN,
                             _wr - self.WIDTH - self.MARGIN - self.x_offset)
        # 2026-11-28（用户反馈）：不要突兀弹出，从屏幕右侧滑进来
        self.win.geometry(f"{self.WIDTH}x{self.HEIGHT}+{_wr}+{self.target_y}")
        self._slide_in()
        try:
            self.win.update_idletasks()
        except Exception:
            pass
        self.win.after(1000, self._tick)

    def _bind_drag_tree(self, widget):
        """递归绑定拖动（标题/正文/空白处都能拖），按钮保持自身点击行为。"""
        try:
            if not isinstance(widget, (tk.Button, tk.Checkbutton)):
                self._bind_drag(widget)
            for child in widget.winfo_children():
                self._bind_drag_tree(child)
        except Exception:
            pass

    def _slide_in(self, steps=10, delay=14):
        """从屏幕右缘滑入到目标位置（纯 geometry 动画，不改变布局尺寸）。"""
        try:
            _wa = _work_area()
            edge = _wa[2] if _wa else self.win.winfo_screenwidth()
            start = max(self._target_x + 60, edge)
        except Exception:
            return
        try:
            self.win.update_idletasks()
        except Exception:
            pass

        def _step(i):
            if self._closed:
                return
            try:
                t = i / float(steps)
                x = int(start + (self._target_x - start) * t)
                self.win.geometry(f"{self.WIDTH}x{self.HEIGHT}+{max(self._target_x, x)}"
                                  f"+{self.target_y}")
                if i < steps:
                    self.win.after(delay, lambda: _step(i + 1))
            except Exception:
                pass

        _step(0)

    def _mk_btn(self, parent, text, cmd, primary=False, danger=False):
        if primary:
            bg, active = "#2f9e6e", "#37b07c"
        elif danger:
            bg, active = "#b2483f", "#c4574c"
        else:
            bg, active = "#3b4656", "#46536a"
        b = tk.Button(parent, text=text, font=("微软雅黑", 9, "bold" if primary else "normal"),
                      command=cmd, relief="flat", bd=0, cursor="hand2", padx=11, pady=3,
                      bg=bg, fg="#f2f6fa", activebackground=active,
                      activeforeground="#ffffff")
        b.pack(side="left", padx=(0, 8))
        return b

    def _mk_no_ask(self, parent):
        self._no_ask_var = tk.BooleanVar(value=False)
        tk.Checkbutton(parent, text="不再询问", variable=self._no_ask_var, font=("微软雅黑", 7),
                       fg="#a7b4c3", bg="#232c38", activebackground="#232c38",
                       activeforeground="#e6edf3", selectcolor="#1b232d",
                       bd=0, highlightthickness=0).pack(side="left", padx=(0, 8))

    def _mk_flag(self, parent, text, var, cb, padx=(0, 0)):
        """扁平文字勾选：Tk 原生 Checkbutton 的黑色小方块在深色底上很像坏控件。"""
        lbl = tk.Label(parent, text=("☑ " if var.get() else "☐ ") + text,
                       font=("微软雅黑", 8), fg="#9fb0c2", bg="#232c38",
                       cursor="hand2")
        lbl.pack(side="left", padx=padx)

        def _click(_e=None):
            var.set(not var.get())
            cb()
            self._sync_flags()

        lbl.bind("<Button-1>", _click)
        self._flag_labels.append((lbl, var, text))

    def _sync_flags(self):
        for lbl, var, text in getattr(self, "_flag_labels", []):
            try:
                lbl.configure(text=("☑ " if var.get() else "☐ ") + text)
            except Exception:
                pass

    # ---------- 拖动收缩 ----------
    def _bind_drag(self, widget):
        try:
            widget.bind("<ButtonPress-1>", self._drag_start, add="+")
            widget.bind("<B1-Motion>", self._drag_move, add="+")
            widget.bind("<ButtonRelease-1>", self._drag_end, add="+")
        except Exception:
            pass

    def _drag_start(self, event):
        self._drag_origin = (event.x_root, event.y_root)
        self._drag_started = False
        self._cancel_expand_timer()

    def _drag_move(self, event):
        if self._drag_origin is None:
            return
        dx = abs(event.x_root - self._drag_origin[0])
        dy = abs(event.y_root - self._drag_origin[1])
        if not self._drag_started and max(dx, dy) < self.DRAG_THRESHOLD:
            return
        if not self._drag_started:
            self._drag_started = True
            self._countdown_extend(3)
            self._collapse()
        try:
            self.win.geometry(f"+{event.x_root - 60}+{event.y_root - 20}")
        except Exception:
            pass

    def _drag_end(self, event):
        self._drag_origin = None
        if self._drag_started:
            self._schedule_expand()

    def _collapse(self):
        if self._collapsed:
            return
        self._collapsed = True
        try:
            # content 由 grid 管理，pack_forget 对其无效（收不住正文）
            self.content.grid_remove()
        except Exception:
            pass
        self.grid_frame.grid_columnconfigure(0, minsize=0)
        self.progress_canvas.grid_remove()
        name = (self.tamperer_name or self._ext_list_text() or "更改").strip()
        self._compact_win = tk.Frame(self.grid_frame, bg="#34495e")
        self._compact_win.grid(row=0, column=1, sticky="nsew", padx=6, pady=6)
        tk.Label(self._compact_win, text=name[:6], font=("微软雅黑", 10, "bold"),
                 fg="#ecf0f1", bg="#34495e").pack(pady=(2, 4))
        row = tk.Frame(self._compact_win, bg="#34495e")
        row.pack()
        tk.Button(row, text="取消", font=("微软雅黑", 8), command=self._on_cancel,
                  relief="flat", bg="#5d6d7e", fg="white", padx=6, pady=1).pack(side="left", padx=2)
        tk.Button(row, text="确认", font=("微软雅黑", 8), command=self._on_consent,
                  relief="flat", bg="#27ae60", fg="white", padx=6, pady=1).pack(side="left", padx=2)
        # 2026-11-28（用户反馈）：收起窗口固定 150x150 是个正方形，下面留一大块空白；
        # 现按内容实际高度收缩，最小 84。
        try:
            self._compact_win.update_idletasks()
            _ch = max(84, self._compact_win.winfo_reqheight() + 12)
        except Exception:
            _ch = 96
        self.win.geometry(f"150x{_ch}+{self.win.winfo_x()}+{max(10, self.win.winfo_y())}")

    def _schedule_expand(self):
        self._cancel_expand_timer()
        self._expand_job = self.win.after(3000, self._expand)

    def _cancel_expand_timer(self):
        if self._expand_job is not None:
            try:
                self.win.after_cancel(self._expand_job)
            except Exception:
                pass
            self._expand_job = None

    def _expand(self):
        self._expand_job = None
        if self._closed or not self._collapsed:
            return
        self._collapsed = False
        try:
            if self._compact_win is not None:
                self._compact_win.destroy()
                self._compact_win = None
        except Exception:
            pass
        # 2026-11-28：展开时也曾把竖条改回 WIDTH//10（约60px），与收窄后的 14px 不一致
        self.grid_frame.grid_columnconfigure(0, weight=0, minsize=7)
        self.progress_canvas.grid()
        self.content.grid()
        try:
            self.win.geometry(f"{self.WIDTH}x{self.HEIGHT}+{self.win.winfo_x()}+{self.target_y}")
        except Exception:
            pass
        self._drag_started = False

    def _countdown_extend(self, seconds):
        self.timeout += seconds
        self.remaining += seconds
        try:
            self.timer_label.config(text=f"{self.remaining}秒后自动拒绝")
        except Exception:
            pass

    # ---------- 倒计时 ----------
    def _tick(self):
        if self._closed:
            return
        try:
            if self.remaining <= 0:
                self._on_timeout()
                return
            self.timer_label.config(text=f"{self.remaining}秒后自动拒绝")
            ch = max(1, int(self.progress_canvas.winfo_height()))
            ratio = max(0.0, min(1.0, self.remaining / float(self.timeout or 1)))
            self.progress_canvas.coords(self._progress_rect, 0, ch * (1 - ratio),
                                        self.progress_canvas.winfo_width(), ch)
            self.remaining -= 1
        except Exception:
            pass
        try:
            self.win.after(1000, self._tick)
        except Exception:
            pass

    # ---------- 操作 ----------
    def _on_consent(self):
        if self._closed:
            return
        self._closed = True
        self.close_reason = "consent"
        try:
            cb = self.callbacks.get("allow")
            if cb:
                if self.kind == "single":
                    accepted = cb(self.ext)
                else:
                    accepted = cb([it[0] for it in self.items])
                if accepted is False:
                    # 复核/完整性检查/保存失败时保留弹窗，不能把失败伪装成
                    # “已同意”并阻止后续恢复。
                    self._closed = False
                    self.close_reason = None
                    return
        except Exception as _e:
            self._closed = False
            self.close_reason = None
            _diag_callback_error("on_consent", _e)
            return
        self._close()

    def _on_allow_one(self):
        """分别确认：逐项弹出确认（取消该项则保持阻止）。"""
        try:
            for ext, _mm, _tn in self.items:
                if self._closed:
                    break
                if messagebox.askyesno("分别确认", f"同意 {ext} 的这次更改？"):
                    if self._closed:
                        break
                    cb = self.callbacks.get("allow_one") or self.callbacks.get("allow")
                    if cb:
                        cb(ext)
        except Exception as _e:
            _diag_callback_error("on_allow_one", _e)
        finally:
            if not self._closed:
                self._closed = True
                self.close_reason = "consent_partial"
                self._close()

    def _on_cancel(self):
        if self._closed:
            return
        self._closed = True
        self.close_reason = "reject"  # 用户明确拒绝：恢复基准；严格模式此时才可终止进程
        try:
            if self._no_ask_var is not None and self._no_ask_var.get():
                cb = self.callbacks.get("mute")
                if cb:
                    if self.kind == "single":
                        accepted = cb(self.ext)
                    else:
                        accepted = cb([it[0] for it in self.items])
                    if accepted is False:
                        self._closed = False
                        self.close_reason = None
                        return
                    # 该入口与“永久忽略”共用业务语义：采纳当前状态并加白名单。
                    # 不能再按 timeout 走恢复，否则刚固化的基准会立刻被改回。
                    self.close_reason = "forever"
        except Exception as _e:
            self._closed = False
            self.close_reason = None
            _diag_callback_error("on_cancel_mute", _e)
            return
        self._close()

    def _on_timeout(self):
        if self._closed:
            return
        self._closed = True
        self.close_reason = "timeout"
        self._close()

    def _on_today_toggle(self):
        if not self.today_var.get():
            return
        self.forever_var.set(False)
        try:
            cb = self.callbacks.get("today")
            if cb:
                cb()
        except Exception as _e:
            _diag_callback_error("on_today", _e)
        try:
            if not self._closed:
                self._closed = True
                self.close_reason = "today"
                self._close()
        except Exception:
            pass

    def _on_forever_toggle(self):
        if not self.forever_var.get():
            return
        self.today_var.set(False)
        try:
            cb = self.callbacks.get("forever")
            if cb:
                if self.kind == "single":
                    accepted = cb(self.ext)
                else:
                    accepted = cb([it[0] for it in self.items])
                if accepted is False:
                    self.forever_var.set(False)
                    self._sync_flags()
                    return
        except Exception as _e:
            self.forever_var.set(False)
            self._sync_flags()
            _diag_callback_error("on_forever", _e)
            return
        try:
            if not self._closed:
                self._closed = True
                self.close_reason = "forever"
                self._close()
        except Exception:
            pass

    def _on_show_main(self):
        try:
            cb = self.callbacks.get("show_main")
            if cb:
                cb()
        except Exception as _e:
            _diag_callback_error("on_show_main", _e)

    def _close(self):
        self._cancel_expand_timer()
        try:
            self.win.destroy()
        except Exception:
            pass
        try:
            cb = self.callbacks.get("closed")
            if cb:
                cb(self)
        except Exception as _e:
            _diag_callback_error("on_close", _e)

    def shift_up(self, dy):
        """整体上移 dy 像素（第 5 个弹窗升级为聚合弹窗、占住底部位置时用）。"""
        try:
            self.y_offset += int(dy)
            _x = self.win.winfo_x()
            _y = max(6, self.win.winfo_y() - int(dy))
            self.target_y = max(6, getattr(self, "target_y", _y) - int(dy))
            self.win.geometry(f"+{_x}+{_y}")
        except Exception:
            pass

    def add_items(self, items):
        """聚合弹窗追加新的修改请求（第 5 个及以后），刷新主文案并重算高度。
        修复：只改文案不改窗口高度，第 5+ 项换行增高后按钮/勾选项会被裁掉。"""
        try:
            for it in items or []:
                if it and it not in self.items:
                    self.items.append(it)
            self.title_label.config(text=self._title_text(),
                                   wraplength=self.WIDTH - 40)
            self.timer_label.config(text=f"{self.remaining}秒后自动拒绝")
            self.win.update_idletasks()
            # 2026-12-06：原实现用 self.win.winfo_reqheight() 量高。Toplevel 已经
            # 被 geometry 固定过高度时，reqheight 会保留旧窗口高度，聚合弹窗追加
            # 第 5+ 项后就会把 HEIGHT 撑到上限，正文下面留一大块空白。
            # 必须和 _build_ui 一样量 content 的实际请求高度。
            self.content.update_idletasks()
            _h = max(int(self.content.winfo_reqheight()) + 18, 96)
            _wa = _work_area()
            try:
                if _wa:
                    _wt, _wb = _wa[1], _wa[3]
                else:
                    _sh = self.win.winfo_screenheight()
                    _wt, _wb = 0, _sh
                _h = min(_h, 260, max(96, int((_wb - _wt) * 0.42)))
            except Exception:
                pass
            self.HEIGHT = _h
            # 弹窗贴工作区底边锚定：高度变了必须重算 y，否则向下长会出屏
            _y = max((_wa[1] + 8) if _wa else 10,
                     ((_wa[3] if _wa else self.win.winfo_screenheight())
                      - _h - self.MARGIN - self.y_offset))
            self.target_y = _y
            self.win.geometry("{}x{}+{}+{}".format(
                self.WIDTH, _h, self.win.winfo_x(), _y))
        except Exception:
            pass

    def move_right(self, delta_x):
        try:
            self.win.geometry(f"+{self.win.winfo_x() + delta_x}+{self.win.winfo_y()}")
        except Exception:
            pass


class InAppNotice:
    """应用内通知条（规格 §四.2）：
    仅贴在主窗口右下角、不跳出应用边界、无关闭按钮；横向长条，宽度 ≤ 主窗口 1/3；
    按宽度 20 等份分区：左 2/20 为状态条（错误红 / 警告橙），右 18/20 为文字区；
    自动弹出、固定时长后自动消失；点击则立即收起并跳转日志菜单。"""

    ERROR_COLOR = "#e74c3c"
    WARN_COLOR = "#e67e22"
    BG = "#34495e"

    def __init__(self, host, text, level="error", on_click=None, duration=6000):
        self.host = host
        self.on_click = on_click
        self._closed = False
        self.level = "error" if str(level).lower() in ("error", "错误") else "warn"
        try:
            host_w = max(600, int(host.winfo_width()))
        except Exception:
            host_w = 900
        # 严格 ≤ 主窗口 1/3（窄窗口再兜底下限 120，保证文字可读）
        self.width = max(120, min(int(host_w / 3), host_w))
        self.frame = tk.Frame(host, bg=self.BG, bd=0, highlightthickness=1,
                              highlightbackground="#22303c")
        # 状态条 + 文字区（20 等份排版用 grid 的 weight 近似：2 : 18）
        self.bar = tk.Frame(self.frame, bg=self.ERROR_COLOR if self.level == "error" else self.WARN_COLOR,
                            width=max(4, int(self.width * 0.1)))
        self.bar.pack(side="left", fill="y")
        self.bar.pack_propagate(False)
        self.label = tk.Label(self.frame, text=text, font=("微软雅黑", 9),
                              fg="#ecf0f1", bg=self.BG, anchor="w", justify="left",
                              wraplength=max(160, int(self.width * 0.86)))
        self.label.pack(side="left", fill="both", padx=(8, 8), pady=6)
        for w in (self.frame, self.bar, self.label):
            w.bind("<Button-1>", self._on_click)
        self._place()
        try:
            self._timer = host.after(int(duration), self._auto_close)
        except Exception:
            self._timer = None

    def _place(self):
        try:
            self.frame.update_idletasks()
            h = max(34, self.frame.winfo_reqheight())
            self.frame.place(relx=1.0, rely=1.0, x=-12, y=-12, anchor="se",
                             width=self.width, height=h)
            self.frame.lift()
        except Exception:
            pass

    def _on_click(self, _event=None):
        """点击：立即收起，并跳转日志菜单。"""
        self._auto_close()
        try:
            if self.on_click:
                self.on_click()
        except Exception as e:
            _diag_callback_error("inapp_click", e)

    def _auto_close(self):
        if self._closed:
            return
        self._closed = True
        try:
            if self._timer is not None:
                self.host.after_cancel(self._timer)
        except Exception:
            pass
        try:
            self.frame.destroy()
        except Exception:
            pass


class AutostartToast:
    """自启动变化确认弹窗：超时/拒绝按自启动基准恢复，同意则更新基准。"""

    WIDTH = 480
    HEIGHT = 300

    def __init__(self, parent, diffs, on_allow, on_restore, on_closed=None,
                 timeout=30):
        self.diffs = list(diffs or [])
        self.on_allow = on_allow
        self.on_restore = on_restore
        self.on_closed = on_closed
        self.timeout = timeout if timeout and timeout > 0 else 30
        self.remaining = self.timeout
        self._closed = False
        self.close_reason = None
        self._timer_job = None
        self._build_ui(parent)

    def _build_ui(self, parent):
        self.win = tk.Toplevel(parent)
        self.win.overrideredirect(True)
        self.win.attributes("-topmost", True)
        self.win.attributes("-alpha", 0.96)
        self.win.configure(bg="#2c3e50")

        try:
            wa = _work_area()
        except Exception:
            wa = None
        if wa:
            left, top, right, bottom = wa
            x = max(left + 20, right - self.WIDTH - 30)
            y = max(top + 20, bottom - self.HEIGHT - 30)
        else:
            x = max(20, self.win.winfo_screenwidth() - self.WIDTH - 50)
            y = max(20, self.win.winfo_screenheight() - self.HEIGHT - 80)
        self.win.geometry(f"{self.WIDTH}x{self.HEIGHT}+{x}+{y}")

        top_bar = tk.Frame(self.win, bg="#f39c12", height=5)
        top_bar.pack(fill="x")
        top_bar.pack_propagate(False)
        content = tk.Frame(self.win, bg="#34495e")
        content.pack(fill="both", expand=True, padx=14, pady=(10, 8))

        head = tk.Frame(content, bg="#34495e")
        head.pack(fill="x")
        tk.Label(head, text="检测到自启动项变化",
                 font=("微软雅黑", 12, "bold"), fg="#ecf0f1",
                 bg="#34495e", anchor="w").pack(side="left")
        self.timer_label = tk.Label(head, text=f"{self.remaining}秒后恢复基准",
                                    font=("微软雅黑", 8), fg="#95a5a6",
                                    bg="#34495e")
        self.timer_label.pack(side="right")

        body = tk.Frame(content, bg="#34495e")
        body.pack(fill="both", expand=True, pady=(8, 4))
        lines = []
        for d in self.diffs[:6]:
            lines.append(_autostart.describe_diff(d).replace("\n", " / "))
        if len(self.diffs) > 6:
            lines.append(f"……另有 {len(self.diffs) - 6} 项")
        text = "\n".join(lines) if lines else "自启动项发生变化"
        txt = tk.Label(body, text=text, font=("微软雅黑", 8),
                       fg="#bdc3c7", bg="#34495e", anchor="nw",
                       justify="left", wraplength=self.WIDTH - 50)
        txt.pack(fill="both", expand=True)

        btn_row = tk.Frame(content, bg="#34495e")
        btn_row.pack(fill="x", pady=(8, 0))
        self.allow_btn = tk.Button(
            btn_row, text="允许本次并更新基准", font=("微软雅黑", 9, "bold"),
            command=self._do_allow, relief="flat", bg="#27ae60", fg="white",
            activebackground="#2ecc71", activeforeground="white",
            cursor="hand2", padx=12, pady=5)
        self.allow_btn.pack(side="left", padx=(0, 8))
        self.restore_btn = tk.Button(
            btn_row, text="拒绝并恢复基准", font=("微软雅黑", 9, "bold"),
            command=self._do_restore, relief="flat", bg="#c0392b", fg="white",
            activebackground="#e74c3c", activeforeground="white",
            cursor="hand2", padx=12, pady=5)
        self.restore_btn.pack(side="left")

        tk.Label(content, text="同意会写入基准；拒绝或超时会恢复。",
                 font=("微软雅黑", 7), fg="#7f8c8d", bg="#34495e",
                 anchor="w", justify="left", wraplength=self.WIDTH - 50
                 ).pack(fill="x", pady=(6, 0))

        self._progress = tk.Frame(self.win, bg="#f39c12", height=2)
        self._progress.pack(fill="x", side="bottom")
        try:
            self._tick()
        except Exception:
            pass

    def _tick(self):
        if self._closed:
            return
        try:
            self.timer_label.config(text=f"{max(0, self.remaining)}秒后恢复基准")
            if self.remaining <= 0:
                self._close("timeout")
                return
            self.remaining -= 1
            self._timer_job = self.win.after(1000, self._tick)
        except Exception:
            pass

    def _do_allow(self):
        self._close("consent")

    def _do_restore(self):
        self._close("reject")

    def _close(self, reason):
        if self._closed:
            return
        self._closed = True
        self.close_reason = reason
        try:
            if self._timer_job:
                self.win.after_cancel(self._timer_job)
        except Exception:
            pass
        try:
            self.win.destroy()
        except Exception:
            pass
        try:
            if reason == "consent":
                if self.on_allow:
                    self.on_allow(self.diffs)
            else:
                if self.on_restore:
                    self.on_restore(self.diffs, reason)
        except Exception:
            pass
        try:
            if self.on_closed:
                self.on_closed(self)
        except Exception:
            pass

    def dismiss(self):
        """停止保护/退出时静默关闭，不触发同意/恢复回调。"""
        if self._closed:
            return
        self._closed = True
        self.close_reason = "dismiss"
        try:
            if self._timer_job:
                self.win.after_cancel(self._timer_job)
        except Exception:
            pass
        try:
            self.win.destroy()
        except Exception:
            pass
        try:
            if self.on_closed:
                self.on_closed(self)
        except Exception:
            pass
