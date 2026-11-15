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
from tkinter import ttk, scrolledtext, messagebox
from common import *
from privilege import *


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
        tk.Button(foot, text="跳过（暂不校准，稍后在设置中建立）",
                  font=("微软雅黑", 10), width=28, fg="#555",
                  command=lambda: self._choose("skip")).pack()
        tk.Label(self.win, text="基准创建后可随时在主界面更新。基准保留5个历史版本。",
                 font=("微软雅黑", 8), fg="#999").pack(side="bottom", pady=(12, 8))

        # 选项1
        frame1 = tk.Frame(self.win, bd=1, relief="solid", padx=15, pady=12)
        frame1.pack(fill="x", padx=36, pady=5)
        tk.Label(frame1, text="① 以目前方式为基准",
                 font=("微软雅黑", 12, "bold"), fg="#2980b9").pack(anchor="w")
        tk.Label(frame1, text="将当前所有扩展名的打开方式作为保护基准。\n适合当前关联设置已是你想要的状态。",
                 font=("微软雅黑", 9), fg="#555", justify="left").pack(anchor="w", pady=(3, 0))
        tk.Button(frame1, text="选择此方式", font=("微软雅黑", 10),
                  bg="#3498db", fg="white", width=15,
                  command=lambda: self._choose("current")).pack(pady=(8, 0))

        # 选项2
        frame2 = tk.Frame(self.win, bd=1, relief="solid", padx=15, pady=12)
        frame2.pack(fill="x", padx=36, pady=5)
        tk.Label(frame2, text="② 以默认方式为基准",
                 font=("微软雅黑", 12, "bold"), fg="#27ae60").pack(anchor="w")
        tk.Label(frame2, text="清除所有用户自定义关联，以系统默认关联作为保护基准。\n将清除你所有默认应用设置（如默认浏览器、默认播放器），请谨慎\n可导入已有基准文件，或直接以系统默认创建。",
                 font=("微软雅黑", 9), fg="#c0392b", justify="left").pack(anchor="w", pady=(3, 0))
        tk.Button(frame2, text="选择此方式", font=("微软雅黑", 10),
                  bg="#27ae60", fg="white", width=15,
                  command=lambda: self._choose("default")).pack(pady=(8, 0))

        # 底部按钮区已在上方 pack（side="bottom"），此处不再重复创建

        self.win.grab_set()
        self.win.focus_force()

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
    'BatchNotificationToast',
    'DefaultOptionDialog',
    'NotificationToast',
    'SetupDialog',
    '_show_running_changer_dialog',
]
