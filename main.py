"""OPSTcontroller 入口与命令行。"""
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
from process import *
from engine import *
from ui.dialogs import *
from ui.main_window import *

def _enable_dpi_awareness():
    """启用 DPI 感知（修复 2026-11-15）。
    全项目此前没有任何 DPI 声明：125%/150% 缩放下由系统对整窗位图拉伸，
    表现为全界面发虚，且 Tk 仍按 96 DPI 计算布局、固定像素窗口更容易
    把底部按钮裁出屏幕。优先 Per-Monitor-V2，依次回退，失败不影响启动。"""
    try:
        import ctypes
    except Exception:
        return
    # Windows 10 1703+：PerMonitorV2（-4）
    try:
        if ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass
    # Windows 8.1+：PROCESS_PER_MONITOR_DPI_AWARE
    try:
        if ctypes.windll.shcore.SetProcessDpiAwareness(2) == 0:
            return
    except Exception:
        pass
    # Vista+：system DPI aware
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def main():
    # 必须在任何 Tk 窗口创建之前调用
    _enable_dpi_awareness()
    # -m/--minimized/--background：开机自启动后台启动（隐藏窗口，不出现任务栏）。
    # 须在提权分支之前检测，通过环境变量 OPST_MINIMIZED 让 NSudo 子进程(TI实例)同样后台。
    _start_minimized = (("-m" in sys.argv) or ("--minimized" in sys.argv)
                        or ("--background" in sys.argv))
    if _start_minimized:
        try:
            os.environ["OPST_MINIMIZED"] = "1"
        except Exception:
            pass
    start_minimized = _start_minimized or (os.environ.get("OPST_MINIMIZED") == "1")

    # PyInstaller onefile 解压目录 _MEI 退出清理失败(弹"Failed to remove temporary
    # directory")的常见根因：进程工作目录位于 _MEI 内或子进程继承 _MEI 句柄。
    # 启动即切换到 exe 所在目录，消除 cwd 占用，减少退出时清理失败弹窗。
    if getattr(sys, 'frozen', False):
        try:
            exe_dir = os.path.dirname(os.path.abspath(sys.executable))
            if exe_dir and os.path.isdir(exe_dir):
                os.chdir(exe_dir)
        except Exception:
            pass
        # 清理历史 _MEI 残留（当前进程 _MEIPASS 本身除外）：
        # 仅尝试删除空目录（快速失败，绝不深度遍历），避免对运行中/占用
        # 目录 rmtree 深度遍历导致启动卡住；非空残留由 bootloader 或系统清理。
        try:
            cur_mei = os.path.normcase(getattr(sys, '_MEIPASS', '') or '')
            for d in glob.glob(os.path.join(tempfile.gettempdir(), "_MEI*")):
                try:
                    if cur_mei and os.path.normcase(os.path.abspath(d)) == cur_mei:
                        continue
                    os.rmdir(d)
                except Exception:
                    pass
        except Exception:
            pass
        # 延迟清理非空 _MEI 残留（防安全软件慢扫描锁文件）：后台线程在
        # 30 秒/90 秒后各重试一次，rmtree 失败静默忽略，不阻塞启动。
        # TI 子进程的环境块可能不含用户 TEMP（gettempdir 回退 C:\Windows\Temp），
        # 因此必须全根扫描：TEMP/TMP 环境变量 + gettempdir + 系统 Temp +
        # 所有用户 profile 的 AppData\Local\Temp。
        try:
            def _mei_roots():
                roots = []
                for k in ("TEMP", "TMP"):
                    v = os.environ.get(k)
                    if v:
                        roots.append(v)
                roots.append(tempfile.gettempdir())
                roots.append(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp"))
                try:
                    for p in glob.glob(os.path.join(r"C:\Users", "*", "AppData", "Local", "Temp")):
                        roots.append(p)
                except Exception:
                    pass
                uniq = []
                for r in roots:
                    if r and r not in uniq:
                        uniq.append(r)
                return uniq

            def _sweep_mei(tag):
                try:
                    ok_n = fail_n = 0
                    seen = set()
                    for root in _mei_roots():
                        for d in glob.glob(os.path.join(root, "_MEI*")):
                            ap = os.path.normcase(os.path.abspath(d))
                            if ap in seen:
                                continue
                            seen.add(ap)
                            try:
                                if cur_mei and ap == cur_mei:
                                    continue
                                shutil.rmtree(d, ignore_errors=False)
                                ok_n += 1
                            except Exception as e:
                                fail_n += 1
                                log_event("MEIClean", "失败", tag, f"{d}: {type(e).__name__}")
                    if ok_n or fail_n:
                        log_event("MEIClean", "延迟清理", tag,
                                  f"扫描根={len(_mei_roots())} 删除={ok_n} 失败={fail_n}")
                except Exception as e:
                    log_event("MEIClean", "异常", tag, repr(e))

            def _delayed_mei_cleanup():
                log_event("MEIClean", "线程", "启动",
                          f"TEMP={os.environ.get('TEMP')} TMP={os.environ.get('TMP')} "
                          f"gettempdir={tempfile.gettempdir()}")
                time.sleep(30)
                _sweep_mei("30s")
                time.sleep(60)
                _sweep_mei("90s")
            # onedir 模式不再产生 _MEI 临时目录：仅当临时目录下确实存在 _MEI*
            # 残留（如旧 onefile 版本遗留）时才启动清扫线程，避免无意义的磁盘扫描
            import glob as _glob
            _has_mei_left = False
            try:
                for _r in _mei_roots():
                    if _glob.glob(os.path.join(_r, "_MEI*")):
                        _has_mei_left = True
                        break
            except Exception:
                _has_mei_left = False
            if _has_mei_left:
                threading.Thread(target=_delayed_mei_cleanup, daemon=True).start()
        except Exception:
            pass

    # 窗口模式（PyInstaller --windowed）下无控制台，sys.stdout 可能为 None，
    # 需先兜底，避免 --stop 等路径的 print() 抛异常中断流程。
    if sys.stdout is None:
        try:
            import io
            sys.stdout = io.StringIO()
        except Exception:
            pass

    # --verify-ext <ext>：交互用户只读二次检测模式（由 TI 主进程以当前用户
    # token 降权派发）。以本进程 token 直接读取 7 位置真实状态，JSON 输出到
    # stdout 后立即退出。必须在提权分支之前返回，绝不再提权。
    if "--verify-ext" in sys.argv:
        try:
            _ve_idx = sys.argv.index("--verify-ext")
            _ve_ext = sys.argv[_ve_idx + 1] if len(sys.argv) > _ve_idx + 1 else ""
            if not _ve_ext:
                _final_exit(2)
            _ve_ext = _ve_ext.lower().strip()
            # 修复(2026-11-16)：扩展名来自注册表子键名（可含引号等任意字符），
            # 由父进程拼进命令行。这里先做形态校验，非法字符直接拒绝，
            # 避免把 "--verify-ext 的参数" 变成可注入的额外命令行内容。
            if not _ve_ext.startswith(".") or len(_ve_ext) > 64:
                _final_exit(2)
            if any(ch in _ve_ext for ch in '"\\/|&<>^\r\n\t'):
                _final_exit(2)
            _ve_prog = get_prog_id(_ve_ext)
            _ve_paths = get_extension_paths(_ve_ext, _ve_prog)
            _ve_out = {"ext": _ve_ext, "prog_id": _ve_prog, "items": {}}

            def _ve_jsonable(v):
                # REG_BINARY 等值可能是 bytes，json.dumps 无法直接序列化
                if isinstance(v, bytes):
                    return v.decode("latin1")
                return v

            for _k, (_r, _p, _n) in _ve_paths.items():
                _v, _t, _pr, _ok = reg_probe_value(_r, _p, _n)
                _ve_out["items"][_k] = {"value": _ve_jsonable(_v), "type": _t,
                                        "present": _pr, "read_ok": _ok}
            _ve_text = json.dumps(_ve_out, ensure_ascii=False)
            try:
                # GUI 子系统下直接写 fd 1（继承的管道句柄），绕过 sys.stdout 缓冲
                os.write(1, _ve_text.encode("utf-8"))
                os._exit(0)
            except Exception:
                print(_ve_text, flush=True)
                _final_exit(0)
        except Exception as _ve_e:
            try:
                print(f"ERR {_ve_e}", flush=True)
            except Exception:
                pass
            # 只读子进程直接退出，不走 _final_exit（避免任何 _MEI 清理/父进程调度）
            os._exit(1)

    # --stop 只发送协作式退出事件，不执行 taskkill、TerminateProcess 或提权兜底。
    if "--stop" in sys.argv or "/stop" in sys.argv:
        if signal_exit():
            print("已发送协作式退出信号；若实例未响应，请在其界面中正常退出。")
        else:
            print("未找到可发送退出信号的运行实例。")
        return

    # 单实例检测（--restart 参数或 OPST_RESTART 环境变量时跳过）
    # NSudo 8.2 会把 `--restart` 当成自己的未知选项并返回 -1，所以 NSudo 提权
    # 路径改用环境变量传递重启标记（见 privilege.build_nsudo_target）。
    is_restart = ("--restart" in sys.argv
                  or os.environ.get("OPST_RESTART", "") == "1")
    mutex, is_first = create_single_instance_mutex()
    if not is_first and not is_restart:
        result = activate_existing_instance()
        if result is not None:
            return  # 已激活已有实例，退出
        # 2026-11-28 实测：已有实例时无法唤出窗口（权限不足/托盘隐藏），
        # 原实现"继续正常启动"→ 两个监控实例并存，各自扫描/自愈/弹窗，
        # 同一批改动被弹三次，日志里也出现两套"监控线程启动"。
        # 命名互斥体随进程退出自动释放，不存在"残留互斥体"；这里坚持不再启动。
        try:
            log_event("SYSTEM", "单实例", "取消启动",
                      "已有实例在运行但无法激活其窗口（权限不足或托盘隐藏）；"
                      "本次启动取消，避免双实例互相抢锁")
        except Exception:
            pass
        try:
            _hit = find_instance_window_title()
            _title = _hit[1] if _hit else ""
            if _title and f"v{APP_VERSION}" not in _title:
                _msg = (f"检测到已在运行的旧实例：{_title}\n"
                        "请在该窗口或托盘菜单中“完全退出”，再重新启动本版本完成升级。\n"
                        "本次重复启动已取消。")
            else:
                _msg = ("OPSTController 已在运行（可能以管理员权限启动）。\n"
                        "请从任务栏/托盘打开已有窗口；本次重复启动已取消。")
            ctypes.windll.user32.MessageBoxW(0, _msg, APP_NAME, 0x40)
        except Exception:
            pass
        return

    # 严格重写：启动入口只负责权限检查与重启分流，不再混入伪提权
    default_perm = "t"
    try:
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                _cfg = json.load(f)
                _loaded_perm = _cfg.get("default_permission", "t")
                if _loaded_perm in ("t", "system", "administrator", "user"):
                    default_perm = _loaded_perm
                else:
                    default_perm = "t"
    except Exception:
        pass

    ti_elevated = False
    ti_status = "普通用户"
    privilege_failure_detail = None

    # 绝对真实：先检测当前进程真实权限
    actual_status, actual_ti, actual_admin, actual_integrity, actual_sid = get_real_permission_detail()
    ti_status = actual_status
    ti_elevated = actual_ti

    if default_perm == "user":
        # P2-2：普通用户模式不能只把 ti_elevated 置 False 冒充降权。
        # 若当前进程实际仍持 TI/SYSTEM token，必须用交互用户 token 重启；
        # 拿不到用户 token 时回退为真实 TI 运行，并明确告知用户。
        if actual_ti:
            if "--user-mode-child" in sys.argv:
                ti_elevated = True
                ti_status = actual_status
                privilege_failure_detail = (
                    "普通用户模式降权失败：用户 token 启动后仍为 "
                    + actual_status + "，已回退 TI 运行并执行 HKCU 重映射")
                log_event("SYSTEM", "提权", "降级失败",
                          privilege_failure_detail)
            else:
                _exe = sys.executable
                if getattr(sys, "frozen", False):
                    _child_args = list(sys.argv[1:])
                else:
                    _child_args = [os.path.abspath(sys.argv[0])] + list(sys.argv[1:])
                _child_args = [a for a in _child_args
                               if a not in ("--restart", "--user-mode-child")]
                _child_args.extend(["--restart", "--user-mode-child"])
                _ok, _pid, _msg = spawn_as_interactive_user(
                    _exe, _child_args, cwd=os.getcwd())
                if _ok:
                    log_event("SYSTEM", "提权", "普通用户模式",
                              f"已用交互用户 token 启动新实例 PID={_pid}，父进程退出")
                    time.sleep(0.5)
                    _final_exit(0)
                ti_elevated = True
                ti_status = actual_status
                privilege_failure_detail = (
                    "普通用户模式降权失败：" + str(_msg)
                    + "；已回退 TI 运行并执行 HKCU 重映射")
                log_event("SYSTEM", "提权", "降级失败",
                          privilege_failure_detail)
        else:
            ti_elevated = False
            ti_status = actual_status
            log_event("SYSTEM", "提权", "跳过",
                      "用户配置 default_permission=user，按当前真实权限运行: " + actual_status)
    elif os.environ.get("OPST_SKIP_TI", "") == "1":
        # NSudo子进程已进入，重新检测真实权限（不假设一定是TI/SYSTEM）
        actual_status2, actual_ti2, actual_admin2, actual_integrity2, actual_sid2 = get_real_permission_detail()
        ti_status = actual_status2
        ti_elevated = actual_ti2
        enabled = enable_all_privileges()
        log_event("SYSTEM", "提权", "NSudo子进程", "真实权限=" + actual_status2 + "，完整性=" + actual_integrity2 + "，已启用" + str(enabled) + "项特权")
        if not actual_ti2:
            privilege_failure_detail = "NSudo子进程未获得TI/SYSTEM权限，真实权限为: " + actual_status2
    elif actual_ti:
        ti_elevated = True
        ti_status = actual_status
        log_event("SYSTEM", "提权", "已提权", "当前进程真实权限: " + actual_status + "，完整性: " + actual_integrity)
    else:
        if not is_admin():
            if mutex:
                kernel32.CloseHandle(mutex)
            if run_as_admin():
                _final_exit(0)
            # 修复(2026-10-17)：管理员提权未发起（UAC取消/ShellExecuteW失败）
            # 不再静默退出（原行为=用户“双击没反应”）——以当前真实权限继续
            # 启动，并如实展示失败原因与降级后的权限。
            log_event("SYSTEM", "提权", "失败", "管理员提权未发起，以当前权限继续运行")
            ti_status = actual_status
            ti_elevated = False
            privilege_failure_detail = ("管理员权限提权被取消或失败，当前以 " + actual_status
                                        + " 权限运行（普通权限下恢复 UserChoice 可能失败）")
            mutex, _ = create_single_instance_mutex()
        else:
            allowed_modes = {"t", "system", "administrator"}
            if default_perm not in allowed_modes:
                default_perm = "t"

            nsudo_ok, nsudo_path, nsudo_reason = ensure_nsudo_available()
            if not nsudo_ok:
                # NSudo不可用，保持真实管理员权限，不造假
                log_event("SYSTEM", "提权", "失败", "NSudo前置检查失败: " + nsudo_reason)
                ti_status = actual_status
                ti_elevated = False
                privilege_failure_detail = "NSudo不可用，无法提权到TI/SYSTEM。当前真实权限: " + actual_status + "。失败原因: " + nsudo_reason
            elif default_perm == "administrator":
                # 用户明确选择管理员模式，保持真实权限
                ti_elevated = False
                ti_status = actual_status
                log_event("SYSTEM", "提权", "用户选择", "default_permission=administrator，保持管理员权限运行: " + actual_status)
            elif default_perm == "system":
                if mutex:
                    kernel32.CloseHandle(mutex)
                time.sleep(0.3)
                if elevate_via_nsudo_system_only():
                    log_event("SYSTEM", "提权", "成功", "NSudo已按SYSTEM模式发起重启")
                    time.sleep(2)
                    # os._exit 跳过 bootloader 清理，避免安全软件锁 _MEI 文件弹 Warning
                    _final_exit(0)
                # 提权失败，保持真实权限，不造假
                log_event("SYSTEM", "提权", "失败", "NSudo SYSTEM提权未成功发起新实例")
                ti_status = actual_status
                ti_elevated = False
                privilege_failure_detail = "NSudo SYSTEM提权失败，当前真实权限: " + actual_status
                mutex, _ = create_single_instance_mutex()
            else:
                if mutex:
                    kernel32.CloseHandle(mutex)
                time.sleep(0.3)
                if elevate_via_nsudo():
                    log_event("SYSTEM", "提权", "成功", "NSudo已按TI模式发起重启")
                    time.sleep(2)
                    # os._exit 跳过 bootloader 清理，避免安全软件锁 _MEI 文件弹 Warning
                    _final_exit(0)
                # 提权失败，保持真实权限，不造假
                log_event("SYSTEM", "提权", "失败", "NSudo TI提权未成功发起新实例")
                ti_status = actual_status
                ti_elevated = False
                privilege_failure_detail = "NSudo TI提权失败，当前真实权限: " + actual_status
                mutex, _ = create_single_instance_mutex()

    _remapped = True  # 非 TI 无需重映射
    if ti_elevated:
        # 修复(2026-11-15)：此前丢弃返回值。remap 失败时 privilege.HKCU 仍指向
        # SYSTEM 的 .DEFAULT，紧接着的 add_to_autostart 会把自启项写进
        # HKU\.DEFAULT\...\Run——写入"成功"但普通用户登录后不生效，且无任何报错。
        try:
            _remapped = bool(remap_hkcu_to_interactive_user())
        except Exception as _e:
            _remapped = False
            log_event("SYSTEM", "HKCU重映射", "异常", str(_e))
        if not _remapped:
            log_event("SYSTEM", "HKCU重映射", "失败",
                      "用户配置单元重映射未成功：用户级关联可能读取不到，本次跳过开机自启写入")

    # 添加开机自启（仅在 HKCU 指向真实用户配置单元时写入，避免自启写到 .DEFAULT）
    if not is_autostart_set() and _remapped:
        if add_to_autostart():
            print("此程序已添加到开机自启")
            log_event("SYSTEM", "自启动", "已添加", "注册表HKCU\\Run")
        else:
            print("警告：添加开机自启失败")
    # -m/--minimized：开机自启动最小化启动（普通实例与TI实例均生效）
    app = MainWindow(ti_elevated=ti_elevated, ti_status=ti_status,
                     privilege_failure_detail=privilege_failure_detail,
                     start_minimized=start_minimized)
    app.run()
    # 保持互斥体直到程序退出（互斥体创建失败时句柄为 None，CloseHandle(NULL) 无害）
    if mutex:
        kernel32.CloseHandle(mutex)
    # os._exit 跳过 bootloader 退出清理，避免安全软件锁 _MEI 文件弹 Warning；
    # 残留 _MEI 目录由下次启动时的空目录清理兜底
    _final_exit(0)


def _global_excepthook(exc_type, exc_value, exc_traceback):
    """全局异常捕获，写入日志文件（windowed模式下stderr不可见）"""
    import traceback
    tb = ''.join(traceback.format_exception(exc_type, exc_value, exc_traceback))
    try:
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(f"\n=== 未捕获异常 {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n{tb}\n")
    except Exception:
        pass


if __name__ == "__main__":
    sys.excepthook = _global_excepthook
    try:
        main()
    except Exception as e:
        import traceback
        tb = traceback.format_exc()
        try:
            with open(LOG_FILE, 'a', encoding='utf-8') as f:
                f.write(f"\n=== main异常 {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n{tb}\n")
        except Exception:
            pass


__all__ = [
    '_global_excepthook',
    'main',
]
