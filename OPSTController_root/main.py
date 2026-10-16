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

def main():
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
            _final_exit(1)

    # 处理 --stop 命令：向运行中的实例发送退出信号。
    # 自我保护实例（TI/SYSTEM + Deny ACL）无法被普通令牌终止：
    # 信号（命名事件跨会话不可见）与 taskkill 均失败时，
    # 自动经 runas 提升到管理员执行 --stop-admin 强杀（SeDebug+TerminateProcess）。
    if "--stop-admin" in sys.argv:
        _killed = _force_kill_all_opst()
        print(f"--stop-admin: 已终止 {_killed} 个 OPSTcontroller 进程")
        time.sleep(2)
        # 同样清理 _MEI 残留并跳过 bootloader 清理（防弹窗）
        try:
            time.sleep(3)
            _cur_mei = os.path.normcase(getattr(sys, '_MEIPASS', '') or '')
            for _d in glob.glob(os.path.join(tempfile.gettempdir(), "_MEI*")):
                try:
                    if _cur_mei and os.path.normcase(os.path.abspath(_d)) == _cur_mei:
                        continue
                    shutil.rmtree(_d, ignore_errors=True)
                except Exception:
                    pass
        except Exception:
            pass
        _final_exit(0)
    if "--stop" in sys.argv or "/stop" in sys.argv:
        signaled = signal_exit()
        if signaled:
            print("已向 OPSTcontroller 发送退出信号，等待进程退出...")
            # 等待最多5秒确认进程退出
            import subprocess
            for _ in range(10):
                time.sleep(0.5)
                r = _run(['tasklist', '/FI', 'IMAGENAME eq OPSTcontroller.exe'],
                                   capture_output=True, text=True)
                if 'OPSTcontroller.exe' not in r.stdout:
                    print("OPSTcontroller 已成功退出。")
                    sys.exit(0)
            # 进程仍在运行，尝试 taskkill
            print("信号方式未生效，尝试强制终止...")
            _kill_opst_except_self()
            time.sleep(1)
            print("已发送强制终止命令。")
        else:
            print("未找到运行中的 OPSTcontroller 实例（命名事件不存在）。")
            # 尝试 taskkill 兜底
            import subprocess
            r = _run(['tasklist', '/FI', 'IMAGENAME eq OPSTcontroller.exe'],
                               capture_output=True, text=True)
            if 'OPSTcontroller.exe' in r.stdout:
                print("检测到进程，尝试强制终止...")
                _kill_opst_except_self()
                print("已发送强制终止命令。")
        # 信号/taskkill 可能对自我保护实例无效：若进程仍在，
        # 提升到管理员执行 --stop-admin 强杀
        try:
            time.sleep(2)
            r = _run(['tasklist', '/FI', 'IMAGENAME eq OPSTcontroller.exe'],
                               capture_output=True, text=True)
            if 'OPSTcontroller.exe' in r.stdout:
                print("自我保护实例仍存活，提升管理员权限强制终止...")
                if is_admin():
                    _killed = _force_kill_all_opst()
                    print(f"已终止 {_killed} 个进程")
                else:
                    try:
                        # UAC 完全关闭环境下 ShellExecuteW(runas) 静默失败，
                        # 改用 PowerShell -Verb RunAs 提权启动 --stop-admin
                        # （与已验证有效的 kill_admin 机制一致）。
                        import subprocess as _sp
                        _sp.Popen([
                            "powershell", "-NoProfile", "-WindowStyle", "Hidden",
                            "-Command",
                            f"Start-Process -Verb RunAs -Wait -WindowStyle Hidden "
                            f"-FilePath '{sys.executable}' -ArgumentList '--stop-admin'"
                        ])
                        print("已请求管理员权限执行 --stop-admin（PowerShell RunAs）")
                    except Exception as e:
                        print(f"提权请求失败: {e}")
        except Exception:
            pass
        # 短暂等待，让安全软件完成对 _MEI 解压文件的扫描，
        # 避免 PyInstaller 退出清理时文件被锁定导致"Failed to remove temporary directory"弹窗
        try:
            time.sleep(5)
        except Exception:
            pass
        # 尽力清理非空 _MEI 残留（忽略失败：被安全软件锁住时放弃）
        try:
            _cur_mei = os.path.normcase(getattr(sys, '_MEIPASS', '') or '')
            _roots = []
            for _k in ("TEMP", "TMP"):
                _v = os.environ.get(_k)
                if _v and _v not in _roots:
                    _roots.append(_v)
            _td = tempfile.gettempdir()
            if _td not in _roots:
                _roots.append(_td)
            _sysroot = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp")
            if _sysroot not in _roots:
                _roots.append(_sysroot)
            try:
                for _p in glob.glob(os.path.join(r"C:\Users", "*", "AppData", "Local", "Temp")):
                    if _p not in _roots:
                        _roots.append(_p)
            except Exception:
                pass
            _seen = set()
            for _r in _roots:
                for _d in glob.glob(os.path.join(_r, "_MEI*")):
                    _ap = os.path.normcase(os.path.abspath(_d))
                    if _ap in _seen:
                        continue
                    _seen.add(_ap)
                    try:
                        if _cur_mei and _ap == _cur_mei:
                            continue
                        shutil.rmtree(_d, ignore_errors=True)
                    except Exception:
                        pass
        except Exception:
            pass
        # os._exit 跳过 PyInstaller bootloader 退出清理，
        # 彻底消除安全软件锁文件导致的"Failed to remove temporary directory"弹窗
        _final_exit(0)

    # 单实例检测（--restart参数时跳过）
    is_restart = "--restart" in sys.argv
    mutex, is_first = create_single_instance_mutex()
    if not is_first and not is_restart:
        result = activate_existing_instance()
        if result is not None:
            return  # 已激活已有实例，退出
        # 找不到已有窗口（可能残留互斥体），继续正常启动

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
        ti_elevated = False
        ti_status = actual_status
        log_event("SYSTEM", "提权", "跳过", "用户配置 default_permission=user，按当前真实权限运行: " + actual_status)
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
            kernel32.CloseHandle(mutex)
            run_as_admin()
            _final_exit(0)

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

    if ti_elevated:
        remap_hkcu_to_interactive_user()

    # 添加开机自启
    if not is_autostart_set():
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
    # 保持互斥体直到程序退出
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
