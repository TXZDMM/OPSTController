"""OPSTcontroller 开机自启动锁定：采集、基线对比与恢复。

覆盖范围：注册表 Run/RunOnce/RunOnceEx/RunServices、启动开关 StartupApproved、
Winlogon/AppInit/BootExecute/Shell 扩展加载点、Active Setup、UWP StartupTask、
用户/公共启动文件夹与组策略登录脚本、Windows 服务、计划任务。

所有恢复动作都以“自启动基准”为唯一可信来源；配置里的基准在加载和恢复前
都会按白名单校验，非法路径/任务名/服务名直接拒绝，避免 TI 令牌被配置输入
利用（与 locked_defaults 的处理口径一致）。
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET

try:
    import winreg
except Exception:  # Linux 测试环境由测试桩注入
    winreg = None


# ---------------------------------------------------------------------------
# 安全常量与白名单
# ---------------------------------------------------------------------------
REG_ROOT_NAMES = ("HKCU", "HKLM")

# (root, path, category, 是否枚举子键值)
REG_VALUE_LOCATIONS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "启动项", False),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "启动项", False),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx", "启动项", True),
    ("HKCU", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "启动项", False),
    ("HKCU", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "启动项", False),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "启动项", False),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Run", "启动项", False),
    ("HKCU", r"Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run", "启动项", False),
    ("HKCU", r"Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce", "启动项", False),
    ("HKCU", r"Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnceEx", "启动项", True),

    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", "启动项", False),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "启动项", False),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx", "启动项", True),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunServices", "启动项", False),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce", "启动项", False),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "启动项", False),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "启动项", False),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx", "启动项", True),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunServices", "启动项", False),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce", "启动项", False),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "启动项", False),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "启动项", False),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Run", "启动项", False),
    ("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run", "启动项", False),
    ("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce", "启动项", False),
    ("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnceEx", "启动项", True),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjectDelayLoad", "系统登录", False),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad", "系统登录", False),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler", "系统登录", False),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", "系统登录", False),
    ("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "系统登录", False),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "系统登录", False),
    ("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "系统登录", False),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon", "系统登录", False),
    ("HKCU", r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "系统登录", False),
    ("HKLM", r"SYSTEM\CurrentControlSet\Control\Session Manager", "系统登录", False),
    ("HKCU", r"Environment", "系统登录", False),
]

REG_STARTUP_APPROVED_PATHS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
]

REG_ACTIVE_SETUP_PREFIXES = [
    r"Software\Microsoft\Active Setup\Installed Components",
    r"Software\WOW6432Node\Microsoft\Active Setup\Installed Components",
]

REG_UWP_STARTUP_PREFIX = (
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion"
    r"\AppModel\SystemAppData"
)

# 对特定键只记录这些值名，避免把整个 Winlogon/Windows 键的无关配置都算作自启动
REG_VALUE_FILTERS = {
    r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon": {
        "Shell", "Userinit", "Taskman", "AppSetup", "VmApplet", "GinaDLL",
    },
    r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon": {
        "Shell", "Userinit", "Taskman", "AppSetup", "VmApplet",
    },
    r"Software\Microsoft\Windows NT\CurrentVersion\Windows": {
        "load", "run", "AppInit_DLLs", "LoadAppInit_DLLs", "RequireSignedAppInit_DLLs",
    },
    r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows": {
        "load", "run", "AppInit_DLLs", "LoadAppInit_DLLs", "RequireSignedAppInit_DLLs",
    },
    r"SYSTEM\CurrentControlSet\Control\Session Manager": {
        "BootExecute", "SetupExecute",
    },
    r"Environment": {
        "UserInitMprLogonScript",
    },
}

SERVICE_ROOT = r"SYSTEM\CurrentControlSet\Services"
def _allowed_reg_targets():
    """返回 (root_name, 允许的路径前缀) 白名单；恢复时根和路径必须同时匹配。"""
    out = []
    for r, p, _c, _sub in REG_VALUE_LOCATIONS:
        out.append((r.upper(), p.lower()))
    for r, p in REG_STARTUP_APPROVED_PATHS:
        out.append((r.upper(), p.lower()))
    for r in ("HKLM", "HKCU"):
        for p in REG_ACTIVE_SETUP_PREFIXES:
            if p.startswith("Software\\WOW6432Node") and r != "HKLM":
                continue
            out.append((r, p.lower()))
    out.append(("HKCU", REG_UWP_STARTUP_PREFIX.lower()))
    out.append(("HKLM", SERVICE_ROOT.lower()))
    return out


ALLOWED_RESTORE_REG_TARGETS = _allowed_reg_targets()

MAX_FILE_CONTENT = 1024 * 1024
MAX_TASK_XML = 512 * 1024
MAX_REG_VALUE = 256 * 1024

SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9_.\-@$(){} ]{1,256}$")
SAFE_TASK_RE = re.compile(r'^[^"\r\n<>|]{1,512}$')
SAFE_UWP_RE = re.compile(r"^[A-Za-z0-9_.\-!{}() ]{1,512}$")


def _is_windows():
    return os.name == "nt"


def _reg_roots():
    """动态获取根句柄，TI/SYSTEM 下 HKCU 必须取交互用户映射句柄。"""
    if winreg is None:
        raise RuntimeError("winreg 不可用")
    hkcu = winreg.HKEY_CURRENT_USER
    try:
        import privilege as _priv
        hkcu = _priv.hkcu_interactive_handle()
    except Exception:
        pass
    return {"HKCU": hkcu, "HKLM": winreg.HKEY_LOCAL_MACHINE}


def _view_flag(view):
    if winreg is None:
        return 0
    if view == 64:
        return getattr(winreg, "KEY_WOW64_64KEY", 0)
    if view == 32:
        return getattr(winreg, "KEY_WOW64_32KEY", 0)
    return 0


def _enc_val(val):
    if isinstance(val, bytes):
        return {"__b64__": base64.b64encode(val).decode("ascii")}
    if isinstance(val, (list, tuple)):
        return [str(x) for x in val]
    if isinstance(val, (int, str)) or val is None:
        return val
    return str(val)


def _dec_val(val):
    if isinstance(val, dict) and "__b64__" in val:
        try:
            return base64.b64decode(val.get("__b64__", "").encode("ascii"))
        except Exception:
            return b""
    return val


def _jval(val):
    """JSON 安全且稳定的比较值。"""
    return json.dumps(_enc_val(val), ensure_ascii=False, sort_keys=True)


def _human_val(val, limit=160):
    try:
        v = _dec_val(val)
        if isinstance(v, bytes):
            s = f"<二进制 {len(v)} 字节>"
        elif isinstance(v, (list, tuple)):
            s = " | ".join(str(x) for x in v)
        else:
            s = str(v)
        if len(s) > limit:
            return s[:limit - 1] + "…"
        return s
    except Exception:
        return str(val)[:limit]


# ---------------------------------------------------------------------------
# 注册表工具
# ---------------------------------------------------------------------------
def _reg_enum_values(root, path, view=64):
    """返回 [(name, value, type)]；键不存在返回 []。"""
    out = []
    if winreg is None:
        return out
    try:
        key = winreg.OpenKey(root, path, 0, winreg.KEY_READ | _view_flag(view))
    except OSError:
        return out
    try:
        i = 0
        while True:
            try:
                name, val, typ = winreg.EnumValue(key, i)
                out.append((name, val, typ))
                i += 1
            except OSError:
                break
    finally:
        try:
            winreg.CloseKey(key)
        except Exception:
            pass
    return out


def _reg_enum_subkeys(root, path, view=64):
    out = []
    if winreg is None:
        return out
    try:
        key = winreg.OpenKey(root, path, 0, winreg.KEY_READ | _view_flag(view))
    except OSError:
        return out
    try:
        i = 0
        while True:
            try:
                out.append(winreg.EnumKey(key, i))
                i += 1
            except OSError:
                break
    finally:
        try:
            winreg.CloseKey(key)
        except Exception:
            pass
    return out


def _reg_read_one(root, path, name, view=64):
    if winreg is None:
        return None, None
    try:
        key = winreg.OpenKey(root, path, 0, winreg.KEY_READ | _view_flag(view))
    except OSError:
        return None, None
    try:
        try:
            val, typ = winreg.QueryValueEx(key, name)
            return val, typ
        except OSError:
            return None, None
    finally:
        try:
            winreg.CloseKey(key)
        except Exception:
            pass


def _reg_make_item(root_name, path, name, val, typ, category, display_name=None):
    idn = f"reg:{root_name.lower()}|{path.lower()}|{name.lower()}"
    return {
        "id": idn,
        "kind": "reg",
        "category": category,
        "name": display_name if display_name is not None else name,
        "location": f"{root_name}\\{path}",
        "value": _human_val(val),
        "snapshot": {
            "root": root_name,
            "path": path,
            "reg_name": name,
            "type": int(typ),
            "value": _enc_val(val),
        },
    }


# ---------------------------------------------------------------------------
# 采集：注册表 / 服务 / 任务 / 启动文件夹
# ---------------------------------------------------------------------------
def _collect_registry(out):
    roots = _reg_roots()
    for root_name, path, category, enum_sub in REG_VALUE_LOCATIONS:
        root = roots.get(root_name)
        if root is None:
            continue
        vals = _reg_enum_values(root, path, view=64)
        if not vals:
            continue
        flt = None
        for k, v in REG_VALUE_FILTERS.items():
            if path.lower() == k.lower():
                flt = {x.lower() for x in v}
                break
        for name, val, typ in vals:
            if flt is not None and str(name).lower() not in flt:
                continue
            if path.lower() == r"environment" and str(name).lower() != "userinitmprlogonscript":
                continue
            if not str(name):
                continue
            item = _reg_make_item(root_name, path, name, val, typ, category)
            out[item["id"]] = item
        if enum_sub:
            # RunOnceEx 常见写法：子键 \ValueName 下再写一个默认值
            for sub in _reg_enum_subkeys(root, path, 64):
                spath = path + "\\" + sub
                for name, val, typ in _reg_enum_values(root, spath, 64):
                    if not str(name):
                        continue
                    item = _reg_make_item(
                        root_name, spath, name, val, typ, category,
                        display_name=f"{sub}\\{name}")
                    out[item["id"]] = item

    for root_name, path in REG_STARTUP_APPROVED_PATHS:
        root = roots.get(root_name)
        if root is None:
            continue
        for name, val, typ in _reg_enum_values(root, path, 64):
            item = _reg_make_item(root_name, path, name, val, typ, "启动开关",
                                  display_name=f"{name}（启动开关）")
            out[item["id"]] = item

    # Active Setup：每个组件作为一个条目，保存 StubPath/IsInstalled
    for root_name in ("HKLM", "HKCU"):
        root = roots.get(root_name)
        if root is None:
            continue
        for prefix in REG_ACTIVE_SETUP_PREFIXES:
            if prefix.startswith("Software\\WOW6432Node") and root_name != "HKLM":
                continue
            for comp in _reg_enum_subkeys(root, prefix, 64):
                cpath = prefix + "\\" + comp
                stub, stub_t = _reg_read_one(root, cpath, "StubPath", 64)
                inst, inst_t = _reg_read_one(root, cpath, "IsInstalled", 64)
                if not stub:
                    continue
                if isinstance(inst, int) and inst == 0:
                    continue
                idn = f"active:{root_name.lower()}|{cpath.lower()}"
                out[idn] = {
                    "id": idn,
                    "kind": "active_setup",
                    "category": "系统登录",
                    "name": comp,
                    "location": f"{root_name}\\{prefix}\\{comp}",
                    "value": f"StubPath={_human_val(stub)}",
                    "snapshot": {
                        "root": root_name, "path": cpath,
                        "stub": _enc_val(stub), "stub_type": int(stub_t or 1),
                        "is_installed": _enc_val(inst), "installed_type": int(inst_t or 0),
                    },
                }

    # UWP StartupTask 状态（路径通常为 ...\SystemAppData\<包>\<应用>\StartupTasks\<任务>）
    hkcu = roots.get("HKCU")
    if hkcu is not None:
        def _scan_uwp(path, depth=0):
            if depth > 4:
                return
            for sub in _reg_enum_subkeys(hkcu, path, 64):
                spath = path + "\\" + sub
                if spath.lower().endswith("\\startuptasks"):
                    for task in _reg_enum_subkeys(hkcu, spath, 64):
                        tpath = spath + "\\" + task
                        state, stype = _reg_read_one(hkcu, tpath, "State", 64)
                        if state is None:
                            continue
                        idn = f"uwp:hkcu|{tpath.lower()}"
                        rel = tpath[len(REG_UWP_STARTUP_PREFIX):].strip("\\")
                        out[idn] = {
                            "id": idn,
                            "kind": "uwp",
                            "category": "启动开关",
                            "name": rel.replace("\\", "/"),
                            "location": f"HKCU\\{tpath}",
                            "value": f"State={state}",
                            "snapshot": {
                                "root": "HKCU", "path": tpath,
                                "state": _enc_val(state), "type": int(stype or 4),
                            },
                        }
                else:
                    _scan_uwp(spath, depth + 1)
        _scan_uwp(REG_UWP_STARTUP_PREFIX)


def _service_values(root, name):
    path = SERVICE_ROOT + "\\" + name
    vals = {}
    for vn in ("Start", "ImagePath", "ObjectName", "DelayedAutoStart", "Type", "DisplayName"):
        val, typ = _reg_read_one(root, path, vn, 64)
        if val is not None:
            vals[vn] = {"value": _enc_val(val), "type": int(typ)}
    return vals


def _collect_services(out):
    root = _reg_roots().get("HKLM")
    if root is None:
        return
    for name in _reg_enum_subkeys(root, SERVICE_ROOT, 64):
        try:
            vals = _service_values(root, name)
            start = vals.get("Start", {}).get("value")
            if not isinstance(start, int) or start not in (0, 1, 2):
                continue
            image = vals.get("ImagePath", {}).get("value")
            if not image:
                continue
            idn = f"service:{name.lower()}"
            out[idn] = {
                "id": idn,
                "kind": "service",
                "category": "服务",
                "name": name,
                "location": f"服务\\{name}",
                "value": f"Start={start} ImagePath={_human_val(image)}",
                "snapshot": {"name": name, "values": vals},
            }
        except Exception:
            continue


def _task_dirs(custom=None):
    if custom is not None:
        return [custom] if isinstance(custom, str) else list(custom)
    sysroot = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return [os.path.join(sysroot, "System32", "Tasks")]


def _read_task_xml(path):
    """读取计划任务 XML。Windows Tasks 目录里的文件通常是 UTF-16LE，也兼容 UTF-8。"""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_TASK_XML * 2 + 4)
        if not raw:
            return None
        if raw.startswith(b"\xff\xfe"):
            text = raw[2:].decode("utf-16-le", errors="replace")
        elif raw.startswith(b"\xfe\xff"):
            text = raw[2:].decode("utf-16-be", errors="replace")
        elif raw.startswith(b"\xef\xbb\xbf"):
            text = raw[3:].decode("utf-8", errors="replace")
        else:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = raw.decode("utf-16-le", errors="replace")
        if len(text) > MAX_TASK_XML:
            return None
        # 归一化换行；任务 XML 不包含运行时间，只包含定义
        return text.replace("\r\n", "\n").replace("\r", "\n").strip()
    except Exception:
        return None


def _write_task_xml(path, xml_text):
    """按 Windows 任务计划程序要求的 Unicode (UTF-16LE BOM) 写回任务 XML。"""
    data = xml_text.encode("utf-16")  # Python utf-16 会带 BOM
    with open(path, "wb") as f:
        f.write(data)


def _summarize_task_xml(xml_text):
    try:
        root = ET.fromstring(xml_text)
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}")[0] + "}"
        enabled = True
        node = root.find(f"{ns}Settings/{ns}Enabled")
        if node is not None and (node.text or "").strip().lower() in ("false", "0"):
            enabled = False
        cmds = []
        for ex in root.findall(f".//{ns}Exec"):
            cmd = ex.findtext(f"{ns}Command") or ""
            args = ex.findtext(f"{ns}Arguments") or ""
            cmds.append((cmd + (" " + args if args else "")).strip())
        trigs = []
        for tr in root.findall(f".//{ns}Triggers/*"):
            trigs.append(tr.tag.split('}')[-1])
        return enabled, cmds, sorted(set(trigs))
    except Exception:
        return True, [], []


def _collect_tasks(out, task_dirs=None):
    for tdir in _task_dirs(task_dirs):
        if not tdir or not os.path.isdir(tdir):
            continue
        try:
            for dirpath, dirnames, filenames in os.walk(tdir):
                dirnames[:] = [d for d in dirnames if not d.startswith(".")]
                for fn in filenames:
                    if fn.lower() in ("desktop.ini", "thumbs.db"):
                        continue
                    fp = os.path.join(dirpath, fn)
                    if not os.path.isfile(fp):
                        continue
                    rel = os.path.relpath(fp, tdir).replace("\\", "/")
                    if rel.startswith("..") or "\x00" in rel:
                        continue
                    try:
                        if os.path.getsize(fp) > MAX_TASK_XML:
                            continue
                    except OSError:
                        continue
                    xml = _read_task_xml(fp)
                    if not xml:
                        continue
                    enabled, cmds, trigs = _summarize_task_xml(xml)
                    task_name = "\\" + rel.replace("/", "\\")
                    digest = hashlib.sha256(xml.encode("utf-8", "replace")).hexdigest()
                    idn = f"task:{task_name.lower()}"
                    detail = "；".join(cmds)[:120] if cmds else f"{len(trigs)} 个触发器"
                    out[idn] = {
                        "id": idn,
                        "kind": "task",
                        "category": "计划任务",
                        "name": task_name,
                        "location": f"计划任务\\{task_name.lstrip(chr(92))}",
                        "value": f"{'已启用' if enabled else '已禁用'} | {detail}",
                        "snapshot": {
                            "task_name": task_name,
                            "rel_path": rel,
                            "xml": xml,
                            "sha256": digest,
                            "enabled": bool(enabled),
                        },
                    }
        except Exception:
            continue


def _startup_dirs(custom=None):
    if custom is not None:
        return list(custom) if not isinstance(custom, str) else [custom]
    dirs = []
    env = os.environ
    candidates = [
        ("当前用户启动文件夹", os.path.join(env.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")),
        ("公共启动文件夹", os.path.join(env.get("ProgramData", env.get("ALLUSERSPROFILE", "")),
                                          r"Microsoft\Windows\Start Menu\Programs\Startup")),
    ]
    # Shell Folders 可被重定向，补读注册表里的真实位置
    try:
        roots = _reg_roots()
        hkcu = roots.get("HKCU")
        hklm = roots.get("HKLM")
        if hkcu is not None:
            v, _ = _reg_read_one(hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", "Startup", 64)
            if v:
                candidates.append(("当前用户启动文件夹", os.path.expandvars(str(v))))
        if hklm is not None:
            for keyp in (r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
                         r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"):
                v, _ = _reg_read_one(hklm, keyp, "Common Startup", 64)
                if v:
                    candidates.append(("公共启动文件夹", os.path.expandvars(str(v))))
                    break
    except Exception:
        pass
    # 组策略登录/启动脚本
    sysroot = env.get("SystemRoot") or env.get("WINDIR") or r"C:\Windows"
    candidates.extend([
        ("组策略启动脚本", os.path.join(sysroot, "System32", "GroupPolicy", "Machine", "Scripts", "Startup")),
        ("组策略登录脚本", os.path.join(sysroot, "System32", "GroupPolicy", "User", "Scripts", "Logon")),
    ])
    seen = set()
    for label, p in candidates:
        if not p:
            continue
        p = os.path.normpath(p)
        k = os.path.normcase(p)
        if k in seen:
            continue
        seen.add(k)
        dirs.append((label, p))
    return dirs


def _collect_startup_files(out, startup_dirs=None):
    for label, d in _startup_dirs(startup_dirs):
        if not d or not os.path.isdir(d):
            continue
        try:
            for dirpath, dirnames, filenames in os.walk(d):
                dirnames[:] = [x for x in dirnames if not x.startswith(".")]
                for fn in filenames:
                    if fn.lower() in ("desktop.ini", "thumbs.db"):
                        continue
                    fp = os.path.join(dirpath, fn)
                    if not os.path.isfile(fp):
                        continue
                    try:
                        size = os.path.getsize(fp)
                        with open(fp, "rb") as f:
                            data = f.read(MAX_FILE_CONTENT + 1)
                        if len(data) > MAX_FILE_CONTENT:
                            content_b64 = None
                            digest = hashlib.sha256(data).hexdigest()
                        else:
                            content_b64 = base64.b64encode(data).decode("ascii")
                            digest = hashlib.sha256(data).hexdigest()
                    except Exception:
                        continue
                    rel = os.path.relpath(fp, d).replace("\\", "/")
                    idn = f"file:{os.path.normcase(fp).lower()}"
                    out[idn] = {
                        "id": idn,
                        "kind": "file",
                        "category": label,
                        "name": rel,
                        "location": fp,
                        "value": f"{size} 字节 | sha256:{digest[:12]}",
                        "snapshot": {
                            "path": fp,
                            "sha256": digest,
                            "size": size,
                            "content_b64": content_b64,
                            "root_dir": d,
                        },
                    }
        except Exception:
            continue


def snapshot_autostart(task_dirs=None, startup_dirs=None):
    """采集当前所有自启动项，返回 {id: item}。异常按位置隔离。"""
    out = {}
    for fn, arg in (
        (_collect_registry, None),
        (_collect_services, None),
        (_collect_tasks, task_dirs),
        (_collect_startup_files, startup_dirs),
    ):
        try:
            if arg is None:
                fn(out)
            else:
                fn(out, arg)
        except Exception:
            continue
    return out


# ---------------------------------------------------------------------------
# 基准校验 / 对比
# ---------------------------------------------------------------------------
def sanitize_autostart_baseline(data, allowed_file_roots=None):
    """过滤配置里的自启动基准，返回 {id: item}；非法项丢弃（P1-3 口径）。"""
    if not isinstance(data, dict):
        return {}
    out = {}
    for idn, item in data.items():
        try:
            if not isinstance(idn, str) or not isinstance(item, dict):
                continue
            kind = item.get("kind")
            if idn != item.get("id"):
                continue
            snap = item.get("snapshot")
            if not isinstance(snap, dict):
                continue
            if kind == "reg":
                root_name = str(snap.get("root", "")).upper()
                path = str(snap.get("path", ""))
                rname = str(snap.get("reg_name", ""))
                if root_name not in REG_ROOT_NAMES:
                    continue
                if not _is_allowed_reg_path(root_name, path):
                    continue
                if not rname or len(rname) > 512 or "\x00" in rname:
                    continue
                if len(json.dumps(snap.get("value"), ensure_ascii=False)) > MAX_REG_VALUE:
                    continue
            elif kind == "service":
                name = str(snap.get("name", ""))
                if not SAFE_SERVICE_RE.match(name):
                    continue
                vals = snap.get("values")
                if not isinstance(vals, dict):
                    continue
                for vn, dv in vals.items():
                    if vn not in ("Start", "ImagePath", "ObjectName", "DelayedAutoStart", "Type", "DisplayName"):
                        continue
                    if not isinstance(dv, dict):
                        continue
                    if len(str(dv.get("value", ""))) > MAX_REG_VALUE:
                        break
                else:
                    pass
            elif kind == "task":
                tname = str(snap.get("task_name", ""))
                rel = str(snap.get("rel_path", ""))
                xml = snap.get("xml")
                if not tname.startswith("\\") or not SAFE_TASK_RE.match(tname):
                    continue
                if not rel or rel.startswith("..") or os.path.isabs(rel) or "/" in rel and ".." in rel.split("/"):
                    continue
                if not isinstance(xml, str) or len(xml) > MAX_TASK_XML or "<" not in xml:
                    continue
            elif kind == "file":
                path = str(snap.get("path", ""))
                root_dir = str(snap.get("root_dir", ""))
                if not path or "\x00" in path or not root_dir:
                    continue
                if not _path_within(path, root_dir):
                    continue
                allowed_roots = allowed_file_roots
                if allowed_roots is None:
                    try:
                        allowed_roots = [d for _lab, d in _startup_dirs()]
                    except Exception:
                        allowed_roots = []
                if not any(_path_within(path, ar) for ar in allowed_roots):
                    continue
                cb64 = snap.get("content_b64")
                if cb64 is not None:
                    if not isinstance(cb64, str) or len(cb64) > MAX_FILE_CONTENT * 2:
                        continue
                    try:
                        base64.b64decode(cb64.encode("ascii"), validate=True)
                    except Exception:
                        continue
            elif kind == "active_setup":
                root_name = str(snap.get("root", "")).upper()
                path = str(snap.get("path", ""))
                if root_name not in REG_ROOT_NAMES:
                    continue
                if not _is_allowed_reg_path(root_name, path):
                    continue
                if len(str(snap.get("stub", ""))) > MAX_REG_VALUE:
                    continue
            elif kind == "uwp":
                root_name = str(snap.get("root", "")).upper()
                path = str(snap.get("path", ""))
                if root_name != "HKCU":
                    continue
                if not _is_allowed_reg_path(root_name, path):
                    continue
            else:
                continue
            # 清理附加展示字段长度，保留必要字段
            clean = {
                "id": idn, "kind": kind,
                "category": str(item.get("category", ""))[:80],
                "name": str(item.get("name", ""))[:512],
                "location": str(item.get("location", ""))[:1024],
                "value": str(item.get("value", ""))[:1024],
                "snapshot": snap,
            }
            out[idn] = clean
        except Exception:
            continue
    return out


def _is_allowed_reg_path(root_name, path):
    try:
        rn = str(root_name).upper()
        p = str(path).strip().strip("\\").lower()
        if rn not in REG_ROOT_NAMES or not p or ".." in p.split("\\") or "\x00" in p:
            return False
        for ar, pref in ALLOWED_RESTORE_REG_TARGETS:
            if ar != rn:
                continue
            if p == pref:
                return True
            if p.startswith(pref + "\\"):
                # 仅服务/ActiveSetup/UWP/RunOnceEx 允许子键；Run 等普通键不允许任意子键
                if (pref in (SERVICE_ROOT.lower(), REG_UWP_STARTUP_PREFIX.lower())
                        or "active setup" in pref or "runonceex" in pref):
                    return True
        return False
    except Exception:
        return False


def _path_within(path, root_dir):
    try:
        if not root_dir:
            return False
        p = os.path.normcase(os.path.abspath(path))
        r = os.path.normcase(os.path.abspath(root_dir))
        return os.path.commonpath([p, r]) == r and p != r
    except Exception:
        return False


def _snap_equal(b, c):
    try:
        sb = json.dumps(b.get("snapshot"), ensure_ascii=False, sort_keys=True)
        sc = json.dumps(c.get("snapshot"), ensure_ascii=False, sort_keys=True)
        return sb == sc
    except Exception:
        return False


def diff_autostart(baseline, current):
    """对比基准与当前，返回差异列表（新增/更改/删除）。"""
    baseline = baseline if isinstance(baseline, dict) else {}
    current = current if isinstance(current, dict) else {}
    diffs = []
    for idn in sorted(set(baseline.keys()) | set(current.keys())):
        b = baseline.get(idn)
        c = current.get(idn)
        if b is None and c is not None:
            kind = "added"
            item = c
        elif c is None and b is not None:
            kind = "removed"
            item = b
        elif b is not None and c is not None and not _snap_equal(b, c):
            kind = "changed"
            item = c
        else:
            continue
        diffs.append({
            "id": idn,
            "kind": kind,
            "baseline": b,
            "current": c,
            "category": str(item.get("category", "")),
            "name": str(item.get("name", "")),
            "location": str(item.get("location", "")),
            "value": str(item.get("value", "")),
        })
    return diffs


def describe_item(item):
    if not item:
        return "无"
    return f"{item.get('category', '')} | {item.get('name', '')} | {item.get('value', '')}"


def describe_diff(diff):
    kind_txt = {"added": "新增", "changed": "修改", "removed": "删除"}.get(diff.get("kind"), "变化")
    base = f"{kind_txt} {diff.get('category', '')}：{diff.get('name', '')}（{diff.get('location', '')}）"
    if diff.get("kind") == "changed":
        return base + f"\n  原：{diff.get('baseline', {}).get('value', '')}\n  现：{diff.get('current', {}).get('value', '')}"
    if diff.get("kind") == "added":
        return base + f"\n  内容：{diff.get('value', '')}"
    if diff.get("kind") == "removed":
        return base + f"\n  原：{diff.get('baseline', {}).get('value', '')}"
    return base


# ---------------------------------------------------------------------------
# 恢复 / 应用更改（sys 操作）
# ---------------------------------------------------------------------------
def _run_hidden(args, timeout=20):
    kw = {}
    if os.name == "nt":
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0
            kw["startupinfo"] = si
            kw["creationflags"] = 0x08000000
        except Exception:
            pass
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kw)
        return r.returncode == 0, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return False, str(e)


def _reg_open_for_write(root, path, view=64, create=True):
    if winreg is None:
        raise RuntimeError("winreg 不可用")
    access = winreg.KEY_SET_VALUE | _view_flag(view)
    if create:
        try:
            return winreg.CreateKeyEx(root, path, 0, access)
        except Exception:
            pass
    return winreg.OpenKey(root, path, 0, winreg.KEY_SET_VALUE | _view_flag(view))


def _reg_set(root_name, path, name, typ, val):
    roots = _reg_roots()
    root = roots.get(root_name)
    if root is None:
        return False, "注册表根不存在"
    try:
        key = _reg_open_for_write(root, path, 64, create=True)
        try:
            winreg.SetValueEx(key, name, 0, int(typ), _dec_val(val))
        finally:
            winreg.CloseKey(key)
        return True, "已写入注册表"
    except Exception as e:
        return False, f"写注册表失败: {e}"


def _reg_delete(root_name, path, name):
    roots = _reg_roots()
    root = roots.get(root_name)
    if root is None:
        return False, "注册表根不存在"
    try:
        key = winreg.OpenKey(root, path, 0, winreg.KEY_SET_VALUE | _view_flag(64))
    except FileNotFoundError:
        return True, "注册表键已不存在"
    except OSError as e:
        if "FileNotFound" in type(e).__name__ or getattr(e, "winerror", None) == 2:
            return True, "注册表键已不存在"
        return False, f"打开注册表键失败: {e}"
    try:
        try:
            winreg.DeleteValue(key, name)
            return True, "已删除注册表值"
        except FileNotFoundError:
            return True, "注册表值已不存在"
        except OSError as e:
            if "FileNotFound" in type(e).__name__ or getattr(e, "winerror", None) == 2:
                return True, "注册表值已不存在"
            return False, f"删注册表值失败: {e}"
    finally:
        try:
            winreg.CloseKey(key)
        except Exception:
            pass


def _reg_delete_tree(root_name, path):
    roots = _reg_roots()
    root = roots.get(root_name)
    if root is None:
        return False, "注册表根不存在"
    try:
        winreg.DeleteKey(root, path)
        return True, "已删除注册表键"
    except FileNotFoundError:
        return True, "注册表键已不存在"
    except OSError:
        # 递归删子键
        try:
            for sub in _reg_enum_subkeys(root, path, 64):
                _reg_delete_tree(root_name, path + "\\" + sub)
            winreg.DeleteKey(root, path)
            return True, "已删除注册表键"
        except Exception as e:
            return False, f"删注册表键失败: {e}"


def _restore_reg_item(item):
    snap = item["snapshot"]
    ok, msg = _reg_set(snap["root"], snap["path"], snap["reg_name"], snap["type"], snap["value"])
    return ok, msg


def _delete_reg_item(item):
    snap = item["snapshot"]
    return _reg_delete(snap["root"], snap["path"], snap["reg_name"])


def _restore_service_item(item):
    snap = item["snapshot"]
    name = snap.get("name", "")
    vals = snap.get("values") or {}
    if not SAFE_SERVICE_RE.match(name) or not vals:
        return False, "服务基准非法"
    roots = _reg_roots()
    root = roots.get("HKLM")
    if root is None:
        return False, "HKLM 不可用"
    spath = SERVICE_ROOT + "\\" + name
    existing = _reg_enum_values(root, spath, 64)
    if not existing:
        # 服务键已被删除：优先用 sc create 重建，再写回其余值
        image = _dec_val(vals.get("ImagePath", {}).get("value", ""))
        if not image:
            return False, "缺少服务 ImagePath"
        start = _dec_val(vals.get("Start", {}).get("value", 2))
        stype = _dec_val(vals.get("Type", {}).get("value", 0x10))
        # sc create 参数：start 值 0/1/2 -> boot/system/auto；其余统一 demand
        start_map = {0: "boot", 1: "system", 2: "auto"}
        ok, out = _run_hidden(["sc.exe", "create", name,
                               "binPath=", str(image),
                               "start=", start_map.get(int(start), "auto"),
                               "type=", "own" if int(stype) == 0x10 else "share"])
        if not ok:
            # 直接写注册表兜底
            try:
                _reg_open_for_write(root, spath, 64, create=True)
            except Exception as e:
                return False, f"重建服务失败: {out[:120]} / {e}"
    ok_all, msgs = True, []
    for vn, dv in vals.items():
        ok, msg = _reg_set("HKLM", spath, vn, dv.get("type", 1), dv.get("value"))
        if not ok:
            ok_all = False
            msgs.append(f"{vn}:{msg}")
    return ok_all, "；".join(msgs) if msgs else "服务已恢复"


def _delete_service_item(item):
    name = item.get("snapshot", {}).get("name") or item.get("name")
    if not name or not SAFE_SERVICE_RE.match(str(name)):
        return False, "服务名非法"
    if _is_windows():
        _run_hidden(["sc.exe", "stop", str(name)], timeout=8)
        ok, out = _run_hidden(["sc.exe", "delete", str(name)], timeout=10)
        if ok:
            return True, "已删除新增服务"
    ok, msg = _reg_delete_tree("HKLM", SERVICE_ROOT + "\\" + str(name))
    return ok, msg


def _task_root_dir():
    dirs = _task_dirs()
    return dirs[0] if dirs else ""


def _task_file_path(snap):
    rel = str(snap.get("rel_path", "")).replace("\\", "/")
    root = _task_root_dir()
    if not root:
        return ""
    fp = os.path.normpath(os.path.join(root, rel.replace("/", os.sep)))
    if not _path_within(fp, root):
        return ""
    return fp


def _restore_task_item(item):
    snap = item.get("snapshot") or {}
    tname = snap.get("task_name")
    xml = snap.get("xml")
    if not tname or not xml or not SAFE_TASK_RE.match(str(tname)):
        return False, "计划任务基准非法"
    # 1) 写回 Tasks 文件（便于无 schtasks 权限/离线恢复）
    fp = _task_file_path(snap)
    if fp:
        try:
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            _write_task_xml(fp, xml)
        except Exception:
            pass
    # 2) 用 schtasks 重新登记
    if _is_windows():
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(prefix="opst_task_", suffix=".xml")
            os.close(fd)
            _write_task_xml(tmp, xml)
            ok, out = _run_hidden(["schtasks.exe", "/Create", "/TN", str(tname),
                                   "/XML", tmp, "/F"], timeout=20)
            if ok:
                return True, "计划任务已恢复"
            if fp and os.path.isfile(fp):
                return True, "计划任务文件已写回"
            return False, f"schtasks 恢复失败: {out[:120]}"
        except Exception as e:
            if fp and os.path.isfile(fp):
                return True, "计划任务文件已写回"
            return False, f"计划任务恢复异常: {e}"
        finally:
            try:
                if tmp:
                    os.remove(tmp)
            except Exception:
                pass
    return bool(fp), "计划任务文件已写回" if fp else "无法确定任务目录"


def _delete_task_item(item):
    snap = item.get("snapshot") or {}
    tname = snap.get("task_name") or item.get("name")
    if not tname or not SAFE_TASK_RE.match(str(tname)):
        return False, "计划任务名非法"
    ok_sc = False
    if _is_windows():
        ok_sc, out = _run_hidden(["schtasks.exe", "/Delete", "/TN", str(tname), "/F"], timeout=15)
        if ok_sc:
            return True, "已删除新增计划任务"
    fp = _task_file_path(snap)
    if fp:
        try:
            os.remove(fp)
            return True, "已删除任务文件"
        except FileNotFoundError:
            return True, "任务文件已不存在"
        except Exception as e:
            return False, f"删除任务文件失败: {e}"
    return False, "无法删除新增计划任务"


def _restore_file_item(item):
    snap = item.get("snapshot") or {}
    fp = str(snap.get("path", ""))
    if not _path_within(fp, snap.get("root_dir", "")):
        return False, "启动文件路径越界"
    b64 = snap.get("content_b64")
    if b64 is None:
        return False, "启动文件过大，未保存恢复内容"
    try:
        data = base64.b64decode(b64.encode("ascii"))
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp, "wb") as f:
            f.write(data)
        return True, "启动文件已恢复"
    except Exception as e:
        return False, f"恢复启动文件失败: {e}"


def _delete_file_item(item):
    snap = item.get("snapshot") or {}
    fp = str(snap.get("path", ""))
    if not _path_within(fp, snap.get("root_dir", "")):
        return False, "启动文件路径越界"
    try:
        os.remove(fp)
        return True, "已删除新增启动文件"
    except FileNotFoundError:
        return True, "启动文件已不存在"
    except Exception as e:
        return False, f"删除启动文件失败: {e}"


def _restore_active_setup_item(item):
    snap = item["snapshot"]
    ok_all, msgs = True, []
    ok, msg = _reg_set(snap["root"], snap["path"], "StubPath",
                       snap.get("stub_type", 1), snap.get("stub"))
    if not ok:
        ok_all = False; msgs.append(msg)
    if snap.get("is_installed") is not None:
        ok, msg = _reg_set(snap["root"], snap["path"], "IsInstalled",
                           snap.get("installed_type", 4), snap.get("is_installed"))
        if not ok:
            ok_all = False; msgs.append(msg)
    return ok_all, "；".join(msgs) if msgs else "Active Setup 已恢复"


def _delete_active_setup_item(item):
    snap = item["snapshot"]
    # 新增的 Active Setup 组件：删除其 StubPath，保留组件键避免破坏系统 uninstall 信息
    return _reg_delete(snap["root"], snap["path"], "StubPath")


def _restore_uwp_item(item):
    snap = item["snapshot"]
    ok, msg = _reg_set("HKCU", snap["path"], "State", snap.get("type", 4), snap.get("state"))
    return ok, msg or "UWP 启动状态已恢复"


def _delete_uwp_item(item):
    snap = item["snapshot"]
    return _reg_delete_tree("HKCU", snap["path"])


_RESTORE_BY_KIND = {
    "reg": _restore_reg_item,
    "service": _restore_service_item,
    "task": _restore_task_item,
    "file": _restore_file_item,
    "active_setup": _restore_active_setup_item,
    "uwp": _restore_uwp_item,
}
_DELETE_BY_KIND = {
    "reg": _delete_reg_item,
    "service": _delete_service_item,
    "task": _delete_task_item,
    "file": _delete_file_item,
    "active_setup": _delete_active_setup_item,
    "uwp": _delete_uwp_item,
}


def restore_autostart_diff(diff):
    """按基准恢复一条差异；返回 (ok, detail)。"""
    try:
        kind = diff.get("kind")
        cur = diff.get("current")
        base = diff.get("baseline")
        if kind == "added":
            item = cur or {}
            ik = item.get("kind")
            fn = _DELETE_BY_KIND.get(ik)
            if not fn:
                return False, f"未知自启动类型: {ik}"
            return fn(item)
        item = base or {}
        ik = item.get("kind")
        fn = _RESTORE_BY_KIND.get(ik)
        if not fn:
            return False, f"未知自启动类型: {ik}"
        return fn(item)
    except Exception as e:
        return False, f"恢复异常: {e}"


def apply_autostart_consent_to_baseline(config, diff):
    """用户同意一次更改：把当前项纳入配置里的自启动基准（返回是否修改）。"""
    try:
        auto = config.setdefault("autostart", {})
        base = auto.setdefault("baseline", {})
        idn = diff.get("id")
        if not idn:
            return False
        kind = diff.get("kind")
        if kind == "removed":
            if idn in base:
                base.pop(idn, None)
                return True
            return False
        cur = diff.get("current")
        if not isinstance(cur, dict):
            return False
        clean = sanitize_autostart_baseline({idn: cur})
        if idn not in clean:
            return False
        base[idn] = clean[idn]
        return True
    except Exception:
        return False


def autostart_baseline_snapshot(snapshot=None):
    snap = snapshot if snapshot is not None else snapshot_autostart()
    clean = sanitize_autostart_baseline(snap)
    return {
        "enabled": True,
        "baseline": clean,
        "baseline_time": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def migrate_autostart_config(config, snapshot=None):
    """加载配置时整理 autostart 结构，返回是否有变更。"""
    if not isinstance(config, dict):
        return False
    auto = config.get("autostart")
    changed = False
    if not isinstance(auto, dict):
        # 不在加载阶段自动扫描磁盘/注册表；由首次使用/建基准时创建
        return False
    raw = auto.get("baseline")
    if raw is not None:
        clean = sanitize_autostart_baseline(raw)
        if clean != raw:
            auto["baseline"] = clean
            changed = True
    if "enabled" not in auto:
        auto["enabled"] = True
        changed = True
    return changed
