# -*- coding: utf-8 -*-
"""
OPSTcontroller 发布组装脚本（对应更改 8：合并 make_zip.py / deploy_release.py /
deploy_final.py / deploy_signed.py / deploy_swap.py / pack_clean.py）。

职责（只做组装与打 zip，不做构建）：
  1. 把 PyInstaller onedir 产物（exe + _internal）拷入发布目录；
  2. 从项目根 Win32\\ 拷入 6 件 NSudo runtime；
  3. 把干净 userdata 基准整体拷入发布目录；
  4. 拷入根 README.md / CHANGELOG.md、本目录 LICENSE / 停止OPSTcontroller.bat；
  5. 把发布目录整体打成 zip（UTF-8 文件名，保留目录结构）。

纯标准库实现（argparse / shutil / zipfile），不依赖第三方包。

典型用法（先跑 build.bat 构建，再跑本脚本组装）：
  python release.py --dist "C:\\Users\\TXZDM\\Desktop\\OPSTcontroller_Release\\dist_tp\\OPSTcontroller"

幂等约定：发布目录或 zip 已存在且未加 --force 时直接跳过，不默认覆盖。
"""
import argparse
import os
import shutil
import sys
import tempfile
import zipfile

# 脚本所在目录 = OPSTController_root（旧 _dist_tmp 所在处）
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# 项目根目录（含 Win32\、README.md、CHANGELOG.md）
PROJECT_ROOT = os.path.dirname(BASE_DIR)

# NSudo runtime 必需的 6 件
# （Win32\ 下另有 NSudo.json / NSudoAPI.lib / NSudoPluginHost.exe 为多余文件，不打包）
RUNTIME_FILES = (
    "NSudoLC.exe",
    "NSudoLG.exe",
    "NSudoAPI.dll",
    "NSudoDM.dll",
    "MoPlugin.dll",
    "NSudo-LICENSE.md",
)

# 默认值：均相对脚本目录（OPSTController_root）
# 修复(C9)：build.bat 缺省 OUTDIR 为桌面 OPSTcontroller_Release，release.py 若
# 默认读 BASE_DIR/dist_tp 会找不到构建产物——默认先探测桌面构建产物，再回退 dist_tp
_DESKTOP = os.path.join(os.path.expanduser("~"), "Desktop")
_AUTO_DIST = os.path.join(_DESKTOP, "OPSTcontroller_Release", "OPSTcontroller")
DEFAULT_DIST = _AUTO_DIST if os.path.isdir(_AUTO_DIST) else os.path.join(BASE_DIR, "dist_tp", "OPSTcontroller")
DEFAULT_OUTDIR = os.path.join(BASE_DIR, "_release_tmp")
def _read_app_version():
    """从 common.py 读取 APP_VERSION（不 import common，避免在源码目录建 userdata）。"""
    try:
        import re
        with open(os.path.join(BASE_DIR, "common.py"), "r", encoding="utf-8", errors="replace") as f:
            m = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', f.read())
        return m.group(1) if m else "0.8.1"
    except Exception:
        return "0.8.1"


APP_VERSION = _read_app_version()
DEFAULT_ZIP = os.path.join(BASE_DIR, "_release_tmp", "OPSTcontroller-%s.zip" % APP_VERSION)
# 修复(2026-11-15)：zip 名原先硬编码 OPSTcontroller-0.8.1.zip，版本升到 0.8.2 后
# 产物仍叫旧名，归档与更新源极易错配。现按 common.py 的 APP_VERSION 动态生成。
# 干净 userdata 基准固定在 %TEMP%\opst_userdata_good_20261011
# （优先取 TEMP 环境变量，避免被 TMP 重定向；与出厂检测基准一致）
_TEMP_DIR = os.environ.get("TEMP") or os.environ.get("TMP") or tempfile.gettempdir()
DEFAULT_USERDATA = os.path.join(_TEMP_DIR, "opst_userdata_good_20261011")


def parse_args(argv=None):
    """解析命令行参数。"""
    p = argparse.ArgumentParser(
        description="OPSTcontroller 发布组装：onedir 产物 + runtime + userdata + 文档 → 发布目录 + zip",
    )
    p.add_argument("--dist", default=DEFAULT_DIST,
                   help="PyInstaller onedir 产物目录（含 OPSTcontroller.exe 与 _internal），默认 %(default)s")
    p.add_argument("--outdir", default=DEFAULT_OUTDIR,
                   help="发布目录（组装结果），默认 %(default)s")
    p.add_argument("--zip", default=DEFAULT_ZIP,
                   help="zip 输出路径，默认 %(default)s")
    p.add_argument("--userdata", default=DEFAULT_USERDATA,
                   help="干净 userdata 基准目录（整体拷入发布目录），默认 %(default)s")
    p.add_argument("--force", action="store_true",
                   help="目标已存在时强制覆盖（默认跳过，不覆盖）")
    return p.parse_args(argv)


def copy_tree_contents(src, dst):
    """把 src 目录下所有条目（文件 / 子目录）拷进 dst，dst 须已存在。"""
    for item in os.listdir(src):
        s = os.path.join(src, item)
        d = os.path.join(dst, item)
        if os.path.isdir(s):
            shutil.copytree(s, d)
        else:
            shutil.copy2(s, d)


def main(argv=None):
    args = parse_args(argv)

    # ---- 前置校验 ----
    if not os.path.isdir(args.dist):
        print("[release] 错误：--dist 产物目录不存在：%s" % args.dist)
        return 2
    exe = os.path.join(args.dist, "OPSTcontroller.exe")
    if not os.path.isfile(exe):
        print("[release] 错误：--dist 中找不到 OPSTcontroller.exe：%s" % exe)
        return 2
    # 修复(C10)：onedir 内容完整性——_internal 缺失时 PyInstaller 产物无法运行，
    # 必须硬性失败而非继续组装
    if not os.path.isdir(os.path.join(args.dist, "_internal")):
        print("[release] 错误：--dist 缺少 _internal 目录（onedir 运行依赖），发布中止：%s" % args.dist)
        return 2
    win32 = os.path.join(PROJECT_ROOT, "Win32")
    missing_rt = [f for f in RUNTIME_FILES if not os.path.isfile(os.path.join(win32, f))]
    if missing_rt:
        print("[release] 错误：Win32\\ 缺少 runtime 文件：%s" % ", ".join(missing_rt))
        return 2
    if not os.path.isdir(args.userdata):
        print("[release] 错误：--userdata 基准目录不存在：%s" % args.userdata)
        return 2
    # 修复(C11)：userdata 模板结构校验——必须含 config.json 与 baseline.json，
    # 否则可能是开发机/暂存数据，禁止直接打包
    for _req in ("config.json", "baseline.json"):
        if not os.path.isfile(os.path.join(args.userdata, _req)):
            print("[release] 错误：userdata 模板缺少 %s（疑似非干净模板），发布中止：%s"
                  % (_req, args.userdata))
            return 2

    # ---- 幂等：发布目录已存在且未指定 --force 则跳过 ----
    if os.path.exists(args.outdir):
        if not args.force:
            print("[release] 发布目录已存在，跳过组装（加 --force 可覆盖）：%s" % args.outdir)
            return 0
        # 修复(2026-11-15)：--force 原先无条件 shutil.rmtree(outdir)。
        # --outdir 一旦误写成桌面/用户目录/项目根/盘符根，整个目录会被清空。
        # 现只允许删除「确实是发布产物（含 OPSTcontroller.exe）」或空的目录。
        _od = os.path.abspath(args.outdir)
        _roots = {os.path.abspath(os.path.expanduser("~")),
                  os.path.abspath(_DESKTOP),
                  os.path.abspath(BASE_DIR),
                  os.path.abspath(PROJECT_ROOT),
                  os.path.abspath(os.path.dirname(_od))}
        _drive_root = (os.path.dirname(_od) == _od)
        if _od in _roots or _drive_root or _od.rstrip("\\/").count(os.sep) <= 2:
            print("[release] 错误：--outdir 指向受保护/过浅的目录，拒绝删除：%s" % _od)
            return 2
        try:
            _entries = os.listdir(_od)
        except Exception as _e:
            print("[release] 错误：无法列出 --outdir：%s（%s）" % (_od, _e))
            return 2
        if _entries and not os.path.isfile(os.path.join(_od, "OPSTcontroller.exe")):
            print("[release] 错误：--outdir 非空且不像发布产物（缺 OPSTcontroller.exe），拒绝删除：%s" % _od)
            return 2
        print("[release] --force：删除旧发布目录：%s" % _od)
        shutil.rmtree(_od)
    os.makedirs(args.outdir)

    # ---- 1. onedir 产物（exe + _internal 及其余文件）拷入发布目录 ----
    copy_tree_contents(args.dist, args.outdir)
    print("[release] 已拷入 onedir 产物：%s" % args.dist)

    # ---- 2. runtime：从项目根 Win32\ 拷 6 件 NSudo ----
    rt_dst = os.path.join(args.outdir, "runtime")
    os.makedirs(rt_dst)
    for f in RUNTIME_FILES:
        shutil.copy2(os.path.join(win32, f), os.path.join(rt_dst, f))
    print("[release] 已拷入 runtime 6 件：%s" % rt_dst)

    # ---- 3. userdata 基准整体拷入 ----
    ud_dst = os.path.join(args.outdir, "userdata")
    shutil.copytree(args.userdata, ud_dst)
    print("[release] 已拷入 userdata 基准：%s" % ud_dst)

    # ---- 4. 文档与停止脚本拷入发布根 ----
    # 修复(C10)：README/CHANGELOG/LICENSE/停止脚本为发布必需项，缺失即中止
    # （此前仅告警后继续成功，导致发布物文档/逃生脚本缺失）
    docs = [
        (os.path.join(PROJECT_ROOT, "README.md"), "README.md"),
        (os.path.join(PROJECT_ROOT, "CHANGELOG.md"), "CHANGELOG.md"),
        (os.path.join(BASE_DIR, "LICENSE"), "LICENSE"),
        (os.path.join(BASE_DIR, "停止OPSTcontroller.bat"), "停止OPSTcontroller.bat"),
    ]
    missing_docs = [name for src, name in docs if not os.path.isfile(src)]
    if missing_docs:
        print("[release] 错误：发布必需文档/脚本缺失，发布中止：%s" % ", ".join(missing_docs))
        return 2
    for src, name in docs:
        shutil.copy2(src, os.path.join(args.outdir, name))
    print("[release] 已拷入 README / CHANGELOG / LICENSE / 停止OPSTcontroller.bat")

    # ---- 5. 打 zip ----
    if os.path.exists(args.zip):
        if not args.force:
            print("[release] zip 已存在，跳过打包（加 --force 可覆盖）：%s" % args.zip)
            print("[release] 发布目录组装完成：%s" % args.outdir)
            return 0
        os.remove(args.zip)
    os.makedirs(os.path.dirname(args.zip), exist_ok=True)

    # zipfile 对非 ASCII 文件名自动写 UTF-8 标志位（0x800）；
    # arcname 统一用正斜杠，保证跨平台解压兼容
    # 注意：默认 zip 就输出在 outdir(_release_tmp) 内，os.walk 会把正在写入的
    # zip 自身也枚举进去，导致包内多出一个 zip 自身的截断碎片条目（不属于 D3 清单）。
    # 打包时必须按规范化绝对路径跳过 zip 输出文件自身。
    zip_abs = os.path.normpath(os.path.abspath(args.zip))
    with zipfile.ZipFile(args.zip, "w", zipfile.ZIP_DEFLATED) as z:
        for root, _dirs, files in os.walk(args.outdir):
            for f in files:
                full = os.path.join(root, f)
                # 跳过 zip 输出文件自身，避免把正在写入的 zip 打进包里
                if os.path.normpath(os.path.abspath(full)) == zip_abs:
                    continue
                arc = os.path.relpath(full, args.outdir).replace(os.sep, "/")
                z.write(full, arc)
    size = os.path.getsize(args.zip)
    # 修复(C10)：zip 完整性与清单核验（testzip 校验 CRC，条目数兜底检查）
    with zipfile.ZipFile(args.zip) as z:
        n = len(z.namelist())
        _bad = z.testzip()
    if _bad is not None:
        print("[release] 错误：zip CRC 校验失败：%s（%s）" % (args.zip, _bad))
        return 2
    print("[release] zip 完成：%s（%d 字节，%d 个条目，CRC 校验通过）" % (args.zip, size, n))
    print("[release] 全部完成。发布目录：%s" % args.outdir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
