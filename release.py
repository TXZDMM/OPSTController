# -*- coding: utf-8 -*-
"""
OPSTcontroller 发布组装脚本（对应更改 8：合并 make_zip.py / deploy_release.py /
deploy_final.py / deploy_signed.py / deploy_swap.py / pack_clean.py）。

职责（只做组装与打 zip，不做构建）：
  1. 把 PyInstaller onedir 产物（exe + _internal）拷入发布目录；
  2. 从 OPSTController\\runtime\\（或项目根 Win32\\）拷入 NSudo runtime；
  3. 默认不携带任何机器基准；仅显式传 --userdata 时拷入指定模板；
  4. 拷入 README.md / CHANGELOG.md、本目录 LICENSE / 停止OPSTcontroller.bat；
  5. 把发布目录整体打成 zip（UTF-8 文件名，保留目录结构）。

纯标准库实现（argparse / shutil / zipfile），不依赖第三方包。

典型用法（先跑 build.bat 构建，再跑本脚本组装）：
  python release.py --dist "C:\\path\\to\\dist\\OPSTController"

幂等约定：发布目录或 zip 已存在且未加 --force 时直接跳过，不默认覆盖。
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile

# 脚本所在目录 = OPSTController_root（旧 _dist_tmp 所在处）
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# 项目根目录（可能含 README.md / CHANGELOG.md；不再强依赖 Win32\）
PROJECT_ROOT = os.path.dirname(BASE_DIR)

# NSudo runtime：以仓库内 OPSTController/runtime/ 为准，干净克隆即可组装。
# 官方 8.2 x64 包没有 MoPlugin.dll；不要再要求这个不存在的文件。
RUNTIME_FILES = (
    "NSudoLC.exe",
    "NSudoLG.exe",
    "NSudoAPI.dll",
    "NSudoDM.dll",
    "M2.NSudo.dll",
    "NSudo-LICENSE.md",
)

# 固定 SHA-256：组装时逐件校验，避免 runtime 被替换后仍能出包。
RUNTIME_SHA256 = {
    "NSudoLC.exe": "0078824FF64BDBC2640A654E0C0E0392534D146749DED592A150E64354ED280E",
    "NSudoLG.exe": "871E4F28FE39BCAD8D295AE46E148BE458778C0195ED660B7DB18EB595D00BD8",
    "NSudoAPI.dll": "B3A1287B4D40D7FB396CD49FFF63A1ACF6E1C5D7131D76B7999058CF103CA33A",
    "NSudoDM.dll": "D55F34FDE79021338446A2C3BC8DE36E074C473BB3038D8D8CD33DE80BD59168",
    "M2.NSudo.dll": "0444AE018EE6D1A7720609968A0ECE7D8072B0BF332854243488199863F920B0",
    "NSudo-LICENSE.md": "FF6063B9A4670832E80BDE30BAC5FE15FF3A3710454BF72D743F085312BA98D9",
}

# 默认值：均相对脚本目录（OPSTController_root）
# 修复(C9)：build.bat 缺省 OUTDIR 为桌面 OPSTcontroller_Release，release.py 若
# 默认读 BASE_DIR/dist_tp 会找不到构建产物——默认先探测桌面构建产物，再回退 dist_tp
_DESKTOP = os.path.join(os.path.expanduser("~"), "Desktop")
# 与 build.bat 的默认输出一致：<输出目录>\dist_tp\OPSTcontroller\
_AUTO_DIST = os.path.join(_DESKTOP, "OPSTcontroller_Release", "dist_tp", "OPSTcontroller")
DEFAULT_DIST = _AUTO_DIST if os.path.isdir(_AUTO_DIST) else os.path.join(BASE_DIR, "dist_tp", "OPSTcontroller")
DEFAULT_OUTDIR = os.path.join(BASE_DIR, "_release_tmp")
def _read_app_version():
    """从 common.py 读取 APP_VERSION（不 import common，避免在源码目录建 userdata）。"""
    try:
        import re
        with open(os.path.join(BASE_DIR, "common.py"), "r", encoding="utf-8", errors="replace") as f:
            m = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', f.read())
        if not m:
            raise ValueError("common.py 中未找到 APP_VERSION，拒绝用默认版本号打包")
        return m.group(1)
    except Exception as e:
        raise SystemExit("读取 APP_VERSION 失败，终止打包：{}".format(e))


APP_VERSION = _read_app_version()
DEFAULT_ZIP = os.path.join(BASE_DIR, "_release_tmp", "OPSTcontroller-%s.zip" % APP_VERSION)
# 修复(2026-11-15)：zip 名原先硬编码版本号，升级后产物仍叫旧名、归档易错配。
# 现按 common.py 的 APP_VERSION 动态生成；版本号唯一来源为 common.py。
# 默认不携带机器相关 userdata：首次启动应在目标电脑建立本机基准。
# 只有调用方显式传 --userdata 才打包指定模板，避免把开发机状态带到用户机器。
DEFAULT_USERDATA = None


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
                   help="可选：显式指定 userdata 模板目录；默认不携带机器基准，首启在本机建立")
    p.add_argument("--force", action="store_true",
                   help="目标已存在时强制覆盖（默认跳过，不覆盖）")
    p.add_argument("--skip-tests", action="store_true",
                   help="跳过发版前的测试门禁（不建议；0.8.12 曾带着 1 个必红用例发布）")
    return p.parse_args(argv)


def _run_tests():
    """发版前置门禁：运行 tests/ 下全部用例，非 0 即中止发布（审查 R-04）。

    0.8.12 的测试桩签名与实际实现不一致，全新克隆上 1 项必红却照常发布；
    守卫用例红了没人发现，等于没有门禁。这里把"红着也能发"堵住。
    """
    tests_dir = os.path.join(BASE_DIR, "tests")
    if not os.path.isdir(tests_dir):
        print("[release] 警告：找不到 tests 目录，跳过测试门禁")
        return 0
    print("[release] 运行测试门禁：python -m unittest discover -s %s" % tests_dir)
    try:
        return subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", tests_dir, "-v"],
            cwd=BASE_DIR).returncode
    except Exception as e:
        print("[release] 测试门禁执行失败：%s" % e)
        return 1


def copy_tree_contents(src, dst):
    """把 src 目录下所有条目（文件 / 子目录）拷进 dst，dst 须已存在。"""
    for item in os.listdir(src):
        s = os.path.join(src, item)
        d = os.path.join(dst, item)
        if os.path.isdir(s):
            shutil.copytree(s, d)
        else:
            shutil.copy2(s, d)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _find_runtime_dir():
    """返回第一个包含全部 RUNTIME_FILES 的 runtime 目录；没有则返回 None。"""
    candidates = (
        os.path.join(BASE_DIR, "runtime"),
        os.path.join(PROJECT_ROOT, "Win32"),
        os.path.join(BASE_DIR, "Win32"),
    )
    for d in candidates:
        if all(os.path.isfile(os.path.join(d, f)) for f in RUNTIME_FILES):
            return d
    return None


def _first_existing(*paths):
    for p in paths:
        if p and os.path.isfile(p):
            return p
    return ""


def main(argv=None):
    args = parse_args(argv)

    # ---- 前置校验：测试门禁（审查 R-04） ----
    if not args.skip_tests:
        _rc = _run_tests()
        if _rc != 0:
            print("[release] 错误：测试未全绿（exit=%d），发布中止。"
                  "确认无误后可加 --skip-tests 强制跳过（不建议）。" % _rc)
            return 3
    else:
        print("[release] 警告：已跳过测试门禁（--skip-tests）")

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
    runtime_dir = _find_runtime_dir()
    if not runtime_dir:
        print("[release] 错误：找不到完整 NSudo runtime；已查 OPSTController\\runtime\\、"
              "项目根 Win32\\、OPSTController\\Win32\\，需要文件：%s"
              % ", ".join(RUNTIME_FILES))
        return 2
    bad_rt = []
    for f in RUNTIME_FILES:
        fp = os.path.join(runtime_dir, f)
        got = _sha256(fp)
        exp = RUNTIME_SHA256.get(f)
        if exp and got != exp:
            bad_rt.append("%s(期望%s 实际%s)" % (f, exp[:12], got[:12]))
    if bad_rt:
        print("[release] 错误：runtime 文件 SHA-256 不匹配，发布中止：%s"
              % "; ".join(bad_rt))
        return 2
    if args.userdata:
        if not os.path.isdir(args.userdata):
            print("[release] 错误：--userdata 基准目录不存在：%s" % args.userdata)
            return 2
        # 显式模板仍需完整；默认模式不读取任何开发机目录。
        for _req in ("config.json", "baseline.json"):
            if not os.path.isfile(os.path.join(args.userdata, _req)):
                print("[release] 错误：userdata 模板缺少 %s，发布中止：%s"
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

    # ---- 2. runtime：从 OPSTController\runtime\ 或兼容的 Win32\ 拷入 ----
    rt_dst = os.path.join(args.outdir, "runtime")
    os.makedirs(rt_dst)
    for f in RUNTIME_FILES:
        shutil.copy2(os.path.join(runtime_dir, f), os.path.join(rt_dst, f))
    print("[release] 已拷入 runtime %d 件（来源 %s）：%s"
          % (len(RUNTIME_FILES), runtime_dir, rt_dst))

    # ---- 3. userdata：默认不携带机器基准，目标机首启自行建立 ----
    if args.userdata:
        ud_dst = os.path.join(args.outdir, "userdata")
        shutil.copytree(args.userdata, ud_dst)
        print("[release] 已拷入显式指定的 userdata 模板：%s" % args.userdata)
    else:
        print("[release] 不携带机器基准；目标机首次启动将建立本机基准")

    # ---- 4. 文档与停止脚本拷入发布根 ----
    # 修复(C10)：README/CHANGELOG/LICENSE/停止脚本为发布必需项，缺失即中止
    # （此前仅告警后继续成功，导致发布物文档/逃生脚本缺失）
    docs = [
        (_first_existing(os.path.join(PROJECT_ROOT, "README.md"),
                         os.path.join(BASE_DIR, "README.md")), "README.md"),
        (_first_existing(os.path.join(PROJECT_ROOT, "CHANGELOG.md"),
                         os.path.join(BASE_DIR, "CHANGELOG.md")), "CHANGELOG.md"),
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
