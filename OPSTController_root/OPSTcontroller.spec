# -*- mode: python ; coding: utf-8 -*-
# OPSTcontroller 构建配置（onedir 模式）
# - 采用 onedir（目录式）发布：不再解压 _MEI 临时目录，
#   彻底规避安全软件（火绒等）实时防护删除临时解压文件导致的启动崩溃
# - 排除本程序未使用、但 PyInstaller 会顺带收集的二进制依赖（libcrypto-3.dll 等约 2MB）
# - 剔除 Tcl 时区数据库、Tk 内置 logo、tcl8 模块库（tkinter 运行时不需要）

def _keep_tk_data(name):
    n = name.replace('\\', '/')
    if n.startswith('_tcl_data/tzdata/'):   # Tcl clock 命令的时区表，程序用 Python time/datetime
        return False
    if n.startswith('_tk_data/images/'):    # Tk 内置 about 图片
        return False
    if n.startswith('tcl8/'):               # tcltest/http/msgcat 等可选模块库
        return False
    return True

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    # 修复(2026-10-17 构建验证)：原 excludes 含 hashlib/hmac/secrets，
    # 但 #5 修复后 common.py 用 hmac/hashlib 做 userdata 完整性签名——
    # 排除将导致 exe 启动即 ImportError 崩溃。改为仅排除源码未引用的模块。
    excludes=['ssl', 'socket', 'sqlite3', 'secrets'],
    noarchive=False,
    optimize=0,
)
a.datas = [x for x in a.datas if _keep_tk_data(x[0])]
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='OPSTcontroller',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    version='version_info.txt',
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='OPSTcontroller',
)
