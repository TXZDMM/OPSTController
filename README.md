# OPSTController

Windows 文件关联与开机自启动保护工具（Python + Tkinter）。阻止第三方软件偷偷更改文件扩展名的默认打开方式，并检测启动项、服务、计划任务、启动文件夹等自启动位置的新增、修改和删除。

当前版本：**0.8.18-fix8**。完整变更见 `CHANGELOG.md`，界面与功能说明见 `docs/OPSTController_0.8.18_更新记录.xlsx`。

## 目录

- `main.py`：程序入口（`--stop` / `--verify-ext` 等命令行）。
- `common.py`、`privilege.py`、`baseline.py`、`autostart.py`、`process.py`、`engine.py`、`winverify.py`：分层核心模块（常量与日志 → 提权/ACL → 基准与快照 → 进程处置 → 保护引擎 → Authenticode 校验）。
- `ui/`：Tkinter 界面（主窗口、扩展名/默认应用合并页、自启动锁定页、设置、通知弹窗）。
- `tests/`：Windows 环境回归用例与自启动快照/恢复用例（依赖 `winreg`）。
- `build.bat` / `release.py` / `OPSTcontroller.spec` / `version_info.txt`：构建与发布组装。
- `runtime/`：固定版本的 NSudo x64 运行时（MIT）。**本仓库不包含该目录**：提权组件不随公开仓库分发，需要提权能力时请自行放置与 `release.py` 内置校验值一致的版本；缺失时发布组装会直接中止。

## 构建与发布

在 Windows 上先运行 `build.bat` 生成 PyInstaller onedir 产物（要求 Python 3.13 x64，且必须带 tkinter）：

```bat
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
build.bat build\OPSTcontroller_Release
```

产物在 `build\OPSTcontroller_Release\dist_tp\OPSTcontroller\`，随后执行发布组装：

```bat
.venv\Scripts\python.exe release.py --dist "build\OPSTcontroller_Release\dist_tp\OPSTcontroller" --outdir "build\OPSTcontroller_release"
```

`release.py` 会校验 `runtime/` 内每个文件的 SHA-256，缺件或被替换都会中止。默认不携带任何机器基准；目标机首次启动时自行建立。

## 开机自启动锁定

以基准快照为准，监控注册表启动项（Run/RunOnce/RunOnceEx、RunServices、Policies、WOW6432Node 等）、启动开关（StartupApproved）、Windows 服务、计划任务、用户/公共启动文件夹、Winlogon 与 AppInit 等登录加载点、Active Setup、UWP 启动任务和组策略脚本；检测到新增、修改或删除时弹窗确认，拒绝或超时自动恢复，同意后更新基准。

## 关联恢复的签名发布者白名单

关联恢复仍以 Program Files / Windows 路径白名单和解释器拒绝名单为主。
路径白名单之外的 exe 需要 Authenticode 签名有效：默认只信任 Microsoft；
第三方发布者必须在 `config.json` 的 `trusted_publishers` 中显式加入其
证书 SHA-1 指纹（40 位十六进制，不区分大小写）。非 Windows 或 WinTrust
不可用时直接拒绝，不会静默放行。

## 数据目录

- 机器级：`%ProgramData%\OPSTController`（基准、配置、完整性清单、识别库、黑名单）。
- 用户级：`%LOCALAPPDATA%\OPSTController`（日志、操作历史）。
- 旧版 `OPSTController\userdata` 首次启动只复制迁移，不删除源目录，也不回退 TEMP。

## 许可

主程序为 MIT，见 `LICENSE`；NSudo 组件同为 MIT，许可见其自带说明。