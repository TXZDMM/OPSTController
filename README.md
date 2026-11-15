# OPSTcontroller / 扩展名保护卫士

**阻止第三方软件私自篡改文件扩展名默认打开方式**
**Prevent third-party software from hijacking file extension default associations**

> ## ⚠ 当前版本有巨大缺陷，请勿下载、请勿使用
>
> 0.8.2 仍存在已确认的严重问题：会被 Windows 判定挂起并强杀（`Application Hang` ID 1002）、检测与恢复互相打架形成“同意后反复弹窗”的循环、备份基准可能吸收不掉差异、界面曾露出原始注册表值。
> **不要下载任何二进制包**，也不要拿它去保护真实机器。仅建议阅读源码。
> 缺陷说明与存档：[v0.8.2-defective](https://github.com/TXZDMM/OPSTController/releases/tag/v0.8.2-defective)（该 Release 不提供任何附件）。

> **开发说明**：本项目由 AI 辅助完成。源码逻辑与实现由作者完成，AI 提供知识与代码片段，并参与代码整理、修错与注释（本说明为如实披露，非免责）。

---



## 功能特性 / Features

- **保护全部扩展名（高级一次性操作）**：位于"高级设置"中，执行前确认"扫描约 1283 个扩展名约需 10 秒、误报概率更高，确认继续？"；首次运行不再默认全量扫描
- **8 个注册表保护位置**（7 项主保护 + 1 项补充校验）：
  - `HKCR\.ext` / `HKCU\Software\Classes\.ext` / `HKLM\SOFTWARE\Classes\.ext`
  - `UserChoice ProgId` / `UserChoice Hash`
  - `HKCR\{ProgId}\shell\open\command` / `HKCU\Software\Classes\{ProgId}\shell\open\command`
  - 补充校验：`HKLM\SOFTWARE\Classes\{ProgId}\shell\open\command`
- **实时监控 + 自动恢复**：检测到篡改立即恢复到基准值；恢复后经 Shell API（AssocQueryStringW）校验系统实际解析的打开方式，不通过则记日志并降级处理
- **分层防御（BH0–BH5）**：仅检测 → 自动恢复 → ACL 锁定 → System 完整性标签 → Untrusted 降权 → 进程处置（默认仅记录，不自动强杀）
- **持续篡改防御**：单扩展名 20 秒内被更改 2 次即进入持续模式并锁定注册表键
- **批量篡改防御**：同一 ProgId 60 秒内涉及 ≥8 个扩展名 → 锁定相关全部扩展名并记录嫌疑进程（默认不自动打击，详见"重要行为说明"）
- **右下角通知**：非模态滑入通知，含"单次同意 / 关闭弹窗1分钟 / 永久关闭"三个操作按钮，超时默认阻止（默认 15 秒，可在设置中调整）
- **基准管理**：支持"以目前方式为基准"/"以默认方式为基准"（可导入 .json），默认保留 5 个历史版本（数量可调，见"设置项"）
- **TI/SYSTEM 权限**：内置 NSudo 提权，可选 user / administrator / system / TI 四档
- **开机自启 + 后台常驻 + 看门狗自恢复**
- **单扩展名锁定**：可将某个扩展名的默认打开方式"钉死"为指定应用——锁定目标优先于基准（删除 UserChoice + 强制 HKCR 默认值），篡改时静默强制恢复且不弹窗，基准重建不影响锁定，列表实时显示一致性状态（✓ 一致 / ✗ 当前被改 / ○ 待落实）
- **防护记录**：独立菜单页展示全部历史审计——统计概览（总记录/今日/自动阻止/Top 扩展名/Top 篡改者）+ 可搜索记录表格 + 单击看详情 + 双击对比当前注册表状态 + 清空/导出
- **系统诊断**：独立菜单页一键体检——权限状态、提权链、基准、锁定一致性、开机自启、日志轮转、识别库、防护记录，报告可复制或保存
- **配置与备份**：独立菜单页——一键打包/恢复全部配置（基准、锁定、黑白名单、识别库、防护记录、日志），黑白名单与锁定配置可导出导入用于迁移，实时显示配置概览
- **完整日志与审计**：所有操作写入 `userdata/protector.log`，可导出审计记录（进程名/路径/命令行/数字签名/注册表变更）

- Protect all extensions (advanced one-time action): confirmation required; not run at first launch
- 8 registry locations monitored per extension (7 primary + 1 supplementary)
- Real-time monitoring + auto-recovery, re-verified via Shell API (AssocQueryStringW) after restore
- Layered defense: BH0 detect → BH1 restore → BH2 ACL lock → BH3 System label → BH4 Untrusted → BH5 process handling (log-only by default)
- Persistent tamper defense: 2 changes within 20s triggers lock
- Batch tamper defense: same ProgId touching 8+ extensions within 60s locks all involved extensions and logs suspect processes
- Toast notifications with "Allow once" and "Open main window" buttons (timeout default 15s, adjustable)
- Baseline management with 5 history versions (adjustable) and import support
- TI/SYSTEM privilege via bundled NSudo
- Auto-start, background resident and watchdog self-recovery
- Complete logging and auditable export

---

## ⚠️ 重要行为说明（使用前必读） / Important Behavior Disclosure

本程序是安全防护工具，但包含以下**强行为**，请在使用前知悉：

1. **进程处置 / Process handling**：检测到持续或批量篡改时，**默认只记录不打击**——对非黑名单嫌疑进程仅降低优先级并记录日志，不自动拉黑、不强杀；嫌疑匹配采用精确路径匹配（进程路径 vs ProgId 命令路径），避免关键词子串误伤。**自动拉黑门槛**为"用户手动加入黑名单 + 关联 5 次以上"。**强杀仅在用户手动确认后执行**（设置页提供"终止运行中的黑名单进程"按钮；红名单进程每次强杀前弹确认并在日志写明原因）。系统关键进程（system、lsass、svchost、explorer 等）始终被跳过。
2. **进程自保护 / Self-protection**：以 TI/SYSTEM 权限运行时，程序会设置自身进程 ACL，普通用户（含管理员）无法通过任务管理器直接终止本进程。完全退出请运行随附的 `停止OPSTcontroller.bat` 或 `OPSTcontroller.exe --stop`（自我保护实例无法被普通令牌终止时，`--stop` 会自动请求管理员权限执行强杀，UAC 关闭时静默完成）。
3. **注册表锁键 / Registry locking**：持续/批量篡改时会锁定 UserChoice 等注册表键的 ACL（拒绝 Users/Administrators 写入），程序退出时自动解锁。
4. **高权限运行 / High privilege**：默认以 TrustedInstaller 权限运行，可在设置中改为 administrator / system / user。未签名提权型工具可能被杀毒软件误报，请自行评估后再安装。
5. **误报风险 / False-positive risk**：极少数情况下可能将"关联缺失/命令缺失"误判为篡改。请勿与其它修改文件关联的软件同时运行，并定期备份 `userdata/` 目录。

---

## 判定参数（与实现一致） / Detection Parameters

| 项目 / Item | 数值 / Value |
|---|---|
| 单扩展名持续篡改阈值 | 20 秒内 2 次（SINGLE_WINDOW=20 / SINGLE_THRESHOLD=2） |
| 批量篡改阈值 | 60 秒内同一 ProgId 涉及 ≥8 个扩展名（BATCH_WINDOW=60 / BATCH_THRESHOLD=8） |
| 锁定时长 | 第 1–2 次 60 秒，第 3 次起 300 秒 |
| 持续模式冷却 | 全部解锁后 30 秒无新篡改即解除 |
| 通知默认时长 | 15 秒，超时默认阻止（可在设置中调整） |
| 基准历史版本数 | 默认 5（可调 1–20） |

> 注：以上为出厂默认值，均可在"设置项"中调整；实际生效值以程序设置（`userdata/config.json`）为准。

---

## 目录结构 / Directory Structure

```
OPSTcontroller.exe          # 主程序（含版本信息）
runtime/                    # 运行时依赖
  ├── NSudoLC.exe           # 提权工具
  ├── NSudoLG.exe / NSudoAPI.dll / NSudoDM.dll / MoPlugin.dll
  └── NSudo-LICENSE.md      # NSudo 的 MIT 许可文本
userdata/                   # 用户数据（首次运行自动生成）
  ├── baseline.json         # 基准文件
  ├── config.json           # 配置
  ├── protector.log         # 日志
  ├── program_names.json    # 程序名映射表
  └── baseline_history/     # 历史版本
停止OPSTcontroller.bat      # 停止程序
README.md / LICENSE         # 说明与许可
```

---

## 使用方法 / Usage

### 首次运行向导 / First-Run Wizard

1. 双击 `OPSTcontroller.exe`，同意 UAC 提权
2. **运行环境检测**：向导会列出当前正在运行的、可能修改文件关联的进程，提示"建议先关闭"（可跳过）
3. 选择基准方式：
   - **以目前方式为基准**：保存当前所有扩展名的默认打开方式
   - **以默认方式为基准**：清除 UserChoice，回退到系统默认关联（可导入 .json 基准文件）；选择此项旁会警示**"将清除你所有默认应用设置（如默认浏览器、默认播放器），请谨慎"**
4. 基准在后台建立并显示进度反馈，无需干等
5. 完成后提示"保护已开启，共保护 N 个扩展名"，实时保护自动运行

1. Double-click `OPSTcontroller.exe`, accept UAC
2. Environment check: lists running processes that may modify associations ("recommend closing", skippable)
3. Choose baseline mode: **Current** or **Default** (the latter warns it will clear all your default-app settings; .json import supported)
4. Baseline builds in the background with progress feedback
5. On completion: "Protection is on, N extensions protected"

### 日常使用 / Daily Use

- 关闭主窗口（最小化到任务栏）= 后台常驻、继续保护；**不显示托盘图标**，需再次双击 exe 才能唤出主窗口
- 检测到篡改时右下角弹出通知，超时后默认阻止（时长以设置为准）
- 点击"单次同意" = 允许本次更改并更新基准
- 运行 `停止OPSTcontroller.bat` = 完全退出程序

### 停止程序 / Stop

```cmd
停止OPSTcontroller.bat
```
或 / or:
```cmd
OPSTcontroller.exe --stop
```

---

## 设置项 / Settings

> 普通设置页仅展示：默认权限、开机自启、是否弹窗、弹窗超时、运行模式（暂停保护）；其余项折叠于"高级设置"。

| 设置 / Setting | 说明 / Description |
|---|---|
| 默认权限 / Default Permission | user / administrator / system / t (TI) |
| 开机自启 / Auto-start | 默认开启 / Enabled by default |
| 是否弹窗 / Show popup | 关闭后静默阻止 / Silent block when off |
| 弹窗超时 / Popup timeout | 弹窗超时秒数（1–180，默认 15）/ Toast timeout seconds |
| 运行模式 / Operation mode | 正常 / 暂停保护 / 静默模式（旧配置值兼容并入静默模式） |
| 批量弹窗模式 / Batch popup（高级设置） | 单个(队列) / 同时(堆叠) |
| 记录级别 / Audit level（高级设置） | 极简 / 普通 / 详细 / 完整 |
| 每次启动清空日志 / Clear log on start（高级设置） | 是/否 / Yes/No |
| 日志轮转 / Log rotation（高级设置） | protector.log 上限 2MB，自动备份 3 份 |
| 基准保留版本数 / History versions（高级设置） | 默认 5（可调 1–20）/ Default 5, adjustable 1–20 |

---

## 持续篡改防御 / Persistent Tamper Defense

单扩展名在 20 秒内被更改 2 次，或同一 ProgId 在 60 秒内涉及 8 个以上扩展名时，程序自动：

1. 进入持续/批量保护模式，不再弹窗
2. 锁定 UserChoice 及关联注册表键（拒绝 Users/Administrators 写入）
3. 静默恢复被篡改的值，并经 Shell API 校验恢复结果
4. 对关联嫌疑进程记录日志并降低优先级（默认不打击；强杀需用户手动确认，见"重要行为说明"）
5. 锁定到期（60 秒/300 秒）自动解锁，进入 30 秒观察期后恢复正常模式

When a single extension is changed 2 times within 20s, or 8+ extensions are touched by the same ProgId within 60s:

1. Enter persistent/batch protection mode (no more popups)
2. Lock the UserChoice and related registry keys (deny write for Users/Administrators)
3. Silently restore and verify via Shell API
4. Log and lower priority of associated suspect processes (no kill by default; termination requires manual confirmation)
5. Auto-unlock after the lock period, then resume normal mode after a 30s observation window

---

## 构建与发布 / Building & Release

- 依赖：Python 3.13 + 虚拟环境（`requirements.txt`: `pyinstaller>=6.0`）
- **构建（`build.bat`）**：只负责用 PyInstaller 构建 exe——spec 使用绝对路径、输出目录可配置（默认桌面 `OPSTcontroller_Release`，支持参数覆盖），产物落在 `<OUTDIR>\dist_tp`
- **组装发布（`release.py`）**：负责组装发布目录（runtime 二进制 + NSudo 许可、README、CHANGELOG、LICENSE、`停止OPSTcontroller.bat`、空白 userdata 模板）并打成 zip
- NSudo 二进制位于仓库 `Win32/` 目录，构建时复制到 `runtime/`
- 源码运行时可通过环境变量 `OPST_NSudo_PATH` 指定 NSudo 所在目录

---

## 项目地址 / Repository

https://github.com/TXZDMM/OPSTController

---

## 注意事项 / Notes

- 程序需要管理员或 TI 权限才能有效保护注册表
- 首次运行建议关闭其他正在修改文件关联的软件（如 PotPlayer、迅雷看看等）
- 基准文件存储在 `userdata/` 目录，重装程序时请备份
- 本程序仅保护文件扩展名关联相关注册表项；进程处置与自保护行为详见上文"重要行为说明"
- 未签名程序可能被杀毒软件误报，发布新版本建议完成代码签名

- Requires admin or TI privileges
- Close association-modifying software during first run
- Backup `userdata/` before reinstalling
- See "Important Behavior Disclosure" above for process handling and self-protection
- Unsigned builds may trigger AV false positives; consider code signing for releases

---

## 许可证 / License

- 本程序：MIT License（见 `LICENSE`）
- 内置 NSudo：MIT License（M2-Team，见 `runtime/NSudo-LICENSE.md`）
- 打包运行时（Python、PyInstaller、Tk 等）：按各自许可证分发

版本历史见 `CHANGELOG.md`。
