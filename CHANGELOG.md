# Changelog

版本号语义：(大版本.小版本.bug修复)

## 0.8.18 — 当前版本

### 2026-12-19 0.8.18-fix8 合并扩展名界面并新增自启动锁定

- 界面：将「单扩展名锁定」与「受保护扩展名的默认应用」合并为同一张
  「扩展名默认应用锁定」卡片，列表选中行直接同步到上方锁定输入框。
- 新增「自启动锁定」大菜单（位于扩展名·默认应用下方）：按自启动基准保留
  启动项、服务、计划任务、启动文件夹、系统登录加载点、启动开关等，支持
  新增/修改/删除检测、弹窗确认、拒绝恢复、同步更新基准与清单导出。
- 覆盖位置：注册表 Run/RunOnce/RunOnceEx/RunServices（含 WOW6432Node 与
  Terminal Server Install）、StartupApproved 启动开关、Winlogon/AppInit/
  BootExecute/Shell 扩展加载点、Active Setup、UWP StartupTask、用户/公共
  启动文件夹与组策略脚本、Windows 服务、计划任务。
- 安全：自启动基准属于可写配置输入，恢复前按根键/路径/任务名/服务名/
  启动目录白名单校验，拒绝越界路径与路径穿越。
- 版本号统一为 0.8.18-fix8（filevers/prodvers = 0, 8, 18, 8）。

### 2026-12-19 0.8.18-fix7 清理界面与日志文案

- 简化弹窗、按钮说明、状态提示和日志里的括号解释与内部术语，
  改为简短直白的表述。
- 恢复、同意、超时等日志文案统一为日常用语，不改变任何判断与处理逻辑。
- 版本号统一为 0.8.18-fix7（filevers/prodvers = 0, 8, 18, 7）。

### 2026-12-19 0.8.18-fix6 修复 _hkcu 遮蔽与回归测试

- **修复 `_sanitize_locked_defaults` 中 `_hkcu` 被局部变量遮蔽**：原代码
  `_hkcu = _hkcu()` 把同名模块级函数赋给局部变量，触发 UnboundLocalError
  后静默回退到 TI 的 HKCU，使 P1-3 的 locked_defaults 校验在提权环境下失效。
  现改名 `_hkcu_root`，恢复按交互用户句柄校验目标 exe 的行为。
- **回归测试与当前源码对齐**：`unlock_all_protected_keys` 自 P1-2 起接收
  `_sddl_map` 参数，两处 mock 补齐签名；白名单用例的测试命令改用
  Program Files 路径并 mock 解析函数，适配 P1-3 的基准命令可信预检。
  三套测试共 92 个用例全部通过。
- **清理**：移除 `privilege.py`、`ui/main_window.py` 中两处无占位符的
  f-string 前缀。

### 2026-12-19 0.8.18-fix6 复核补丁：版本号同步 + locked_defaults 回归用例

- **版本号未随 fix6 同步**：`common.py` 的 `APP_VERSION` 与 `version_info.txt`
  仍停在 `0.8.18-fix5`，用 fix6 源码打包会得到文件名、exe 资源版本都是 fix5
  的包。现统一为 `0.8.18-fix6`（filevers/prodvers = 0, 8, 18, 6）。
- **新增 `TestSanitizeLockedDefaults` 回归用例（3 个）**：锁住
  `_sanitize_locked_defaults` 必须把实时 `_hkcu()` 句柄传给
  `is_safe_lock_target_value`（防 `_hkcu` 遮蔽回归）、不可信路径目标被剔除、
  可信路径与 ProgId 目标不被误删。测试总数 92 → 95，Windows 本机全绿。

### 2026-12-10 0.8.18-fix5 复核后续：签名、降权与可发布性

- **P1-3 补 Authenticode（签名链 + 发布者白名单）**：新增 `winverify.py`，
  路径白名单以外的 exe 不再一律拒绝，而是要求 WinVerifyTrust 签名有效，
  且发布者为 Microsoft 或命中 config `trusted_publishers` 中的证书
  SHA-1 指纹；解释器/宿主拒绝名单仍然优先，`.msi`/msiexec 仍直接拒绝。
  非 Windows 或 WinTrust 不可用时 fail-closed。
- **P2-2 普通用户模式真正降权**：`default_permission=user` 且当前进程实际
  持 TI/SYSTEM 时，用 `WTSQueryUserToken` + `CreateProcessAsUserW` 以交互
  用户 token 重启；失败才回退 TI，并在界面/日志明确提示，不再把
  `ti_elevated` 置 False 冒充普通用户。降权实例跳过 HKCU 重映射；回退 TI
  实例继续重映射，避免“持 TI 令牌但用户级保护失效”。
- **P2-3 干净克隆可发布**：NSudo 8.2 x64 runtime（LC/LG/API/DM/M2 + 许可证）
  入库到 `OPSTController/runtime/`；`release.py` 从该目录取件并逐件校验
  SHA-256，删除不存在的 `MoPlugin.dll` 依赖；仓库内 README/CHANGELOG 补齐，
  发布默认产物路径与 `build.bat` 对齐。LG 候选运行时同时校验 `M2.NSudo.dll`。
  官方包与源码固定哈希不一致的
  LG/API/DM 已按官方 8.2 重新固定。
- **P2-4 userdata 分级**：机器级数据（基准/历史/配置/识别库/完整性清单/
  黑名单）迁到 `%ProgramData%\OPSTController`；日志与操作历史迁到
  `%LOCALAPPDATA%\OPSTController`；删除 TEMP 回退，旧 `APP_DIR\userdata`
  只做一次性复制迁移。配置备份/恢复同时覆盖两级目录，并兼容旧备份包。
- **P2-5 UserChoice Hash 固定向量**：加入 Mozilla `SetDefaultBrowserTest.cpp`
  的 5 组真实向量（含非 ASCII），锁定哈希算法；`_md5_bcrypt` 在无 bcrypt
  环境回退 `hashlib.md5`，仅用于源码审计/测试，不改变 Windows 计算路径。
- **P2-6 轮询口径**：`POLL_INTERVAL=2` 明确为“无事件时的兜底等待”，
  监控线程记录一轮全量检测耗时 `last_cycle_duration`；超过 3 个轮询间隔
  时节流记录实际耗时，避免把 2 秒误读成“任何篡改 2 秒内必被发现”。

### 2026-12-10 0.8.18-fix4 安全复核 P1 修复

- **首启/导入基准不再被静默覆盖（P1-1）**：`_on_setup_done()` 原来无条件在
  5 秒后 `create_baseline("current")`，完成回调再排一次 3 秒重建；默认方式
  和导入的基准都会被替换。现只有 `choice == "current"` 允许一次启动后同步，
  且同步完成前不启动保护；默认/导入直接启动保护，不再重建。
- **ACL 解锁改为恢复原始描述符（P1-2）**：加锁前用 `GetSecurityInfo` 读取
  每个位置的原始 DACL+SACL，随 `lock_journal` 持久化；解锁按原 SDDL 恢复。
  旧版本没有留底的锁使用保守 ACL（SYSTEM/TI 完全控制，Users/BA 只读），
  不再写入 `(A;;KA;;;BU)` 把 HKLM/HKCR command 键扩权给普通用户。
- **baseline/config 的 command 值不再被 TI 盲信（P1-3）**：`recover_extension`、
  `_recover_locked`、`_reapply_locked_defaults` 和锁定 UI 共用校验：目标 exe
  必须真实存在、位于 Program Files/Windows 等受信任目录，命令必须带
  `%1` 文件参数，禁止 cmd/powershell/rundll32 等解释器；`locked_defaults`
  加载时移除不可信的直接路径目标。堵住改 userdata 让 TI 注册任意 exe 的链。
- **config 并发写（P2-1）**：`BaselineManager` 锁改为可重入锁；设置页保存
  与监控线程 `_record_lock_journal` 共用同一把锁，避免设置被旧配置回滚。
- **脱敏（P2-4）**：删除含个人绝对路径的开发脚本 `lib_expand.py`；`release.py`
  docstring 改为通用路径。

### 2026-12-06 0.8.18-fix3 聚合弹窗底部空白

- **聚合弹窗高度被旧窗口高度撑满**：`ui/dialogs.py` 的 `add_items()` 原来用
  `self.win.winfo_reqheight()` 量高；`Toplevel` 已被 `geometry()` 固定过高度时，
  请求高度会保留旧窗口的 260px，追加第 5+ 项后把 `HEIGHT` 撑到上限，标题和按钮
  下方出现一大块深色空白。改为与首次构建一致，使用
  `self.content.winfo_reqheight() + 18`，保留 96–260px 与工作区 42% 的双重上限，
  并在高度变化后重新计算贴底 y 坐标。
- Tk 实测：初始聚合弹窗约 456×140；连续追加多项仍约 140px，不再出现 260px
  空白；单窗仍约 106px。

### 2026-12-06 0.8.18-fix2 严格模式与交互收口

- **严格模式不再自动终止进程**：单次检测路径不再调用 `_strict_strike`，只记录
  并提示等待用户拒绝；持续篡改与批量路径只做 `untrusted` 降权/静默锁定，不再
  自动 `terminate`。`_strict_strike` 改为空实现，源码中只有 UI 的
  `_strict_terminate_after_reject` 会在用户明确点击「取消/全部拒绝」后调用
  `ProcessEnforcer.enforce(..., action="terminate")`；超时自动拒绝不终止。
- **解锁失败重试上限**：连续解锁失败最多重试 3 次，第 4 次失败停止重试并输出
  底层 ACL 错误原因；原因为空时显示“底层 ACL 解锁未返回错误详情”。
- **弹窗数量与高度**：压缩通知弹窗高度；批量弹窗也计入 `active_toasts`，
  同时最多 5 个窗口（4 个独立 + 1 个聚合）；聚合标题只列前 5 个扩展名，
  其余显示“等 N 项”。
- **入口与清屏**：顶部标题栏增加常驻「启动保护 / 停止保护」；状态页和日志页
  增加「清屏」，只清界面显示，不改 `protector.log`。
- **文案与脱敏**：删除“普通任务管理器无法终止本进程”的后半句；移除界面中的
  外部项目搜索链接，改为离线查看 CHANGELOG 的基准说明，发行源码不再包含
  GitHub/Gitee 项目地址或个人绝对路径。

### 2026-12-05 修复 NSudo 提权被误判失败导致双实例

- 0.8.17 已让 `NSudoLC.exe` 返回 0，但 TI 子进程 token 连管理员父进程也读不到
  （`OpenProcessToken` 被 DACL 拒绝），`_wait_nsudo_new_instance` 误判失败，
  父进程继续存活并再拉起 SYSTEM 实例，桌面上出现两个 OPST 窗口。
- 修复：等待期间记录“token 不可读”的起始时间；NSudo 返回码为 0 且该新 PID
  持续存活 ≥2 秒即按成功接受，并写日志说明“子进程会自检真实权限”。同时在
  提权前启用父进程 SeDebugPrivilege，尽量直接读到 token。
- 仍保留原有严格校验：token 可读但不是 TI/SYSTEM 时继续拒绝，不会把降权
  子进程当成提权成功。

## 0.8.17 — 历史版本

### 2026-12-05 修复 NSudo 提权总返回 -1

- 对照最早正常版（0.8.1）定位：旧版 NSudo
  目标命令行只有程序路径，没有 `--restart`，因此能返回 0 并拉起 TI 实例。
- 0.8.15 起给 NSudo 目标追加了 `--restart`。NSudo 8.2 会把命令里所有 `-` 开头
  的参数当作自己的选项，`--restart` 被判为未知选项，`NSudoLC.exe` 直接返回
  `-1`（4294967295），日志表现为“NSudo 文件都在、但 TI/SYSTEM 都提权失败”。
- 修复：新增 `build_nsudo_target()`，交给 NSudo 的命令行只含可执行文件（源码
  模式再加脚本路径）；重启标记改由 `OPST_RESTART=1` 环境变量传递，
  `main.py` 同时识别 `--restart` 与该环境变量。普通 Popen 路径仍用
  `build_restart_commandline()`，不受影响。

## 0.8.16 — 历史版本

### 2026-12-05 修复首启基准校准被静默跳过

- **首次启动不提示建基准**：`SetupDialog` 点右上角关闭原先被当成"跳过"（`choice`
  初始为 `None`，窗口销毁后 `show()` 返回 `None` 之外的路径曾被误判）；现在关闭
  与"跳过"按钮都要二次确认，焦点默认落在"以目前方式为基准"，不再误触即跳过。
- **首启先弹"运行环境检测"遮住基准框**：改为只写日志，不再抢在基准对话框前弹模态框；
  基准对话框延迟到主窗口映射完成后 250ms 再显示，并强制 `lift()/focus_force()`。
- **点"启动保护"只说一句"请先创建基准"**：改为询问"是否现在创建基准"，是则直接
  打开校准向导；创建成功后可继续启动保护，不再出现无路可走的提示。
- 后台/开机自启模式不弹首启模态框，避免无人值守卡死。

## 0.8.15 — 历史版本

### 2026-12-05 按 0.8.12 功能审查报告修锁生命周期与弹窗/退出细节

报告（`OPSTController_0.8.12_功能审查报告.html`，基线 `2df88eb`/`ba44d72`）的两项
严重问题与四项一般问题，逐条对应如下：

- **R-01（严重）锁清单记了 ProgId 却从不按它解锁**：清单原来是
  `{".txt": {"progid": "txtfile"}}`，加锁被覆盖或基准换过应用后旧 ProgId 就失联；
  启动清锁与退出解锁都按 baseline 当前 ProgId 解，旧 command 键的 ACL 永久残留
  （用户再也改不了那个关联）。现清单改为 `{"progids": [..], "ts": ..}`：加锁追加、
  解锁只摘对应那一个；`release_extension_locks()` 先解清单里的旧 ProgId、再补当前值；
  旧单值格式仍能读（`_journal_progids` 兼容）。R-12 的超限淘汰一并去掉——被裁掉的
  正是"还没回收的锁"，现在只在超过 5000 项时写 error 告警，不再丢线索。
- **R-02（严重）共享 ProgId 的 ACL 锁没有引用计数**：`.txt`/`.md` 可能都指向
  `txtfile`，原来"单次同意一个扩展名"会调用 `unlock_all_protected_keys` 把共享
  ProgId 的 ACL 一起解开，另一个扩展名的保护静默失效。新增 `_progid_refs()`
  （清单 + `locked_defaults` + `global_lock_exts` 对应基准 ProgId）做引用计数：
  `force=False` 时若该 ProgId 仍被其它锁定项引用，保留 ACL 并记「保留共享锁」；
  只有全局解锁/退出/修复面板这种明确要求全解的场景才 `force=True`。
- **R-03（一般）TOCTOU 的 `path` 字段是死代码**：`_mismatch_signature` 试图读
  `item[3]["value"]/["path"]`，但 `item[3]` 实际是注册表值类型字符串（`REG_SZ` 等），
  两个字段恒空，"同时比较命令值与路径"从未生效。现按 `(键, repr(当前值), repr(值类型))`
  比对，并补测试证明类型变化会被判为不一致。
- **R-04（一般）全新克隆测试 1 项必红、发版无门禁**：红的那项桩签名 0.8.13 已修；
  本次给 `release.py` 加测试门禁——默认先跑 `python -m unittest discover -s tests`，
  非 0 直接中止发布，`--skip-tests` 才能跳过（并打印警告）。
- **R-05（一般）全局锁/解锁逐扩展名写盘（写放大）**：每个扩展名加锁都要
  deepcopy 全量配置 + 原子写 + 签名，几百个扩展名就是几百次全量写。新增
  `begin_journal_batch()/end_journal_batch()`，全局锁、全局解锁、启动清锁、修复面板
  批量处理期间只在结束时保存一次；单次解锁多个 ProgId 也合并为一次。为避免"批量
  中途被杀 → ACL 已锁但清单没记"，每 25 条变更先落盘一次（`flush_journal_batch`）。
- **R-06（一般）双弹窗横向偏移写死 460px**：1080p 下是 24% 屏宽，2K/4K 下弹窗实际
  614/921px，后面的弹窗互相遮挡。改为累加已有弹窗的真实 `WIDTH`。
- **R-07（一般）退出 `join(5)` 未检查 `is_alive` 就解锁**：监控线程卡在
  `_recover_with_verify`（最长约 10s）时，主线程解完锁、后台线程恢复完成又锁回去，
  用户看到"已解锁"但注册表仍锁着。现 `join(5)` 后检查存活：仍活着先
  `set_locks_disabled(True)` 禁止新增加锁，解锁后再等 2 秒复检，必要时再解一次并留警告。
- **R-08**（日志口径）启动重锁的日志原来把"位置数"写成扩展名口径，现分开报
  「扩展名 x/y、位置 a/b」；重锁本身仍在监控线程里执行，不阻塞 UI。
- **R-11**（可观测性）批量同意时被过滤掉的"不在基准中"扩展名，原来静默丢弃；
  现写 warn 日志并计数，用户点同意却没反应时有据可查。
- **R-09 / R-10** 未处理：退出解锁计数仍按"位置"累加（可能包含本来未锁的键）；
  `new_progid_command` 仍不做 exe 存在性校验。两者不影响保护正确性，留待后续。

另外顺手补齐两处一致性：全局解锁现在同时清 `locked_defaults`/`lock_journal` 里
这些扩展名的记账（否则重启会按 `locked_defaults` 再锁回去）；启动重锁优先使用
`locked_defaults` 里记录的目标 ProgId，而不是 baseline 当前值。

测试：新增 `TestLockJournalLifecycle` 9 项（旧格式兼容、同扩展名多 ProgId 累积与
单摘、无 ProgId 的 UserChoice-only 锁也留痕并能解掉、共享 ProgId 非 force 保留 /
force 解锁、baseline 换 ProgId 后旧 ProgId 仍在解锁列表、批量每 25 条先落盘、
TOCTOU 指纹能识别值类型变化）。Linux 隔离 89 项：71 通过、18 跳过；
Windows 真机 89 项全通过。

## 0.8.14 — 历史版本

### 2026-12-05 用户复查后的第二轮审计：另外三处「界面报成功、实际没做成」

0.8.13 只收口了 `save_config` 这一条链。按"逐处复核返回值"重新过了一遍全仓
（AST 扫描所有返回 bool 的函数，找返回值被丢掉的调用点；再逐条看 `except: pass`
是否吞掉了写操作），又找到三类同一病根、但走的是别的保存通道的入口：

- **开机自启动（设置页）**：`add_to_autostart()` / `remove_from_autostart()` 返回
  bool，调用点直接丢弃。写 `HKCU\...\Run` 被拒时界面照样记「设置已自动保存」，
  复选框还停在新状态，下次开机不会启动。现按返回值判断：失败时记 error 日志、
  弹应用内提示，并把复选框回退成注册表里的真实状态。
- **重建基准后的重新锁定（`BaselineManager._reapply_locked_defaults`）**：
  HKCU 用户级覆盖写入失败被 `except OSError: pass` 吞掉后仍 `ok += 1`，
  `update_extension()` 的 False 也被丢。前者会让 HKCR 的锁定被 HKCU 覆盖遮蔽
  （锁定实际不生效），后者会让基准停留在未锁定态、下一轮扫描把锁定判成篡改再
  恢复回去——日志却报「成功 N/N」。现分 成功/失败/基准未同步 三档统计，失败逐条
  写 error，日志按实际结果报「成功/部分成功/失败」。
- **保存语义本身（`BaselineManager._save_signed`）**：旧顺序是「替换正式文件 → 再签名」，
  签名失败时新数据已经落盘，调用方提示的「保存失败、已回滚、重启后会回退」并不成立
  （重启后读到的仍是新值，还会被判一次完整性告警再自愈）。改为「先写 .tmp → 按 .tmp
  内容签名（新增 `common.sign_userdata_bytes`，清单键仍是目标文件名）→ 成功后
  `os.replace`」，失败时删掉 .tmp、按旧文件重签清单，磁盘保持旧状态。这一条是上面
  所有「如实提示」的前提：提示失败就得真的没保存。
- **后台进程处置开关的内存态**：保存失败后 0.8.13 只回退了控件和运行期对象，`cfg`
  里仍留着新值，下一次任意设置保存会把它一起写进磁盘——界面说失败，重启后处置却已
  悄悄开启。现连内存配置一起回退。
- **进程黑名单文件（`ProcessEnforcer._save`）**：原实现吞掉所有异常并返回 None，
  添加/移除/清空黑名单、修复面板的"清除黑名单/清除打击历史"、名单导入都拿不到
  结果，界面一律报成功。现 `_save` 返回是否两份文件都落盘且签名成功；上述入口
  失败时提示「仅内存生效，重启后丢失/恢复」，修复面板走「未执行」分支，名单导入
  直接整体失败。

测试：新增 `TestPersistHonesty` 8 项（黑名单保存成功/写失败/签名失败三种返回、
自启动调用点不得丢弃返回值、重新锁定三档计数、签名失败时旧文件不被覆盖、签名成功
时落盘字节与签名字节一致、后台处置失败回滚内存配置）。Linux 隔离环境共 80 项：
62 通过、18 项依赖真实注册表的用例跳过。Windows 真机结果见下方。

## 0.8.13 — 历史版本

### 2026-12-05 保存失败不再报成功（旁路入口收口）

`BaselineManager.save_config()` / `save()` 在「JSON 已写、完整性签名失败」时**只返回
False、不抛异常**。上一版把主流程改成了检查返回值，但一批旁路入口仍是
`try: save_config() except: pass`，签名失败时界面照样显示成功：

- **设置页自动保存**：原来只 catch 异常，签名失败仍往下执行并记「设置已自动保存」。
- **白名单扩展名移除**：先改 config 再保存，失败也记「已移除」。
- **后台进程处置开关 / 进程打击强度**：保存失败后复选框与单选框仍保持新状态。
- **全局锁定清单、解锁清单**：锁已下发但清单没落盘，重启后要么不再保持锁定、
  要么按旧清单把用户已解锁的项重新锁上。
- **导入名单与锁定配置**：保存失败仍显示「导入完成」和成功配色。
- **空壳 ProgId 基准修复**：修复计数已加，但基准没落盘，重启后会重复修复。

改法：新增 `MainWindow._persist_config(what, previous_config=None)`，统一「保存 + 失败
写日志 + 应用内提示」，返回布尔；上述入口逐一改为看返回值，开关类失败还会把控件
状态回退到保存前的值。引擎侧保存失败时日志由「完成」改为「完成但未落盘」。
退出、重启前、回滚补偿这三类「失败也无处提示」的保存点保留原样，并加
`persist-best-effort` 标记说明为什么允许忽略。

测试：新增 2 项守卫（源码里不允许出现未检查返回值的 `save_config(`；辅助函数必须
在失败时返回 False），Linux 隔离环境共 72 项：54 通过、18 项依赖真实注册表的用例跳过；
Windows 真机（Python 3.13，HKCU 实测写入/清理）72 项全部通过、0 跳过。真机这一轮还揪出
一条被 skip 掩盖的用例缺陷：`_record_lock_journal` 自 0.8.12 起调用
`save_config(previous_config=...)`，用例里的假 BaselineManager 只接收 `self`，
TypeError 被 `except` 吞掉后表现为「清单没记上」，已同步修正假对象签名。

## 0.8.12 — 历史版本

### 2026-12-05 主功能闭环整体修复

- **提权重启断链**：内置 TI 与 NSudo 统一构造带引号、强制携带 `--restart` 的命令行；
  排除旧 PID，只有观察到新实例且 token 确为 TI/SYSTEM 才报告提权成功。内置 TI 副本
  token 切换到当前交互会话，避免 GUI 落入不可见的 Session 0；创建进程后继续核验，
  不再把 CreateProcess 返回值直接当作功能已恢复。
- **基准保存失败不再假成功**：单条更新、整批更新、历史恢复、UserChoice 同步、导入及
  创建基准均检查快照/写入/签名结果。失败时回滚内存，并把旧数据重新写回磁盘，覆盖
  “JSON 已替换但签名失败”这一重启后复发的边界。批量更新任一项失败即整批取消。
- **导入与配置成组提交**：导入先做结构校验和注册表路径白名单过滤，再成组保存基准与
  配置；配置失败会同时尝试回滚两份文件。白名单与锁定配置保存失败也会回滚。
- **同意前复核完整化**：TOCTOU 不再只比较四类 ProgId，同时比较命令值和注册表路径；
  监控不可用、读取异常或值二次变化均拒绝固化。单个、批量、聚合及永久忽略统一检查
  目标 ProgId 是否真的有可用打开命令。
- **弹窗失败语义**：复核、目标检查或保存失败时确认回调返回失败，弹窗保持打开，不再
  显示为“已同意”。批量与聚合永久忽略统一为“接受当前状态 + 保存白名单”，不再误入
  自动拒绝分支；“不再询问”采用相同语义，避免刚同意又立即恢复。
- **拒绝必须恢复**：批量/聚合的拒绝、关闭及分别确认后的剩余项统一派发后台恢复；
  历史记录标记恢复派发中/派发失败，不再拿弹窗显示前的 `(0,0)` 冒充恢复结果。
- **恢复去重**：按扩展名合并监控、弹窗和静默分支的重复恢复请求，线程结束或异常均清理
  占位，避免多个线程并发写同一注册表位置。
- **旁路结果修正**：深层扫描、撤销记录、默认应用/详情页解锁、锁定日志与锁定同步均检查
  持久化结果，不再把失败计入成功。
- **发布链去除机器基准**：`release.py` 不再默认打包开发机固定临时目录下的旧
  baseline/config；默认由目标机首次启动建立本机基准，仅显式指定 `--userdata` 时才携带模板。
- 测试：Linux 隔离环境下 70 项通过，18 项因依赖真实 Windows 注册表/SDDL 跳过；
  新增 16 项针对上述故障契约。Windows 真机注册表、TI 会话、NSudo 与打包后 UI 仍需
  在 Windows 环境验收，本版本说明不将替代测试视为真机通过。

## 0.8.11 — 历史版本

### 2026-11-28 按真机日志修“自愈反砸自己 + 双实例 + 弹窗丑”

- **.reg 默认打开方式被改成记事本（实测致命）**：根因有两层。
  1) `regedit.exe "%1"` 这类不带路径的系统命令被 `_exe_exists` 按当前工作目录
  判断，永远不存在 → 被误判“缺 open 命令”；
  2) `_progid_heal_source` 又从 `print` 动词借来 `notepad.exe` 写进 HKCU，
  覆盖了注册表编辑器的 open。
  修复：裸文件名按 System32 / SysWOW64 / Windows / PATH 解析；自愈只允许
  从 `edit` 或 OLE `StdFileEditing\server` 借命令，**永不使用 print**；
  HKLM 写成功时不再重复写 HKCU 覆盖。已删除本机误写的
  `HKCU\Software\Classes\regfile` 覆盖，`.reg` 恢复注册表编辑器。
- **自愈后自弹窗**：启动审计写完 open 命令，下一轮检测把它当“被篡改”，
  一次弹三个（.reg/.ttc/.ttf）。自愈成功后立即把受影响扩展名的基准同步为
  当前状态（不弹窗，只记“自愈同步基准”）；另对 0.8.10 遗留的
  `.ttf/.ttc` fontview 签名做一次性基准同步。
- **双实例**：日志出现 `CreateMutexW err=5` 后“继续启动”，两套监控同时扫描/
  自愈/弹窗。现在已有实例但无法唤出窗口时**取消本次启动**并提示从托盘打开；
  NSudo 提权重启显式携带 `--restart`，避免子进程把父进程互斥体当成“再开一个”。
- **弹窗视觉重做**（用户反馈“依旧丑”）：
  - 宽度固定为屏幕 24%（8px 对齐），同批弹窗等宽，不再 486/489/494 参差；
  - 按 `SPI_GETWORKAREA` 工作区定位，弹窗底边不再压进任务栏；
  - 改为不透明卡片；左警示条 14px → 7px；深蓝灰底、1px 描边；
  - 四行布局：标题 /（倒计时 + 打开主程序）/ 按钮右对齐 / 勾选项左对齐，
    1/4 屏宽下不再把“今日关闭/永久关闭”挤进按钮行；
  - 命令类差异显示程序名（fontview.exe、notepad.exe），不再出现
    “由 原方式 修改为 目标方式”这种空话；取消按钮改中性灰、主按钮绿、
    “全部拒绝”红。
- **弹窗底栏重排**：按钮与“今日不再提示/永久忽略”原本分两行，右下角空出一块；
  合并为一条底栏（左勾选、右按钮），中间加 1px 分隔线。原生 Checkbutton 的黑色
  小方块在深色底上像坏控件，改为 `☐/☑` 扁平文字，点击即切换。
- **旧实例识别**：升级后旧进程标题仍是 `v0.8.10`，精确 `FindWindowW` 找不到，
  新进程会以为“无法激活”而退出。改为枚举可见顶层窗口按 `OPSTcontroller v` 前缀
  匹配，并在提示框中直接显示检测到的旧实例标题。
- **--stop 失效**：TI 进程创建的退出事件 DACL 只含 SYSTEM/BA/TI，交互用户
  打不开，`停止OPSTcontroller.bat` 永远提示“未找到实例”。DACL 补入登录用户 SID，
  普通权限即可正常发退出信号。
- 测试 54 项通过（新增：裸 exe 名解析、print 不得借为 open、自愈后基准同步）。

未处理：P2-03 恢复线程池、P2-05 批量保存合并。

## 0.8.10 — 历史版本

### 2026-11-28 按 0.8.9 真机审查报告修 P0/P1（ACL 作用域、退出、TOCTOU、状态）

- P0-01 ACL 作用域失控：新增 `config["lock_journal"]`（锁的中央记录，所有加/解锁经
  `lock_all_protected_keys`/`unlock_all_protected_keys` 自动落账）。启动清锁只处理
  清单内扩展名，不再遍历整个基准重写 DACL；`.exe/.dll/.lnk/.bat/.cmd/.sys` 一律跳过；
  清单为空完全不动注册表。`_unlock_all_extensions` 同样复用排除规则。
- P1-01 退出解锁不完整：`_exit_program` 改为 stop() → join(5s) → `_unlock_all()`，
  解锁范围 = 加锁清单 + tracker + 全局锁记录，返回并记录实际解锁位置数。
- P1-02 全局锁只存内存：锁定成功清单写入 `global_lock_enabled/global_lock_exts`，
  启动时按清单保持锁定、界面状态从 config 恢复；解除时同步清空。
- P1-03 四条同意路径：永久忽略/批量允许/聚合允许补上"更新基准前记旧 ProgId，旧锁+新锁都解"。
- P1-04 批量/聚合 TOCTOU：抽出 `_toctou_check()`，单次/永久/批量/聚合四条路径统一重验。
- P1-05 基准一错全废：失败 ≤1% 时保存成功项，记录 `baseline_skipped` 并写审计；
  失败率过高或结果为空才中止。
- P1-06 状态误报：线程存活改为第一优先级，停止保护必显示"实时保护已停止"。
- P2-01 临时暂停被清：静默模式不再清 `_pause_event`（备份暂停独立生效）。
- P2-02 历史非原子：`ChangeHistoryManager._save` 改 .tmp+fsync+os.replace，保留 .bak；
  加载失败先读 .bak。
- P2-04 弹窗越界/计数不衰减：x 偏移夹取到屏幕内；超时计数按 24 小时衰减。
- P2-06 死链可固化：`_progid_is_usable` 校验 exe 是否存在（含 Program Files 32/64 互查，
  支持 DelegateExecute），死链判不可用，避免被写进基准后遭系统重置。
- 测试：新增死链不可用、加锁清单写入/清除 2 例，全套 51 项通过；另用调用链探针验证
  启动/退出解锁只触碰清单内扩展名（.exe/.dll 调用次数 0）。

未处理（下一版）：P2-03 恢复线程池、P2-05 批量保存合并、P1-05 的 UI 跳过项详情页。

## 0.8.9 — 历史版本

### 2026-11-28 按功能审查报告修 P0/P1（S1/S2/S4/S5、G8、S3、G2）

- S1 退出不解锁：`_exit_program()` 在停止监控后同步调用 `monitor._unlock_all()`，
  再把窗口销毁；不再依赖 daemon 线程的 finally（os._exit 会跳过它）。
- S2 暂停不恢复：运行模式暂停改用独立事件 `_mode_pause_event`，切回 normal 时清除；
  设置页状态提示明确显示“保护已暂停/静默模式”，不再用线程存活冒充“保护中”。
  备份期间的临时暂停仍走 `_pause_event`，互不干扰。
- S4 白名单删除无效：`_merge_keep_cfg()` 不再把 config 旧列表整份合并回来，只合并
  运行期新增项（`_wl_runtime_added`）；删除时同步移除 config 并立即保存。
- S5 全局锁定：复用单扩展排除规则，跳过 `.exe/.dll/.lnk/.bat/.cmd/.sys`；
  锁定 SDDL 增加 `BU/BA` 的 `KR` 只读 ACE（只防写不防读）。
- G8 命令解析：`_progid_command_exe()` 改为按可执行扩展名边界截取，未加引号且含空格
  的路径不再被截成 `C:\Program`；解析不出返回 None，一律不判死链、不删除。
- S3 TI 视角：`_progid_is_registered_app/_progid_is_usable` 改为 HKLM + 交互用户 HKCU
  双路径读取；TI 下跳过 AssocQueryStringW 的 Shell 校验，改用交互用户子进程终验。
- G2 旧 ProgId 锁残留：同意前记录旧 ProgId，先解旧锁再解新锁。
- 测试：新增未加引号含空格路径、死链、解析失败不删等用例，全套 49 项通过。

## 0.8.8 — 历史版本

### 2026-11-28 规则化：不再靠“名字名单”打补丁，改为按注册完整性统一判定

起因：0.8.7 的自愈用一张内置应用名清单，属于个案补丁。按用户要求改为规则驱动。

- 新增 `_progid_is_dead()`：允许删除别的 ProgId 命令只有一种情况——不是真实应用、
  不是 AppX、且它声明的打开程序在磁盘上根本不存在（真死链）。其余一律不动。
- 两处删命令的调用点（恢复后的“残留 ProgId 清理”、恢复中的“新 ProgId 植入命令”）
  全部改用该死链判据；非死链改为记日志“已保留”，不再让 Windows 判应用异常。
- 新增 `ensure_progid_open_command()`：任意 ProgId 缺 open 命令时，从同 ProgId 的
  edit / print / OLE 服务端命令借回（验证 exe 存在才写），不再依赖名字名单。
- 新增 `audit_app_registration()`：启动时对基准中所有 ProgId 做完整性审计，
  缺命令的按规则自愈，补不上的只报告不动手；日志一条汇总。
- 三处入口统一做完整性检查：检测到 ProgId 差异时、恢复前、用户同意（单个与批量）前。
  同意时先尝试自愈，修不好才拒绝固化并提示，避免“同意→被 Windows 重置→再弹窗”。
- 新增 `tests/test_progid_rules.py`（7 例，真机 HKCU 临时键模拟真实应用/死链/正常应用/
  只有 CLSID 四类），全套 46 项通过。

## 0.8.7 — 历史版本

### 2026-11-28 画图注册被误删：找回 PBrush 的 open 命令 + 不再删真实应用的命令

- 实锤：`C:\Windows\System32\mspaint.exe` 存在，`HKCR\PBrush` 的 `shell\edit` / `shell\print` /
  `CLSID` / `protocol\StdFileEditing\server` 都在，只有 `shell\open\command` 不见了。
  这是旧版“残留 ProgId 清理”按 `当前ProgId != 基准ProgId` 就删 open 命令造成的误删。
- 后果：用户把默认应用选成“画图”（PBrush）后，Windows 认为该应用无法打开文件，
  提示“应用导致默认打开方式异常”并自行重置，看起来像“点了同意又被改回”。
- 修复 1：清理逻辑加白名单 `_progid_is_registered_app()`——有 CLSID / 协议服务 / edit/print
  动词的 ProgId 属于真实应用，其 `shell\open\command` 永不删除。
- 修复 2：启动自愈 `repair_app_registration()`——常见内置应用缺 open 命令但 edit 命令存在时，
  按 edit 命令补回 open（本机已用 HKCU 覆盖把 PBrush 补齐，`_progid_is_usable("PBrush")` 已为 True）。

## 0.8.6 — 历史版本

### 2026-11-28 拒绝“空壳 ProgId”被同意（点同意又被系统改回）

- 实测根因：`.bmp` 的候选 `PBrush` 在本机 `HKCR\PBrush\shell\open\command` 不存在（空壳），
  Windows 解析默认应用时判定“应用导致默认打开方式异常”，自己把 UserChoice 重置回画图
  （日志 16:00:14 的 `PBrush→AppX43hn…` 是 Windows 写的，不是程序恢复）。程序却把这次
  “同意”固化进基准，于是形成“同意→被改回→再弹窗”的循环。
- 修复：弹窗点“确认/同意”时先校验目标 ProgId 是否真有打开命令；空壳则**不固化基准**，
  记日志 `同意被拒:目标 ProgId … 无打开命令`，并弹提示说明 Windows 会重置、请改选可用应用。
- 说明：当前 `.bmp` 的 UserChoice Hash `tJbs3Sk2Qzc=` 与验证器 V1 反算逐字符一致，
  即哈希本身被 Windows 接受，本次回退不是哈希问题。


## 0.8.5 — 历史版本


### 2026-11-28 检测链路 + 弹窗尺寸/动效

- **彻底关闭"空壳基准静默采纳"**：0.8.4 仍保留了"基准 ProgId 是空壳就采纳当前"的规则，
  实测把它变成了吞提示的黑洞——用户改 .bmp 的默认应用（照片→画图）被直接写进基准，
  既不弹窗，深度扫描前后结果也不一致。现在运行期任何 UserChoice 变化一律上报。
- **新增启动时基准修复** `repair_dead_baseline()`：开机扫描基准，把无 `shell\open\command`
  的空壳 ProgId（本机 PBrush）替换为系统当前有效关联，并记日志"基准修复"。
  实测 v0.8.5 启动即修复 1 项（.bmp: PBrush → AppX43hn…）。
- **弹窗尺寸**：宽度上限压到屏幕 1/4（2560 屏实测 640px，逻辑 512），字号 10→9，
  内容 padding 收紧；超长 AppX 串每 12 个字符插零宽断点，长文案自动折行而不是把窗拉宽。
- **滑入动效**：弹窗改为从屏幕右缘滑入（10 步 / 14ms），不再突兀出现。
- **收起窗口**：拖拽收起后按内容实际高度收缩（最小 84），修掉 150×150 正方形下方的大块空白。
- **弹窗可见性日志**：新增"弹窗:显示:<宽x高>@(x,y) mapped=…"，用于区分"没建窗"和"建了但没显示"。

## 0.8.4 — 历史版本

### 2026-11-28 拦截弹窗排版 + "改了不提示"修复

- 弹窗左侧倒计时条：从内容宽度的 1/10（实测约 60px）收窄到 14px，只保留警示与计时作用。
- 「打开主程序 / 今日关闭弹窗 / 永久关闭弹窗」三项从独占一行移到按钮行右侧空白处，
  弹窗整体高度减少一行。
- 收窄 0.8.3 的「商店应用归一」规则：原规则"只要新 ProgId 像 AppX 就静默同步"，
  把用户在 照片 / 3D画图 / 画图 之间的正常切换提示吞掉了（实测无提示）。
  现改为：仅当基准 ProgId 是空壳（无 shell\open\command 且非 AppX，如本机 PBrush）
  时才采纳当前值；其余任何 UserChoice 变化一律照常比对 → 弹窗询问。
- 「系统商店应用接管」日志改名为「基准应用已失效，采纳当前」，避免误解为被攻击。
- 测试：39 项通过（新增"基准 ProgId 仍可用时改成 AppX 必须上报"）。
## 0.8.3


### 2026-11-28 误报与设置界面修复（依据 11212 实跑日志）

- 修复(P1，日志实锤)：`uc_minute_to_ft100` 未进入 `privilege.__all__`，`from privilege import *` 拿不到 → 重建 UserChoice 时抛 `NameError` → 必然走“删键降级” → 用户每轮看到“篡改 + 需重选”。已补入导出表。
- 修复(P1，误报)：Windows 商店应用（AppX/UWP）接管 UserChoice 被判篡改。日志：设完基准 13 秒后 `.jpg` 报 `PBrush -> AppX43hn…`（照片应用接管）。新规则：当“类关联（HKCR 合并视图）仍等于基准”、仅 UC 变成 AppX ProgId 时，按“系统归一”处理——不恢复、不弹窗、不计入持续篡改，只把基准 UC 同步为新值并记一条“系统商店应用接管”。
- 修复(P2)：旧快照 `root="?"` 导致加载时整份基准被判“非法注册表路径”丢弃（日志：已过滤 1284 项，随后退化成重新建基准）。`is_baseline_path_allowed` 现对 `?` 根按路径形态兼容，白名单约束不放宽。
- 设置界面：`完全退出程序` 从页面最底部移到最上面（固定不随滚动）；新增“记录级别”（极简/普通/详细/完整）——此前只在「关于」页，设置页看不到；新装默认“详细”（含进程路径与命令行）。
- 测试：新增 AppX ProgId 判型 2 例 + AppX 接管归一 1 例（模拟 .jpg 场景走真实 check_extension）；套件 38 项通过。
- 未改：UC 三豁免门“双写”盲区（审计 UC-01），需先定“用户合法改默认 vs 劫持”的处置口径。

## 0.8.2



### 2026-11-28 UserChoice 重建存活对账（Hash 落地）

- 修复(P1)：`recover_extension` 重建 UserChoice 成功后不再视为终态。写 ProgId+Hash 只证明“写进去了”，Windows 判 Hash 无效时会删除整个 UserChoice 键；此后检测落入“UC 丢失但类根默认等于基准 → continue”的静默分支，用户默认应用已丢失、界面显示一致、且永不重建。现登记 `_uc_rebuilt_pending=(ProgId, ts)`，`check_extension` 跨周期核对：键仍在且 ProgId 一致、满 30 秒才解除登记；键消失或被改写则登记 `_uc_manual` 并记“重建后被系统回退”，由既有缺失分支如实上报，提示用户在系统设置中重新选择。
- 修复(P3)：`check_extension` 中 UC ProgId 重复读取一次（同句柄同路径）改为复用本轮快照，1284 项 × 2 秒周期下每轮少 1284 次注册表调用。
- 修复(P3)：`_recover_with_verify` 的 Shell 校验“无法判定”分支，含 UserChoice 差异时把 `_uc_confirm_state` 置 `unknown`，恢复消息不再把“未确认”报成“已验证”。
- 修复：版本元数据口径统一——`common.py` 的 `APP_VERSION`、`version_info.txt` 的 filevers/prodvers 与字符串字段此前停在 0.8.1/0.8.2 混用，现统一为 0.8.2。
- 测试：新增 `TestUserChoiceRebuildPending` 两例（重建后键被删除须上报且登记人工重选、确认窗口内键存活须不误报）；套件 35 项通过。未在真实用户配置下做端到端 Shell/TI 验收，不能把本次结果描述为发行版完整验证。
- 未改：UC 三豁免门的“双写”盲区（审计 UC-01）涉及“用户合法改默认 vs 劫持”的产品判定，需先确定处置模式再改，本次不动。
- 构建修正(0.8.2)：0.8.2 首包误用不含 tkinter 的精简基座解释器构建，产物运行即 `ModuleNotFoundError: No module named 'tkinter'`（PyInstaller 只在 warn 文件记录 missing module，不中断）。现改用 `C:\Python313` 自带 Tcl/Tk 的 CPython 建 venv 重新构建，`_internal` 含 `_tkinter.pyd`、`tcl86t.dll`、`tk86t.dll` 与 `_tcl_data/_tk_data`（357 个文件，此前 14 个）；`OPSTcontroller.spec` 增加前置校验：构建解释器 `find_spec("tkinter")` 为空即 `SystemExit`，不再产出坏包。`--stop` 冒烟测试退出码 0。

## 0.8.1


### 2026-11-14 UserChoice 恢复回退修复

- 修复：针对 UserChoice Hash 可写入/读回但不被 Windows Shell 接受的问题，`handle_uc_hash_expiry` 不再忽略写入、删除和校验结果，不再用“Hash 非空”作为成功依据；改为将基准类关联写入 HKCR、清除交互用户的扩展名默认覆盖并删除 UserChoice，逐项回读确认后才将基准的 UserChoice 置空并记“系统回退已验证”。无可用基准 ProgId、写入/删除失败、键值残留或回读不确定均返回失败并保留原基准。此路径明确表示回退到系统类关联，不表示恢复原用户选择；Shell/用户视角校验发现未采纳时，调用方也会传播回退失败，不再误报恢复成功。
- 测试：新增隔离 mock 回归，验证成功时的核验与基准更新、写入失败保留基准、UserChoice 值残留时不得报告成功，以及调用方必须报告回退失败；当前套件 17 项通过。未在真实用户配置下做端到端 Shell/TI 验收，不能将本次结果描述为发行版完整验证。

### 2026-10-17 深度重检修复（依据 REPORT 目录 4 份报告，逐项编号）

- 修复(P0/缺陷#12/F8c)：注册表 ACL 锁 SDDL 合法化——原 `(D;;SD;;;BU)(D;;SD;;;BA)` 的 "SD" 令牌在 Windows SDK SDDL 解析中语义为空/仅 DELETE，两条 Deny 实际拒绝空集。改为显式拒绝 KEY_WRITE(0x00020006) 且置于 Allow 之前（Deny 优先），并保留 System 完整性标签 `S:(ML;;NW;;;S-1-16-16384)`；解锁同时以空 SACL 清除残留完整性标签（修复 B1）
- 修复(缺陷#10/F6)：PowerShell 路径单引号转义——`set_registry_integrity_label` 等拼接 PS 命令的路径经 `_safe_ps_single_quote`（`'`→`''`）转义，堵住含引号路径注入
- 修复(缺陷#14/F9)：命名对象受限 DACL——互斥体/退出事件/显示事件改用受限安全属性（仅 SYSTEM/管理员/TI/当前用户），拒绝低完整性进程伪造事件；`create_single_instance_mutex` 空句柄（非"已存在"）明确告警并降级单实例保护（修复 B9）
- 修复(缺陷#16/F10)：按映像名误杀——`_force_kill_all_opst` 与 `_kill_opst_except_self` 先 `QueryFullProcessImageNameW` 校验完整路径等于本程序目录才杀，同名良性程序不误杀（修复 B3）
- 修复(缺陷#9/B7)：NSudo 零完整性——新增 `_verify_nsudo_integrity`（MZ 头 + 固定 SHA-256 + 关联 DLL 校验），`_find_nsudo_exe` 候选先校验后启用；4 件 NSudo 哈希已实测核对 RELEASE runtime 全部一致
- 修复(缺陷#2/#3)：Shell 采纳校验闭环——恢复后 `AssocQueryStringW(ASSOCSTR_EXECUTABLE)` 与基线 ProgId 解析 exe 路径比对，未采纳转 Hash 降级；`_recover_with_verify` 独立进程交互用户二次检测升级为决策源（未通过→降级、通过→confirmed、未知→unknown），恢复成功日志带"用户视角"诚实后缀（A3/A7）
- 修复(缺陷#4)：吸收无过期永久盲区——监控循环吸收增加 ABSORB_MAX_AGE=180s 年龄超限弹出；锁定/持续/批量短路路径接入 `_maybe_degrade_only_uc` 降级闭环，不再静默吸收
- 修复(缺陷#5)：userdata 零完整性——新增 HMAC-SHA256 `sign_userdata_file`/`verify_userdata_file`（密钥 MachineGuid+USERNAME+固定盐），baseline/config/黑名单/历史文件加载校验、保存签名；`filter_baseline_items`/`is_baseline_path_allowed` 过滤非法路径项（Run 键等提权链），恢复写前白名单校验（F1）
- 修复(缺陷#6)：白名单 ProgId 命名伪造——自动放行改用 `_tamperer_autoallow_name` 整词校验（关键词两侧必须为分隔符），AppX 动态 ProgId（含"!"激活格式）一律不放行
- 修复(缺陷#7)：嫁祸打击——`find_suspects` 对命中 ProgId 指向 SystemRoot 目录的系统路径跳过并记日志；黑名单/历史文件加载加完整性校验
- 修复(缺陷#8)：弹窗同意 TOCTOU——on_consent/on_forever 点击时重读当前值，与弹窗展示不一致则本次同意不生效（不固化基准/不白名单化/不解除锁）
- 修复(缺陷#11/F7)：启动扫荡残留锁——监控启动 `_scan_and_unlock_stale_locks()` 解除上次运行残留 ACL 锁
- 修复(缺陷#21)：启动扫荡豁免边界——基线 UserChoice=None 且当前为系统默认时视为合法更改跳过
- 修复(缺陷#22 兜底/⑤b)：进程黑名单持久化——`_save`/加载重构 `{"history","suspect_count"}` 同文件持久化，计数变更即保存
- 修复(P0/Q1/C1-C7/Q5/Q6/Q7)：UI 层——`from ui.dialogs import *` + 模块级导入自检（P0）；锁定/解锁/修复改用 `_get_prog_id_from_baseline` 从快照取 ProgId（Q1）；配置备份恢复按 `userdata/` 前缀逐条映射写入（C1）、补黑名单文件（C2）、导入导出走真实数据源并同步运行时（C3）、强度持久化（C4）、Spinbox 键入保存（C5）、首启导入复用严格校验（C6）、解压配额+路径白名单（C7）；跨线程 Tk 调度（C8 主体）；白名单自动放行整词校验
- 修复(A2)：TI 下 HKCU 重映射——裸 `reg_*(HKCU,...)` 7 处改 `hkcu_interactive_handle()`；`_verify_hkcu_mapping` 读 Volatile Environment USERNAME（消除 30 秒误报重映射）
- 修复(A1/A5/A6/A8/A9)：`PersistentTracker.record_change` 去除提前入批量集合；非 UserChoice 载体值删除补报 invalid_association；`_values_equal` 类型比对；监控主循环 `_run_inner` + 外层 try/finally 保证异常退出也解锁收尾、周期任务异常隔离；阈值文档与常量同步
- 修复(B2/B4/B5/B6)：自动解锁失败保留重试状态（`retry_lock` 30s 重试）；`terminate_process` 验证进程实际退出；ctypes 完整签名；处置前 `_verify_pid_path` 复核 PID 映像路径
- 修复(A4)：`create_baseline` 事务式成功条件——快照有错误或结果为空时保留旧基准、不标记 initialized，避免不完整结果覆盖有效保护集
- 修复(C9-C13)：发布流程——release.py 默认探测桌面构建产物（C9）、`_internal`/文档/停止脚本缺失硬性失败、userdata 模板结构校验、zip CRC 核验（C10/C11）；Toast 回调异常落日志不再静默吞（C13）
- 验证：9 个改动文件 `py_compile` 全部通过；非 GUI 模块 import 冒烟通过；star-import 可见性扫描修复 engine `__all__` 缺失导出；HMAC 签名/篡改检测、路径白名单、整词识别、PS 转义、SDDL 转换（锁/解锁）、NSudo 4 件哈希实测全部通过

### 2026-10-17 用户反馈四项 UI/提权修复

- 修复(主界面滚动)：状态页移除整页滚动容器，改为固定填满布局（内容随窗口伸缩、占满即止），日志多时仅保护输出框内部滚动；输出框高度 26→14 行，默认窗口内不再出现整页滚动条
- 修复(提权)：`elevate_via_nsudo` / `elevate_via_nsudo_system_only` 提权成功判定从「同名进程存在」改为 `_wait_nsudo_new_instance` 轮询「出现与当前 PID 不同的新实例」（旧逻辑当前实例自身在 tasklist 恒命中，NSudo 实际失败也误判成功→杀掉当前实例且无新窗口）；NSudo 超时同样改为等待新实例后再定成败
- 修复(白名单)：设置页删除手动输入框；「添加」改为「添加（从文件选择）」——系统文件对话框选择 .exe/.lnk/.bat/.cmd/.url，.lnk 经 WScript.Shell 解析目标程序（单引号转义防注入），文件名经识别库反查友好名显示（识别不到回退进程名）；「从程序/进程选择」保留原程序选择器；自动放行新增 exe 路径匹配（ProgId 命令解析出的可执行文件名/stem 命中白名单即放行，基于真实路径天然防伪造）
- 修复(首启向导)：运行环境检测对话框改为可滚动列表（识别出再多程序也不撑爆窗口），窗口 460x430→560x600，「继续」按钮固定底部可见；SetupDialog 520x480→640x600，新增「跳过（暂不校准，稍后在设置中建立）」按钮（返回 skip，主窗口继续启动）；DefaultOptionDialog 420x280→500x360
- 修复(识别库)：`_generate_default_program_names` 删除全部驱动/显卡/硬件品牌类条目（驱动精灵/驱动人生/驱动总裁/360驱动大师/腾讯驱动/显卡驱动/NVIDIA/GeForce/AMD/Adrenalin/Intel/雷蛇/罗技/赛睿/海盗船/外星人/华硕/微星/技嘉/七彩虹/影驰/索泰/映泰/铭瑄/昂达/精粤 等），同步过滤已存在的 userdata/program_names.json（删 45 条）并重新 HMAC 签名
- 修复(按钮文案)：状态页底部操作栏「全局锁定」按钮改为「停止保护」（绑定停止监控；全局锁定/解除保留在「异常修复」工具面板）
- 验证：9 个改动文件 `py_compile` + import 冒烟通过；识别库无驱动残留、program_names.json 签名有效、.lnk→exe 友好名解析（chrome.exe→Chrome浏览器）、白名单 exe 名命中/未命中、ProgId 解析路径全部定向测试通过

### 2026-10-17 第二轮全面检查：提权/保护异常专项修复

- 修复(提权-静默退出)：`run_as_admin` 改为返回是否发起成功（ShellExecuteW 返回值 >32 判定）；`main.py` 提权分流重构——管理员提权被 UAC 取消/失败时**不再无脑 `_final_exit(0)`**（原行为=用户「双击没反应」），改为以当前真实权限继续启动、如实显示失败原因与降级权限；互斥体句柄为 None（创建失败降级）时 CloseHandle 全部加 `if mutex:` 保护
- 修复(权限判定)：`get_real_permission_detail` 收紧 TI 判定——删除 `startswith("S-1-5-80-")` 全服务账户误判分支（LocalService/NetworkService/任意服务 SID 均以 S-1-5-80 开头，原逻辑会把它们全部标成 TI），仅 TrustedInstaller SID 前缀 `S-1-5-80-956008885-` 判 TI
- 修复(保护-停止竞争)：`_stop_protection` join 3 秒超时（恢复验证会派发交互子进程，最长约 10 秒）后继续等待至约 13 秒；仍未退出则保持引用、禁止重复启动——**杜绝旧线程未退出就新建监控线程的双线程并发扫描/恢复**
- 修复(保护-看门狗重启)：`_restart_monitor` 同样处理 join 超时（旧实例未退出不得新建）；**补传 `process_enforcer=self.process_enforcer`**（此前缺失导致看门狗重启后的监控线程与设置页黑名单实例不同步）
- 新增回归测试：`tests/test_regression.py` 13 项（unittest，无第三方依赖）——权限判定形状与 TI 不误报、锁/解锁 SDDL 真实解析、HMAC 签名/篡改检测、program_names.json 签名与无驱动、识别库无驱动、exe 友好名反查、白名单 exe 命中/未命中、锁重试/自动解锁/高频观察状态机、NSudo 新实例判定解析
- 验证：10 个文件 `py_compile` 全过；import 冒烟通过；`python -W error::ResourceWarning -m unittest tests.test_regression` → 13 项全过（0 警告）；重建测试版并核对（exe 大小、文件数、runtime NSudo 4 件哈希全匹配）

- 修复：UserChoice 篡改检测/恢复闭环（10-17 实锤：迅雷 xmp 批量植入 26 个扩展名→备份后仍报→静默恢复假成功→监控卡死重启循环）——①**视角统一**：新增 `hkcu_interactive_handle()`，engine 检测/恢复 UserChoice 一律用交互用户句柄（TI 重映射后 star import 的 HKCU 常量仍指向 SYSTEM 的 .DEFAULT，读不到用户 FileExts，导致 UserChoice 篡改永远漏报、只报附属 new_progid_command）；②**盲区检测**：基线 UserChoice read_ok=False（快照读不到）时不再跳过检测，当前出现 UserChoice 值即报"从无到有"劫持；③**盲区恢复**：基线不可信时不再"跳过恢复"，改为直接删除当前劫持 UserChoice 键回退 HKCR 基准（规避 Hash 写回无效）；④**new_progid_command 真正恢复**：删除新 ProgId（xmp.*）的 shell\open\command 命令值，不再"随ProgId恢复失效"跳过（该差异永不消除→循环）；⑤**验证提速**：verify_points [0.3,1.5,3.0]→[0.2,0.8]、批量静默恢复 max_retries 5→3，防止批量恢复串行验证拖死监控线程（30 秒无响应自动重启）
- 修复：Shell 实际采纳校验修正——`AssocQueryStringW` 的 ASSOCSTR 常量由 9(DDEAPPLICATION，返回应用短名如 NOTEPAD/PotPlayerMini64) 改为 2(ASSOCSTR_EXECUTABLE，返回实际可执行文件路径)，并与基线 ProgId 解析出的 exe 路径（`progid_to_path` + `expandvars` 展开环境变量）比对：相等=通过保持、不等=未采纳转降级、期望无 exe 路径=无法判定不降级。消除 .amv 等"实际=PotPlayerMini64 期望=PotPlayerMini64.amv"形态不同导致的误判"未采纳"而误删有效关联（实测 .txt/.amv 均正确通过）
- 修复：批量篡改重复触发——同一 ProgId/虚拟分组首次判定后（record_change 已写入 `_batch_progids`），后续进入的扩展名不再重复完整批量流程（弹窗/全位置强锁定/进程打击/加时），改为静默恢复并记日志；实测启动后 xmp 批量植入 26 个扩展名：首轮处理后 .ram/.rmvb/.rpm/.rt/.smi 等全部走"批量分组已处理,静默恢复"，Shell 校验全部通过，无重复弹窗
- 修复：全量扫描单扩展名异常隔离——`scan_all` 对每个 `check_extension` 包 try/except，个别扩展名读取异常仅记日志跳过，不再中断整体扫描，保证「备份当前」/深层扫描必能完成并给出成功/无差异结果反馈（消除"只显示正在扫描、无成功失败反馈"）
- 重构：单文件 `extension_protector.py` 保守拆分为多模块（更改报告·更改 6，纯搬移/不改变行为）——自底向上分层：`common.py`（常量/路径/ctypes 句柄/日志/隐藏子进程封装）→ `privilege.py`（提权/ACL/自我保护/注册表低级/SID/UserChoice Hash 与锁定/完整性降权/单实例事件/开机自启/管理员与 TrustedInstaller 提权链）→ `baseline.py`（BaselineManager/ChangeHistoryManager、扩展名快照与枚举、程序名识别库）→ `process.py`（ProcessEnforcer 进程打击 + 运行中篡改者探测）→ `engine.py`（ProtectionEngine/MonitorThread/PersistentTracker、识别与友好名解析、全局锁定编排）→ `ui/`（`dialogs.py` 通知 Toast 与设置对话框、`main_window.py` MainWindow）→ `main.py`（入口与 `--stop`/`--verify-ext` 等命令行）。跨层引用经 `__all__` 显式导出的链式 star import 解决，低层不 import 高层，无循环依赖；未新增独立 common 状态模块外的旁路，共享常量/日志统一落在最低层 `common.py`。过渡期 shim 已在全量回归通过后删除，PyInstaller 入口由 `extension_protector.py` 改为 `main.py`；ui_test2/5/6/7/10 全部通过（errors:0）。MainWindow 各页面为其内部 `_pages` 帧，保守起见未拆成独立页面类
- 修复：恢复成功判定增加 Shell 实际采纳校验——`_recover_with_verify` 注册表 7 位置回读一致后，新增用 `AssocQueryStringW`(ASSOCSTR_PROGID) 问 Shell 该扩展名实际解析的 ProgId，与基准期望比对：采纳→保持；未采纳→自动转降级路径（`handle_uc_hash_expiry`：删 UserChoice + HKCR 默认写回 + OpenWithProgids 补基准）并记日志；校验本身失败不阻断主流程。消除"只比对 ProgId 字符串就报成功"的假阳性（出厂验证报告·缺陷#2，未触碰 UserChoice Hash 算法本身）
- 修复：进程打击收敛（温和档默认）——①温和档下非黑名单嫌疑进程只降权+记录日志，不再自动拉黑、不强杀；强杀仅用户手动确认后执行（设置页新增"终止运行中的黑名单进程"按钮，弹确认框写明进程路径原因后才终止）；②拉黑门槛取消"关联≥3次自动拉黑"，改为仅用户手动加入黑名单，红名单触发改为"手动黑名单+关联篡改≥5次"；③find_suspects 嫌疑匹配改为精确匹配——读注册表 ProgId 的 open command exe 路径，规范化（大小写/斜杠归一）后与进程路径精确比对，去掉原关键词子串猜测（消除 Photos 类误伤）；温和档下后台轮询不再自动强杀黑名单进程，strict 档保持原强杀行为（更改报告·更改 1）
- 功能："保护全部扩展名"从默认首启行为改为高级设置一次性操作——首次运行不再默认触发全量扫描，默认保护范围保持现状；设置页「高级设置」折叠区内新增"保护全部扩展名（一次性全量扫描）"按钮，点击弹确认框"扫描 1283 个扩展名约需 10 秒、误报概率更高，确认继续？"，用户确认后才后台执行全量建基准（更改报告·更改 5）
- 界面：设置项分级与异常修复收敛——①普通设置页只留 5 项（默认权限/开机自启/是否弹窗/弹窗超时/运行模式），批量弹窗模式/日志清理/进程打击细节折叠进「高级设置」展开区；②运行模式 6 种收敛为 3 种（正常/暂停保护/静默模式），删除游戏/演示/临时免打扰，旧 config 值（quiet/game/demo）加载时自动并入静默模式不报错；③异常修复页收敛为 4 个常用按钮（一键检查并修复/解除全部锁定/重置黑名单/导出诊断报告），每按钮下一行小字说明使用时机，原 20 个细粒度按钮折叠进「高级用户：查看详细工具」保留，「查看输出」按钮行为不动，「20 项修复」文案同步更新（更改报告·更改 4）
- 功能：首次运行向导化——①启动时用识别库枚举当前运行中可能修改文件关联的程序（浏览器/播放器/下载工具等），模态列表提示"建议先关闭"，可点"继续"跳过，不阻断启动；②"以默认方式为基准"选项旁红字警示影响："将清除你所有默认应用设置（如默认浏览器、默认播放器），请谨慎"；③基准建立保持后台线程，新增进度条窗口实时显示扫描进度，完成提示改为"保护已开启，共保护 N 个扩展名"（更改报告·更改 3）
- 修复：`_minimize_to_taskbar` 误导性注释——原文写"后台常驻，托盘图标仍在"，但全项目无任何托盘图标实现，已改为如实描述"最小化到任务栏（后台常驻，无托盘图标；需唤出请再次运行程序）"（更改报告·更改 2）
- 修复：设置页自动保存失效（出厂检测阻断缺陷）——`save_settings` 裸调 `_merge_keep_cfg` 缺 `self.` 前缀导致 NameError，其后白名单(扩展名/程序)、config.json、自启动增删、保存日志全部不执行；已改为 `self._merge_keep_cfg` 并全文件 AST 复核类方法裸调，确认无其他同类缺陷
- 修复：程序库选择改为从「本机已安装程序」中选择（注册表 App Paths / Uninstall / HKCR Applications + 当前运行进程），名称经识别库归一化，与「谁更改了什么」提示口径一致，不再依赖手动输入
- 修复：识别库短关键词匹配加字符边界（如 "PPS" 不再误配 windowsapps 路径下的应用），长关键词优先匹配，消除错误识别
- 修复：滚轮交互重做——默认滚动整页；单击文本框/列表等小项后才滚动小项自身，点击其他区域交还页面
- 修复：退出时 "Failed to remove temporary directory: _MEI..." 警告弹窗——退出延迟等待安全软件完成临时目录扫描 + 退出前多根清理 + 启动后 30s/90s 延迟重试清理残留
- 修复：程序列表显示名不再泄漏完整路径（识别未命中时退化为主程序名）
- 修复：`--stop` 完全退出失效——自我保护实例（TI/SYSTEM）无法被普通令牌终止的根因修复：新增退出信号看门狗线程（不依赖 UI 主循环）+ `--stop-admin` 管理员强杀路径（SeDebug+TerminateProcess）；修复 taskkill 误杀 `--stop` 自身导致提权流程中断的问题
- 修复：开机自启旧值（无 `-m` 最小化参数，旧版本写入）不再被识别为已设置——启动时自动升级为带 `-m` 的启动项，开机后台最小化常驻
- 修复：开机自启读写增加 reg 命令兜底（部分受限环境 winreg 打开被拒时仍可写入/移除）
- 修复：日志轮转改用安全截断式轮转（标准 RotatingFileHandler 在打包 + 多进程共用日志环境下会导致启动卡死、日志不落盘）——protector.log 上限 2MB 自动备份 3 份
- 修复：一键全部修复收敛为 4 个常用按钮——异常修复页收敛为「一键检查并修复 / 解除全部锁定 / 重置黑名单 / 导出诊断报告」+按钮下小字说明；详细工具折叠于「高级用户：查看详细工具」区（原 19/20 项随之收敛）
- 界面：黑/白名单「从程序库选择」按钮改名「从本机程序选择」，与"程序库仅用于识别显示"的定位区分，避免混淆
- 修复：`--stop` 退出路径显式解锁注册表 Deny ACL——原实现 stop() 仅置位事件，监控线程可能仍在 sleep 时 os._exit 抢先，导致注册表锁定残留、下次启动扩展名被锁死无法更改默认应用（压力测试实测 40/40 注入被拒）
- 功能：单扩展名锁定升级为「强锁定」——锁定目标优先于基准（删除 UserChoice 使旧 Hash 失效 + 强制 HKCR 默认值=锁定应用，无需系统 Hash 算法）；锁定扩展名被篡改时静默强制恢复且不弹窗；基准重建后自动重新落实锁定；列表实时显示一致性状态（✓ 一致 / ✗ 当前被改 / ○ 待落实）；新增「解锁全部」「刷新状态」按钮与重复锁定提示；解锁时自动同步基准
- 功能：新增「防护记录」大菜单——统计概览（总记录 / 今日 / 自动阻止 / 用户同意 / Top 扩展名 / Top 篡改者）+ 可搜索记录表格（扩展名 / 篡改者过滤）+ 单击查看详情 + 双击对比该扩展名当前 7 项注册表状态 + 清空 / 导出
- 功能：新增「系统诊断」大菜单——一键体检报告（权限与管理员令牌、提权链、自我保护、基准状态、单扩展名锁定一致性、开机自启、日志轮转、_MEI 清理、识别库条目、防护记录规模），支持复制与保存为 txt
- 功能：新增「配置与备份」大菜单——一键备份/恢复全部配置（基准/锁定/黑白名单/识别库/防护记录/日志打包为 zip）、导出/导入黑白名单与锁定配置（迁移用）、实时配置概览（基准规模/锁定数/名单数/识别库条目/运行模式/权限/审计级别）
- 修复：锁定恢复补充 HKCU\Software\Classes 用户级覆盖修正与残留 shell 清理（普通令牌程序篡改经虚拟化写入用户级覆盖，仅写 HKCR 会被遮蔽导致恢复无效）
- 修复：update_extension 日志区分「用户单次同意 / 锁定同步 / 锁定解锁 / 锁定重落实」，消除误导文案
- 修复：锁定面板可见性——更新锁定目标提示不再被"已锁定"文案立即覆盖、无选中解锁给出反馈、基准同步失败记 warn 日志并提示、列表查询失败可见、OpenWithProgids 写入失败记日志

## 0.8.0 — 前版

- 分层防御 BH0–BH5：仅检测 → 自动恢复 → ACL 锁定 → System 完整性标签 → Untrusted 降权 → 进程处置（默认仅记录，不自动强杀）
- 进程处置器：对嫌疑进程默认仅降优先级+记日志，不自动拉黑/强杀；拉黑门槛=手动加入+关联5次以上；强杀需手动确认；嫌疑匹配改精确路径匹配（原关键词子串猜测已去除）
- 进程自保护：TI/SYSTEM 权限下普通用户无法通过任务管理器终止本进程
- 批量篡改检测（同一 ProgId 60 秒内 ≥8 个扩展名）与批量弹窗（单个队列 / 同时堆叠）
- 看门狗自恢复、审计日志导出（进程名/路径/命令行/数字签名/注册表变更）
- 关联扩展名同步检测（如 jpg↔jpeg）
- 基准文件导入、历史版本恢复（默认保留 5 个）

### 0.8.0 修订（出版前整改）

- 界面：主工具栏移除独立的"历史版本"按钮，历史基准恢复并入"异常修复"工具面板
- 界面：异常修复面板收敛为 4 个常用按钮（一键检查并修复 / 解除全部锁定 / 重置黑名单 / 导出诊断报告）+按钮下一行小字说明；详细工具折叠于「高级用户」区（原 19 项保留在折叠区内）
- 修复：异常修复-解除注册表锁定改为解除全部受保护扩展名并清除锁定计数（原仅解除追踪器当前标记的键）
- 修复：异常修复-重置持续篡改追踪器在清空前先解除登记的注册表锁定，避免 Deny ACL 残留无法自动解锁
- 修复：异常修复-清除进程黑名单改为清空真实内存状态并按正确格式落盘（原写入空列表且引用不存在的属性，导致内存黑名单未清除）
- 体验：异常修复-一键全部修复不再重复弹出多个确认框
- 修复：无效关联（命令缺失）不再计入持续/批量篡改判定，避免级联误锁注册表键
- 安全：移除源码中硬编码的个人绝对路径；NSudo 查找改为 `runtime/` 相对解析 + 环境变量 `OPST_NSudo_PATH`
- 安全：移除内置第三方网盘下载链接与口令，改为跳转项目主页查看基准说明
- 发布：新增本 CHANGELOG、exe 版本资源（文件版本/产品信息）、`停止OPSTcontroller.bat`、NSudo 许可随包分发；发布包清理调试产物与用户数据，首次运行自动生成空白 userdata 模板

### 0.8.0 修订（UI 改版 + 自我保护修复）

- 界面：主窗口重做为 **Win11 设置深色风格**（左侧导航 + 右侧内容页，深色卡片、Win11 风格按钮），新增状态/扩展名/工具/日志/设置 5 个页面；原异常修复面板与设置对话框内嵌为主窗口页面
- 修复：**进程自我保护失效**（捆绑的 NSudo 9.0 预览版 `-U:T` 只提供受限 SYSTEM 令牌、0 特权）→ `protect_self_process()` 改分级降级：特权可用写完整 DACL+SACL+完整性标签；特权被移除时仅写 DACL（拒绝 Users/管理员终止/挂起），不再整体失败；`_enable_privilege()` 现在按 `ERROR_NOT_ALL_ASSIGNED` 正确判断启用结果
- 修复：**NSudo 9.0 预览版替换为 8.2 稳定版**（`Win32/NSudoLC.exe`，实测 `-U:T` 提供真正的 TrustedInstaller 令牌 + System 完整性），提权路径恢复依赖真实 TI 权限
- 界面：自我保护状态（完整保护/降级保护/未生效）与真实权限 SID 显示在状态页
- 发布：重新构建 exe（9.15MB）、重打发行包，发布目录 userdata 保持空白模板（仅 program_names.json）

## 0.2.0

更新了频繁篡改的防护措施和输出，减少了频繁防护导致的桌面图标闪烁。

## 0.1.0

第一版：一键保护全部扩展名、7 项注册表防护、实时监控与自动恢复、通知弹窗、基准管理。

