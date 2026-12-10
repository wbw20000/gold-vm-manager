# PLAN_007: Windows 可选扩展桥接（`addon_bridge` / WebView2）与 `davfs2` 共享目录一致性方案（v1.7.17）

- **状态**：v1.0（待独立方案审查）
- **目标版本**：`gold-vm-manager v1.7.17`（Build `32`）
- **基准提交**：`origin/main`（`89ac6e4`，`v1.7.16`）
- **适用范围**：仅开源底座 `gold-vm-manager`（严禁混入任何闭源实现、私有路径或内部代号）

---

## 1. 背景与目标

`gold-vm-manager` 已在 Windows 10/11 x64（WHPX + QEMU + `gvproxy` + `win_share_server.py` 回环 WebDAV + 客机 `davfs2`）上实现 Debian 13 AMD64 隔离虚拟机与宿主机共享目录（`/mnt/shared/<name>`），但面向官方可选扩展 `GoldVMManager-Mailbox` 的底座桥接层目前仍仅在 macOS 上启用：

1. `manager.py:38-45, 215-221, 1717-1721, 1783-1787` 在 Windows 下将 `addon_bridge` 置为 `None`，`/api/addon/status` 返回 `supported: False`，`POST /api/addon/*` 返回 `501`。
2. `addon_bridge.py` 存在 11 处 macOS/POSIX 硬编码（路径、`/usr/bin/ssh-keygen`、`/usr/bin/python3`、`os.getuid()`、`O_NOFOLLOW`、缺 `O_BINARY`、`0o400` 清理泄漏、`current` 符号链接依赖等）。
3. `windows/GoldVMManager/Program.cs` 尚未提供 WebView2 原生桥接（外部结账页打开与本地 `.gvmlic` 文件选择器），且 `static/addon-bridge.js` 仅调用 `window.webkit.messageHandlers`（并存在 `supported === false` 时误显示 `#addon-restore-btn` 的既有缺陷）。
4. Windows 共享目录引擎 `win_share_server.py` + `debian_launcher.py` 的 `davfs2` 配置采用默认缓存参数（`dir_refresh 60` 秒目录过期、`delay_upload 10` 秒延迟回写、缺少强 `ETag`），在高频小文件信箱交互场景下会导致长达 60 秒的目录不可见和同秒覆写脏读。

**本方案目标**：
1. 修复 Windows `win_share_server.py` + `debian_launcher.py` 的 `davfs2` 缓存与回写一致性，使 `/mnt/shared/<name>`（含只读/读写单向目录）具备亚秒级/秒级可见性与挂载重试诊断能力。
2. 将 `addon_bridge.py` 完整跨平台化并在 Windows 端启用 `/api/addon/*` 与侧栏一键升级、许可证恢复、Skill 集成及 Debian VM 共享目录绑定。
3. 在 `windows/GoldVMManager/Program.cs` 补齐与 `NativeApp.swift` 对等的最小权限 WebView2 桥接，并在 `static/addon-bridge.js` 统一支持 WKWebView 与 WebView2。
4. 通过 `windows/build_windows_bundle.py` 将 `addon_bridge.py` 纳入 Windows 嵌入式打包闭包并保持所有既有安全不变量（`packet_policy.py` 哈希锁定、6 文件版本一致、零闭源词隔离）。

**明确非目标**：
- 不在开源仓内实现任何闭源扩展自身逻辑、许可证签发或客机守护程序。
- 不改变 macOS 端既有 `current` 符号链接、`NativeApp.swift`、VirtioFS 或 Tart 逻辑。
- 不引入第三方 Python 依赖（Windows 打包环境为标准库嵌入式 Python 3.12.10）。

---

## 2. 跨平台接口契约与数据结构

### 2.1 Windows 路径与目录边界（与 `runtime_shares.py` 严格兼容）
| 用途 | macOS 路径（保持不变） | Windows 路径 | 安全边界说明 |
|---|---|---|---|
| 扩展程序安装根目录 | `~/Library/Application Support/GoldVMManager-Mailbox` | `%LOCALAPPDATA%\GoldVMManager-Mailbox` | 位于 `pcompat.default_state_dir()` 同级目录，非符号链接/非重解析点，归属当前用户 SID |
| 扩展版本目录 | `<install_root>/releases/vX.Y.Z` | `<install_root>\releases\vX.Y.Z` | 仅允许 `^v[0-9]+\.[0-9]+\.[0-9]+$`，逐段校验无重解析点 |
| 当前激活版本指针 | `<install_root>/current`（相对符号链接） | `<install_root>\current-release.txt`（单行 UTF-8 原子指针文件，内容 `vX.Y.Z`） | **避免 Windows 无管理员/非开发者模式下 `os.symlink` 报 `WinError 1314`**，且不引入 NTFS junction 重解析点，支持 `os.replace()` 原子切换与回滚 |
| VM 单向共享目录 | `~/GoldMailboxes/<alias>/{in,out}` | `%USERPROFILE%\GoldMailboxes\<alias>\{in,out}` | 位于 `%USERPROFILE%` 下、**不在 `AppData` 也不在 `.*` 点目录下**，同时满足 `addon_bridge._validate_bind_dirs()` 与 `runtime_shares.validate_shares()` 全部禁区校验 |
| 扩展桥接状态文件 | `<state_dir>/addon_state.json` | `%LOCALAPPDATA%\GoldVMManager\addon_state.json` | 复用 `pcompat.default_state_dir()` 与 `pcompat.write_private_file()` |

> **关键契约（Protocol 1）**：`addon_bridge.py` 解析已安装扩展入口 `_resolve_entry_path()` 时：
> - macOS：沿用 `<install_root>/current/installer/entry.py`；
> - Windows：读取 `<install_root>\current-release.txt`（强制常规文件、非重解析点、≤ 64 字节、UTF-8 去除首尾空白后严格匹配 `^v[0-9]+\.[0-9]+\.[0-9]+$`），拼接 `<install_root>\releases\<ver>\installer\entry.py` 并逐段检查非重解析点与当前用户所有权。若不存在 `current-release.txt` 则判定为未安装（fail-closed）。

### 2.2 `davfs2` 一致性与强 `ETag` 协议（`win_share_server.py` + `debian_launcher.py`）
1. **`win_share_server.py` 强 `ETag` 与禁缓存头**：
   - 新增 `_format_etag(st) -> str`：返回 `f'"{st.st_mtime_ns:x}-{st.st_size:x}"'`（纳秒级修改时间 + 字节大小，彻底消除 HTTP `Last-Modified` 1 秒精度导致的同秒更新脏读）。
   - `_xml_propfind_response()` 对常规文件额外输出 `<D:getetag>{escape(etag)}</D:getetag>`。
   - `do_GET` / `do_HEAD` 返回 `ETag: {etag}` 与 `Cache-Control: no-store`。
   - 对 `PROPFIND` / `GET` / `HEAD` 请求，若路径段命中 `lost+found` 不做特殊写入放行（保持常规安全规则），只读共享目录仍由宿主机硬拦截所有写方法返回 `403`。
2. **`debian_launcher.py` 客机 `davfs2.conf` 与挂载健壮性**：
   - 在 `_build_guest_boot_script(..., share_transport='qemu-iso-davfs')` 中，对 `/etc/davfs2/davfs2.conf` 写入幂等配置块（避免重复追加）：
     ```conf
     use_locks 0
     delay_upload 0
     dir_refresh 1
     file_refresh 1
     use_proxy 0
     ```
     - `delay_upload 0`：关闭 10 秒延迟上传，客机 `close()` 后立即 `PUT` 回宿主机；
     - `dir_refresh 1` / `file_refresh 1`：将 60 秒目录缓存降至 1 秒，宿主机投递新任务后客机 1 秒内可见；
     - `use_proxy 0`：禁止 `davfs2` 误读客机代理环境变量，始终直连 `192.168.127.254:<share_port>`。
   - 挂载循环改为**有界重试**（最多 3 次，每次间隔 1 秒）：仅当 `mount -t davfs ...` 成功且 `mountpoint -q "/mnt/shared/$safe_name"` 返回 0 时输出 `gold-share-mounted: <name>`；3 次均失败输出 `gold-share-mount-failed: <name>`。
   - 宿主机 `debian_launcher.py` 扫描 `serial.log` 时同步采集 `gold-share-mounted:` 与 `gold-share-mount-failed:`，在 `status.json` 中暴露 `share_mount_failures: list[str]`（供排错与 UI 提示，不阻断 VM 启动）。

---

## 3. `addon_bridge.py` 跨平台改造（11 处 POSIX 耦合逐项清零）

| # | 原位置 | 改造设计 |
|---|---|---|
| 1 | `INSTALL_ROOT_REL`（L40-41） | 新增 `_default_install_root(home_dir)`：macOS 返回 `home_dir / 'Library/Application Support/GoldVMManager-Mailbox'`；Windows 返回 `Path(os.environ.get('LOCALAPPDATA') or (home_dir / 'AppData/Local')) / 'GoldVMManager-Mailbox'`（校验为绝对盘符路径且无重解析点）。 |
| 2 | `minimal_env()`（L180-187） | Windows 下基于 `pcompat.clean_subprocess_env()` 构造最小环境：保留 `SYSTEMROOT`、`WINDIR`、`COMSPEC`、`TEMP`、`TMP`、`LOCALAPPDATA`、`USERPROFILE`，设置 `PYTHONUTF8=1`、`PYTHONIOENCODING=utf-8`，`PATH` 仅包含 `%SYSTEMROOT%\System32;%SYSTEMROOT%;%SYSTEMROOT%\System32\OpenSSH`。 |
| 3 | `read_regular_license_file()`（L208-247） | Windows 下使用 `pcompat.is_reparse_or_symlink()` 拒绝符号链接/NTFS junction，使用 `pcompat.open_nofollow()` + `os.O_BINARY` 读取，所有权校验调用跨平台 `_check_path_owner()`。 |
| 4 | `verify_release_signature()`（L250-296） | 新增 `_find_trusted_ssh_keygen()`：macOS 固定 `/usr/bin/ssh-keygen`；Windows 仅探测受信任系统路径 `%SYSTEMROOT%\System32\OpenSSH\ssh-keygen.exe`（并探测是否支持 `-Y` 选项，兼容 Win10 旧版 7.7p1 降级检测），次选 `%ProgramFiles%\Git\usr\bin\ssh-keygen.exe` 与 `%LocalAppData%\Programs\Git\usr\bin\ssh-keygen.exe`（**严禁从不受信任的用户 `PATH` 查找**）。若均缺失或版本过旧不支持 `-Y`，fail-closed 返回明确错误码 `ssh_keygen_unavailable` 与中文引导（启用 Windows 可选功能 OpenSSH 客户端或安装 Git for Windows）。Windows 下不再对临时文件调用 `os.chmod(0o400)`（避免设 `FILE_ATTRIBUTE_READONLY` 导致 `shutil.rmtree` 泄漏临时目录），并通过 `_rmtree_onerror` 清理只读位。 |
| 5 | `safe_extract_and_check()`（L306-412） | 写文件打开标志叠加 `getattr(os, 'O_BINARY', 0)` 防止 CRLF 破坏与截断；逐段校验 `pcompat.is_reparse_or_symlink()`；Windows 下额外拒绝保留设备名（`CON`/`PRN`/`AUX`/`NUL`/`COM1..9`/`LPT1..9`，含扩展名变体）、末尾空格/点号、非法字符（`< > " \| ? * :`）与反斜杠。 |
| 6 | `_check_owned_non_writable()`（L700-726） | 抽离跨平台实现：POSIX 保留 `st_uid == os.getuid()` 且 `(st_mode & 0o022) == 0`；Windows 通过 `ctypes` 调用 `advapi32!GetNamedSecurityInfoW` + `LookupAccountSidW` / 当前进程令牌 `TokenUser` SID 严格比对文件所有者为当前用户（或 `BUILTIN\Administrators` 且位于 `%LOCALAPPDATA%` 私有目录），并检查非重解析点；若 Win32 查询失败则 fail-closed 拒绝。 |
| 7 | `ep.is_symlink()`（L932, 1008） | 统一替换为 `pcompat.is_reparse_or_symlink()` 并对 `install_root` → `releases` → `<ver>` → `installer` → `entry.py` 逐段检查。 |
| 8 | `_run_entry()`（L939-947） | Windows 使用 `[sys.executable, '-E', '-s', '-B', str(ep)] + args`，附加 `pcompat.popen_hidden_kwargs()`（`CREATE_NO_WINDOW` 避免弹黑框），使用 Windows `minimal_env()` 并按 UTF-8 解码 stdout/stderr。macOS 保持 `/usr/bin/python3 -I` 不变。 |
| 9 | 临时许可证写入（L1414-1428） | 叠加 `getattr(os, 'O_BINARY', 0)`，使用 `pcompat.make_private_dir()` 替代裸 `os.chmod(0o700)`。 |
| 10 | `current` 解析（L864-868, 932-938） | 通过 `_resolve_entry_path()` 区分 macOS `current` 符号链接与 Windows `current-release.txt` 原子指针（见 2.1）。 |
| 11 | `_validate_bind_dirs()`（L1892-1900） | Windows 使用 `os.path.normcase()` 做大小写不敏感的同前缀/子路径包含校验（避免 `c:\Users` vs `C:\Users` 误拒），并拒绝重解析点。 |

---

## 4. `manager.py`、Windows WebView2 原生桥接与前端适配

### 4.1 `manager.py` 与 `windows/build_windows_bundle.py`
1. `manager.py:38-45, 215-221`：取消 `if not pcompat.IS_WINDOWS:` 屏蔽，始终导入 `addon_bridge` 并初始化 `self.addon = addon_bridge.AddonUpgradeService(...)`。
2. `manager.py:352-375`（`_all_vm_shares_map()`）：对 `self.bases()`（macOS Tart VM 枚举）加 `if not pcompat.IS_WINDOWS:` 保护，Windows 仅汇总 `self.debian.list_vms()`。
3. `manager.py:444-445, 499-511`（`addon_action()`）：Windows 下若 `vm_type == 'macos'` 直接返回 `400 unsupported_vm_type`，仅允许 `vm_type == 'debian'`。
4. `manager.py:1717-1721, 1783-1787`：移除 Windows 501 短路，统一走 `self.addon` 处理 `GET /api/addon/status`（返回 `supported: True`）与 `POST /api/addon/*`。
5. `manager.py:1285-1288`（`debian_delete()`）：Windows 删除 Debian VM 时同步调用 `self.addon.remove_vm_alias('debian:' + vm_id)` 释放商业槽位别名。
6. `windows/build_windows_bundle.py`：将 `'addon_bridge.py'` 从 `MACOS_ONLY_MODULES` 移入 `WINDOWS_PYTHON_FILES`，同步检查 AST 导入闭包（确认不引入任何 macOS 专属模块）。

### 4.2 Windows WebView2 原生桥接（`windows/GoldVMManager/Program.cs`）
严格对标 `NativeApp.swift:270-340` 的安全边界，绝不接受前端直接传入任意 URL 或文件路径：

1. **环境变量放行**：`Program.cs` 维持最小环境变量白名单，无需放开全局 `PATH`（`addon_bridge.py` 自行定位 `%SYSTEMROOT%\System32\OpenSSH\ssh-keygen.exe`）。
2. **`WebMessageReceived` 严格消息路由**（仅在页面 Origin 严格等于 `http://127.0.0.1:<port>` 时受理）：
   - **`openExternalCheckout`**：
     - 参数校验：`flow_id` 必须匹配 `^[A-Za-z0-9_-]{8,64}$`；
     - 由 C# 宿主用无代理 `HttpClient`（`UseProxy = false`）请求 `GET http://127.0.0.1:<port>/api/addon/checkout-url?flow_id=<id>`（附 `X-Gold-Token`）；
     - 严格校验返回的 `checkout_url`：scheme 必须为 `https`，host 必须为 `www.creem.io` 或 `creem.io`（且无 userinfo、无端口覆盖、路径以 `/checkout/` 开头），再调用 `Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })` 用系统默认浏览器打开。
   - **`pickLicenseFile`**：
     - 参数校验：`callback_id` 必须匹配 `^[A-Za-z0-9_-]{1,64}$`；
     - 在 UI 线程弹出 WinForms `OpenFileDialog`（Filter：`GoldVMManager License (*.gvmlic)|*.gvmlic`，`DereferenceLinks = false`，`CheckFileExists = true`）；
     - 若用户取消，回调 `{ cancelled: true }`；
     - 若用户选中文件，C# 宿主用无代理 `HttpClient` 发送 `POST http://127.0.0.1:<port>/api/addon/license-pick`（`X-Gold-Token`，body `{"path": selectedPath}`），仅把服务端返回的**不透明 `pick_id`**（绝不回传宿主机绝对路径）通过 `CoreWebView2.PostWebMessageAsJson` 回传前端。
   - `IsAllowedExternalUrl()`：维持 fail-closed，额外仅允许已有的 GitHub 链接及 `https://goldvmmanager.com`（用于官网/校验和链接跳转，绝不放开任意域）。

### 4.3 前端 `static/addon-bridge.js`
1. **修复既有 UI 缺陷（L105-119）**：当 `st.supported === false` 时，同时隐藏 `#addon-sidebar-wrap` **和** `#addon-restore-btn`，防止不支持环境误暴露入口。
2. **统一双端原生桥调用**：
   - `openNativeCheckout(flowId)`：优先 `window.webkit?.messageHandlers?.openExternalCheckout?.postMessage(...)`，其次 `window.chrome?.webview?.postMessage({ type: 'openExternalCheckout', flow_id: flowId })`；
   - `pickLocalLicense()`：支持 macOS `webkit` 回调与 Windows `window.chrome.webview` `message` 事件（按 `callback_id` 匹配一次性 Promise + 120s 超时清理）。
3. **文案微调**：安装/绑定指引在 `st.platform === 'windows'`（或后端返回 `status` 字段）时隐藏 macOS 专属字样，仅显示 Debian 虚拟机绑定入口。

---

## 5. 异常边界、安全模型与回滚策略

### 5.1 安全不变量（零退化）
1. **单向共享目录硬隔离不变**：`agent-in` 始终由 `win_share_server.py` 强制 `read_only=True`（写操作 HTTP `403`），客机无法篡改宿主机输入区或跳出 canonical path jail。
2. **L2 报文过滤不变**：`packet_policy.py` SHA-256 保持零改动（`build_windows_bundle.py` 硬门禁），客机仍无法访问宿主机其他端口或绕过 VPN/离线模式。
3. **Ed25519 双公钥验签 + 抗回滚不变**：Windows 端复用同一套双公钥（Active + Standby）与 `goldvmmanager-mailbox-release-v1` / `goldvmmanager-mailbox-license-v1` 命名空间；禁止从不受信任用户 `PATH` 加载 `ssh-keygen.exe`。
4. **零符号链接提权风险**：Windows 不创建 symlink/junction，用严格正则校验的 `current-release.txt` 原子指针替换，所有路径段校验无 `FILE_ATTRIBUTE_REPARSE_POINT`。
5. **商业闭源隔离零泄漏**：开源仓 `gold-vm-manager` 不含任何闭源内部路径、审稿号、商业包源码或私有仓库引用。

### 5.2 失败模式与降级
- **未安装 Windows OpenSSH 客户端或版本过旧（Win10 7.7p1 不支持 `-Y`）**：`verify_release_signature()` 自动尝试 Git for Windows 自带 `usr\bin\ssh-keygen.exe`；仍不可用时 fail-closed 返回结构化错误与中文修复提示，绝不跳过验签。
- **`davfs2` 瞬态挂载失败**：重试 3 次后记录 `share_mount_failures` 至 `status.json`，不阻断 VM 桌面与 VNC 使用，用户可在卡片/诊断日志看到明确失败原因。
- **WebView2 桥接不可用（纯浏览器打开 `127.0.0.1` 调试）**：前端保持既有降级提示（手动浏览器打开结账链接 / 订单号找回）。

### 5.3 回滚策略
- 本方案改动完全隔离在特性分支 `feat/plan-007-windows-mailbox-bridge`；若上线后 Windows 端出现阻断问题，可在 `manager.py` 单点开关回退 Windows `/api/addon/status` 为 `supported: False`，或通过 `git revert` 整笔回滚，不影响 macOS 端与 Windows 基础 Debian VM 能力。

---

## 6. 验收测试矩阵

| 类别 | 测试用例 / 门禁 | 执行环境 |
|---|---|---|
| `win_share_server.py` | 1) `PROPFIND` 输出 `<D:getetag>`；2) `GET`/`HEAD` 输出 `ETag` 与 `Cache-Control: no-store`；3) 同秒修改文件（改变 size 或 mtime_ns）产生不同 `ETag`；4) `read_only=True` 继续拦截全部写方法（403） | macOS + Windows CI (`windows-2022`) |
| `debian_launcher.py` | 5) `_build_guest_boot_script(..., share_transport='qemu-iso-davfs')` 包含 `delay_upload 0`、`dir_refresh 1`、`file_refresh 1`、`use_proxy 0` 与 3 次 `mountpoint -q` 重试；6) 串口解析 `gold-share-mount-failed:` 写入 `status.json` | macOS + Windows CI |
| `addon_bridge.py` 跨平台 | 7) Windows `current-release.txt` 正则校验（合法 `v1.0.7` 通过，非法 `../foo` / 超长 / 重解析点拒绝）；8) Windows `_find_trusted_ssh_keygen()` 拒绝非受信任 `PATH` 仅认受信任路径；9) `safe_extract_and_check()` 拒绝 Windows 保留设备名 (`CON`/`NUL`/`COM1`)、尾随点/空格、ADS 冒号、重解析点，且二进制写入无 CRLF 破坏；10) `_validate_bind_dirs()` 兼容盘符大小写且兼容 `%USERPROFILE%\GoldMailboxes\<alias>`；11) Windows `minimal_env()` 保留 `SYSTEMROOT`/`WINDIR`/`COMSPEC` 且 `_run_entry()` 使用 `sys.executable -E -s -B` | macOS（mock `IS_WINDOWS`）+ Windows CI（真实 Win32） |
| `manager.py` & UI | 12) Windows 下 `GET /api/addon/status` 返回 `supported: True`；13) Windows 下 `vm_type='macos'` 返回 400，`vm_type='debian'` 正常流转；14) `static/addon-bridge.js` `supported === false` 同时隐藏 `wrap` 和 `restoreBtn`；15) C# `Program.cs` 通过 `dotnet publish` 编译并严格校验 `flow_id` / `creem.io` 域名 / 无代理 loopback | macOS + Windows CI (`build-windows.yml`) |
| 打包与红线门禁 | 16) `python3 windows/build_windows_bundle.py --verify-only` 通过（含 `addon_bridge.py` 闭包、6 文件版本一致、`packet_policy.py` SHA-256 不变）；17) 开源仓商业隔离 grep 零命中；18) macOS 既有 `test_addon_bridge.py` 与全量测试零回归 | macOS + Windows CI |
