# 数据库密钥提取与验真指南

> 本目录提供：
> 1. **零泄露 SQLCipher 4 HMAC-SHA512 验真脚本**（`verify_keys.py`）；
> 2. **推荐（macOS Apple Silicon / 微信 4.2.x）**：**零 `sudo`、零修改原版微信**的 `/usr/bin/lldb` + 隔离 APFS 克隆 + ARM64 AES-256 轮密钥逆推工具链（`extract_keys_lldb.sh` + `lldb_scan_keys.py` + `keyscan_core.c` + `entitlements-unsandboxed.plist`）；
> 3. **备选**：直接 Mach VM 扫描器（`find_wechat_database_keys.c` + `entitlements-debug.plist`）。
>
> **安全底线**：
> - 密钥文件权限必须为 `0600`（仅本机当前用户可读），严禁提交到 Git 或在终端日志中打印明文密钥。
> - 优先使用**隔离克隆 + `/usr/bin/lldb`**，全程不碰 `/Applications/WeChat.app`；如改用原位临时重签，必须先完整备份原版 App 并校验 SHA-256，结束后立即恢复并通过 `codesign --verify --deep --strict /Applications/WeChat.app` 验签。

---

## 1. 标准提取与 HMAC-SHA512 验真

1. **触发历史分库懒加载**：保持桌面微信处于登录状态，若 `db_storage/message/` 下存在 `message_1.db` ～ `message_N.db` 等多个历史分库，先在微信搜索框搜几个较早年份的关键词、并点开对应年份的老聊天，让微信把历史分库的解密上下文载入内存。
2. 使用开源 [`wechat-cli`](https://github.com/huohuoer/wechat-cli) 执行标准初始化（支持 macOS / Windows）：
   ```bash
   git clone https://github.com/huohuoer/wechat-cli.git /tmp/wechat-cli-init
   python3 -m venv /tmp/venv-keyinit
   /tmp/venv-keyinit/bin/pip install -e /tmp/wechat-cli-init

   # macOS
   sudo /tmp/venv-keyinit/bin/wechat-cli init
   chmod 600 ~/.wechat-cli/all_keys.json
   ```
3. 运行本仓库的**零泄露 HMAC-SHA512 验真脚本**（自动检查 `contact/contact.db`、全部 `message/message_*.db` 以及 `sns/sns.db`，加 `--all-dbs` 可检查所有 `.db`）：
   ```bash
   python3 key_recovery/verify_keys.py \
     --db-dir "<wechat_account_dir>/db_storage" \
     --keys-file ~/.wechat-cli/all_keys.json
   ```
   全部输出 `VALID` 即表示密钥完备且通过 SQLCipher 4 HMAC-SHA512 完整性校验。

---

## 2. 推荐（macOS Apple Silicon + 微信 4.2.x）：零 `sudo`、不修改原版微信的 LLDB 轮密钥逆推

### 为什么新版微信 4.2.1 原位重签容易失败？

在 macOS Apple Silicon + 微信 `4.2.1`（App Store 版及官网版）上实测存在 4 个坑：
1. **保留受限 entitlements 重签会启动失败**：保留 `application-identifier`、`team-identifier`、`application-groups` 做 ad-hoc 签名会被 `amfid` 拦截（`Code=-424` / `NSPOSIXErrorDomain Code=163`）。
2. **仅去掉受限权限但保留 `app-sandbox` 会崩溃**：`sandboxd` 会拒绝 `mach-register 5A4RE8SF68.com.tencent.xinWeChat.MachPortRendezvousServer.*`（`SIGTRAP`）。
3. **微信 4.2.1 的 `libwxld.dylib` 拆分架构**：4.2.1 将 `Contents/Frameworks/` 拆分为桩库、真实二进制放在 `Contents/Resources/` 并由 `libwxld.dylib` 加载；在去沙盒 ad-hoc 重签环境下登录后容易在 `wechat.dylib` 内触发 `SIGSEGV`（注：macOS SIP 下 `nohup` 和 `/usr/bin/env` 也会剥离 `DYLD_LIBRARY_PATH`）。
4. **仅存展开/逆序 AES-256 轮密钥**：ARM64 CommonCrypto / SQLCipher 4 在内存中往往不再保留 `x'<64hex><32hex>'` 明文字符串，而仅保留展开/逆序的 AES-256 解密轮密钥，常规扫描器会漏掉 `message_1..N.db` 与 `sns.db`。

### 解决方案：隔离 APFS 克隆 + Apple 签名 `/usr/bin/lldb`（零 `sudo`）

- Apple 官方签名的 `/usr/bin/lldb` 自带 `com.apple.security.cs.debugger` 权限，因此对同 UID 且含 `get-task-allow` 的进程做只读内存扫描**完全不需要 `sudo`**；
- 使用一个结构简单、无 `libwxld.dylib` 拆分的微信 `4.1.8` 辅助安装包，在临时目录中为其创建**临时 APFS 克隆**并仅对临时克隆做去沙盒 ad-hoc 签名（`entitlements-unsandboxed.plist`），同时用 `cp -cRp` 对 `db_storage/` 与 `config/` 做**零额外空间占用的 APFS 克隆**（显式跳过几十 GB 的 `msg/` 媒体目录）；
- **`/Applications/WeChat.app` 与真实 `db_storage` 全程零触碰、零修改**；
- `lldb_scan_keys.py` 在 `lldb` 嵌入式 Python 中通过 `ctypes` 调用编译后的 `keyscan_core.dylib`，在进程内高速扫描原始 `x'<hex><salt>'` 字符串、16 字节盐值邻域、指向盐值的 SQLCipher cipher context 指针，并逆推全部 4 种 ARM64 AES-256 轮密钥排列（1.3 GB 内存约 10–15 秒完成）；
- 所有新提取的密钥必须再通过独立的 **SQLCipher 4 HMAC-SHA512 校验**（`PBKDF2-HMAC-SHA512(key, salt ^ 0x3a, 2)`）才会原子写入目标 JSON（权限 `0600`，全程绝不打印明文密钥）。

### 使用方式

```bash
chmod +x key_recovery/extract_keys_lldb.sh

# 方式 A：全自动隔离克隆模式（推荐，零 sudo，不碰 /Applications/WeChat.app）
#   需提前准备一份微信 4.1.8 辅助 .app（例如从官方 DMG 挂载或解压到临时目录）
./key_recovery/extract_keys_lldb.sh \
  --helper-app /path/to/WeChat_4.1.8.app \
  --account-dir ~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/<wxid_xxxx> \
  --existing-keys ~/.wechat-cli/all_keys.json \
  --out-keys ./data/database_keys.json

# 方式 B：直接附加到已运行的带 get-task-allow 调试进程（零 sudo）
./key_recovery/extract_keys_lldb.sh \
  --pid <PID> \
  --db-dir ~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/<wxid_xxxx>/db_storage \
  --existing-keys ~/.wechat-cli/all_keys.json \
  --out-keys ./data/database_keys.json
```

脚本结束时自动通过 `trap` 终止临时辅助进程并删除所有 `/tmp/wx-lldb-keyscan-*` 临时克隆目录。完成后运行 `verify_keys.py` 复验即可。

---

## 3. 备选：直接 Mach VM 扫描器（`find_wechat_database_keys.c` + `sudo`）

如果你已有可运行的临时调试签名版微信进程（例如旧版 4.1.x），也可以直接编译运行独立 C 扫描器：

```bash
# 编译（macOS，需要 Xcode Command Line Tools）
clang -O2 -Wall -Wextra -Werror \
  -o key_recovery/find_wechat_database_keys \
  key_recovery/find_wechat_database_keys.c

# 自动扫描 contact.db 和全部 message_0..31.db
sudo ./key_recovery/find_wechat_database_keys \
  "$(pgrep -x WeChat)" \
  "<wechat_account_dir>/db_storage" \
  ./recovered_keys.json

# 或仅扫描指定缺失分库
sudo ./key_recovery/find_wechat_database_keys \
  "$(pgrep -x WeChat)" \
  "<wechat_account_dir>/db_storage" \
  ./recovered_keys.json \
  message/message_4.db message/message_5.db sns/sns.db
```

### 原位临时重签与原版恢复规范（仅当不用方式 A 隔离克隆时）

```bash
# 1) 完整备份官方原版 WeChat.app 并记录主程序 SHA-256
mkdir -p ~/wechat_backup_tmp
cp -a /Applications/WeChat.app ~/wechat_backup_tmp/WeChat.original.app
shasum -a 256 /Applications/WeChat.app/Contents/MacOS/WeChat

# 2) 彻底退出微信（Cmd+Q），临时重签并启动
sudo codesign --force --sign - \
  --preserve-metadata=identifier,flags \
  --entitlements key_recovery/entitlements-debug.plist \
  /Applications/WeChat.app
open /Applications/WeChat.app

# 3) 完成提取与 verify_keys.py 校验后，立即恢复官方原版并验签（无论成功失败都必须执行！）
sudo rm -rf /Applications/WeChat.app
sudo cp -a ~/wechat_backup_tmp/WeChat.original.app /Applications/WeChat.app
codesign --verify --deep --strict /Applications/WeChat.app
shasum -a 256 /Applications/WeChat.app/Contents/MacOS/WeChat
open /Applications/WeChat.app
```
