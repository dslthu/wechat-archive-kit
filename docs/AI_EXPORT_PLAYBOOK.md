# 本地微信全量聊天记录与朋友圈无损归档——AI 自动执行操作手册

> **适用环境**：macOS（Apple Silicon / Intel）或 Windows 桌面版微信 4.x（`xwechat` / SQLCipher 4 架构）  
> **最终产物**：一个离线可长期保存的归档目录，包含按会话拆分的无损压缩包 `wechat_full_archive_YYYYMMDD.zip`（内含 `direct/*.jsonl` 与 `groups/*.jsonl`）、会话总目录 `chats_index.json` 与完整性校验清单 `manifest.json`；按需还可同步本地实时 `inbox.sqlite` 与朋友圈 `moments.sqlite`。  
> **隐私与安全原则**：全程 100% 本地只读副本处理，不修改微信原数据库、不请求消息里的腾讯 CDN 链接、不上传任何聊天正文、不在日志中打印明文密钥。

---

## 给使用者的 10 秒上手方式

将本仓库克隆到本地，把**本手册文件**发给你的本地 AI 编程助手（如 Antigravity、Claude Code、Codex、Cursor 等），再发送下面这段提示词即可：

```text
请严格按照这份《docs/AI_EXPORT_PLAYBOOK.md》帮我导出本机微信的全部聊天记录全量归档。
要求：
1. 先做环境与数据库探测，不要跳过任何校验步骤；
2. 仅本地只读副本处理，绝不上传聊天内容或下载远程媒体链接，绝不在输出中打印明文密钥；
3. 凡是需要我本人操作的步骤（如开启完全磁盘访问权限、在微信里翻看旧记录），先暂停并明确告诉我怎么做，我确认后再继续；
4. 全部导出并完成只读完整性校验后，向我汇报总会话数、总消息数、时间跨度与归档路径。
```

---

## 给 AI Agent 的硬性执行规范

1. **只读源数据**：永远先将微信原 `.db` 与 `-wal` 复制为稳定副本到临时目录再解密查询，并以 SQLite `?mode=ro&immutable=1` 打开静态解密副本；绝不直接以读写模式打开微信 `db_storage` 下的任何文件。
2. **仅本地处理**：保留图片、表情、语音、视频及附件的占位与完整原始数据库元数据（`raw`），绝不访问消息内容中的任何远程 URL。
3. **密钥保密**：密钥文件权限设为 `0600`（macOS/Linux），绝不在终端 stdout/stderr、对话回复或导出产物中输出任何原始密钥十六进制字符串。
4. **应用完整性底线（macOS）**：优先使用**隔离 APFS 克隆 + `/usr/bin/lldb`**（零 `sudo`、零修改 `/Applications/WeChat.app`）。仅在必须原位临时重签时才触碰 `/Applications/WeChat.app`，且必须先完整备份并校验主程序 SHA-256，结束后无论成败都必须恢复原版并通过 `codesign --verify --deep --strict /Applications/WeChat.app` 校验。
5. **不覆盖原成品 & 64 位整数保精度**：输出目录必须为全新目录；聊天记录含大量超过 JS 安全整数范围的 64 位 ID（如 `server_id`），读写校验一律使用 Python `json`。
6. **诚实汇报边界**：若某个历史分库缺失密钥，不得伪装为完整导出；必须明确标注 `complete: false` 及 `unreadable_databases`，或引导用户补齐该分库密钥。

---

## 阶段 0：环境探测与前置检查（AI 自动执行）

### 0.1 探测系统、Python、微信与本地数据目录

- **macOS**：
  ```bash
  sw_vers
  python3 --version
  defaults read /Applications/WeChat.app/Contents/Info CFBundleShortVersionString 2>/dev/null
  pgrep -fl WeChat || true
  ls -la ~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/
  ```
- **Windows (PowerShell)**：
  ```powershell
  python --version
  Get-Process Weixin -ErrorAction SilentlyContinue
  Get-ChildItem "$env:APPDATA\Tencent\xwechat\config\*.ini"
  ```

### 0.2 权限与前置确认（必要时暂停请用户操作）

1. **macOS 完全磁盘访问权限**：
   - 如果 `ls ~/Library/Containers/com.tencent.xinWeChat/...` 报 `Operation not permitted`，**暂停执行**，请用户按以下 3 步操作：
     1. 打开 **系统设置 → 隐私与安全性 → 完全磁盘访问权限**；
     2. 点击 `+` 添加当前运行终端/IDE（如 Terminal、iTerm2、Antigravity、Cursor 等）并开启开关；
     3. 完全重启该应用后回复「继续」。
2. **确认历史记录已同步到电脑**：
   - 提醒用户：本次只导出**本机电脑微信已存在**的记录。如果手机上有更早的记录未同步，先在手机微信操作「我 → 设置 → 通用 → 聊天记录迁移与备份 → 迁移到电脑」，同步完毕后再继续。
3. **清点消息分库与朋友圈库**：
   - 找到最新修改的账号目录 `<account_dir>/db_storage/`，列出全部 `message_*.db` 与 `sns/sns.db`：
     ```bash
     ls -lh "<db_storage>/message"/message_*.db "<db_storage>/sns/sns.db" 2>/dev/null || true
     ```
   - 记下共有几个消息分库（例如 `message_0.db` ～ `message_7.db`），后续必须逐一验证密钥覆盖全部。

---

## 阶段 1：准备本仓库离线解密环境

在工作目录下准备 Python（>= 3.9）环境：

- **标准方式（macOS / Linux）**：
  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  pip install -U pip
  pip install -r requirements.txt
  ```
- **Windows (PowerShell)**：
  ```powershell
  python -m venv .venv
  .\.venv\Scripts\Activate.ps1
  pip install -U pip
  pip install -r requirements.txt
  ```
- **macOS 零 venv 备选**：若系统 `/usr/bin/python3`（3.9+）已安装 `zstandard` 且本机存在 Homebrew OpenSSL 3（`/opt/homebrew/lib/libcrypto.3.dylib`），`wechat_crypto.py` 会自动通过 `ctypes` 调用 `libcrypto.3.dylib`，无需安装 `pycryptodome` 即可直接运行。

---

## 阶段 2：一次性提取并验真本机微信数据库密钥

### 2.1 触发全部历史分库加载（关键防漏步骤）

如果阶段 0 发现存在 `message_1.db` 及以上的多个分库，**先暂停请用户在桌面微信界面完成以下动作**：
- 保持桌面微信处于已登录状态；
- 在微信搜索框搜 2–3 个几年前的旧关键词，并把消息量最大的几个聊天往上翻到最早年份的记录（若同时要导出朋友圈，顺手打开朋友圈刷新一次）。
- **原因**：微信按需懒加载历史分库，未打开过的分库其解密上下文可能尚未载入进程内存。

### 2.2 标准密钥提取（借助开源 `wechat-cli`）

若本机尚未有有效的密钥文件，在独立目录安装开源 [`huohuoer/wechat-cli`](https://github.com/huohuoer/wechat-cli) 执行一次性初始化：

- **macOS**：
  ```bash
  git clone https://github.com/huohuoer/wechat-cli.git /tmp/wechat-cli-init
  .venv/bin/pip install -e /tmp/wechat-cli-init
  sudo .venv/bin/wechat-cli init
  chmod 600 ~/.wechat-cli/all_keys.json
  ```
- **Windows（以管理员身份运行终端）**：
  ```powershell
  git clone https://github.com/huohuoer/wechat-cli.git .\wechat-cli-init
  .\.venv\Scripts\pip install -e .\wechat-cli-init
  .\.venv\Scripts\wechat-cli.exe init
  ```

### 2.3 密钥真实性校验（SQLCipher 4 HMAC-SHA512，AI 必跑，禁止跳过）

运行本仓库的零泄露校验脚本（**不打印任何密钥**），对每个分库执行 **SQLCipher 4 HMAC-SHA512 + 第 1 页 SQLite 页头双校验**：

```bash
python3 key_recovery/verify_keys.py \
  --db-dir "<db_storage>" \
  --keys-file ~/.wechat-cli/all_keys.json
```

只有当 `contact/contact.db` 和全部 `message/message_*.db`（以及所需的 `sns/sns.db`）均输出 `VALID` 时，才直接进入**阶段 3**。

### 2.4 macOS Apple Silicon 微信 4.2.x 缺密钥排查（推荐零 `sudo` LLDB 方案）

若阶段 2.2 / 2.3 在 macOS Apple Silicon 微信 `4.1.11+` / `4.2.x` 上报 `task_for_pid failed` 或 `MISSING_KEY`（常见于 `message_1..N.db`、`sns/sns.db`）：

1. **避免直接重签 App Store / 4.2.1 主程序**：
   - 保留受限 MAS entitlements 会触发 `amfid Code=-424`（`NSPOSIXErrorDomain Code=163`）；
   - 仅保留 `app-sandbox` 会触发 `sandboxd SIGTRAP`；
   - 4.2.1 的 `libwxld.dylib` 拆分架构在去沙盒 ad-hoc 重签后容易在 `wechat.dylib` 内崩溃。
2. **使用本仓库零 `sudo`、零修改原版微信的隔离 APFS 克隆 + `/usr/bin/lldb` 方案**：
   - Apple 官方签名的 `/usr/bin/lldb` 自带 `com.apple.security.cs.debugger`，无需 `sudo` 即可只读扫描同 UID 的 `get-task-allow` 进程；
   - 配合一个微信 `4.1.8` 辅助包，`key_recovery/extract_keys_lldb.sh` 会自动创建零空间占用的 `db_storage` + `config` APFS 克隆（跳过数十 GB 的 `msg/` 媒体）与临时克隆 App，完成 ARM64 AES-256 轮密钥逆推与全库 HMAC-SHA512 验真，结束后自动清理全部临时克隆，**全程不触碰 `/Applications/WeChat.app`**：
     ```bash
     ./key_recovery/extract_keys_lldb.sh \
       --helper-app /path/to/WeChat_4.1.8.app \
       --account-dir "<wechat_account_dir>" \
       --existing-keys ~/.wechat-cli/all_keys.json \
       --out-keys ./data/database_keys.json
     ```
   - 完成后重跑 2.3 校验确认所有必需分库输出 `VALID`；详细原理与备选 `find_wechat_database_keys.c` 用法见 [`key_recovery/README.md`](../key_recovery/README.md)。
3. 如仍存在极少数未加载分库缺密钥，必须如实告知用户哪些分库缺密钥，征询用户选择补齐后再导，或显式使用 `--allow-incomplete` 导出已可读分库（清单会自动标注 `complete: false`）。

---

## 阶段 3：一键全量无损导出归档

### 方式 A：一次性全量导出（直接读微信原库副本）

运行本仓库的 `export_all_wechat.py`（自动执行稳定快照、SQLCipher 4 解密、仅已提交 WAL 重放、`PRAGMA quick_check`、流式归并排序、无损 ZIP 打包与 CRC/SHA-256 校验）：

```bash
python3 export_all_wechat.py \
  "./wechat_archive_$(date +%Y%m%d)" \
  --db-dir "<db_storage>" \
  --keys-file ~/.wechat-cli/all_keys.json

# 可选参数：
#   --no-groups         仅导出单聊，跳过群聊
#   --exclude-service   跳过 weixin 和 gh_* 服务号
#   --allow-incomplete  某分库暂时无密钥时先导可读部分（自动标 complete=false）
```

### 方式 B：构建本地 SQLite 实时库 + 朋友圈归档 + 并发安全快照

若用户需要后续给 AI 长期检索/分析（推荐写入 `data/inbox.sqlite` 与 `data/moments.sqlite`）：

```bash
cp config.example.json config.json
# 填入 wechat_account_dir 与 keys_file 后执行：
./wx init --now
./wx backfill --all --include-archive-dbs
./wx export-archive "./wechat_archive_$(date +%Y%m%d)"

# 若包含 sns/sns.db 密钥，同步全部朋友圈（纯本地只读，不下载 CDN 媒体）：
./wx sns sync --init
```

---

## 阶段 4：独立只读验收（AI 完工前必跑）

导出完成后，执行深度只读校验脚本复验归档包、清单哈希、分库与会话条数求和、每个会话 `.jsonl` 的 SHA-256、时间单调序、64 位整数与 Zstd 解压往返一致性：

```bash
python3 verify_archive.py --deep "./wechat_archive_$(date +%Y%m%d)"
```

并确认官方原版 `/Applications/WeChat.app` 签名完好无损：

```bash
codesign --verify --deep --strict /Applications/WeChat.app && echo "WeChat.app official signature OK"
```

---

## 最终产物说明（交还给用户）

校验全部 `PASSED` 后，目标归档目录中会包含 3 个文件：
1. **`wechat_full_archive_YYYYMMDD.zip`**（或 `wechat_history_full_YYYYMMDD.zip`）：全量无损压缩归档包，解压后包含：
   - `direct/<显示名>__<微信号>.jsonl`：每个单聊一个独立 JSONL 文件（每行一条消息，按时间正序）
   - `groups/<群名>__<群ID>.jsonl`：每个群聊一个独立 JSONL 文件
   - `chats_index.json` 与 `manifest.json` 的归档内副本
2. **`chats_index.json`**：全部会话的条数、起止时间与各自 `.jsonl` 的 SHA-256 索引。
3. **`manifest.json`**：导出时间、完整性标记（`complete`）、各分库 `quick_check` 结果、消息类型统计与归档包 SHA-256。

> 以后想做**更新归档**时，直接重跑阶段 3 命令输出到新日期目录即可；若需要开机持续实时监听新消息与朋友圈，可使用 `./macos/build_app.sh --install-plist` 配置最小权限 `WeChatSync.app` 常驻。
