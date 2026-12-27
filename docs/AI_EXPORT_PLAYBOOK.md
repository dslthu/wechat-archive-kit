# 本地微信全量聊天记录无损归档——AI 自动执行操作手册

> **适用环境**：macOS（Apple Silicon / Intel）或 Windows 桌面版微信 4.x（`xwechat` / SQLCipher 4 架构）  
> **最终产物**：一个离线可长期保存的归档目录，包含按会话拆分的无损压缩包 `wechat_full_archive_YYYYMMDD.zip`（内含 `direct/*.jsonl` 与 `groups/*.jsonl`）、会话总目录 `chats_index.json` 与完整性校验清单 `manifest.json`。  
> **隐私与安全原则**：全程 100% 本地只读副本处理，不修改微信原数据库、不请求消息里的腾讯 CDN 链接、不上传任何聊天正文、不在日志中打印明文密钥。

---

## 给使用者的 10 秒上手方式

将本仓库克隆到本地，把**本手册文件**发给你的本地 AI 编程助手（如 Antigravity、Claude Code、Codex、Cursor 等），再发送下面这段提示词即可：

```text
请严格按照这份《docs/AI_EXPORT_PLAYBOOK.md》帮我导出本机微信的全部聊天记录全量归档。
要求：
1. 先做环境与数据库探测，不要跳过任何校验步骤；
2. 仅本地只读副本处理，绝不上传聊天内容或下载远程媒体链接，绝不在输出中打印明文密钥；
3. 凡是需要我本人操作的步骤（如开启完全磁盘访问权限、在微信里翻看旧记录、输入管理员密码），先暂停并明确告诉我怎么做，我确认后再继续；
4. 全部导出并完成只读完整性校验后，向我汇报总会话数、总消息数、时间跨度与归档路径。
```

---

## 给 AI Agent 的硬性执行规范

1. **只读源数据**：永远先将微信原 `.db` 与 `-wal` 复制为稳定副本到临时目录再解密查询，绝不直接以读写模式打开微信 `db_storage` 下的任何文件。
2. **仅本地处理**：保留图片、表情、语音、视频及附件的占位与完整原始数据库元数据（`raw`），绝不访问消息内容中的任何远程 URL。
3. **密钥保密**：密钥文件权限设为 `0600`（macOS/Linux），绝不在终端 stdout/stderr、对话回复或导出产物中输出任何原始密钥十六进制字符串。
4. **应用完整性底线（macOS）**：如果为了提取密钥需要临时对 `/Applications/WeChat.app` 重新签名，**必须先完整备份原版 App 并记录主程序 SHA-256**；无论提取成功或失败，结束后都必须恢复原版官方微信并通过 `codesign --verify --deep --strict /Applications/WeChat.app` 校验。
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
3. **清点消息分库数量**：
   - 找到最新修改的账号目录 `<account_dir>/db_storage/message/`，列出全部 `message_*.db`：
     ```bash
     ls -lh "<db_storage>/message"/message_*.db
     ```
   - 记下共有几个分库（例如 `message_0.db`、`message_1.db`、`message_2.db`…），后续必须逐一验证密钥覆盖全部。

---

## 阶段 1：准备本仓库离线解密环境

在工作目录下建立独立 Python 虚拟环境（Python >= 3.10）并安装依赖：

- **macOS / Linux**：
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

> 若系统自带 `python3` 低于 3.10（例如 macOS 默认 3.9），优先使用本机已装的 `uv`（`uv venv --python 3.12 .venv`）、Homebrew Python 3.11/3.12 或官网 Python 3.12。

---

## 阶段 2：一次性提取并验真本机微信数据库密钥

### 2.1 触发全部历史分库加载（关键防漏步骤）

如果阶段 0 发现存在 `message_1.db` 及以上的多个分库，**先暂停请用户在桌面微信界面完成以下动作**：
- 保持桌面微信处于已登录状态；
- 在微信搜索框搜 2–3 个几年前的旧关键词，并把消息量最大的几个聊天往上翻到最早年份的记录。
- **原因**：微信按需懒加载历史分库，未打开过的分库其解密上下文可能尚未载入进程内存。

### 2.2 标准密钥提取（借助开源 `wechat-cli`）

若本机尚未有有效的 `all_keys.json`，在独立目录安装开源 [`huohuoer/wechat-cli`](https://github.com/huohuoer/wechat-cli) 执行一次性初始化：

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

若本机有多个微信账号目录，按提示选择最新活跃的那个账号。提取成功后会在 `~/.wechat-cli/` 生成 `config.json` 与 `all_keys.json`。

### 2.3 密钥真实性校验（AI 必跑，禁止跳过）

运行本仓库的零泄露校验脚本（**不打印任何密钥**），逐库解密第 1 页并校验 SQLite 页头字节：

```bash
.venv/bin/python key_recovery/verify_keys.py \
  --db-dir "<db_storage>" \
  --keys-file ~/.wechat-cli/all_keys.json
```

只有当 `contact/contact.db` 和全部 `message/message_*.db` 均输出 `VALID` 时，才直接进入**阶段 3**。

### 2.4 macOS 常见故障排查（仅在 2.2 / 2.3 失败时触发）

1. **报 `task_for_pid failed`（macOS Hardened Runtime 拦截进程内存读取）**：
   - 先**完整备份原版微信**并记录主程序哈希：
     ```bash
     mkdir -p ~/wechat_backup_tmp
     cp -a /Applications/WeChat.app ~/wechat_backup_tmp/WeChat.original.app
     shasum -a 256 /Applications/WeChat.app/Contents/MacOS/WeChat
     ```
   - 彻底退出微信（`Cmd+Q`，不要只关窗口），用本仓库最小权限配置临时重签后启动并登录：
     ```bash
     sudo codesign --force --sign - \
       --preserve-metadata=identifier,flags \
       --entitlements key_recovery/entitlements-debug.plist \
       /Applications/WeChat.app
     open /Applications/WeChat.app
     ```
   - 请用户登录微信并翻看旧聊天触发全部分库加载 → 再次提取密钥 → 跑完 2.3 验证全部 `VALID`。
   - **立刻恢复官方原版微信**（无论是否成功都要恢复）：
     ```bash
     sudo rm -rf /Applications/WeChat.app
     sudo cp -a ~/wechat_backup_tmp/WeChat.original.app /Applications/WeChat.app
     codesign --verify --deep --strict /Applications/WeChat.app
     shasum -a 256 /Applications/WeChat.app/Contents/MacOS/WeChat
     open /Applications/WeChat.app
     ```
   - **说明**：恢复原版官方微信后，已提取到本地的 `all_keys.json` 依然完全有效，可随时离线解密。

2. **macOS ARM64 微信 ≥ 4.1.11 / 4.2.x 仍出现 `MISSING_KEY`（尤其 `message_1..N.db`）**：
   - 原因：新版 ARM64 微信（CommonCrypto / SQLCipher）在内存中可能仅保留展开或逆序的 AES-256 轮密钥，普通明文扫描器无法直接命中。
   - 处理顺序：
     1. 先确认用户已在微信中翻看过对应时间段的旧聊天；
     2. 编译并运行本仓库的 ARM64 轮密钥逆推扫描器（在临时调试签名期间）：
        ```bash
        clang -O2 -Wall -Wextra -Werror \
          -o key_recovery/find_wechat_database_keys \
          key_recovery/find_wechat_database_keys.c

        sudo ./key_recovery/find_wechat_database_keys \
          "$(pgrep -x WeChat)" \
          "<db_storage>" \
          ./recovered_keys.json
        ```
     3. 将 `recovered_keys.json` 补齐的条目合并到 `~/.wechat-cli/all_keys.json`（保持 `chmod 600`，合并过程中不打印明文密钥），重跑 2.3 校验；
     4. 如仍缺失，如实告知用户哪些分库缺密钥，征询用户选择补齐后再导，或显式使用 `--allow-incomplete` 导出已可读分库（清单会自动标注 `complete: false`）。

---

## 阶段 3：一键全量无损导出归档

运行本仓库的 `export_all_wechat.py`（自动执行稳定快照、SQLCipher 4 解密、仅已提交 WAL 重放、`PRAGMA quick_check`、流式归并排序、无损 ZIP 打包与 CRC/SHA-256 校验）：

```bash
# 导出全部单聊 + 全部群聊到带日期的新目录
.venv/bin/python export_all_wechat.py \
  "./wechat_archive_$(date +%Y%m%d)" \
  --db-dir "<db_storage>" \
  --keys-file ~/.wechat-cli/all_keys.json

# 可选参数：
#   --no-groups         仅导出单聊，跳过群聊
#   --exclude-service   跳过 weixin 和 gh_* 服务号
#   --allow-incomplete  某分库暂时无密钥时先导可读部分（自动标 complete=false）
```

---

## 阶段 4：独立只读验收（AI 完工前必跑）

导出完成后，执行深度只读校验脚本复验归档包、清单哈希、分库与会话条数求和、每个会话 `.jsonl` 的 SHA-256、时间单调序、64 位整数与 Zstd 解压往返一致性：

```bash
.venv/bin/python verify_archive.py --deep "./wechat_archive_$(date +%Y%m%d)"
```

如果阶段 2 在 macOS 上做过微信临时重签，最后额外再跑一次确认微信已回归官方原版：

```bash
codesign --verify --deep --strict /Applications/WeChat.app && echo "WeChat.app official signature OK"
```

---

## 最终产物说明（交还给用户）

校验全部 `PASSED` 后，目标归档目录中会包含 3 个文件：
1. **`wechat_full_archive_YYYYMMDD.zip`**：全量无损压缩归档包，解压后包含：
   - `direct/<显示名>__<微信号>.jsonl`：每个单聊一个独立 JSONL 文件（每行一条消息，按时间正序）
   - `groups/<群名>__<群ID>.jsonl`：每个群聊一个独立 JSONL 文件
   - `chats_index.json` 与 `manifest.json` 的归档内副本
2. **`chats_index.json`**：全部会话的条数、起止时间与各自 `.jsonl` 的 SHA-256 索引。
3. **`manifest.json`**：导出时间、完整性标记（`complete`）、各分库 `quick_check` 结果、消息类型统计与归档包 SHA-256。

> 以后想做**更新归档**时，直接重跑阶段 3 命令输出到新日期目录即可；若需要持续实时监听新消息，可切换到本仓库的 `./wx init` + `./wx watch`（或 `macos/build_app.sh` 开机常驻）。
