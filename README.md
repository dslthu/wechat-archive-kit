# wechat-archive-kit

面向桌面版微信 4.x（`xwechat` / SQLCipher 4 架构）的**纯本地、只读**聊天记录提取与实时增量同步工具包。

支持两种使用方式：
- **一次性全量无损归档**：流式归并所有 `message_0..N.db` 分库及已提交 WAL 事务帧，按会话导出为无损 JSONL 压缩包（含完整原始数据库字段 `raw`、`chats_index.json`、`manifest.json`、CRC 与 SHA-256 校验）。
- **实时增量监听与 Agent CLI（`./wx`）**：仅解密新增已提交 WAL 页（`wal_fast` 毫秒级增量更新），持续写入本地 `inbox.sqlite`、按天 JSONL 流与单行可读日志，内置 Agent 已读游标（`./wx inbox --ack`），并配套 macOS `launchd` 无界面最小权限包装器。

---

## 核心特性与安全原则

1. **100% 本地只读**：始终先复制微信 `.db` 与 `-wal` 的稳定快照再离线解密，绝不以读写模式打开微信 `db_storage` 下的任何源文件，绝不请求消息中的远程 CDN 链接。
2. **仅重放已提交 WAL 帧**：严格校验 WAL generation salt 与 commit 标记（`db_size > 0`），自动忽略未提交尾部帧；当检测到 salt 轮转或 checkpoint 时自动回退完整刷新并自愈重试。
3. **无损保留 + 64 位整数保精度**：每条导出消息同时包含可读文本 `text`、解压后完整正文 `content`（支持 WCDB Zstd `CT=4` 自动解压）以及 `SELECT *` 全量原始列 `raw`（BLOB 以 `{"base64": "..."}` 无损保存），全链路使用 Python `json` 保持 `server_id` 等 64 位整数不失真。
4. **独立零冗余依赖**：核心解密、同步、导出与校验仅依赖 `pycryptodome` 与 `zstandard`（兼容 `wechat-cli` 的 `all_keys.json` 格式）。
5. **macOS 最小权限常驻**：提供 `macos/build_app.sh`，编译极简无界面原生 `WeChatSync.app` 供 `launchd` 常驻，将 macOS 完全磁盘访问权限（FDA）最小化限定在该只读同步应用内。
6. **macOS ARM64 4.x 轮密钥逆推工具**：附带 `key_recovery/find_wechat_database_keys.c` 与只读验真脚本 `key_recovery/verify_keys.py`，用于解决新版 ARM64 微信仅在内存中保留展开/逆序 AES-256 轮密钥导致常规扫描器漏库的问题。
7. **AI Agent 可直接执行手册**：提供 [`docs/AI_EXPORT_PLAYBOOK.md`](docs/AI_EXPORT_PLAYBOOK.md)，可直接交给 Antigravity、Claude Code、Codex、Cursor 等本地 AI 助手按步骤完成探测、验真、全量导出与校验。

---

## 工作流架构

```mermaid
flowchart LR
    subgraph WeChat["本机微信 4.x (只读源，永不修改)"]
        DB["contact.db / message_0..N.db"]
        WAL["*-wal (已提交事务帧)"]
    end

    subgraph Mirror["DecryptedMirror (稳定快照 + 增量 WAL 解密)"]
        SNAP["稳定副本拷贝"]
        DEC["SQLCipher 4 页解密\n(wal_fast / full)"]
    end

    subgraph Modes["两种输出模式"]
        SYNC["wechat_sync.py (实时守护 / CLI)\n→ data/inbox.sqlite\n→ data/feed/YYYY-MM-DD.jsonl\n→ data/latest.log\n→ Agent 已读游标"]
        EXPORT["export_all_wechat.py (一次性全量归档)\n→ wechat_full_archive_YYYYMMDD.zip\n→ chats_index.json\n→ manifest.json"]
    end

    VERIFY["verify_archive.py --deep\n(CRC / SHA-256 / Zstd 往返验真)"]

    DB --> SNAP
    WAL --> SNAP
    SNAP --> DEC
    DEC --> SYNC
    DEC --> EXPORT
    SYNC -- "export-archive" --> VERIFY
    EXPORT --> VERIFY
```

---

## 目录结构

```text
wechat-archive-kit/
├── wechat_crypto.py          # 独立 SQLCipher 4 页解密、已提交 WAL 解析、Zstd 解压核心
├── wechat_sync.py            # 实时 WAL 增量同步引擎、后台监听与 Agent CLI
├── wx                        # 命令行快捷入口（自动定位 .venv/bin/python）
├── export_all_wechat.py      # 一次性全量无损分会话归档导出脚本
├── verify_archive.py         # 独立只读归档完整性与往返校验脚本
├── config.example.json       # 配置文件模板（本地复制为 config.json，已在 .gitignore 中忽略）
├── requirements.txt          # Python 依赖（pycryptodome, zstandard）
├── docs/
│   └── AI_EXPORT_PLAYBOOK.md # 给本地 AI 编程助手的端到端通用操作手册
├── key_recovery/
│   ├── README.md             # 密钥提取、验真、macOS 原版微信恢复规范与 ARM64 轮密钥说明
│   ├── verify_keys.py        # 零密钥泄露的 SQLCipher 页头验真脚本
│   ├── find_wechat_database_keys.c # macOS ARM64 微信 4.x 盐值锚定 + AES-256 轮密钥逆推扫描器
│   └── entitlements-debug.plist    # 临时调试重签用最小 entitlements
├── macos/
│   ├── README.md             # macOS launchd 常驻与最小 FDA 权限配置说明
│   ├── launcher.c            # 无界面原生 Mach-O 启动器源码
│   ├── build_app.sh          # 一键编译 WeChatSync.app 并生成 launchd plist
│   └── launchd.plist.template
└── tests/
    └── test_core.py          # 合成 SQLCipher 4 DB + WAL 端到端离线测试套件
```

---

## 快速开始

### 1. 安装运行环境（Python >= 3.10）

```bash
git clone https://github.com/dslthu/wechat-archive-kit.git
cd wechat-archive-kit

python3 -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install -r requirements.txt
chmod +x wx macos/build_app.sh
```

### 2. 提取并验真本地数据库密钥

密钥提取流程详见 [`key_recovery/README.md`](key_recovery/README.md)。标准流程使用 [`wechat-cli`](https://github.com/huohuoer/wechat-cli) 提取 `~/.wechat-cli/all_keys.json`（权限 `0600`），随后执行零泄露验真：

```bash
.venv/bin/python key_recovery/verify_keys.py \
  --db-dir "<wechat_account_dir>/db_storage" \
  --keys-file ~/.wechat-cli/all_keys.json
```

> 若在 macOS Apple Silicon 微信 4.1.11+ / 4.2.x 上遇到 `message_1..N.db` 缺密钥，可使用 [`key_recovery/find_wechat_database_keys.c`](key_recovery/find_wechat_database_keys.c) 进行 ARM64 轮密钥逆推补齐，详见 [`key_recovery/README.md`](key_recovery/README.md)。

### 3. 创建本地配置

```bash
cp config.example.json config.json
```

编辑 `config.json`，填入你的本机微信账号目录与密钥路径：
- `wechat_account_dir`：例如 macOS 下 `~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/<wxid_xxxx>`
- `keys_file`：例如 `~/.wechat-cli/all_keys.json`
- `own_username`：可留空（自动从 `wechat_account_dir` 目录名推断）
- `include_all_direct_chats`：默认 `true`（自动纳入全部私聊，新增单聊自动追踪）
- `include_all_groups`：默认 `false`（仅监听 `include_groups` 白名单群聊；设为 `true` 则监听全部群聊）

> 正在运行的 `watch` 守护进程会自动检测 `config.json` 修改时间并**热重载配置**，无需重启。

---

## 使用方式 A：一次性全量无损归档

适合定期做离线备份或迁移：

```bash
# 导出全部单聊 + 全部群聊到新目录（自动校验 ZIP CRC 与 SHA-256）
.venv/bin/python export_all_wechat.py "./wechat_archive_$(date +%Y%m%d)"

# 常用选项：
#   --no-groups         仅导出单聊，跳过群聊
#   --exclude-service   跳过 weixin 与 gh_* 服务号
#   --allow-incomplete  某分库缺密钥时先导出可读部分，并在 manifest 中标注 complete=false

# 独立只读深度验收（逐会话复算 JSONL SHA-256、时间顺序、64位整数与 Zstd 往返解压）
.venv/bin/python verify_archive.py --deep "./wechat_archive_$(date +%Y%m%d)"
```

归档目录包含 3 个文件：
1. `wechat_full_archive_YYYYMMDD.zip`：内含 `direct/<显示名>__<微信号>.jsonl`、`groups/<群名>__<群ID>.jsonl` 以及索引/清单副本；
2. `chats_index.json`：所有会话的条数、起止时间与各自 `.jsonl` 的 SHA-256；
3. `manifest.json`：导出时间、`complete` 标记、分库 `PRAGMA quick_check` 结果、消息类型分布与归档包 SHA-256。

---

## 使用方式 B：实时增量同步与 Agent CLI（`./wx`）

适合配合本地 AI Agent 持续读取新消息、检索历史上下文或开机常驻同步：

```bash
# 1. 初始化水位（默认拉取今日 00:00 起的消息；也可用 --now 仅建水位或 --since YYYY-MM-DD）
./wx init

# 2. 按需回填全部历史分库（幂等去重，流式低内存）
./wx backfill --all --include-archive-dbs

# 3. 常用查询与同步命令
./wx status                   # 查看守护进程、监听范围与消息总量
./wx sync --show              # 立即执行一次增量同步并打印新消息
./wx inbox                    # 查看自上次 Agent 游标以来的全部未读新消息
./wx inbox --ack              # 查看未读消息并推进已读游标
./wx inbox --sync --ack       # 立即同步一次并读取未读消息
./wx today                    # 查看今日全部已同步消息
./wx recent --limit 30        # 查看最近 30 条消息（支持 --chat / --group-only / --direct-only / --json）
./wx search "关键词"           # 按正文、会话名或发送人检索（支持 --chat / --json）
./wx chats                    # 查看已追踪会话列表
./wx groups --query "关键词"   # 搜索群聊 ID（便于加入 config.json 白名单）
./wx export-archive ./snap    # 将当前 inbox.sqlite 导出为无损分会话 ZIP 归档
```

### macOS 开机常驻（launchd）

如需开机后台自动监听（默认每 2 秒检查一次 DB/WAL 变化，无变化时零解密开销）：

```bash
./macos/build_app.sh --install-plist
```

随后在 **系统设置 → 隐私与安全性 → 完全磁盘访问权限** 中添加 `WeChatSync.app` 并执行 `launchctl bootstrap`，详细步骤见 [`macos/README.md`](macos/README.md)。

---

## 使用方式 C：交给本地 AI 助手自动执行

直接把 [`docs/AI_EXPORT_PLAYBOOK.md`](docs/AI_EXPORT_PLAYBOOK.md) 发给你的本地 AI 编程助手（Antigravity / Claude Code / Codex / Cursor 等），让它严格按阶段完成环境探测、密钥验真、全量导出与深度验收。

---

## 运行离线测试套件

本仓库提供完整的合成 SQLCipher 4 加密数据库与 WAL 端到端单元测试（完全离线，不接触任何真实微信数据）：

```bash
.venv/bin/python -m unittest discover -s tests -v
```

测试覆盖：
- SQLCipher 4 加密页解密与页头验真（含错密钥、缺密钥检测）；
- `wal_fast` 增量 WAL 帧补丁与**未提交 WAL 帧严格忽略**；
- `wechat_sync.py` 全命令链路（`init`、`sync`、`inbox --ack`、`search`、`backfill --all --include-archive-dbs`、`export-archive`）；
- `export_all_wechat.py` 多分库归并、Zstd 解压、64 位 `server_id` 精度保留与 `--allow-incomplete` 诚实标记；
- `verify_archive.py --deep` 完整哈希与内容往返验证。

---

## 致谢与声明

- 致谢开源项目 [`huohuoer/wechat-cli`](https://github.com/huohuoer/wechat-cli) 与 `wechat-decrypt` 在微信 4.x SQLCipher 结构分析与标准密钥初始化流程上的社区工作。
- 本项目仅用于个人合法备份、归档与离线检索**自己本机设备上已存在的聊天记录**。请妥善保管本地密钥与导出文件，切勿将任何个人数据或密钥上传到公共仓库。
- License: [MIT](LICENSE)
