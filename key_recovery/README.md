# 数据库密钥提取与验真指南

> 本目录提供**只读页头验真脚本**（`verify_keys.py`）和针对 **macOS Apple Silicon 微信 4.x** 的 **SQLCipher 4 轮密钥逆推扫描器**（`find_wechat_database_keys.c`）。
>
> **安全底线**：
> - 密钥文件权限必须为 `0600`（仅本机当前用户可读），严禁提交到 Git 或在终端日志中打印明文密钥。
> - 如需临时对 `/Applications/WeChat.app` 重新签名以读取进程内存，**必须先完整备份原版 App 并校验 SHA-256**，提取完成后立刻恢复官方原版并通过 `codesign --verify --deep --strict /Applications/WeChat.app` 验证。

---

## 1. 标准提取流程（推荐优先）

1. **触发历史分库懒加载**：保持桌面微信处于登录状态，若 `db_storage/message/` 下存在 `message_1.db`、`message_2.db` 等多个历史分库，先在微信中搜索几个较早年份的关键词、并向上翻阅消息量最大的几个聊天，让微信把历史分库的解密上下文载入内存。
2. 使用开源 [`wechat-cli`](https://github.com/huohuoer/wechat-cli) 执行标准初始化（支持 macOS / Windows）：
   ```bash
   # 在独立临时 venv 中安装 wechat-cli
   git clone https://github.com/huohuoer/wechat-cli.git
   python3 -m venv .venv-keyinit
   .venv-keyinit/bin/pip install -e ./wechat-cli

   # macOS
   sudo .venv-keyinit/bin/wechat-cli init
   chmod 600 ~/.wechat-cli/all_keys.json
   ```
3. 运行本仓库的**零泄露验真脚本**，逐库确认每个分库真实可解：
   ```bash
   python3 key_recovery/verify_keys.py \
     --db-dir "<wechat_account_dir>/db_storage" \
     --keys-file ~/.wechat-cli/all_keys.json
   ```
   全部输出 `VALID` 即表示密钥完备，可直接进行导出或实时同步。

---

## 2. macOS Hardened Runtime 临时调试与原版恢复规范

若 `wechat-cli init` 或内存扫描器在 macOS 上报 `task_for_pid failed`（Hardened Runtime 拦截进程读取），按以下可逆流程操作：

```bash
# 1) 完整备份官方原版 WeChat.app 并记录主程序 SHA-256
mkdir -p ~/wechat_backup_tmp
cp -a /Applications/WeChat.app ~/wechat_backup_tmp/WeChat.original.app
shasum -a 256 /Applications/WeChat.app/Contents/MacOS/WeChat

# 2) 彻底退出微信（Cmd+Q），仅追加 get-task-allow 权限临时重签并启动
sudo codesign --force --sign - \
  --preserve-metadata=identifier,flags \
  --entitlements key_recovery/entitlements-debug.plist \
  /Applications/WeChat.app
open /Applications/WeChat.app

# 3) 登录微信并翻阅旧聊天触发分库加载，完成密钥提取与 verify_keys.py 校验

# 4) 彻底退出临时签名版微信，立即恢复官方原版并验签（无论成功失败都必须执行！）
sudo rm -rf /Applications/WeChat.app
sudo cp -a ~/wechat_backup_tmp/WeChat.original.app /Applications/WeChat.app
codesign --verify --deep --strict /Applications/WeChat.app
shasum -a 256 /Applications/WeChat.app/Contents/MacOS/WeChat
open /Applications/WeChat.app
```

> 恢复官方原版微信后，已提取到本地的 `all_keys.json` 依然持续有效，日常同步与导出全程**不需要**修改原版微信。

---

## 3. macOS ARM64 微信 4.x 缺失分库密钥恢复（`find_wechat_database_keys.c`）

### 背景原理

在 macOS ARM64 较新版本的微信 4.x（如 4.1.11+ / 4.2.x）中，CommonCrypto / SQLCipher 4 在进程内存中可能不再保留明文 32 字节原始 AES-256 密钥，而是仅保留展开后的解密轮密钥（且可能存在大小端转换、逆序轮密钥排列或中间轮 `InvMixColumns` 变换），导致常规明文扫描器漏掉 `message_1..N.db`。

`find_wechat_database_keys.c` 的做法：
1. 读取每个目标 `.db` 第 1 页的 16 字节 `salt`、首块密文 `page[16..32)` 和 IV `page[4016..4032)`；
2. **Pass 1**：扫描进程可读内存，精确定位所有 `salt` 缓冲区地址；
3. **Pass 2**：检查每个 `salt` 缓冲区前后邻域以及指向该 `salt` 的指针上下文（SQLCipher cipher context）；
4. 对每个 32 字节候选值，尝试原始密钥及 4 种 ARM64 AES-256 逆向密钥编排（`reverse_schedule` + `mix_columns` 组合），用 `CommonCrypto` 解密第 1 页前 16 字节并验证 SQLite 页头特征（`page_size=4096`、`reserve=80`、`0x40 0x20 0x20`）。

### 编译与使用

```bash
# 编译（macOS，需要 Xcode Command Line Tools）
clang -O2 -Wall -Wextra -Werror \
  -o key_recovery/find_wechat_database_keys \
  key_recovery/find_wechat_database_keys.c

# 自动扫描 contact.db 和全部 message_0..31.db（需临时调试签名 + sudo）
sudo ./key_recovery/find_wechat_database_keys \
  "$(pgrep -x WeChat)" \
  "<wechat_account_dir>/db_storage" \
  ./recovered_keys.json

# 或仅扫描指定缺失分库
sudo ./key_recovery/find_wechat_database_keys \
  "$(pgrep -x WeChat)" \
  "<wechat_account_dir>/db_storage" \
  ./recovered_keys.json \
  message/message_1.db message/message_2.db
```

提取完成后，可将 `recovered_keys.json` 中补齐的条目合并到 `~/.wechat-cli/all_keys.json`（保持 `chmod 600`），再运行 `key_recovery/verify_keys.py` 验真。
