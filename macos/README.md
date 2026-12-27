# macOS 开机常驻守护进程（launchd + 最小完全磁盘访问权限）

直接通过 `launchd` 运行 Python 脚本访问 `~/Library/Containers/com.tencent.xinWeChat/` 时，macOS TCC 会拒绝读取权限；而给整个 `Terminal.app` 或 Python 解释器授予完全磁盘访问权限（FDA）范围又过大。

本目录通过编译一个极简无界面原生包装应用 `WeChatSync.app`（`LSBackgroundOnly=true`、`LSUIElement=true`），将完全磁盘访问权限**严格限定在这一个只读同步应用内**。

## 一键构建与安装

```bash
# 确保已完成 .venv 创建、依赖安装和 config.json 配置
chmod +x macos/build_app.sh
./macos/build_app.sh --install-plist
```

脚本会完成：
1. 编译 `macos/launcher.c` 并注入当前仓库路径、`.venv` Python 路径与 `config.json` 路径；
2. 生成无界面原生应用 `WeChatSync.app` 并执行本地签名；
3. 生成 `~/Library/LaunchAgents/local.wechat-archive-kit.sync.plist`（默认 `Umask=63` 即 `077`，保证新产生的数据文件仅当前用户可读）。

## 授权与启停管理

1. 打开 **系统设置 → 隐私与安全性 → 完全磁盘访问权限**，点击 `+` 添加本仓库下的 `WeChatSync.app` 并开启开关。
2. 加载并管理服务：

```bash
LABEL="local.wechat-archive-kit.sync"
PLIST="$HOME/Library/LaunchAgents/${LABEL}.plist"

launchctl bootstrap gui/$(id -u) "$PLIST"          # 首次加载并启动
launchctl kickstart -k gui/$(id -u)/"$LABEL"       # 重启服务
launchctl print gui/$(id -u)/"$LABEL"              # 查看 launchd 运行状态
launchctl bootout gui/$(id -u)/"$LABEL"            # 停止并卸载服务
```

> 若在未授予 FDA 时已加载服务，守护进程会自动每 10 秒重试读取检查并在 `data/status.json` 中记录状态；授权后无需重建配置，等待约 10 秒或执行 `kickstart` 即可自动开始同步。
