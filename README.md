# Pinnace Desktop

跨平台（**Windows** + **macOS**）远程桌面客户端，用于连接并流畅控制安装了 [PinnaceHost](https://github.com/hiouttime/PinnaceHost) 的 Mac。

## 核心能力

- **100% 原生协议兼容**：直接复用 `PinnaceHost` 开源的 `pinnace-core` / `pinnace-ffi`（Apache-2.0），支持 TLS 1.3 后量子混合密钥交换 (`X25519MLKEM768`)、QUIC 低延迟传输与 TCP 自动回退。
- **硬件加速视频 + 系统声音**：HEVC（macOS VideoToolbox / Windows D3D11VA 硬解 + 自动软解兜底）与 AAC-ELD 48kHz 立体声实时同步。
- **桌面级键鼠与剪贴板**：支持窗口拉伸自动调整 Mac 虚拟屏分辨率、Windows `Ctrl ↔ ⌘` 快捷键互换、中文输入法直通、双向剪贴板同步、远程解锁黑屏 Mac。
- **全方式连接**：支持局域网自动发现（`_pinnace._tcp`）与手动 IP 直连、**Cloudflare 跨网远控**（OAuth PKCE 登录 / API Token + D1 信箱 + Realtime TURN + P2P 打洞，与 Mac 端 PinnaceHost 原生互通）、以及内置用户态 **Tailscale / Headscale**（免装系统 VPN）。

## 使用方法

### 1. 被控端 Mac 准备
1. 在被控 Mac 上安装并运行 `PinnaceHost.app`，按向导授予「辅助功能」「屏幕录制」「系统音频」权限。
2. 首次连接前，点击被控 Mac 顶部菜单栏的 **Pinnace Host** 图标 → 打开「添加设备 / 配对」窗口。

### 2. 控制端（macOS 本地编译 / 运行）
```bash
brew install rust ffmpeg pkg-config
cargo run --release -p pinnace-desktop
```
打包成可双击运行的 `.app`：
```bash
chmod +x scripts/bundle-macos.sh
./scripts/bundle-macos.sh
open dist/PinnaceDesktop.app
```

### 3. 控制端（Windows 打包）
- **推荐方式（免配环境）**：将本仓库推送到 GitHub，在 **Actions** 页面运行 `Build macOS & Windows` 工作流，即可直接下载打包好的 `PinnaceDesktop-windows-x64.zip`（已内置 `pinnace-desktop.exe` 与全部 FFmpeg DLL，解压双击即可运行）。
- **本地编译方式**：安装 Rust（MSVC 工具链）并下载 BtbN `ffmpeg-n7.1-latest-win64-gpl-shared-7.1.zip`，设置环境变量 `FFMPEG_DIR` 指向解压目录，运行 `cargo build --release -p pinnace-desktop`，并将 `%FFMPEG_DIR%\bin\*.dll` 复制到 `pinnace-desktop.exe` 同目录。

## 许可证

Apache License 2.0，详见 [LICENSE](LICENSE)。
