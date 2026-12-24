# kcp-over-tcp-desktop

独立的轻量级 **Windows 桌面管理客户端**（纯 Go、零 CGO、**不托管 `mihomo` / `clash.meta`**），用于配合 `kcp-over-tcp.exe` 提供：

- **Windows 系统代理一键开关**（写入 `HKCU\...\Internet Settings` 并调用 `wininet.dll` 即时生效，自动把 FakeTCP 服务器加入绕过列表，退出自动关闭）
- **内置轻量 Clash 风格分流路由器**（单 `mixed-port` `127.0.0.1:7897` 同时支持 HTTP/HTTPS CONNECT 与 SOCKS5）
  - 3 种模式实时切换：**规则分流 (Rule)** / **全局代理 (Global)** / **直连 (Direct)**
  - 4 种预设：**绕过大陆 (`bypass-cn`)** / **全局代理** / **仅自定义规则** / **全部直连**
  - 支持常见 Clash 规则语法：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`GEOIP,CN`
  - 可一键更新本地 `cn-cidr.txt` 大陆 IP 库
- **节点管理与延迟检测**（增删改查、批量导入、分组标签、端到端 HTTP 代理 / TCP 测速、`auto` 自动优选最低延迟节点）
- **原生 Windows 右下角系统托盘**（蓝/绿盾牌状态图标、右键菜单切换系统代理/分流模式/启停/开机自启/日志/目录/退出）
- **自定义应用图标**（内置抗锯齿 `favicon.ico` / `favicon.png` / `manifest.json`，Edge `--app=` 独立窗口标题栏与底部任务栏均显示品牌图标）

## 使用方式

1. 将 `kcp-over-tcp.exe` 放在 `kcp-over-tcp-desktop.exe` 同目录（或 `bin\` 目录，或在 UI「设置」中指定路径）。
2. 以**管理员权限**双击运行 `kcp-over-tcp-desktop.exe`（Windows 下 FakeTCP 防 RST 防火墙规则需要管理员权限；开启「开机自启」后可通过 `ONLOGON / HIGHEST` 计划任务静默驻留托盘）。
3. 在 **「节点管理」** 添加节点并点击 **「启动」**，再开启右上角 **「系统代理」** 即可使用。

## 从源码编译（零 CGO）

```bash
# Windows amd64 无黑框 GUI 程序
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -H=windowsgui" -o kcp-over-tcp-desktop.exe ./cmd/kcp-over-tcp-desktop

# Linux 开发调试
go build -o kcp-over-tcp-desktop ./cmd/kcp-over-tcp-desktop
```

## 开源许可

AGPL-3.0
