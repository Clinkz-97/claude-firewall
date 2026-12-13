<div align="center">
  <img src="ClaudeFirewall/wwwroot/app-icon.png" alt="Claude Firewall" width="84" height="84">
  <h1>Claude 防火墙（Claude Firewall）</h1>
  <p><strong>Windows 桌面端 Fail-Closed 进程级代理防火墙 · 专为 Claude Desktop 与 Claude CLI 打造</strong></p>
  <p>中文 | <a href="README_EN.md">English</a></p>
</div>

https://github.com/user-attachments/assets/ea69c49d-fc5b-4f8e-a487-01ca8b3a4d3f

---

> **免责与非官方声明**：本项目为**非官方第三方开源网络隔离工具**，与 Anthropic 无任何官方关联。应用图标仅作桌面识别用途。本工具只负责以确定性工程手段将受管客户端流量锁定在用户自备的代理出口上，不提供代理服务、不判定 IP 纯净度，也不对任何第三方平台账号状态作担保。

## 一、这是什么？

**Claude 防火墙**是一个运行在 Windows（x64）本机的开源桌面软件与看门狗服务，使用 **.NET 10 + WPF + WebView2 + WinDivert** 构建：

- **强制锁定代理出口**：将 **Claude Desktop**（经典版 / 商店版）与 **Claude CLI**（原生版 / npm / Scoop / WinGet / `@anthropic-ai/claude-agent-sdk` 子进程）的全部外网 TCP 流量改道至本机中转关口，再经由用户自备的 **SOCKS5 / HTTP CONNECT** 静态代理出站。
- **Fail-Closed 宁断不漏**：未配置代理、代理中断、点击暂停或主程序意外崩溃时，自动阻断可识别的 Claude 出站，**绝不退回本地直连**。
- **堵死主流旁路**：
  - 丢弃 Claude 的 IPv6 与非 DNS UDP（QUIC）流量；
  - 远端代理完成域名解析（提取 TLS SNI，兼容本机 TUN 假 IP `198.18.x.x`）；
  - 双防线拦截 Claude 试图连接本机代理软件（FlClash / Clash / Mihomo / v2ray / xray / sing-box 等 `127.0.0.1:7890`）或发送代理握手的逃逸尝试；
  - 原生 Win32 API（`NtQueryInformationProcess`）亚毫秒级识别进程命令行，普通 Node 进程本机回环耗时 5–10 ms，零误伤其他软件。
- **句柄级极速看门狗**：独立看门狗守候主程序进程句柄，主程序异常退出时几十毫秒内接管阻断并自动拉起，直到驱动恢复改道才平滑交还。
- **可验证的暖纸界面（浅/深双主题）**：实时白话结论（「没漏。」「漏了。」「代理不通。」）、7 项可折叠系统检查、主动自检、可展开逐条连接明细、多源出口 IP 与 Windows 时区错位只读提醒。
- **内置干净浏览器 & 20 分钟登录模式**：复用加密代理拉起隔离版 Google Chrome（内置禁 QUIC / 禁 DoH / 禁非代理 WebRTC UDP / 禁本地 DNS 解析参数），一键临时切换默认浏览器供 OAuth 回调，支持一键「立刻恢复」与崩溃重启自愈。

---

## 二、面向 AI 协作的产品形态（重要说明）

**本仓库仅提供完整源代码与文档，不提供预编译安装包（`.exe`），也不提供面向人工逐步点击的手动安装教程。**

本项目的默认使用方式是 **人机协作（AI-Assisted Deployment）**：由你调用本地编程 AI 助手阅读本仓库代码与文档，完成环境检查、编译、安装、代理配置与复核验证。

### 模型能力基线与双 AI 交叉复核

- **执行模型（AI-A）**：请使用**能力持平或强于 `DeepSeek V4.1 Flash 1017`** 的具备本地终端/文件操作能力的 AI 模型执行部署与环境配置。
- **复核模型（AI-B）**：所有关键环境处理（时区、DNS 泄漏、WebRTC 泄漏、防火墙驱动与看门狗核验）完成后，请务必交由**另一独立、能力相同或更强的 AI 模型**重新检查核验通过，切勿人工凭感觉自行配置。

---

## 三、AI 协作部署与验证全流程

请按以下顺序推进，每一步均建议交由你的 AI 助手执行并二次复核：

### 阶段 1：环境清理与前置准备

1. **【重点】彻底清理本机历史 Claude 残留**
   - 卸载已安装的 `Claude Desktop`、`Claude Code (CLI)`、`Claude for VS Code` 扩展。
   - 让 AI 全面清理残留目录、记忆、使用记录与缓存（包括但不限于 `%APPDATA%\Claude`、`%LOCALAPPDATA%\AnthropicClaude`、`%USERPROFILE%\.claude`、`%USERPROFILE%\.claude.json`、VS Code 扩展存储与临时文件），确保无任何残留。
2. **准备纯净静态代理节点**
   - 获取一个目标平台支持地区的纯净静态住宅 / ISP 代理节点（人数少、信誉高的静态机房 IP 亦可），记下 `SOCKS5` 或 `HTTP CONNECT` 的地址、端口与凭据。
   - **【重中之重】强烈推荐新加坡地区**：与东八区时区一致，日常使用电脑几乎无感，且对系统语言/字体等本地环境的额外依赖最低。
   - **关于中转 VPN / 本机代理**：若本地网络直连上述静态 ISP 代理不稳定，需先备好稳定的代理/VPN 通道；**注意**：若本机同时运行 FlClash / Clash 等工具，请务必关闭「系统代理」或做好分流，避免 Claude 试图连向 `127.0.0.1:7890` 被防火墙掐断，或导致静态代理陷入路由回环。
3. **基础环境就绪**
   - 安装 **Google Chrome**（本工具内置的「干净浏览器」仅认 Chrome，不回退 Edge）。
   - **【重中之重】** 将 Windows 系统时区调整为与出口一致的时区（如新加坡：`Singapore Standard Time`）。

### 阶段 2：双 AI 协作编译、安装与加固

4. **【重点】消除安全软件 / 第三方防火墙的静默拦截**
   - 在 AI 协助编译、安装与配置 Claude 防火墙的全过程中，**请关闭全部杀毒软件与第三方防火墙，或 100% 确认全程不存在任何对本应用、`WinDivert64.sys` 驱动与看门狗的拦截**。
   - **原因说明**：安全软件对内核驱动或常驻看门狗的静默拦截排查门槛极高，任何一处未察觉的拦截都可能导致防护失效或空窗，进而带来 20–200 美元级别的不可挽回损失。
5. **用 AI-A 编译部署并配置静态代理**
   - 将本仓库交给 **AI-A**（参考下方标准提示词），由其完成：
     - 使用 .NET 10 SDK 编译并构建部署程序；
     - 安装并启动 `ClaudeFirewall`，将步骤 2 的静态代理填入防火墙并测试通过；
     - **【重中之重】** 确认任务计划程序中的**开机自启**与**独立看门狗**均已开启且正常运行（确保进程意外中断时看门狗可即时接管断网并自动拉起主程序）；
     - 协助核查系统级 DNS 泄漏与 WebRTC UDP 泄漏配置。
6. **用 AI-B 独立复核**
   - 换用**另一独立且能力持平或更强的 AI-B**，只读核查：① 防火墙主程序、看门狗进程与 WinDivert 驱动均在运行；② 自检通过、主界面为绿灯「没漏。」；③ 时区一致无黄灯告警；④ 开机自启任务与看门狗任务状态正常。

### 阶段 3：干净浏览器一站式泄漏验收

7. **【重点】通过内置「干净浏览器」检测出口与泄漏**
   - 点击防火墙左栏的 **「干净浏览器」**（已内置禁 QUIC、禁 DoH、禁非代理 WebRTC UDP、`--host-resolver-rules` 禁止本地解析等参数）。
   - 依次访问以下检测站点核查 IP 纯净度、可信度、时区、DNS 泄漏与 WebRTC 泄漏，并交由能力持平或强于 `DeepSeek V4.1 Flash 1017` 的 AI 模型核验结果：
     - `https://ipok.io/t/claude-ip`
     - `https://ip.net.coffee/claude`
     - `https://checkcc.org`
   - 全部通过后再进入客户端安装与登录。

### 阶段 4：安装与登录 Claude Desktop & Claude Code (CLI)

8. **在防火墙绿灯运行下安装 Claude Desktop**
   - 确保防火墙处于绿灯「没漏。」后再下载并安装 Claude Desktop（避免安装结束瞬间客户端自动启动时直连外网）。
9. **使用「登录模式」登录 Desktop，并用完即刻恢复**
   - 点击防火墙 **「登录模式」**（临时把系统默认浏览器切换为干净 Chrome，默认 20 分钟自动回撤）。
   - 在 Claude Desktop 中点击登录，在弹出的干净 Chrome 窗口内完成 OAuth 登录。
   - **【必须立刻执行】登录完成后，立刻点击顶部横条的「立刻恢复」并关闭干净浏览器窗口！** 切勿等待 20 分钟自动到期，避免期间误用干净浏览器浏览其他网页导致隔离配置被污染。
10. **安装并登录 Claude Code (CLI)**
    - 安装 Claude Code CLI，在防火墙「设置」页确认已自动认出 CLI。
    - 再次开启 **「登录模式」** 完成 CLI 登录，确认防火墙明细显示 `Claude CLI` 全部走代理。
    - **【必须立刻执行】登录成功后再次立刻点击「立刻恢复」并关闭干净浏览器！**

> 关于已有账号与新账号的环境一致性实操备忘，请参阅 [`docs/environment-notes.md`](docs/environment-notes.md)。

---

### 给 AI 助手的标准协作提示词（可直接复制）

```text
请先阅读本仓库的 README.md、docs/产品需求文档.md 和 docs/开发计划.md，理解 Claude 防火墙的架构与安全边界。
然后按以下顺序协助我完成本机部署（每一步执行前先说明动作，严禁在运行中 Claude 进程存在时重启或替换防火墙驱动）：
1. 检查并帮我彻底清理本机所有残留的 Claude Desktop / Claude Code CLI / VS Code Claude 扩展与本地缓存目录。
2. 检查系统是否已安装 .NET 10 SDK 与 Google Chrome，确认 Windows 时区是否已设置为与我目标代理一致的地区（例如新加坡时区）。
3. 提醒并确认本机杀毒软件/第三方防火墙不会拦截本程序与 WinDivert64.sys 驱动。
4. 编译源码并部署安装 ClaudeFirewall，验证主程序、独立看门狗（--watchdog）、WinDivert 驱动、开机自启计划任务与本机中转端口均正常启动。
5. 引导我在界面中填入静态代理并确认「没漏。」绿灯，然后指导我通过内置「干净浏览器」核查 ipok.io/t/claude-ip、ip.net.coffee/claude、checkcc.org 的 IP 纯净度、DNS 与 WebRTC 泄漏情况。
6. 全部完成后输出一份只读核验清单，方便我交给第二个独立 AI 模型做交叉复核。
```

---

## 四、仓库结构

```text
.
├── ClaudeFirewall/             # 主程序（WPF + WebView2 + WinDivert 改道器 + 本机中转 + 看门狗 + 干净浏览器）
├── ClaudeFirewall.Setup/       # 安装、升级（含运行中 Claude 扫描拦截）与卸载程序源码
├── ClaudeFirewall.Tests/       # 离线单元测试套件（xUnit）
├── ClaudeFirewall.slnx         # .NET 10 解决方案文件
├── tools/                      # 构建脚本、探针工具、WinDivert 2.2.2 驱动文件
├── docs/
│   ├── 产品需求文档.md          # 完整功能需求、验收标准与非目标清单
│   ├── 开发计划.md              # 系统架构、版本演进与核心工程踩坑复盘
│   ├── 设计规范.md              # 暖纸设计系统与交互规范
│   └── environment-notes.md    # 账号与环境一致性社区实操备忘
├── 设计/
│   ├── 05-交互原型.html         # 离线单文件可交互 UI 原型
│   └── 设计系统/                # 完整设计令牌（tokens.css / tokens.json）与 17 个组件规范
├── LICENSE                     # MIT 开源协议
├── THIRD_PARTY_NOTICES.md      # 第三方组件与字体许可声明
├── README.md                   # 中文主文档
└── README_EN.md                # English Documentation
```

---

## 五、开源协议与第三方组件

- 本项目源码采用 **[MIT License](LICENSE)** 开源；第三方组件许可详见 **[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)**。
- **WinDivert**（`tools/windivert/`）：由 basil00 开发的 Windows 网络包拦截驱动，遵循 **LGPL v3 / GPL v2** 双许可协议。
- **离线字体**（`ClaudeFirewall/wwwroot/fonts/`）：`Noto Serif SC`、`Inter`、`JetBrains Mono` 均遵循 **SIL Open Font License 1.1** 开源许可。
