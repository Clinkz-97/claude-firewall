<div align="center">
  <img src="ClaudeFirewall/wwwroot/app-icon.png" alt="Claude Firewall" width="84" height="84">
  <h1>Claude Firewall</h1>
  <p><strong>Fail-Closed Process-Level Proxy Firewall for Windows — Built for Claude Desktop &amp; Claude CLI</strong></p>
  <p><a href="README.md">中文</a> | English</p>
</div>

https://github.com/user-attachments/assets/bfb0462d-481f-47bb-9188-4f36584b2728

---

> **Disclaimer**: This is an **unofficial third-party open-source network isolation tool** with no affiliation with Anthropic. The desktop icon is used solely for local visual recognition. This tool strictly enforces deterministic proxy routing for managed clients; it does not provide proxy servers, does not certify IP reputation, and makes no guarantees regarding third-party platform account standing.

## 1. Overview

**Claude Firewall** is a local Windows (x64) desktop firewall and watchdog utility built with **.NET 10 + WPF + WebView2 + WinDivert**:

- **Strict Proxy Pinning**: Forces all outbound TCP traffic from **Claude Desktop** (classic & Store builds) and **Claude CLI** (native, npm, Scoop, WinGet, and `@anthropic-ai/claude-agent-sdk` subprocesses) through a local gateway to your own **SOCKS5 / HTTP CONNECT** static proxy.
- **Fail-Closed by Default**: If no proxy is configured, the proxy goes down, the firewall is paused, or the main process crashes, recognized Claude outbound traffic is immediately dropped—**never falling back to direct internet**.
- **Bypass Hardening**:
  - Drops Claude IPv6 and non-DNS UDP (QUIC) traffic;
  - Extracts TLS SNI and delegates DNS resolution to the remote proxy (compatible with local TUN fake-IP ranges such as `198.18.x.x`);
  - Dual-layer defense blocking Claude from escaping through local proxy software (`127.0.0.1:7890` FlClash / Clash / Mihomo / v2ray / xray / sing-box) or loopback proxy handshakes;
  - Sub-millisecond process command-line inspection via native Win32 `NtQueryInformationProcess`, preserving ~5–10 ms loopback latency for normal Node.js processes with zero interference on other apps.
- **Handle-Monitored Watchdog**: A standalone watchdog monitors the main process handle directly, taking over traffic blocking within tens of milliseconds on unexpected termination and automatically relaunching the main process—handing control back only after WinDivert is actively diverting again.
- **Verifiable Warm-Paper UI (Light & Dark)**: Plain-language verdict, 7 collapsible system checks, active self-check probe, expandable connection table, multi-source exit IP probe, and read-only Windows timezone mismatch alerts.
- **Built-in Clean Browser & 20-Minute Login Mode**: Reuses the DPAPI-encrypted proxy to launch an isolated Google Chrome profile (`--disable-quic`, `--disable-features=DnsOverHttps`, `--webrtc-ip-handling-policy=disable_non_proxied_udp`, `--host-resolver-rules`) and temporarily handles OAuth browser redirects with one-click instant restore and crash recovery.

---

## 2. AI-Collaborative Distribution Model

**This repository ships source code and documentation only—no prebuilt `.exe` installer and no manual click-by-click setup tutorial are provided.**

The intended workflow is **AI-Assisted Deployment**: let your local coding AI agent read the source code and documentation to inspect your environment, compile, deploy, configure, and audit the setup.

### Model Baseline & Dual-AI Cross-Verification

- **Execution Model (AI-A)**: Use an AI model **on par with or stronger than `DeepSeek V4.1 Flash 1017`** with local shell and file access to perform installation and environment setup.
- **Verification Model (AI-B)**: After configuration (timezone, DNS/WebRTC leak checks, firewall driver, watchdog, and auto-start), have a **second independent AI model of equal or greater capability** audit and verify every step. Do not rely on ad-hoc manual guesswork.

---

## 3. Recommended AI-Assisted Deployment Workflow

### Phase 1: Clean Slate & Prerequisites

1. **[Critical] Remove All Prior Claude Traces**
   - Uninstall existing `Claude Desktop`, `Claude Code (CLI)`, and `Claude for VS Code` extensions.
   - Have your AI thoroughly clean all residual config, memory, history, and cache directories (including `%APPDATA%\Claude`, `%LOCALAPPDATA%\AnthropicClaude`, `%USERPROFILE%\.claude`, `%USERPROFILE%\.claude.json`, and VS Code extension caches).
2. **Prepare a Clean Static Residential / ISP Proxy**
   - Obtain a clean static residential/ISP proxy in a supported region (or a low-noise static datacenter IP) with `SOCKS5` or `HTTP CONNECT` credentials.
   - **[Top Priority] Singapore is strongly recommended** for UTC+8 users: minimal disruption to daily PC usage and minimal locale/font friction.
   - **Note on Upstream VPN / Local Proxy Tools**: If your local network needs a VPN/tunnel to reach the static ISP proxy reliably, ensure it stays stable. If running FlClash / Clash alongside Claude Firewall, **turn off System Proxy or configure split routing** so Claude never hits `127.0.0.1:7890` (which Claude Firewall intentionally blocks) and the proxy never enters a routing loop.
3. **System Preparation**
   - Install **Google Chrome** (Clean Browser strictly requires Chrome and will not fall back to Edge).
   - **[Top Priority]** Set Windows timezone to match your proxy exit region (e.g., `Singapore Standard Time`).

### Phase 2: Dual-AI Build, Deployment & Hardening

4. **[Critical] Eliminate Antivirus / Third-Party Firewall Interference**
   - During installation and configuration, **disable all antivirus software and third-party firewalls, or confirm with 100% certainty that nothing silently intercepts `ClaudeFirewall.exe`, `WinDivert64.sys`, or the watchdog**.
   - **Why**: Diagnosing silent driver/watchdog interception across third-party security suites is error-prone; any missed block can create an unguarded window and result in an irreversible USD 20–200 loss.
5. **Deploy with AI-A**
   - Hand this repository to **AI-A** (using the prompt template below) to build with the .NET 10 SDK, install `ClaudeFirewall`, configure your static proxy, verify **Auto-Start** and **Watchdog** tasks are active and resilient, and check OS-level DNS & WebRTC leak settings.
6. **Independent Audit with AI-B**
   - Have a **second independent AI-B** verify read-only: main process + watchdog + WinDivert driver running, self-check passing (green verdict), timezone aligned, and scheduled tasks active.

### Phase 3: Clean Browser Leak Verification

7. **[Critical] Verify Exit Hygiene via Built-in Clean Browser**
   - Launch **Clean Browser** from the firewall UI (which enforces anti-QUIC, anti-DoH, anti-WebRTC UDP, and remote-DNS Chrome flags).
   - Inspect IP reputation, timezone, DNS leaks, and WebRTC leaks on:
     - `https://ipok.io/t/claude-ip`
     - `https://ip.net.coffee/claude`
     - `https://checkcc.org`
   - Have an AI model on par with or stronger than `DeepSeek V4.1 Flash 1017` verify all checks pass cleanly.

### Phase 4: Client Installation & OAuth Sign-In

8. **Install Claude Desktop While Firewall Is Green**
   - Keep Claude Firewall running and green before running the Claude Desktop installer so its automatic first launch is immediately protected.
9. **Sign In via "Login Mode" — Restore Immediately After**
   - Toggle **Login Mode** in the firewall UI (temporarily sets Clean Chrome as the default browser for OAuth).
   - Sign in through Claude Desktop via the Clean Chrome popup.
   - **[Mandatory] Immediately click "Restore Now" (立刻恢复) and close Clean Chrome right after sign-in completes.** Do not wait out the 20-minute timer, to prevent accidental everyday browsing from polluting the isolated Chrome profile.
10. **Install & Sign In to Claude Code (CLI)**
    - Install Claude Code CLI and confirm it appears under Firewall Settings.
    - Toggle **Login Mode** again to complete CLI OAuth login, verify `Claude CLI` traffic routes through the proxy in the connection table, then **immediately click "Restore Now" and close Clean Chrome**.

> For additional community environment-consistency notes (Chinese), see [`docs/environment-notes.md`](docs/environment-notes.md).

---

### Ready-to-Paste Prompt for Your AI Coding Agent

```text
Please read README_EN.md (or README.md), docs/产品需求文档.md, and docs/开发计划.md to understand Claude Firewall's architecture and safety boundaries.
Then guide and assist me through local deployment in order (explain each step before executing; never stop or restart a running firewall/driver while any Claude process is running):
1. Inspect and thoroughly clean all residual Claude Desktop / Claude Code CLI / VS Code Claude extension installations, configs, and caches.
2. Verify .NET 10 SDK and Google Chrome are installed, and verify Windows timezone matches my target static proxy region (e.g., Singapore Standard Time).
3. Remind me to confirm antivirus/third-party firewalls are disabled or will not silently intercept ClaudeFirewall.exe, WinDivert64.sys, or the watchdog.
4. Build from source and install ClaudeFirewall; verify the main process, standalone watchdog (--watchdog), WinDivert driver, auto-start task, and local gateway port are all healthy.
5. Guide me to configure my static proxy, verify green status, and audit ipok.io/t/claude-ip, ip.net.coffee/claude, and checkcc.org inside the built-in Clean Browser for IP reputation, DNS leaks, and WebRTC leaks.
6. Output a concise read-only verification report so I can pass it to a second independent AI model for cross-audit.
```

---

## 4. Repository Structure

```text
.
├── ClaudeFirewall/             # Main app (WPF + WebView2 + WinDivert redirector + Gateway + Watchdog + Clean Browser)
├── ClaudeFirewall.Setup/       # Installer, safe upgrader (fail-closed running-Claude check), and uninstaller source
├── ClaudeFirewall.Tests/       # Offline xUnit test suite
├── ClaudeFirewall.slnx         # .NET 10 solution file
├── tools/                      # Build scripts, diagnostic probes, WinDivert 2.2.2 driver files
├── docs/                       # Desensitized PRD, architecture & engineering post-mortems, design spec, env notes
├── 设计/                        # Warm Paper interactive HTML prototype & complete design system tokens/components
├── LICENSE                     # MIT License
├── THIRD_PARTY_NOTICES.md      # Third-party component & font license notices
├── README.md                   # Chinese Documentation
└── README_EN.md                # English Documentation
```

---

## 5. License & Third-Party Notices

- Source code in this repository is licensed under the **[MIT License](LICENSE)**; see **[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)** for third-party licenses.
- **WinDivert** (`tools/windivert/`): Dual-licensed under **GNU LGPL v3 / GNU GPL v2**.
- **Bundled Offline Fonts** (`ClaudeFirewall/wwwroot/fonts/`): `Noto Serif SC`, `Inter`, and `JetBrains Mono` are licensed under **SIL Open Font License 1.1**.
