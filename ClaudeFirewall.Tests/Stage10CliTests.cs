using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Cli;
using ClaudeFirewall.Core.Net;
using Xunit;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 独立的 CLI 侧加固测试（含第一轮审查修复全部回归用例）：
///   1. 堵死 127.0.0.0/8 本机代理逃生口（进程名单 + 流式异步首帧闸门：拆包/粘包/延迟 >300ms）与 10 分钟黄灯提醒；
///   2. 监听表按 LocalAddr 精确/通配/双栈 [::] 分层，局域网监听不遮蔽本机代理；
///   3. 修正常 Node 进程误报黄灯；命令行缓存补出生时间；统一桌面版/商店版/内置组件路径；覆盖 claude-agent-sdk 与 .local\bin；
///   4. 修低-1（包管理器装包不误伤，且防 --title / --require= / npx / exec / dlx 绕过）；
///   5. 安装器在安装/升级前拦截运行中 Claude（含 Node 扫描 Fail-Closed、JSON 多行解析、首装/升级断网口径区分）。
/// </summary>
public sealed class Stage10CliTests
{
    // ── 1. 本机代理进程与代理握手识别 ──────────────────────────

    [Theory(DisplayName = "本机代理进程识别：常见代理软件（含空格和无分隔符变体）命中，普通进程不误伤")]
    [InlineData("FlClashCore.exe", true)]
    [InlineData("FlClash.exe", true)]
    [InlineData("Clash for Windows.exe", true)]
    [InlineData("Clash Verge.exe", true)]
    [InlineData("clash-verge.exe", true)]
    [InlineData("ClashMeta.exe", true)]
    [InlineData("ClashN.exe", true)]
    [InlineData("ClashParty.exe", true)]
    [InlineData("mihomo.exe", true)]
    [InlineData("mihomo-windows-amd64.exe", true)]
    [InlineData("v2rayN.exe", true)]
    [InlineData("xray.exe", true)]
    [InlineData("sing-box.exe", true)]
    [InlineData("nekoray_core.exe", true)]
    [InlineData("ShadowsocksR-dotnet4.0.exe", true)]
    [InlineData("claude.exe", false)]
    [InlineData("ClaudeFirewall.exe", false)]
    [InlineData("node.exe", false)]
    [InlineData("FellowsBot.exe", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void 本机代理进程识别准确(string? processName, bool expected)
        => Assert.Equal(expected, Gateway.IsKnownLocalProxyProcess(processName));

    [Theory(DisplayName = "本机 HTTP 代理握手（CONNECT 与绝对地址转发）会被认出来，普通回调不误拦")]
    [InlineData("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n", true)]
    [InlineData("GET http://api.anthropic.com/v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n", true)]
    [InlineData("POST https://api.anthropic.com/v1/messages HTTP/1.1\r\n\r\n", true)]
    [InlineData("GET /callback?code=abc123 HTTP/1.1\r\nHost: 127.0.0.1:54321\r\n\r\n", false)]
    [InlineData("GET /ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n", false)]
    [InlineData("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n\r\n", false)]
    public void 本机HTTP代理握手识别(string payload, bool expected)
    {
        var bytes = Encoding.ASCII.GetBytes(payload);
        Assert.Equal(expected, Gateway.LooksLikeProxyRequest(bytes, out _));
    }

    [Fact(DisplayName = "本机 SOCKS5（含粘包/管线化）/ SOCKS4 握手会被认出，普通二进制或 TLS 不误判")]
    public void 本机SOCKS握手识别()
    {
        Assert.True(Gateway.LooksLikeProxyRequest(new byte[] { 0x05, 0x01, 0x00 }, out var k5));
        Assert.Contains("SOCKS5", k5);
        Assert.True(Gateway.LooksLikeProxyRequest(new byte[] { 0x05, 0x02, 0x00, 0x02 }, out _));

        // SOCKS5 greeting + 后续 CONNECT 请求帧粘在一起发（pipelining）也必须命中。
        var pipelinedSocks5 = new byte[] { 0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB };
        Assert.True(Gateway.LooksLikeProxyRequest(pipelinedSocks5, out _));

        // 拆成单字节时返回 NeedMore，不急着放行。
        Assert.Equal(Gateway.ProxyInspectResult.NeedMore, Gateway.ClassifyProxyPrefix(new byte[] { 0x05 }, out _));
        Assert.Equal(Gateway.ProxyInspectResult.NeedMore, Gateway.ClassifyProxyPrefix(Encoding.ASCII.GetBytes("CONN"), out _));
        Assert.Equal(Gateway.ProxyInspectResult.NeedMore, Gateway.ClassifyProxyPrefix(Encoding.ASCII.GetBytes("GET htt"), out _));
        Assert.Equal(Gateway.ProxyInspectResult.NotProxy, Gateway.ClassifyProxyPrefix(Encoding.ASCII.GetBytes("GET /ws"), out _));

        // SOCKS4 CONNECT to 1.1.1.1:443 with empty userid
        Assert.True(Gateway.LooksLikeProxyRequest(new byte[] { 0x04, 0x01, 0x01, 0xBB, 1, 1, 1, 1, 0x00 }, out var k4));
        Assert.Contains("SOCKS4", k4);

        // 普通二进制 IPC 与 TLS ClientHello 不误判
        Assert.False(Gateway.LooksLikeProxyRequest(new byte[] { 9, 8, 7, 6 }, out _));
        Assert.False(Gateway.LooksLikeProxyRequest(new byte[] { 0x16, 0x03, 0x01, 0x00, 0x05 }, out _));
    }

    [Fact(DisplayName = "监听表按精确 127.0.0.1 → 通配 0.0.0.0 → 双栈 [::] 查，局域网监听不进表不遮蔽代理")]
    public void 本机监听表优先级与双栈回退()
    {
        var listen4 = new Dictionary<(uint Addr, ushort Port), int>
        {
            [(0x7F000002u, 7890)] = 200, // 精确绑在 127.0.0.2
            [(0u, 8080)] = 300,          // 通配 0.0.0.0:8080
        };
        var listen6 = new Dictionary<ushort, int>
        {
            [7890] = 7120,               // 双栈 [::]:7890（例如 FlClashCore）
            [8080] = 999,
        };

        // 127.0.0.1:7890 不会错命中 127.0.0.2，而是落到双栈 [::]:7890 的 FlClashCore。
        Assert.True(ProcessTable.SelectLoopbackListener(listen4, listen6, 0x7F000001u, 7890, out var pid1));
        Assert.Equal(7120, pid1);

        // 127.0.0.2:7890 优先命中精确绑定的进程。
        Assert.True(ProcessTable.SelectLoopbackListener(listen4, listen6, 0x7F000002u, 7890, out var pid2));
        Assert.Equal(200, pid2);

        // 127.0.0.1:8080 优先命中 IPv4 0.0.0.0。
        Assert.True(ProcessTable.SelectLoopbackListener(listen4, listen6, 0x7F000001u, 8080, out var pid3));
        Assert.Equal(300, pid3);

        // 网络字节序 127.0.0.1 (0x0100007F) 翻成主机字节序 0x7F000001。
        Assert.Equal(0x7F000001u, ProcessTable.SwapAddress(0x0100007Fu));
    }

    [Fact(DisplayName = "Given 本机监听进程是 FlClashCore_When Claude 连向该本机端口_Then 立刻掐断且对方收不到任何连接")]
    public async Task 连向本机代理进程端口会被立刻掐断()
    {
        var fakeProxy = new TcpListener(IPAddress.Loopback, 0);
        fakeProxy.Start();
        var fakeProxyPort = ((IPEndPoint)fakeProxy.LocalEndpoint).Port;
        var accepted = 0;
        var acceptCts = new CancellationTokenSource();
        var acceptTask = Task.Run(async () =>
        {
            try
            {
                using var _ = await fakeProxy.AcceptTcpClientAsync(acceptCts.Token);
                Interlocked.Increment(ref accepted);
            }
            catch
            {
            }
        });

        var clientPort = (ushort)FreePort();
        var records = new ConcurrentQueue<ConnectionRecord>();
        var flows = new FlowTable();
        flows.Upsert(new Flow(0x7F000001, clientPort, 0x7F000001, (ushort)fakeProxyPort, "Claude CLI"));

        using var gateway = new Gateway(
            0,
            flows,
            () => null,
            records.Enqueue,
            _ => { },
            listenerNameProvider: (addr, port) => addr == 0x7F000001u && port == fakeProxyPort ? "FlClashCore.exe" : null);
        gateway.Start();

        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, clientPort));
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, gateway.Port));

            var buf = new byte[16];
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var read = 0;
            try
            {
                read = await socket.ReceiveAsync(buf, SocketFlags.None, readCts.Token);
            }
            catch (SocketException)
            {
            }

            Assert.Equal(0, read);
            await WaitUntilAsync(() => !records.IsEmpty, TimeSpan.FromSeconds(2));
            Assert.True(records.TryDequeue(out var first));
            Assert.Equal(0, Volatile.Read(ref accepted));
            Assert.Equal(1, gateway.RecentLocalProxyBlockedCount);
            Assert.False(first.Ok);
            Assert.Contains("试图走本机代理", first.Outcome);
            Assert.Contains("FlClashCore", first.Outcome);
        }
        finally
        {
            acceptCts.Cancel();
            fakeProxy.Stop();
            await acceptTask;
        }
    }

    [Fact(DisplayName = "Given 未知本机进程_When Claude 把 HTTP CONNECT 拆成两包发送_Then 第二道防线仍掐断不转发")]
    public async Task 拆包发送HTTP代理握手也会被掐断()
    {
        var fakeProxy = new TcpListener(IPAddress.Loopback, 0);
        fakeProxy.Start();
        var fakeProxyPort = ((IPEndPoint)fakeProxy.LocalEndpoint).Port;
        var accepted = 0;
        var acceptCts = new CancellationTokenSource();
        var acceptTask = Task.Run(async () =>
        {
            try
            {
                using var _ = await fakeProxy.AcceptTcpClientAsync(acceptCts.Token);
                Interlocked.Increment(ref accepted);
            }
            catch
            {
            }
        });

        var clientPort = (ushort)FreePort();
        var records = new ConcurrentQueue<ConnectionRecord>();
        var flows = new FlowTable();
        flows.Upsert(new Flow(0x7F000001, clientPort, 0x7F000001, (ushort)fakeProxyPort, "Claude CLI"));

        using var gateway = new Gateway(
            0,
            flows,
            () => null,
            records.Enqueue,
            _ => { },
            listenerNameProvider: (_, _) => "custom-tunnel.exe");
        gateway.Start();

        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.NoDelay = true;
            socket.Bind(new IPEndPoint(IPAddress.Loopback, clientPort));
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, gateway.Port));

            // 刻意把 CONNECT 拆成两包发，验证流式首帧闸门不漏判。
            await socket.SendAsync(Encoding.ASCII.GetBytes("CONN"));
            await Task.Delay(30);
            await socket.SendAsync(Encoding.ASCII.GetBytes("ECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"));

            var buf = new byte[16];
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var read = 0;
            try
            {
                read = await socket.ReceiveAsync(buf, SocketFlags.None, readCts.Token);
            }
            catch (SocketException)
            {
            }

            Assert.Equal(0, read);
            await WaitUntilAsync(() => !records.IsEmpty, TimeSpan.FromSeconds(2));
            Assert.True(records.TryDequeue(out var first));
            Assert.Equal(0, Volatile.Read(ref accepted));
            Assert.Equal(1, gateway.RecentLocalProxyBlockedCount);
            Assert.False(first.Ok);
            Assert.Contains("HTTP CONNECT", first.Outcome);
        }
        finally
        {
            acceptCts.Cancel();
            fakeProxy.Stop();
            await acceptTask;
        }
    }

    [Fact(DisplayName = "Given 未知本机进程_When 客户端建连后延迟超过 300ms 才发 CONNECT_Then 首帧闸门仍掐断且对端零字节")]
    public async Task 延迟超过三百毫秒发代理握手仍被首帧闸门拦住()
    {
        var fakeProxy = new TcpListener(IPAddress.Loopback, 0);
        fakeProxy.Start();
        var fakeProxyPort = ((IPEndPoint)fakeProxy.LocalEndpoint).Port;
        var bytesReceivedByProxy = 0;
        var acceptCts = new CancellationTokenSource();
        var acceptTask = Task.Run(async () =>
        {
            try
            {
                using var conn = await fakeProxy.AcceptTcpClientAsync(acceptCts.Token);
                var buf = new byte[128];
                var n = await conn.GetStream().ReadAsync(buf, acceptCts.Token);
                Interlocked.Add(ref bytesReceivedByProxy, n);
            }
            catch
            {
            }
        });

        var clientPort = (ushort)FreePort();
        var records = new ConcurrentQueue<ConnectionRecord>();
        var flows = new FlowTable();
        flows.Upsert(new Flow(0x7F000001, clientPort, 0x7F000001, (ushort)fakeProxyPort, "Claude CLI"));

        using var gateway = new Gateway(
            0,
            flows,
            () => null,
            records.Enqueue,
            _ => { },
            listenerNameProvider: (_, _) => "unknown-proxy.exe");
        gateway.Start();

        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, clientPort));
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, gateway.Port));

            // 超过 300ms 初始探测窗口，验证不会像之前一样超时就放飞。
            await Task.Delay(420);
            await socket.SendAsync(Encoding.ASCII.GetBytes("CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n"));

            await WaitUntilAsync(() => !records.IsEmpty, TimeSpan.FromSeconds(3));
            Assert.True(records.TryDequeue(out var first));
            Assert.Equal(0, Volatile.Read(ref bytesReceivedByProxy));
            Assert.Equal(1, gateway.RecentLocalProxyBlockedCount);
            Assert.False(first.Ok);
            Assert.Contains("HTTP CONNECT", first.Outcome);
        }
        finally
        {
            acceptCts.Cancel();
            fakeProxy.Stop();
            await acceptTask;
        }
    }

    [Fact(DisplayName = "Given 本机普通本地回调_When Claude 发 GET /callback_Then 照常本机直连不误拦")]
    public async Task 普通本机HTTP回调照常放行()
    {
        var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        var serverPort = ((IPEndPoint)server.LocalEndpoint).Port;
        var serverTask = Task.Run(async () =>
        {
            try
            {
                using var conn = await server.AcceptTcpClientAsync();
                var s = conn.GetStream();
                var req = new byte[128];
                var n = await s.ReadAsync(req);
                if (n > 0)
                {
                    await s.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"));
                    await s.FlushAsync();
                }
            }
            catch
            {
            }
        });

        var clientPort = (ushort)FreePort();
        var records = new ConcurrentQueue<ConnectionRecord>();
        var flows = new FlowTable();
        flows.Upsert(new Flow(0x7F000001, clientPort, 0x7F000001, (ushort)serverPort, "Claude CLI"));

        using var gateway = new Gateway(
            0,
            flows,
            () => null,
            records.Enqueue,
            _ => { },
            listenerNameProvider: (_, _) => "claude.exe");
        gateway.Start();

        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, clientPort));
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, gateway.Port));
            await socket.SendAsync(Encoding.ASCII.GetBytes("GET /callback?code=ok HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));

            var buf = new byte[128];
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var n = await socket.ReceiveAsync(buf, SocketFlags.None, readCts.Token);
            var reply = Encoding.ASCII.GetString(buf, 0, n);

            Assert.Contains("200 OK", reply);
            Assert.Equal(0, gateway.RecentLocalProxyBlockedCount);
            await WaitUntilAsync(() => !records.IsEmpty, TimeSpan.FromSeconds(2));
            Assert.True(records.TryDequeue(out var first));
            Assert.True(first.Ok);
            Assert.Contains("本机直连", first.Outcome);
        }
        finally
        {
            server.Stop();
            await serverTask;
        }
    }

    // ── 2. 10 分钟黄灯提醒窗口与结论映射 ────────────────────────

    [Fact(DisplayName = "本机代理拦截提醒计数与详情在 10 分钟内有效，超窗自动消退")]
    public void 本机代理拦截提醒十分钟后自动过期()
    {
        using var gateway = new Gateway(0, new FlowTable(), () => null, _ => { }, _ => { });
        var now = Environment.TickCount64;
        gateway.NoteLocalProxyBlockedAt(now, "127.0.0.1:7890，本机代理进程 FlClashCore");

        Assert.Equal(1, gateway.CountRecentLocalProxyBlocks(now + Gateway.LocalProxyBlockWindowMs));
        Assert.NotNull(gateway.LastLocalProxyBlockedDetail);
        Assert.Equal(0, gateway.CountRecentLocalProxyBlocks(now + Gateway.LocalProxyBlockWindowMs + 1));
        Assert.Null(gateway.LastLocalProxyBlockedDetail);
    }

    [Fact(DisplayName = "拦下本机代理时主结论亮黄灯并提示检查系统代理，但真漏时红灯优先")]
    public void 拦下本机代理时亮黄灯_真漏时红灯优先()
    {
        var retired = new FallbackState(false, 0, NetworkRules.RetiredDetail, Known: true, Retired: true);
        var proxy = new ProxyEndpoint(ProxyProtocol.HttpConnect, "127.0.0.1", 1080, null, null);
        var passed = new SelfCheckResult(true, "拦住了", DateTime.Now);
        var failed = new SelfCheckResult(false, "真的到了外面", DateTime.Now);

        var (headline, subline) = FirewallRuntime.BuildVerdict(
            paused: false, driverReady: true, driverSilent: false, gatewayReady: true,
            retired, proxy, exitOk: true, passed, unknown: 0,
            localProxyBlocked: 2, localProxyDetail: "127.0.0.1:7890，本机代理进程 FlClashCore");
        var tone = FirewallRuntime.HeadlineTone(
            paused: false, driverReady: true, driverSilent: false, gatewayReady: true,
            retired, proxy, exitOk: true, passed, unknown: 0,
            localProxyBlocked: 2);

        Assert.Equal("拦下了本机代理。", headline);
        Assert.Equal("warn", tone);
        Assert.Contains("系统代理", subline);
        Assert.Contains("FlClashCore", subline);
        Assert.Contains("10 分钟", subline);

        var (leakHead, _) = FirewallRuntime.BuildVerdict(
            paused: false, driverReady: true, driverSilent: false, gatewayReady: true,
            retired, proxy, exitOk: true, failed, unknown: 0, localProxyBlocked: 2);
        var leakTone = FirewallRuntime.HeadlineTone(
            paused: false, driverReady: true, driverSilent: false, gatewayReady: true,
            retired, proxy, exitOk: true, failed, unknown: 0, localProxyBlocked: 2);
        Assert.Equal("漏了。", leakHead);
        Assert.Equal("bad", leakTone);
    }

    // ── 3. 低-1（包管理器不误伤 + 防绕过）、SDK 识别、修正常 Node 误亮黄灯 ──

    [Theory(DisplayName = "低-1：npm/pnpm/yarn 明确装包/卸载/查询命令不误判为 Claude CLI")]
    [InlineData(@"node ""C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js"" install -g @anthropic-ai/claude-code")]
    [InlineData(@"""C:\Program Files\nodejs\node.exe"" ""C:\Users\me\AppData\Local\pnpm\pnpm.cjs"" add @anthropic-ai/claude-agent-sdk")]
    [InlineData(@"node C:\tools\yarn.js add @anthropic-ai/claude-code")]
    [InlineData(@"node --no-deprecation ""C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js"" uninstall -g @anthropic-ai/claude-code")]
    [InlineData(@"node --max-old-space-size=4096 ""C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js"" --registry=https://registry.npmjs.org install -g @anthropic-ai/claude-code")]
    public void 包管理器装包命令不误判为ClaudeCLI(string commandLine)
    {
        var info = new ProcessInfo(101, "node.exe", @"C:\Program Files\nodejs\node.exe", commandLine);

        Assert.True(ClaudeDetector.IsPackageManagerCommand(commandLine));
        Assert.False(ClaudeDetector.IsClaude(info, CliScan.Empty, null));
        Assert.False(ClaudeDetector.IsUnidentifiedNode(info, CliScan.Empty, null));
    }

    [Theory(DisplayName = "真正的 Claude CLI、SDK 及各类包管理器绕过尝试（--title / --require= / npx / exec / dlx）都必须拦住")]
    [InlineData(@"node ""C:\workspace\demo-app\node_modules\@anthropic-ai\claude-agent-sdk\cli.js"" --output-format stream-json")]
    [InlineData(@"node ""C:\Users\me\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js"" -p ""hi""")]
    [InlineData(@"node --max-old-space-size=4096 C:\pkg\node_modules\@anthropic-ai\claude-agent-sdk\cli.js")]
    [InlineData(@"node -e ""require('@anthropic-ai/claude-agent-sdk')""")]
    [InlineData(@"node --require=C:\pkg\node_modules\@anthropic-ai\claude-code\cli.js C:\npm\npm-cli.js install foo")]
    [InlineData(@"node --import=C:\pkg\node_modules\@anthropic-ai\claude-agent-sdk\cli.js C:\pnpm\pnpm.cjs add foo")]
    [InlineData(@"node --title npm-cli.js C:\pkg\node_modules\@anthropic-ai\claude-code\cli.js")]
    [InlineData(@"node C:\npm\npx-cli.js @anthropic-ai/claude-code")]
    [InlineData(@"node C:\npm\npm-cli.js exec -- @anthropic-ai/claude-code")]
    [InlineData(@"node C:\pnpm\pnpm.cjs dlx @anthropic-ai/claude-code")]
    public void 真正的ClaudeCLI与绕过写法都能认出来(string commandLine)
    {
        var info = new ProcessInfo(102, "node.exe", @"C:\Program Files\nodejs\node.exe", commandLine);

        Assert.False(ClaudeDetector.IsPackageManagerCommand(commandLine));
        Assert.True(ClaudeDetector.IsClaude(info, CliScan.Empty, null));
        Assert.Equal("Claude CLI", ClaudeDetector.Describe(info, CliScan.Empty, null));
        Assert.False(ClaudeDetector.IsUnidentifiedNode(info, CliScan.Empty, null));
    }

    [Fact(DisplayName = "路径识别统一：内置 claude-code 辅助进程和商店版子进程在主程序和安装器两边都认")]
    public void 路径识别在主程序和安装器两边口径一致()
    {
        var embeddedHelper = new ProcessInfo(301, "helper.exe", @"C:\Users\me\AppData\Roaming\Claude\claude-code\2.1.335\helper.exe", null);
        var storeHelper = new ProcessInfo(302, "chrome-native-host.exe", @"C:\Program Files\WindowsApps\Claude_5.11492.5.0_x64__abc\app\chrome-native-host.exe", null);

        Assert.True(ClaudeDetector.IsClaude(embeddedHelper, CliScan.Empty, null));
        Assert.Equal("Claude CLI", ClaudeDetector.Describe(embeddedHelper, CliScan.Empty, null));
        Assert.True(Installer.IsRunningClaudeProcess("helper", embeddedHelper.Path, null));

        Assert.True(ClaudeDetector.IsClaude(storeHelper, CliScan.Empty, null));
        Assert.Equal("Claude Desktop", ClaudeDetector.Describe(storeHelper, CliScan.Empty, null));
        Assert.True(Installer.IsRunningClaudeProcess("chrome-native-host", storeHelper.Path, null));
    }

    [Fact(DisplayName = "已读出命令行且非 Claude 的正常 Node（如 Codex）不再触发身份不明黄灯")]
    public void 正常Node进程不再误报黄灯_读不到命令行或疑似Claude才报()
    {
        var appBackend = new ProcessInfo(201, "node.exe", @"C:\Program Files\nodejs\node.exe", @"node C:\workspace\demo-app\server.js");
        var codexNode = new ProcessInfo(202, "node.exe", @"C:\Program Files\nodejs\node.exe", @"node C:\Users\me\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js");
        var unreadable = new ProcessInfo(203, "node.exe", @"C:\Program Files\nodejs\node.exe", null);
        var suspicious = new ProcessInfo(204, "node.exe", @"C:\Program Files\nodejs\node.exe", @"node D:\mystery\claude-wrapper.js");

        Assert.False(ClaudeDetector.IsUnidentifiedNode(appBackend, CliScan.Empty, null));
        Assert.False(ClaudeDetector.IsUnidentifiedNode(codexNode, CliScan.Empty, null));
        Assert.True(ClaudeDetector.IsUnidentifiedNode(unreadable, CliScan.Empty, null));
        Assert.True(ClaudeDetector.IsUnidentifiedNode(suspicious, CliScan.Empty, null));
    }

    [Fact(DisplayName = "CliLocator 能扫出官方原生版默认目录 %USERPROFILE%\\.local\\bin\\claude.exe")]
    public void 扫描器能认出原生版默认目录()
    {
        var home = Path.Combine(Path.GetTempPath(), "cf-home-" + Guid.NewGuid().ToString("N"));
        var bin = Path.Combine(home, ".local", "bin");
        Directory.CreateDirectory(bin);
        try
        {
            var exe = Path.Combine(bin, "claude.exe");
            File.WriteAllText(exe, "stub");
            var found = new List<CliInstall>();

            CliLocator.TryAddLocalBin(home, found);

            Assert.Single(found);
            Assert.Equal("native", found[0].Kind);
            Assert.Equal(exe, found[0].EntryPath);
            Assert.Contains(".local\\bin", found[0].Source);
        }
        finally
        {
            try { Directory.Delete(home, recursive: true); } catch { }
        }
    }

    // ── 4. CommandLineReader 缓存核对进程出生时间 ───────────────

    [Theory(DisplayName = "命令行缓存既看出生时间也看过期时间，PID 复用立刻失效")]
    [InlineData(500L, 500L, 1_000L, 5_000L, true)]
    [InlineData(500L, 501L, 1_000L, 2_000L, false)]
    [InlineData(0L, 500L, 1_000L, 2_000L, false)]
    [InlineData(500L, 0L, 1_000L, 2_000L, false)]
    [InlineData(500L, 500L, 1_000L, 11_000L, false)]
    public void 命令行缓存按出生时间防复用(long cachedStart, long currentStart, long cachedStamp, long now, bool expected)
        => Assert.Equal(expected, CommandLineReader.IsCacheHit(cachedStart, currentStart, cachedStamp, now));

    // ── 5. 安装器运行中 Claude 拦截（含 JSON 解析与 Fail-Closed）──

    [Theory(DisplayName = "安装器能认出运行中的各类 Claude 进程，不误认防火墙或普通 Node/装包")]
    [InlineData("claude", @"C:\Users\me\AppData\Local\AnthropicClaude\app-18.0\claude.exe", null, true)]
    [InlineData("claude.exe", @"C:\Users\me\.local\bin\claude.exe", null, true)]
    [InlineData("chrome-native-host", @"C:\Users\me\AppData\Local\AnthropicClaude\app-18.0\chrome-native-host.exe", null, true)]
    [InlineData("helper", @"C:\Users\me\AppData\Roaming\Claude\claude-code\2.1.335\helper.exe", null, true)]
    [InlineData("node", @"C:\Program Files\nodejs\node.exe", @"node C:\Users\me\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js", true)]
    [InlineData("node", @"C:\Program Files\nodejs\node.exe", @"node G:\PA\node_modules\@anthropic-ai\claude-agent-sdk\cli.js", true)]
    [InlineData("node", @"C:\Program Files\nodejs\node.exe", @"node C:\npm\npx-cli.js @anthropic-ai/claude-code", true)]
    [InlineData("ClaudeFirewall", @"C:\Program Files\ClaudeFirewall\ClaudeFirewall.exe", null, false)]
    [InlineData("ClaudeFirewall.Setup", @"G:\dist\ClaudeFirewall.Setup.exe", null, false)]
    [InlineData("node", @"C:\Program Files\nodejs\node.exe", @"node C:\work\server.js", false)]
    [InlineData("node", @"C:\Program Files\nodejs\node.exe", @"node ""C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js"" install -g @anthropic-ai/claude-code", false)]
    public void 安装器运行中Claude进程判断(string name, string? path, string? cmd, bool expected)
        => Assert.Equal(expected, Installer.IsRunningClaudeProcess(name, path, cmd));

    [Fact(DisplayName = "安装器解析 Node 扫描 JSON：兼容单对象、数组、含换行命令行，以及损坏 JSON 报错")]
    public void 安装器JSON扫描解析准确且遇错不静默()
    {
        // 单对象（PowerShell 仅 1 行时的输出格式）且命令行含换行符
        var single = """{"Pid":4201,"Name":"node.exe","Path":"C:\\node.exe","Cmd":"node C:\\npm\\@anthropic-ai\\claude-code\\cli.js -p \"第一行\n第二行\""}""";
        var s = Installer.ParseNodeScanJson(single);
        Assert.Null(s.Error);
        Assert.Single(s.Processes);
        Assert.Equal(4201, s.Processes[0].Pid);

        // 数组：混有普通 Node 和 Claude SDK
        var array = """[{"Pid":10,"Name":"node.exe","Path":"C:\\node.exe","Cmd":"node server.js"},{"Pid":20,"Name":"node.exe","Path":"C:\\node.exe","Cmd":"node G:\\PA\\@anthropic-ai\\claude-agent-sdk\\cli.js"}]""";
        var a = Installer.ParseNodeScanJson(array);
        Assert.Null(a.Error);
        Assert.Single(a.Processes);
        Assert.Equal(20, a.Processes[0].Pid);

        // 损坏 JSON → 返回错误，触发 Fail-Closed
        var broken = Installer.ParseNodeScanJson("{not-json");
        Assert.NotNull(broken.Error);

        // PowerShell 退出码为 0 但 stderr 非空（非终止错误 + stdout 输出 '[]'）也必须 Fail-Closed。
        var nonTerminating = Installer.EvaluateNodeToolResult(code: 0, stdout: "[]", stderr: "Get-CimInstance : Access denied");
        Assert.NotNull(nonTerminating.Error);
        Assert.Contains("Access denied", nonTerminating.Error);
    }

    [Fact(DisplayName = "读不到命令行的 Node 进程不进 ProcessTable 5 秒缓存")]
    public void 读不到命令行的Node进程不缓存()
    {
        var unreadableNode = new ProcessInfo(777, "node.exe", @"C:\Program Files\nodejs\node.exe", null, StartTicks: 123);
        var readableNode = new ProcessInfo(778, "node.exe", @"C:\Program Files\nodejs\node.exe", "node server.js", StartTicks: 123);
        var claudeExe = new ProcessInfo(779, "claude.exe", @"C:\AnthropicClaude\claude.exe", null, StartTicks: 123);

        Assert.False(ProcessTable.ShouldCacheProcessInfo(unreadableNode));
        Assert.True(ProcessTable.ShouldCacheProcessInfo(readableNode));
        Assert.True(ProcessTable.ShouldCacheProcessInfo(claudeExe));
    }

    [Fact(DisplayName = "Given 电脑上还有 Claude 在运行_When 升级或首装_Then 立刻拦住且断网结论按实际防护状态说话")]
    public void 有Claude在跑时安装器直接拦住且区分升级与首装()
    {
        var payload = Path.Combine(Path.GetTempPath(), "cf-payload-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(payload);
        try
        {
            File.WriteAllText(Path.Combine(payload, Installer.AppExeName), "dummy");

            var found = new ClaudeProcessScan(
            [
                new RunningClaudeProcess(12648, "claude.exe", @"C:\Users\me\AppData\Local\AnthropicClaude\claude.exe"),
                new RunningClaudeProcess(19932, "claude.exe", @"C:\Users\me\AppData\Roaming\Claude\claude-code\claude.exe"),
            ]);

            // 升级场景（原有防火墙正在跑）：ClaudeCanReachInternet 应为 false，写「原来的防火墙没被改动」。
            var upgrade = Installer.Install(payload, "0.8.12", scanRunningClaude: () => found, isFirewallRunning: () => true);
            Assert.False(upgrade.Ok);
            Assert.True(upgrade.BlockedByRunningClaude);
            Assert.False(upgrade.ClaudeCanReachInternet);
            Assert.Contains("原来的防火墙没有被改动", upgrade.Summary);
            Assert.Equal(2, upgrade.Steps.Count);

            // 首次安装场景（防火墙还没跑）：ClaudeCanReachInternet 应为 true，不骗人说已断网。
            var fresh = Installer.Install(payload, "0.8.12", scanRunningClaude: () => found, isFirewallRunning: () => false);
            Assert.False(fresh.Ok);
            Assert.True(fresh.BlockedByRunningClaude);
            Assert.True(fresh.ClaudeCanReachInternet);
            Assert.Contains("防火墙尚未运行", fresh.Summary);
        }
        finally
        {
            try { Directory.Delete(payload, recursive: true); } catch { }
        }
    }

    [Fact(DisplayName = "Given Node 扫描失败_When 执行安装_Then 按 Fail-Closed 拦住绝不停驱动")]
    public void Node扫描失败时安装器保守拦住不放行()
    {
        var payload = Path.Combine(Path.GetTempPath(), "cf-payload-err-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(payload);
        try
        {
            File.WriteAllText(Path.Combine(payload, Installer.AppExeName), "dummy");

            var result = Installer.Install(
                payload,
                "0.8.12",
                scanRunningClaude: () => new ClaudeProcessScan([], "检查正在运行的 Node 进程失败（超时）"),
                isFirewallRunning: () => true);

            Assert.False(result.Ok);
            Assert.True(result.BlockedByRunningClaude);
            Assert.Contains("无法确认", result.Summary);
            Assert.Equal(2, result.Steps.Count);
            Assert.False(result.Steps[1].Ok);
        }
        finally
        {
            try { Directory.Delete(payload, recursive: true); } catch { }
        }
    }

    private static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static async Task WaitUntilAsync(Func<bool> predicate, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!predicate() && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
        }
    }
}
