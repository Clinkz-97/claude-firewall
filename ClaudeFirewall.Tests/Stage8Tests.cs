using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 第 8 阶段（全盘复核）修掉的五个高。这些测试只钉「能脱离真机验」的那几块：
/// 高-7 读表失败不许清空、高-3 收包失败和自检结论的「算不算数」、高-6 IPv6 扩展头、
/// 高-5 暂停时的话术不许再说「一条都出不去」。
/// </summary>
public class Stage8Tests
{
    // ── 高-7：连接表读失败时，旧表必须原样留着 ──────────────────────────────

    [Fact(DisplayName = "高-7 读表失败时保留旧表，不清空")]
    public void 读表失败保留旧表()
    {
        var previous = new Dictionary<ushort, int> { [50123] = 4321, [50124] = 4321 };

        var merged = ProcessTable.MergePorts(previous, rows: null);

        Assert.Equal(4321, merged[50123]);
        Assert.Equal(4321, merged[50124]);
        Assert.Equal(2, merged.Count);
    }

    [Fact(DisplayName = "高-7 读表成功才整表换新：旧连接消失、新连接出现")]
    public void 读表成功整表换新()
    {
        var previous = new Dictionary<ushort, int> { [50123] = 4321 };

        var merged = ProcessTable.MergePorts(previous, new List<(ushort, int)> { (60001, 999) });

        Assert.False(merged.ContainsKey(50123));
        Assert.Equal(999, merged[60001]);
        Assert.Single(merged);
    }

    [Fact(DisplayName = "高-7 端口 0 的脏行不进表")]
    public void 端口零不进表()
    {
        var merged = ProcessTable.MergePorts(
            new Dictionary<ushort, int>(),
            new List<(ushort, int)> { (0, 1234), (443, 1234) });

        Assert.Single(merged);
        Assert.Equal(1234, merged[443]);
    }

    // ── 高-3：收包失败算不算「驱动已经不管用了」 ────────────────────────────

    [Theory(DisplayName = "高-3 句柄/服务类错误立刻算驱动坏了，不用等连续次数")]
    [InlineData(6)]      // ERROR_INVALID_HANDLE
    [InlineData(232)]    // ERROR_NO_DATA：WinDivert 句柄已被关
    [InlineData(995)]    // ERROR_OPERATION_ABORTED
    [InlineData(1054)]   // ERROR_DEPENDENT_SERVICES_RUNNING 一类
    [InlineData(1058)]   // ERROR_SERVICE_DISABLED
    public void 句柄类错误立刻算坏(int error)
    {
        Assert.True(Redirector.IsRecvFailureFatal(error, consecutiveFailures: 1));
    }

    [Theory(DisplayName = "高-3 没错误/在等重叠 IO 不算坏")]
    [InlineData(0)]
    [InlineData(997)]
    public void 无错误或等待不算坏(int error)
    {
        Assert.False(Redirector.IsRecvFailureFatal(error, consecutiveFailures: 1));
    }

    [Fact(DisplayName = "高-3 其它错误要连续到阈值才算坏")]
    public void 其它错误连续到阈值才算坏()
    {
        Assert.False(Redirector.IsRecvFailureFatal(100, Redirector.FatalAfterConsecutiveFailures - 1));
        Assert.True(Redirector.IsRecvFailureFatal(100, Redirector.FatalAfterConsecutiveFailures));
    }

    // ── 高-3：自检结论过期就不算数 ─────────────────────────────────────────

    [Fact(DisplayName = "高-3 自检结论超过有效期就不作数")]
    public void 自检结论会过期()
    {
        var now = Environment.TickCount64;
        var result = new SelfCheckResult(true, "通过", DateTime.Now);

        Assert.True(FirewallRuntime.IsSelfCheckFresh(result, now - 60_000, now));
        Assert.False(FirewallRuntime.IsSelfCheckFresh(result, now - 200_000, now));
        Assert.False(FirewallRuntime.IsSelfCheckFresh(null, now, now));
    }

    // ── 高-6：IPv6 扩展头要能穿过去，不能一遇扩展头就放行 ──────────────────

    [Fact(DisplayName = "高-6 IPv6 直连 TCP 能读到协议和偏移")]
    public void IPv6直连TCP()
    {
        var packet = Ipv6Packet(nextHeader: 6, payload: TcpHeader(50505, 443));
        WithPacket(packet, (ptr, length) =>
        {
            Assert.True(TcpPacket.TryReadIp6Transport(ptr, length, out var protocol, out var offset));
            Assert.Equal(6, protocol);
            Assert.Equal(40, offset);
        });
    }

    [Fact(DisplayName = "高-6 IPv6 带目的选项扩展头也能读到 TCP")]
    public void IPv6带扩展头()
    {
        // 固定头 NextHeader=60（目的选项），扩展头本身 8 字节（len 字段 0），之后才是 TCP。
        var ext = new byte[8];
        ext[0] = 6;    // 扩展头里的 Next Header = TCP
        ext[1] = 0;    // 长度字段 0 → 8 字节

        var packet = Concat(Ipv6Header(nextHeader: 60), ext, TcpHeader(50506, 443));
        WithPacket(packet, (ptr, length) =>
        {
            Assert.True(TcpPacket.TryReadIp6Transport(ptr, length, out var protocol, out var offset));
            Assert.Equal(6, protocol);
            Assert.Equal(48, offset);
        });
    }

    [Fact(DisplayName = "高-6 IPv6 首片带分片头也能认，非首片才放弃")]
    public void IPv6分片头()
    {
        var firstFragment = new byte[8];
        firstFragment[0] = 6;
        firstFragment[2] = 0x00;
        firstFragment[3] = 0x01;   // M=1、offset=0：首片，带传输层头

        var packet = Concat(Ipv6Header(nextHeader: 44), firstFragment, TcpHeader(50507, 443));
        WithPacket(packet, (ptr, length) =>
        {
            Assert.True(TcpPacket.TryReadIp6Transport(ptr, length, out _, out var offset));
            Assert.Equal(48, offset);
        });

        var laterFragment = new byte[8];
        laterFragment[0] = 6;
        laterFragment[2] = 0x00;
        laterFragment[3] = 0x10;   // offset=2：后续片段，没有端口可读

        var laterPacket = Concat(Ipv6Header(nextHeader: 44), laterFragment, TcpHeader(50507, 443));
        WithPacket(laterPacket, (ptr, length) =>
            Assert.False(TcpPacket.TryReadIp6Transport(ptr, length, out _, out _)));
    }

    [Fact(DisplayName = "高-6 IPv6 UDP（QUIC）能读到协议 17")]
    public void IPv6走UDP()
    {
        var packet = Ipv6Packet(nextHeader: 17, payload: UdpHeader(50508, 443));
        WithPacket(packet, (ptr, length) =>
        {
            Assert.True(TcpPacket.TryReadIp6Transport(ptr, length, out var protocol, out var offset));
            Assert.Equal(17, protocol);
            Assert.Equal(40, offset);
        });
    }

    [Fact(DisplayName = "高-6 ESP 加密和 IPv4 包不冒充能认")]
    public void 读不出端口就明确返回不认()
    {
        WithPacket(Ipv6Packet(nextHeader: 50, payload: new byte[16]),
            (ptr, length) => Assert.False(TcpPacket.TryReadIp6Transport(ptr, length, out _, out _)));

        var ipv4 = new byte[40];
        ipv4[0] = 0x45;
        ipv4[6] = 6;
        WithPacket(ipv4,
            (ptr, length) => Assert.False(TcpPacket.TryReadIp6Transport(ptr, length, out _, out _)));

        WithPacket(Ipv6Header(nextHeader: 6),
            (ptr, length) => Assert.False(TcpPacket.TryReadIp6Transport(ptr, length, out _, out _)));
    }

    // ── 高-5：暂停时的话术不许再说「一条都出不去」 ──────────────────────────

    [Fact(DisplayName = "高-5 暂停时明说只保证认得出的 Claude，认不出的会放行")]
    public void 暂停时把边界说出来()
    {
        using var runtime = new FirewallRuntime();

        runtime.SetPaused(true);
        var snapshot = runtime.Snapshot();

        Assert.Equal("已暂停", snapshot.Headline);
        Assert.Contains("断网", snapshot.Subline);
        Assert.Contains("认不出", snapshot.Subline);

        var connections = snapshot.Checks.Single(c => c.Key == "connections");
        Assert.Contains("0 条", connections.Value);
    }

    // ── P3 / P4 / 「没漏」不能说死 ─────────────────────────────

    [Fact(DisplayName = "P3 IPv6 上的 DNS 要放行，别的 UDP 目的端口不算")]
    public void IPv6的DNS豁免()
    {
        Assert.True(Redirector.IsIPv6Dns(protocol: 17, dstPort: 53));

        // TCP 53（DNS over TCP）走的是 TCP 分支，不在这条豁免里。
        Assert.False(Redirector.IsIPv6Dns(protocol: 6, dstPort: 53));
        Assert.False(Redirector.IsIPv6Dns(protocol: 17, dstPort: 443));
    }

    [Fact(DisplayName = "P4 两分钟没收到包就不许再说「在」")]
    public void 驱动不收包就不算在管()
    {
        Assert.False(FirewallRuntime.IsDriverSilent(driverReady: true, lastPacketTicks: 0, nowTicks: 60_000));
        Assert.False(FirewallRuntime.IsDriverSilent(driverReady: true, lastPacketTicks: 0, nowTicks: 120_000));
        Assert.True(FirewallRuntime.IsDriverSilent(driverReady: true, lastPacketTicks: 0, nowTicks: 120_001));

        // 驱动没起来是另一码事，不该被算成「在但没包」。
        Assert.False(FirewallRuntime.IsDriverSilent(driverReady: false, lastPacketTicks: 0, nowTicks: 999_999));

        // 这台电脑本来就没联网（拔网线、合盖）不算「驱动不收包」——
        // 否则一觉醒来会看到一条自己造的红字。
        Assert.False(FirewallRuntime.IsDriverSilent(driverReady: true, machineOnline: false, lastPacketTicks: 0, nowTicks: 999_999));
    }

    [Fact(DisplayName = "P11 从没收过包时的静默是灰的，不是黄的")]
    public void 没收过包的静默不算警告()
    {
        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", 1080, null, null);
        var passed = new SelfCheckResult(true, "接住了", DateTime.Now);

        // 进程里一次都没收到过包：多半是机器还没联网，给 warn 会让托盘一开机就黄。
        Assert.Equal("mute", FirewallRuntime.HeadlineTone(false, true, true, true,
            new FallbackState(true, 3, "在"), proxy, true, passed, 0, driverSawPacket: false));

        // 收到过包之后才停住，那才是要留意的情况。
        Assert.Equal("warn", FirewallRuntime.HeadlineTone(false, true, true, true,
            new FallbackState(true, 3, "在"), proxy, true, passed, 0, driverSawPacket: true));
    }

    [Fact(DisplayName = "P10 还没测出口时不许说「代理不通」")]
    public void 还没测出口不算代理不通()
    {
        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", 1080, null, null);
        var passed = new SelfCheckResult(true, "接住了", DateTime.Now);

        // 启动后探针还没回来：出口没测到 ≠ 代理坏了。
        var waiting = FirewallRuntime.BuildVerdict(false, true, false, true,
            new FallbackState(true, 3, "在"), proxy, exitOk: false, passed, 0, exitChecked: false);
        Assert.Equal("还没测出口。", waiting.Headline);
        Assert.DoesNotContain("代理不通", waiting.Headline);
        Assert.Equal("warn", FirewallRuntime.HeadlineTone(false, true, false, true,
            new FallbackState(true, 3, "在"), proxy, false, passed, 0, exitChecked: false));

        // 真的测过、真的不通，才是红的「代理不通」。
        var down = FirewallRuntime.BuildVerdict(false, true, false, true,
            new FallbackState(true, 3, "在"), proxy, exitOk: false, passed, 0, exitChecked: true);
        Assert.Equal("代理不通。", down.Headline);
        Assert.Equal("bad", FirewallRuntime.HeadlineTone(false, true, false, true,
            new FallbackState(true, 3, "在"), proxy, false, passed, 0, exitChecked: true));
    }

    [Fact(DisplayName = "P4 驱动在但不收包时，结论不许写「没漏」")]
    public void 不收包的结论不是没漏()
    {
        var (headline, subline) = FirewallRuntime.BuildVerdict(
            paused: false,
            driverReady: true,
            driverSilent: true,
            gatewayReady: true,
            fallback: new FallbackState(true, 3, "在"),
            proxy: null,
            exitOk: true,
            selfCheck: new SelfCheckResult(true, "接住了", DateTime.Now),
            unknown: 0);

        Assert.DoesNotContain("没漏", headline);
        Assert.Contains("没收到", headline);
        Assert.Contains("也可能", subline);
    }

    [Fact(DisplayName = "第二轮：结论按真实可达的分支走，最后一句话不是写死的")]
    public void 结论跟着实际状态走()
    {
        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", 1080, null, null);
        var passed = new SelfCheckResult(true, "接住了", DateTime.Now);

        // 每一项都过了，才允许说「没漏。」
        var allGood = FirewallRuntime.BuildVerdict(false, true, false, true,
            new FallbackState(true, 3, "在"), proxy, true, passed, 0);
        Assert.Equal("没漏。", allGood.Headline);

        // 兜底规则查不到：不能当成不在，也不能说没漏。
        var unknownRules = FirewallRuntime.BuildVerdict(false, true, false, true,
            new FallbackState(false, 0, "powershell 超时", Known: false), proxy, true, passed, 0);
        Assert.Contains("查不到", unknownRules.Headline);
        Assert.DoesNotContain("没漏。", unknownRules.Headline);

        // 兜底规则被删了：只能说「兜底不在了」，不能借用「没漏」这两个字。
        var rulesGone = FirewallRuntime.BuildVerdict(false, true, false, true,
            new FallbackState(false, 0, "不在"), proxy, true, passed, 0);
        Assert.Contains("兜底规则不在了", rulesGone.Headline);
        Assert.DoesNotContain("没漏", rulesGone.Headline);

        // 规则被删 + 自检真出了网：大字必须是「漏了。」，不能是「没漏，但兜底不在了。」。
        var goneAndLeaking = FirewallRuntime.BuildVerdict(false, true, false, true,
            new FallbackState(false, 0, "不在"), proxy, true,
            new SelfCheckResult(false, "真的到了外面", DateTime.Now), 0);
        Assert.Equal("漏了。", goneAndLeaking.Headline);
        Assert.Equal("bad", FirewallRuntime.HeadlineTone(false, true, false, true,
            new FallbackState(false, 0, "不在"), proxy, true,
            new SelfCheckResult(false, "真的到了外面", DateTime.Now), 0));

        // 有认不出主人的连接：只能说「有个问号」。
        var withUnknown = FirewallRuntime.BuildVerdict(false, true, false, true,
            new FallbackState(true, 3, "在"), proxy, true, passed, 2);
        Assert.Contains("问号", withUnknown.Headline);
    }

    [Fact(DisplayName = "第二轮：自检没测出来时，既不能说拦住也不能说漏了")]
    public void 没测出来的结论()
    {
        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", 1080, null, null);
        var inconclusive = new SelfCheckResult(false, "探针没连上", DateTime.Now, Inconclusive: true);

        var (headline, subline) = FirewallRuntime.BuildVerdict(false, true, false, true,
            new FallbackState(true, 3, "在"), proxy, true, inconclusive, 0);

        Assert.Contains("没测出来", headline);
        Assert.DoesNotContain("漏了", headline);
        Assert.Contains("不能算拦住", subline);
    }

    [Fact(DisplayName = "第二轮：结论颜色只由后端算，驱动没在收包时不许是绿的")]
    public void 结论颜色跟着后端走()
    {
        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", 1080, null, null);
        var passed = new SelfCheckResult(true, "接住了", DateTime.Now);

        Assert.Equal("ok", FirewallRuntime.HeadlineTone(false, true, false, true,
            new FallbackState(true, 3, "在"), proxy, true, passed, 0));
        Assert.Equal("warn", FirewallRuntime.HeadlineTone(false, true, true, true,
            new FallbackState(true, 3, "在"), proxy, true, passed, 0));

        // 「没测出来」是黄的，不是红的：不能当成漏了。
        var inconclusive = FirewallRuntime.HeadlineTone(false, true, false, true,
            new FallbackState(true, 3, "在"), proxy, true,
            new SelfCheckResult(false, "探针没连上", DateTime.Now, Inconclusive: true), 0);
        Assert.Equal("warn", inconclusive);

        // 真的漏了才是红的。
        Assert.Equal("bad", FirewallRuntime.HeadlineTone(false, true, false, true,
            new FallbackState(true, 3, "在"), proxy, true,
            new SelfCheckResult(false, "真的到了外面", DateTime.Now), 0));

        // 兜底规则被删（自检过了）：黄，但绝不能是绿的——托盘就是照这个值画的。
        Assert.Equal("warn", FirewallRuntime.HeadlineTone(false, true, false, true,
            new FallbackState(false, 0, "不在"), proxy, true, passed, 0));
    }

    /// <summary>
    /// 把 BuildVerdict 的每一支和 HeadlineTone 绑在一张表里。
    /// 这两套逻辑必须逐支对应——过去「主界面黄、托盘绿」「兜底那支说没漏」都是单改一处没人拦住的。
    /// </summary>
    public static IEnumerable<object?[]> 结论与颜色的对应()
    {
        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", 1080, null, null);
        var ok = new FallbackState(true, 3, "在");
        var gone = new FallbackState(false, 0, "不在");
        var unknownRules = new FallbackState(false, 0, "powershell 超时", Known: false);
        var passed = new SelfCheckResult(true, "接住了", DateTime.Now);
        var failed = new SelfCheckResult(false, "真的到了外面", DateTime.Now);
        var inconclusive = new SelfCheckResult(false, "探针没连上", DateTime.Now, Inconclusive: true);

        // paused, driverReady, driverSilent, gatewayReady, fallback, proxy, exitOk, selfCheck, unknown, 标题前缀, 颜色
        yield return [true, true, false, true, ok, proxy, true, passed, 0L, "已暂停", "mute"];
        yield return [false, false, false, true, ok, proxy, true, passed, 0L, "没在管。", "bad"];
        yield return [false, true, true, true, ok, proxy, true, passed, 0L, "两分钟没收到任何出站包。", "warn"];
        yield return [false, true, false, true, unknownRules, proxy, true, passed, 0L, "兜底规则查不到。", "warn"];
        yield return [false, true, false, false, ok, proxy, true, passed, 0L, "没在管。", "bad"];
        yield return [false, true, false, true, ok, null, true, passed, 0L, "还没配代理。", "warn"];
        yield return [false, true, false, true, ok, proxy, false, passed, 0L, "代理不通。", "bad"];
        yield return [false, true, false, true, ok, proxy, true, null, 0L, "还没自检。", "mute"];
        yield return [false, true, false, true, ok, proxy, true, inconclusive, 0L, "没测出来。", "warn"];
        yield return [false, true, false, true, ok, proxy, true, failed, 0L, "漏了。", "bad"];
        yield return [false, true, false, true, gone, proxy, true, passed, 0L, "兜底规则不在了。", "warn"];
        // 漏了比「兜底不在了」更重：大字必须是漏了，颜色必须红。
        yield return [false, true, false, true, gone, proxy, true, failed, 0L, "漏了。", "bad"];
        yield return [false, true, false, true, ok, proxy, true, passed, 2L, "没漏，但有个问号。", "warn"];
        yield return [false, true, false, true, ok, proxy, true, passed, 0L, "没漏。", "ok"];
    }

    [Theory(DisplayName = "P9 每一支结论和它的颜色逐条对应")]
    [MemberData(nameof(结论与颜色的对应))]
    public void 结论和颜色逐条对应(
        bool paused,
        bool driverReady,
        bool driverSilent,
        bool gatewayReady,
        FallbackState fallback,
        ProxyEndpoint? proxy,
        bool exitOk,
        SelfCheckResult? selfCheck,
        long unknown,
        string headline,
        string tone)
    {
        var verdict = FirewallRuntime.BuildVerdict(paused, driverReady, driverSilent, gatewayReady,
            fallback, proxy, exitOk, selfCheck, unknown);

        Assert.StartsWith(headline, verdict.Headline);
        Assert.Equal(tone, FirewallRuntime.HeadlineTone(paused, driverReady, driverSilent, gatewayReady,
            fallback, proxy, exitOk, selfCheck, unknown));
    }

    // ── 帮忙造包的小工具 ────────────────────────────────────────────────

    // ---------- 本机地址直连 ----------

    [Theory(DisplayName = "只有 127.0.0.0/8 算本机；内网、公网照旧走代理")]
    [InlineData(0x7F000001u, true)]   // 127.0.0.1
    [InlineData(0x7FFFFFFEu, true)]   // 127.255.255.254
    [InlineData(0x7E000001u, false)]  // 126.0.0.1
    [InlineData(0xC0A80105u, false)]  // 192.168.1.5
    [InlineData(0x0A000001u, false)]  // 10.0.0.1
    [InlineData(0x08080808u, false)]  // 8.8.8.8
    public void 本机地址的范围只认127开头(uint address, bool expected)
        => Assert.Equal(expected, Gateway.IsLoopback(address));

    [Fact(DisplayName = "127.0.0.2 要连 127.0.0.2，不是一律连 127.0.0.1")]
    public void 本机地址按原样还原()
        => Assert.Equal(IPAddress.Parse("127.0.0.2"), Gateway.LoopbackAddress(0x7F000002u));

    [Fact(DisplayName = "连本机的连接直接连本机，代理是死的也照样通")]
    public async Task 本机地址的连接不经过代理()
    {
        var echo = new TcpListener(IPAddress.Loopback, 0);
        echo.Start();
        var echoPort = ((IPEndPoint)echo.LocalEndpoint).Port;
        var echoTask = Task.Run(async () =>
        {
            try
            {
                using var server = await echo.AcceptTcpClientAsync();
                var stream = server.GetStream();
                var back = new byte[4];
                await stream.ReadExactlyAsync(back);
                await stream.WriteAsync(back);
                await stream.FlushAsync();
            }
            catch
            {
                // 测试收尾时端口关掉，属正常。
            }
        });

        var port = FreePort();
        var records = new List<ConnectionRecord>();
        var table = new FlowTable();
        table.Upsert(new Flow(0xC0A80105, 51234, 0x7F000001, (ushort)echoPort));
        // 代理指向一个没人听的端口：这条连接要是走了代理，必然失败。
        var deadProxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", 1, null, null);
        using var gateway = new Gateway(port, table, () => deadProxy, records.Add, _ => { });
        gateway.Start();

        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 51234));
        await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port));
        await socket.SendAsync(new byte[] { 9, 8, 7, 6 });
        var reply = new byte[4];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var read = await socket.ReceiveAsync(reply, SocketFlags.None, cts.Token);

        Assert.Equal(4, read);
        Assert.Equal(new byte[] { 9, 8, 7, 6 }, reply);
        Assert.NotEmpty(records);
        Assert.Contains("本机直连", records[0].Outcome);
        Assert.True(records[0].Ok);
        await echoTask;
        echo.Stop();
    }

    private static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static byte[] Ipv6Header(byte nextHeader)
    {
        var header = new byte[40];
        header[0] = 0x60;
        header[4] = 0x00;   // payload length 不参与解析，填 0 也行
        header[5] = 0x20;
        header[6] = nextHeader;
        header[7] = 64;
        return header;
    }

    private static byte[] Ipv6Packet(byte nextHeader, byte[] payload) => Concat(Ipv6Header(nextHeader), payload);

    private static byte[] TcpHeader(ushort sourcePort, ushort destPort)
    {
        var header = new byte[20];
        header[0] = (byte)(sourcePort >> 8);
        header[1] = (byte)(sourcePort & 0xFF);
        header[2] = (byte)(destPort >> 8);
        header[3] = (byte)(destPort & 0xFF);
        header[12] = 0x50;   // 数据偏移 5，无选项
        header[13] = 0x02;   // SYN
        return header;
    }

    private static byte[] UdpHeader(ushort sourcePort, ushort destPort)
    {
        var header = new byte[8];
        header[0] = (byte)(sourcePort >> 8);
        header[1] = (byte)(sourcePort & 0xFF);
        header[2] = (byte)(destPort >> 8);
        header[3] = (byte)(destPort & 0xFF);
        return header;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var total = parts.Sum(p => p.Length);
        var buffer = new byte[total];
        var offset = 0;
        foreach (var part in parts)
        {
            Buffer.BlockCopy(part, 0, buffer, offset, part.Length);
            offset += part.Length;
        }

        return buffer;
    }

    private static void WithPacket(byte[] packet, Action<IntPtr, int> action)
    {
        var pointer = Marshal.AllocHGlobal(packet.Length);
        try
        {
            Marshal.Copy(packet, 0, pointer, packet.Length);
            action(pointer, packet.Length);
        }
        finally
        {
            Marshal.FreeHGlobal(pointer);
        }
    }
}
