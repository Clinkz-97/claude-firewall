using System.IO;
using System.Runtime.InteropServices;
using ClaudeFirewall;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Net;
using Xunit;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 第 8 阶段复核补的两件事：日志不再无限长、主程序不在的这段空窗有人顶着。
/// </summary>
public class Stage9Tests
{
    // ── 日志轮转 ──────────────────────────────────────────────

    [Fact]
    public void 没抢到单实例的那个退出时不许删掉别人的标记()
    {
        var dir = Path.Combine(Path.GetTempPath(), "cf-own-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var main = Path.Combine(dir, "main.pid");
        var diverting = Path.Combine(dir, "diverting.pid");
        AppPaths.MainPidFileOverride = main;
        AppPaths.DivertingFileOverride = diverting;
        try
        {
            var foreign = Environment.ProcessId + 1;
            File.WriteAllText(main, foreign.ToString());
            File.WriteAllText(diverting, foreign.ToString());

            // 别人的标记：不许删
            AppPaths.ClearMainPid();
            AppPaths.ClearDiverting();
            Assert.True(File.Exists(main));
            Assert.True(File.Exists(diverting));

            // 自己的标记：删
            File.WriteAllText(main, Environment.ProcessId.ToString());
            AppPaths.ClearMainPid();
            Assert.False(File.Exists(main));
        }
        finally
        {
            AppPaths.MainPidFileOverride = null;
            AppPaths.DivertingFileOverride = null;
            try { Directory.Delete(dir, true); } catch { }
        }
    }
    [Fact]
    public void 没标记在改道时看门狗不许把接管交出去()
    {
        var dir = Path.Combine(Path.GetTempPath(), "cf-div-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        AppPaths.DivertingFileOverride = Path.Combine(dir, "diverting.pid");
        try
        {
            Assert.False(AppPaths.IsDiverting(Environment.ProcessId));

            AppPaths.MarkDiverting();
            Assert.True(AppPaths.IsDiverting(Environment.ProcessId));
            Assert.False(AppPaths.IsDiverting(Environment.ProcessId + 1));

            AppPaths.ClearDiverting();
            Assert.False(AppPaths.IsDiverting(Environment.ProcessId));
        }
        finally
        {
            AppPaths.DivertingFileOverride = null;
            try { Directory.Delete(dir, true); } catch { }
        }
    }
    [Fact]
    public void 日志满了就往前挪()
    {
        var dir = NewTempDir();
        try
        {
            File.WriteAllText(Path.Combine(dir, "firewall.log"), new string('x', 100));
            File.WriteAllText(Path.Combine(dir, "firewall.1.log"), "old1");
            File.WriteAllText(Path.Combine(dir, "firewall.2.log"), "old2");

            AppPaths.RotateLogIfNeeded(dir, maxBytes: 50, archiveCount: 2);

            Assert.False(File.Exists(Path.Combine(dir, "firewall.log")));
            Assert.Equal(new string('x', 100), File.ReadAllText(Path.Combine(dir, "firewall.1.log")));
            Assert.Equal("old1", File.ReadAllText(Path.Combine(dir, "firewall.2.log")));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void 日志没满就不动它()
    {
        var dir = NewTempDir();
        try
        {
            File.WriteAllText(Path.Combine(dir, "firewall.log"), "small");
            AppPaths.RotateLogIfNeeded(dir, maxBytes: 50, archiveCount: 2);
            Assert.Equal("small", File.ReadAllText(Path.Combine(dir, "firewall.log")));
            Assert.False(File.Exists(Path.Combine(dir, "firewall.1.log")));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void 日志文件不在也不报错()
    {
        var dir = NewTempDir();
        try
        {
            AppPaths.RotateLogIfNeeded(dir, maxBytes: 50, archiveCount: 2);
            Assert.Empty(Directory.GetFiles(dir));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    // ── 接管时丢什么、放什么 ──────────────────────────────────

    [Theory]
    [InlineData(true, true, false, true)]    // 认得出 + 是 Claude → 丢
    [InlineData(true, false, false, false)]  // 认得出但不是 Claude → 放
    [InlineData(false, false, false, false)] // 认不出主人 → 放（不误伤别的程序）
    [InlineData(true, true, true, false)]    // DNS 一律放行：断了也没用，只会让人以为是网络坏了
    public void 只丢认得出的Claude(bool ownerFound, bool isClaude, bool isDns, bool expected)
        => Assert.Equal(expected, Blocker.ShouldDrop(ownerFound, isClaude, isDns));

    // ── 接管时怎么认包（偏移算错就会误伤或漏放） ──────────────

    [Fact]
    public void 认得出的Claude的IPv4包会被丢掉()
    {
        var packet = IPv4Tcp(srcPort: 51234, dstPort: 443);
        Assert.True(WithBuffer(packet, (buffer, length) =>
            Blocker.ShouldDropPacket(buffer, length, isIPv6: false,
                findPid: (_, _, port) => port == 51234 ? 4242 : 0,
                isClaude: pid => pid == 4242)));
    }

    [Fact]
    public void 认不出主人的包照原样放行()
    {
        var packet = IPv4Tcp(srcPort: 51234, dstPort: 443);
        Assert.False(WithBuffer(packet, (buffer, length) =>
            Blocker.ShouldDropPacket(buffer, length, isIPv6: false,
                findPid: (_, _, _) => 0,
                isClaude: _ => true)));
    }

    [Fact]
    public void DNS照样放行哪怕它是Claude发的()
    {
        var packet = IPv4Udp(srcPort: 51234, dstPort: 53);
        Assert.False(WithBuffer(packet, (buffer, length) =>
            Blocker.ShouldDropPacket(buffer, length, isIPv6: false,
                findPid: (_, _, _) => 4242,
                isClaude: _ => true)));
    }

    [Fact]
    public void IPv6的包也认得出Claude并且丢掉()
    {
        var packet = IPv6Tcp(srcPort: 51234, dstPort: 443);
        Assert.True(WithBuffer(packet, (buffer, length) =>
            Blocker.ShouldDropPacket(buffer, length, isIPv6: true,
                findPid: (v6, protocol, port) => v6 && protocol == 6 && port == 51234 ? 4242 : 0,
                isClaude: pid => pid == 4242)));
    }

    [Fact]
    public void IPv6的DNS放行()
    {
        var packet = IPv6Udp(srcPort: 51234, dstPort: 53);
        Assert.False(WithBuffer(packet, (buffer, length) =>
            Blocker.ShouldDropPacket(buffer, length, isIPv6: true,
                findPid: (_, _, _) => 4242,
                isClaude: _ => true)));
    }

    [Fact]
    public void 残缺的包不丢也不炸()
    {
        var shortPacket = new byte[] { 0x45, 0x00, 0x00 };
        Assert.False(WithBuffer(shortPacket, (buffer, length) =>
            Blocker.ShouldDropPacket(buffer, length, isIPv6: false,
                findPid: (_, _, _) => 4242,
                isClaude: _ => true)));

        var notIpv4 = new byte[40];
        notIpv4[0] = 0x60;
        Assert.False(WithBuffer(notIpv4, (buffer, length) =>
            Blocker.ShouldDropPacket(buffer, length, isIPv6: false,
                findPid: (_, _, _) => 4242,
                isClaude: _ => true)));
    }

    // ── 看门狗的计划任务 ──────────────────────────────────────

    [Fact]
    public void 看门狗任务用的是看门狗参数()
    {
        var args = WatchdogTask.BuildCreateArguments(@"C:\Program Files\ClaudeFirewall\ClaudeFirewall.exe");

        Assert.Contains(args, a => a.Contains("--watchdog", StringComparison.Ordinal));
        Assert.Contains(WatchdogTask.TaskName, args);
        Assert.Contains("ONLOGON", args);
        Assert.Contains("HIGHEST", args);
        Assert.DoesNotContain(args, a => a.Contains("--ensure", StringComparison.Ordinal));
    }

    [Fact]
    public void 卸载要按名字删两条任务()
    {
        Assert.Equal(new[] { "/Delete", "/TN", "ClaudeFirewall Watchdog", "/F" }, WatchdogTask.BuildDeleteArguments());
        Assert.Equal(new[] { "/Create", "/TN", "ClaudeFirewall Watchdog", "/TR", "\"x.exe\" --watchdog", "/SC", "ONLOGON", "/RL", "HIGHEST", "/F" },
            WatchdogTask.BuildCreateArguments("x.exe"));
    }

    // ── 拉主程序的节流 ────────────────────────────────────────

    [Fact]
    public void 主程序不在也要隔十秒才拉()
    {
        var interval = Watchdog.RestartInterval;
        Assert.True(Watchdog.ShouldRestart(mainRunning: false, nowTicks: 11_000, lastRestartTicks: 0, interval));
        Assert.False(Watchdog.ShouldRestart(mainRunning: false, nowTicks: 10_999, lastRestartTicks: 1_000, interval));
        Assert.False(Watchdog.ShouldRestart(mainRunning: true, nowTicks: 99_000, lastRestartTicks: 0, interval));
    }

    [Fact]
    public void 从托盘退出后看门狗不再拉起主程序()
    {
        var interval = Watchdog.RestartInterval;

        // 用户主动退出：哪怕时间到点了也不拉。
        Assert.False(Watchdog.ShouldRestart(mainRunning: false, nowTicks: 99_000, lastRestartTicks: 0, interval, holdOff: true));

        // 没退出（崩溃之类）：照旧拉。
        Assert.True(Watchdog.ShouldRestart(mainRunning: false, nowTicks: 99_000, lastRestartTicks: 0, interval, holdOff: false));
    }

    private static string NewTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "cf-stage9-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    // ── 拼包与托管缓冲区 ──────────────────────────────────────

    private static bool WithBuffer(byte[] packet, Func<IntPtr, int, bool> probe)
    {
        var buffer = Marshal.AllocHGlobal(Math.Max(packet.Length, 1));
        try
        {
            Marshal.Copy(packet, 0, buffer, packet.Length);
            return probe(buffer, packet.Length);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static byte[] IPv4Tcp(ushort srcPort, ushort dstPort) => IPv4(protocol: 6, srcPort, dstPort);

    private static byte[] IPv4Udp(ushort srcPort, ushort dstPort) => IPv4(protocol: 17, srcPort, dstPort);

    private static byte[] IPv4(byte protocol, ushort srcPort, ushort dstPort)
    {
        var packet = new byte[20 + 20];
        packet[0] = 0x45;                          // IPv4，头 20 字节
        packet[2] = (byte)(packet.Length >> 8);    // 总长度
        packet[3] = (byte)packet.Length;
        packet[8] = 64;                            // TTL
        packet[9] = protocol;
        packet[12] = 192; packet[13] = 168; packet[14] = 1; packet[15] = 5;
        packet[16] = 93;  packet[17] = 184; packet[18] = 216; packet[19] = 34;
        WritePort(packet, 20, srcPort);
        WritePort(packet, 22, dstPort);
        packet[32] = 0x02;                         // TCP SYN（UDP 时无意义，不影响判据）
        return packet;
    }

    private static byte[] IPv6Tcp(ushort srcPort, ushort dstPort) => IPv6(protocol: 6, srcPort, dstPort);

    private static byte[] IPv6Udp(ushort srcPort, ushort dstPort) => IPv6(protocol: 17, srcPort, dstPort);

    private static byte[] IPv6(byte protocol, ushort srcPort, ushort dstPort)
    {
        var packet = new byte[40 + 20];
        packet[0] = 0x60;                          // IPv6
        packet[4] = (byte)(20 >> 8);               // 载荷长度
        packet[5] = 20;
        packet[6] = protocol;                      // 下一个头
        packet[7] = 64;                            // 跳数
        WritePort(packet, 40, srcPort);
        WritePort(packet, 42, dstPort);
        return packet;
    }

    private static void WritePort(byte[] packet, int offset, ushort port)
    {
        packet[offset] = (byte)(port >> 8);
        packet[offset + 1] = (byte)port;
    }

    // 按程序写的 Block 规则和「改道到本机关口」不能共存——
    // 规则连 Claude 去 127.0.0.1:43871 的那次 connect 都一起拦死，工具在跑、Claude 却连不上。
    // 所以整套静态规则停用，改成看门狗盯着主程序句柄、一退就接管。
    // 这几条用例钉住三件事：停用这件事说清楚了、别再说成「不在」、结论里也别跳红。
    [Fact]
    public void 静态规则停用时要说清楚为什么_不能含糊成不在()
    {
        var retired = new FallbackState(false, 0, NetworkRules.RetiredDetail, Known: true, Retired: true);

        var line = FirewallRuntime.DescribeFallback(retired);
        Assert.Contains("已停用", line);
        Assert.Contains("看门狗", line);
        Assert.DoesNotContain("工具一关 Claude 就能直连", line);
    }

    [Fact]
    public void 静态规则停用不算问题_结论不该跳兜底告警()
    {
        var retired = new FallbackState(false, 0, NetworkRules.RetiredDetail, Known: true, Retired: true);
        var proxy = new ProxyEndpoint(ProxyProtocol.HttpConnect, "127.0.0.1", 1080, null, null);
        var passed = new SelfCheckResult(true, "拦住了", DateTime.Now);

        var verdict = FirewallRuntime.BuildVerdict(false, true, false, true, retired, proxy, exitOk: true, passed, 0);
        Assert.Equal("没漏。", verdict.Headline);

        var tone = FirewallRuntime.HeadlineTone(false, true, false, true, retired, proxy, exitOk: true, passed, 0);
        Assert.Equal("ok", tone);
    }

    [Fact]
    public void 安装摘要说停用_不说成可以直连()
    {
        var retired = new FallbackState(false, 0, NetworkRules.RetiredDetail, Known: true, Retired: true);
        var line = Installer.DescribeRulesForInstall(retired);

        Assert.Contains("停用", line);
        Assert.Contains("看门狗", line);
        Assert.DoesNotContain("可以直连上网", line);
    }

    // 看门狗加固：照 main.pid 守进程句柄，主程序一退立刻接管。
    // 编号过期、被别的程序复用这两种情况必须认成「没在跑」，否则会拿错句柄干等。
    [Theory]
    [InlineData("1234", 1234)]
    [InlineData("  1234 \r\n", 1234)]
    [InlineData("", 0)]
    [InlineData("abc", 0)]
    [InlineData("-5", 0)]
    [InlineData("0", 0)]
    public void 进程号文件只认正整数(string text, int expected) => Assert.Equal(expected, Watchdog.ParsePid(text));

    [Theory]
    [InlineData(@"C:\Program Files\ClaudeFirewall\ClaudeFirewall.exe", @"c:\program files\claudefirewall\claudefirewall.exe", true)]
    [InlineData(@"C:\Program Files\ClaudeFirewall\ClaudeFirewall.exe", @"C:\Program Files\ClaudeFirewall\ClaudeFirewall.exe", true)]
    [InlineData(@"C:\Windows\notepad.exe", @"C:\Program Files\ClaudeFirewall\ClaudeFirewall.exe", false)]
    [InlineData("", @"C:\Program Files\ClaudeFirewall\ClaudeFirewall.exe", false)]
    public void 进程路径对不上就不认成主程序(string processPath, string exePath, bool expected)
        => Assert.Equal(expected, Watchdog.LooksLikeMain(processPath, exePath));
}
