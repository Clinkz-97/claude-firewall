using System;
using System.IO;
using ClaudeFirewall.Core;
using Xunit;

namespace ClaudeFirewall.Tests;

/// <summary>
/// Claude 桌面版的客服组件（Intercom）连不上，每 1–2 秒重连一次，
/// 日志一天一万七千多条、明细首页几乎全是它。判断逻辑不动，只把重复的话收起来。
/// 这组用例钉住两件事：日志侧（RepeatGuard）和明细侧（同一个失败并成一行 ×N）。
/// </summary>
public class NoiseTests
{
    private const long Ms = 1;
    private static readonly long FifteenMinutes = (long)RepeatGuard.Window.TotalMilliseconds + 60_000;

    [Fact]
    public void 同一件事第一次照常记()
    {
        var guard = new RepeatGuard();

        Assert.Equal(RepeatGuard.Decision.Log, guard.Check("代理没通", 0, out var count));
        Assert.Equal(1, count);
    }

    [Fact]
    public void 窗口内再发生只加次数不新写一条()
    {
        var guard = new RepeatGuard();
        guard.Check("代理没通", 0, out _);

        Assert.Equal(RepeatGuard.Decision.Repeat, guard.Check("代理没通", 2000 * Ms, out var count));
        Assert.Equal(2, count);
    }

    [Fact]
    public void 一直重复也一直是同一条只是次数在涨()
    {
        var guard = new RepeatGuard();
        guard.Check("代理没通", 0, out _);

        for (var i = 1; i <= 100; i++)
        {
            Assert.Equal(RepeatGuard.Decision.Repeat, guard.Check("代理没通", i * 1000, out var count));
            Assert.Equal(i + 1, count);
        }
    }

    [Fact]
    public void 不同的事情各记各的()
    {
        var guard = new RepeatGuard();
        guard.Check("A 代理没通", 0, out _);
        guard.Check("B 代理没通", 0, out _);

        Assert.Equal(RepeatGuard.Decision.Repeat, guard.Check("A 代理没通", 1000, out _));
        Assert.Equal(RepeatGuard.Decision.Repeat, guard.Check("B 代理没通", 1000, out _));
    }

    [Fact]
    public void 隔了窗口再出现重新当第一次()
    {
        var guard = new RepeatGuard();
        guard.Check("代理没通", 0, out _);

        Assert.Equal(RepeatGuard.Decision.Log, guard.Check("代理没通", FifteenMinutes, out var count));
        Assert.Equal(1, count);
    }

    [Fact]
    public void 键太多也不会无限长()
    {
        var guard = new RepeatGuard();
        for (var i = 0; i < 500; i++) guard.Check("key-" + i, i * 1000, out _);

        Assert.True(guard.Size <= 200, "同一个进程里键数必须封顶，不能随连接数涨");
    }

    [Theory]
    [InlineData(true, true, true, false, true)]    // 同程序、同目标、同结果、都是失败 → 合并
    [InlineData(false, true, true, false, false)]  // 目标不同 → 不合并
    [InlineData(true, false, true, false, false)]  // 结果不同（成功那条）→ 不合并
    [InlineData(true, true, false, false, false)]  // 程序不同 → 不合并
    [InlineData(true, true, true, true, false)]    // 上一条就是成功的 → 不合并
    public void 只有同样的失败才并成一行(bool sameTarget, bool sameOutcome, bool sameProgram, bool lastOk, bool expected)
    {
        var now = DateTime.Now;
        var last = new ConnectionRecord(now.AddSeconds(-30), "Claude CLI", sameTarget ? "a:443" : "x:443", "代理连不上：断了", lastOk);
        var next = new ConnectionRecord(now, sameProgram ? "Claude CLI" : "别的程序", "a:443", sameOutcome ? "代理连不上：断了" : "允许（走代理）", false);

        Assert.Equal(expected, FirewallRuntime.CanMerge(last, next, now, TimeSpan.FromMinutes(10)));
    }

    [Fact]
    public void 隔了一小时的失败不合并()
    {
        var now = DateTime.Now;
        var last = new ConnectionRecord(now.AddHours(-1), "Claude CLI", "a:443", "代理连不上：断了", false);

        Assert.False(FirewallRuntime.CanMerge(last, last, now, TimeSpan.FromMinutes(10)));
    }

    [Fact]
    public void 连着失败三次在明细里只占一行()
    {
        using var runtime = new FirewallRuntime();
        for (var i = 0; i < 3; i++)
        {
            runtime.OnConnection(new ConnectionRecord(DateTime.Now, "Claude CLI", "nexus-websocket-a.intercom.io:443", "代理连不上：断了", false));
        }

        var recent = runtime.Snapshot().Recent;
        Assert.Single(recent);
        Assert.Equal(3, recent[0].Count);
        Assert.NotNull(recent[0].LastSeen);
    }

    [Fact]
    public void 换了一个目标就另起一行()
    {
        using var runtime = new FirewallRuntime();
        runtime.OnConnection(new ConnectionRecord(DateTime.Now, "Claude CLI", "a:443", "代理连不上：断了", false));
        runtime.OnConnection(new ConnectionRecord(DateTime.Now, "Claude CLI", "b:443", "代理连不上：断了", false));

        Assert.Equal(2, runtime.Snapshot().Recent.Count);
    }

    [Fact]
    public void 次数尾巴定宽_改写时这一行的长度不变()
    {
        var one = FirewallRuntime.WithCount("[拒绝] x", 1);
        var many = FirewallRuntime.WithCount("[拒绝] x", 99999);

        Assert.Equal(one.Length, many.Length);
        Assert.Contains("（已发生 00001 次）", one);
        Assert.Contains("（已发生 99999 次）", many);
        // 再多也按五位数封顶：长度一变成分不出去，就只能另起一行了。
        Assert.Equal(many, FirewallRuntime.WithCount("[拒绝] x", 1234567));
    }

    [Fact]
    public void 同一个原因在日志里始终只有一行_次数在那一行里涨()
    {
        var dir = Path.Combine(Path.GetTempPath(), "cf-noise-" + Guid.NewGuid().ToString("N"));
        var file = Path.Combine(dir, "firewall.log");
        var previousFile = FirewallRuntime.LogFileOverride;
        var previousEnabled = FirewallRuntime.FileLogEnabled;
        try
        {
            FirewallRuntime.FileLogEnabled = true;
            FirewallRuntime.LogFileOverride = file;

            for (var i = 1; i <= 12; i++)
            {
                FirewallRuntime.WriteRepeatingLine("代理没通", "[拒绝] Claude CLI → x:443：代理没通（断了）", i);
            }

            var lines = File.ReadAllLines(file);
            Assert.Single(lines);
            Assert.Contains("（已发生 00012 次）", lines[0]);
            Assert.Contains("代理没通", lines[0]);
        }
        finally
        {
            FirewallRuntime.LogFileOverride = previousFile;
            FirewallRuntime.FileLogEnabled = previousEnabled;
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void 不同原因各占一行()
    {
        var dir = Path.Combine(Path.GetTempPath(), "cf-noise-" + Guid.NewGuid().ToString("N"));
        var file = Path.Combine(dir, "firewall.log");
        var previousFile = FirewallRuntime.LogFileOverride;
        var previousEnabled = FirewallRuntime.FileLogEnabled;
        try
        {
            FirewallRuntime.FileLogEnabled = true;
            FirewallRuntime.LogFileOverride = file;

            FirewallRuntime.WriteRepeatingLine("A", "[拒绝] A 代理没通", 1);
            FirewallRuntime.WriteRepeatingLine("B", "[拒绝] B 代理没通", 1);
            FirewallRuntime.WriteRepeatingLine("A", "[拒绝] A 代理没通", 2);

            var lines = File.ReadAllLines(file);
            Assert.Equal(2, lines.Length);
            Assert.Contains("A 代理没通（已发生 00002 次）", lines[0]);
            Assert.Contains("B 代理没通（已发生 00001 次）", lines[1]);
        }
        finally
        {
            FirewallRuntime.LogFileOverride = previousFile;
            FirewallRuntime.FileLogEnabled = previousEnabled;
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
