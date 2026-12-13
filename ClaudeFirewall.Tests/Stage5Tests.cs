using ClaudeFirewall;
using ClaudeFirewall.Core;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 第 5 阶段：暂停与托盘。这里只验能脱离界面验的部分——
/// 暂停要真的是「断网」而不是「放行」，并且状态不落盘（重启回到在管）。
/// </summary>
public class Stage5Tests
{
    [Fact(DisplayName = "暂停之后结论写成已暂停，不冒充没漏")]
    public void 暂停之后结论写成已暂停()
    {
        using var runtime = new FirewallRuntime();

        runtime.SetPaused(true);
        var snapshot = runtime.Snapshot();

        Assert.True(snapshot.Paused);
        Assert.Equal("已暂停", snapshot.Headline);
        Assert.Contains("断网", snapshot.Subline);
    }

    [Fact(DisplayName = "暂停时改道器跟着停：Claude 的包被扔掉而不是改道")]
    public void 暂停时改道器跟着停()
    {
        using var runtime = new FirewallRuntime();
        Assert.False(runtime.Redirector.Paused);

        runtime.SetPaused(true);
        Assert.True(runtime.Redirector.Paused);

        runtime.SetPaused(false);
        Assert.False(runtime.Redirector.Paused);
    }

    [Fact(DisplayName = "暂停时界面不查代理也不下自检结论")]
    public void 暂停时界面不查代理也不下自检结论()
    {
        using var runtime = new FirewallRuntime();
        runtime.SetPaused(true);

        var checks = runtime.Snapshot().Checks;

        var proxy = Assert.Single(checks, c => c.Key == "proxy");
        Assert.Equal("暂停期间不查", proxy.Value);
        Assert.Equal("mute", proxy.Level);

        var selfCheck = Assert.Single(checks, c => c.Key == "selfcheck");
        Assert.Equal("停着，不做结论", selfCheck.Value);

        var connections = Assert.Single(checks, c => c.Key == "connections");
        Assert.Contains("0 条", connections.Value);
    }

    [Fact(DisplayName = "暂停状态不落盘：重启之后回到在管")]
    public void 暂停状态不落盘()
    {
        using (var first = new FirewallRuntime())
        {
            first.SetPaused(true);
            Assert.True(first.IsPaused);
        }

        using var second = new FirewallRuntime();
        Assert.False(second.IsPaused);
        Assert.NotEqual("已暂停", second.Snapshot().Headline);
    }

    [Fact(DisplayName = "暂停期间的明细是空的，不是没显示")]
    public void 暂停期间的明细是空的()
    {
        using var runtime = new FirewallRuntime();
        runtime.SetPaused(true);
        Assert.Empty(runtime.Snapshot().Recent);
    }
}
