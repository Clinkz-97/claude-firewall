using System.Text.Json;
using ClaudeFirewall;
using ClaudeFirewall.Core;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 第 6 阶段：开机自启。真去建计划任务需要管理员权限，测试里只验参数怎么拼、
/// 配置默认值和状态怎么落——建任务那一步在真机上跑一次看结果。
/// </summary>
public class Stage6Tests
{
    [Fact(DisplayName = "开机自启用的是任务计划程序，而且要求最高权限")]
    public void 开机自启用任务计划程序并要求最高权限()
    {
        var args = Autostart.BuildCreateArguments(@"C:\Program Files\ClaudeFirewall\ClaudeFirewall.exe");

        Assert.Contains("/Create", args);
        Assert.Contains("ONLOGON", args);
        Assert.Contains("HIGHEST", args);   // 普通启动项提不了管理员权限，起不来就等于没管
        Assert.Contains("/F", args);        // 已经存在就覆盖，不要弹确认

        var exe = args[args.IndexOf("/TR") + 1];
        Assert.Equal("\"C:\\Program Files\\ClaudeFirewall\\ClaudeFirewall.exe\"", exe);
    }

    [Fact(DisplayName = "登录后延迟一会儿再起，别跟系统启动抢")]
    public void 开机自启带延迟()
    {
        var args = Autostart.BuildCreateArguments(@"C:\a.exe");
        Assert.Contains("/DELAY", args);
        Assert.Equal("0000:20", args[args.IndexOf("/DELAY") + 1]);
    }

    [Fact(DisplayName = "新装好的配置默认就开开机自启")]
    public void 默认开开机自启()
    {
        Assert.True(new AppConfig().AutoStart);
    }

    [Fact(DisplayName = "关掉开机自启之后，配置读回来还是关的")]
    public void 关掉之后配置读回来还是关的()
    {
        var config = new AppConfig { AutoStart = false };
        var json = JsonSerializer.Serialize(config);
        var back = JsonSerializer.Deserialize<AppConfig>(json);

        Assert.NotNull(back);
        Assert.False(back!.AutoStart);
    }

    [Fact(DisplayName = "查开机自启不会把程序弄崩（没权限时也只是返回没开）")]
    public void 查开机自启不会崩()
    {
        var state = Autostart.Query();
        Assert.NotNull(state.Detail);
        Assert.NotEmpty(state.Detail);
    }
}
