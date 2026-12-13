using System.IO;
using System.Net;
using System.Net.Sockets;
using ClaudeFirewall;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Net;
using Xunit;

namespace ClaudeFirewall.Tests;

/// <summary>
///  5 项：
/// 端口被占别无声崩、关口坏掉要承认、认人看「编号 + 出生时间」、配置整份替换、安装摘要说实际情况。
/// </summary>
public class MidLowTests
{
    // ── 中-6：端口被占用 ───────────────────────────────────

    [Fact]
    public void 端口被占用时关口自己换一个()
    {
        using var taken = new OccupiedPort();
        using var gateway = new Gateway(taken.Port, new FlowTable(), () => null, _ => { }, _ => { });

        var actual = gateway.Start(taken.Port);

        Assert.NotEqual(taken.Port, actual);
        Assert.Equal(actual, gateway.Port);
        Assert.True(gateway.IsRunning);
    }

    [Fact]
    public void 端口空着就还用习惯的那个()
    {
        var free = FreePort();
        using var gateway = new Gateway(free, new FlowTable(), () => null, _ => { }, _ => { });

        Assert.Equal(free, gateway.Start(free));
    }

    [Fact]
    public void 探端口占用要准()
    {
        using var taken = new OccupiedPort();

        Assert.False(Gateway.IsPortFree(taken.Port));
        Assert.True(Gateway.IsPortFree(FreePort()));
    }

    // ── 中-7：关口坏掉 ─────────────────────────────────────

    [Fact]
    public void 关口坏掉之后不算在跑_并且说得出原因()
    {
        var free = FreePort();
        using var gateway = new Gateway(free, new FlowTable(), () => null, _ => { }, _ => { });
        gateway.Start(free);
        Assert.True(gateway.IsRunning);

        gateway.Fault("关口不再接受新连接：测试用");

        Assert.False(gateway.IsRunning);
        Assert.Contains("测试用", gateway.FaultReason);
    }

    [Fact]
    public void 关口没起来时结论要带上原因()
    {
        var (headline, subline) = FirewallRuntime.BuildVerdict(
            paused: false,
            driverReady: true,
            driverSilent: false,
            gatewayReady: false,
            fallback: new FallbackState(true, 3, "在"),
            proxy: null,
            exitOk: false,
            selfCheck: null,
            unknown: 0,
            exitChecked: false,
            gatewayError: "本地关口没起来：端口被占");

        Assert.Equal("没在管。", headline);
        Assert.Contains("端口被占", subline);
    }

    // ── 中-4：认人依据 ─────────────────────────────────────

    [Theory]
    [InlineData(100L, 100L, true)]
    [InlineData(100L, 101L, false)]  // 编号一样、出生时间不同 = 换了个程序，不能当同一个人
    [InlineData(0L, 100L, false)]    // 读不到出生时间就不认，宁可重新查
    [InlineData(100L, 0L, false)]
    public void 认人既看编号也看出生时间(long cachedStart, long currentStart, bool same)
    {
        Assert.Equal(same, ProcessTable.IsSameProcess(cachedStart, currentStart));
    }

    [Fact]
    public void 记下来的进程信息带着出生时间()
    {
        var table = new ProcessTable();
        var me = Environment.ProcessId;

        var first = table.GetInfo(me);

        Assert.NotNull(first);
        Assert.True(first!.Value.StartTicks > 0);
        Assert.True(ProcessTable.IsSameProcess(first.Value.StartTicks, ProcessTable.StartTicksOf(me)));

        // 同一个人再查一次，必须还是一样（别把正常路径搞坏）。
        var again = table.GetInfo(me);
        Assert.Equal(first.Value.StartTicks, again!.Value.StartTicks);
    }

    // ── 低-2：安装摘要说实际状态 ───────────────────────────

    [Fact]
    public void 安装摘要按兜底规则的实际状态说话()
    {
        Assert.Contains("还留着 3 条", Installer.DescribeRulesForInstall(new FallbackState(true, 3, "在")));
        Assert.Contains("没有兜底规则", Installer.DescribeRulesForInstall(new FallbackState(false, 0, "不在")));

        var unknown = Installer.DescribeRulesForInstall(new FallbackState(false, 0, "查兜底规则失败", Known: false));
        Assert.Contains("查不到", unknown);
        // 「查不到」绝不能滑成「没有，可以直连」——这是同一个谎言的方向。
        Assert.DoesNotContain("可以直连上网", unknown);
    }

    // ── 低-3：配置整份替换、坏了要留证据 ───────────────────

    [Fact]
    public void 配置存盘是整份替换_留不下半截文件()
    {
        var path = Path.Combine(NewTempDir(), "config.json");
        var config = new AppConfig();
        config.SetProxy(ProxyProtocol.HttpConnect, "127.0.0.1", 12323, "user", "pass");

        ConfigStore.Save(config, path);
        var loaded = ConfigStore.Load(path);
        Assert.Equal("127.0.0.1", loaded.Host);
        Assert.Equal(12323, loaded.Port);
        Assert.False(File.Exists(path + ".tmp"));
        Assert.Null(ConfigStore.LastLoadError);

        // 再存一次：走「替换已有文件」那条路，别只在新建时正确。
        config.Port = 8080;
        ConfigStore.Save(config, path);
        Assert.Equal(8080, ConfigStore.Load(path).Port);
        Assert.False(File.Exists(path + ".tmp"));
    }

    [Fact]
    public void 配置坏了会留一份备份并说出原因()
    {
        var path = Path.Combine(NewTempDir(), "config.json");
        File.WriteAllText(path, "{ 这不是 json");

        var loaded = ConfigStore.Load(path);

        Assert.Null(loaded.Host);  // 按「没配代理」处理：Claude 会断网，这是安全的默认
        Assert.NotNull(ConfigStore.LastLoadError);
        Assert.True(File.Exists(path + ".bad"));
    }

    // ── 帮手 ───────────────────────────────────────────────

    private sealed class OccupiedPort : IDisposable
    {
        private readonly TcpListener _listener;

        public OccupiedPort()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start(1);
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        }

        public int Port { get; }

        public void Dispose()
        {
            try
            {
                _listener.Stop();
            }
            catch
            {
                // 关不掉也不影响结论。
            }
        }
    }

    private static int FreePort()
    {
        using var held = new OccupiedPort();
        return held.Port;
    }

    private static string NewTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "cf-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }
}
