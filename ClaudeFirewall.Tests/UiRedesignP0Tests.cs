using System.IO;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 0.10.0 暖纸改版与 P0 bug 后端回归测试（D4 密码保留边界）。
/// 前端 app.js 的 B1/C4/C5 逻辑由 Node.js 脚本直接加载 wwwroot/app.js 验证。
/// </summary>
public sealed class UiRedesignP0Tests
{
    [Fact]
    public void D4_改端口且密码留空_保留已存密码并可落盘回读()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "cf-d4-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfgFile = Path.Combine(tempDir, "config.json");
            var cfg = new AppConfig();
            cfg.SetProxy(ProxyProtocol.Socks5, "203.0.113.10", 1080, "alice", "s3cr3t-pass");
            ConfigStore.Save(cfg, cfgFile);

            // 模拟重启后从磁盘加载（此时内存明文 Password 为 null，只有 DPAPI 密文 PasswordProtected）
            var reloaded = ConfigStore.Load(cfgFile);
            Assert.True(reloaded.HasPassword);
            Assert.Null(reloaded.Password);

            // 模拟前端在代理页只改端口 1080 -> 2080，密码留空，带 keepExistingPassword=true 测试和保存
            var testEndpoint = reloaded.ResolveProxyEndpoint(
                ProxyProtocol.Socks5, "203.0.113.10", 2080, "alice", "", keepExistingPassword: true);
            Assert.Equal("s3cr3t-pass", testEndpoint.Password);
            Assert.Equal(2080, testEndpoint.Port);

            reloaded.SetProxy(ProxyProtocol.Socks5, "203.0.113.10", 2080, "alice", "", keepExistingPassword: true);
            ConfigStore.Save(reloaded, cfgFile);

            var afterSave = ConfigStore.Load(cfgFile);
            var finalEp = afterSave.ToEndpoint();
            Assert.NotNull(finalEp);
            Assert.Equal(2080, finalEp!.Port);
            Assert.Equal("alice", finalEp.Username);
            Assert.Equal("s3cr3t-pass", finalEp.Password);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void D4_换了用户名或清空用户名且密码留空_不沿用旧账号密码()
    {
        var cfg = new AppConfig();
        cfg.SetProxy(ProxyProtocol.Socks5, "203.0.113.10", 1080, "alice", "old-pass");

        var epBob = cfg.ResolveProxyEndpoint(
            ProxyProtocol.Socks5, "203.0.113.10", 1080, "bob", "", keepExistingPassword: true);
        Assert.Equal("bob", epBob.Username);
        Assert.True(string.IsNullOrEmpty(epBob.Password));

        var epEmpty = cfg.ResolveProxyEndpoint(
            ProxyProtocol.Socks5, "203.0.113.10", 1080, "", "", keepExistingPassword: true);
        Assert.Null(epEmpty.Username);
        Assert.True(string.IsNullOrEmpty(epEmpty.Password));

        cfg.SetProxy(ProxyProtocol.Socks5, "203.0.113.10", 1080, "", "", keepExistingPassword: true);
        Assert.False(cfg.HasPassword);
    }

    [Fact]
    public void D4_换了服务器地址且密码留空_不把旧密码发给新主机()
    {
        var cfg = new AppConfig();
        cfg.SetProxy(ProxyProtocol.Socks5, "203.0.113.10", 1080, "alice", "old-pass");

        var epNewHost = cfg.ResolveProxyEndpoint(
            ProxyProtocol.Socks5, "203.0.113.99", 1080, "alice", "", keepExistingPassword: true);
        Assert.Equal("203.0.113.99", epNewHost.Host);
        Assert.True(string.IsNullOrEmpty(epNewHost.Password));
    }

    [Fact]
    public void D4_填了新密码_覆盖旧密码()
    {
        var cfg = new AppConfig();
        cfg.SetProxy(ProxyProtocol.Socks5, "203.0.113.10", 1080, "alice", "old-pass");

        cfg.SetProxy(ProxyProtocol.HttpConnect, "203.0.113.10", 8080, "alice", "new-pass", keepExistingPassword: true);
        var ep = cfg.ToEndpoint();
        Assert.NotNull(ep);
        Assert.Equal(ProxyProtocol.HttpConnect, ep!.Protocol);
        Assert.Equal(8080, ep.Port);
        Assert.Equal("new-pass", ep.Password);
    }

    [Fact]
    public void D4_默认不传keepExistingPassword_保持原有清空语义()
    {
        var cfg = new AppConfig();
        cfg.SetProxy(ProxyProtocol.Socks5, "203.0.113.10", 1080, "alice", "old-pass");

        cfg.SetProxy(ProxyProtocol.Socks5, "203.0.113.10", 1080, "alice", "");
        Assert.False(cfg.HasPassword);
    }

    [Fact]
    public void UnknownConnection_同目标10分钟内合并且上限30条不挤掉Claude记录()
    {
        using var runtime = new FirewallRuntime();
        runtime.OnConnection(new ConnectionRecord(DateTime.Now, "Claude Desktop", "claude.ai:443", "允许（走代理）", true));
        runtime.OnConnection(new ConnectionRecord(DateTime.Now, "自检", "160.79.104.10:443", "自检：被关口接住并断开", true));

        // 同目标重复 5 次 -> 合并为 1 条 Count=5
        for (var i = 0; i < 5; i++)
        {
            runtime.OnUnknownConnection(new ConnectionRecord(
                DateTime.Now, "未知", "198.18.0.10:443", $"认不出主人（源端口 {50000 + i}），已原样放行", true));
        }

        // 再灌入 45 个不同目标的未知连接 -> 未知记录最多保留 30 条，绝不挤掉 Claude Desktop 和自检
        for (var i = 0; i < 45; i++)
        {
            runtime.OnUnknownConnection(new ConnectionRecord(
                DateTime.Now, "未知", $"198.18.1.{i}:443", "认不出主人，已原样放行", true));
        }

        var snap = runtime.Snapshot();
        var unknowns = snap.Recent.Where(r => r.Program == "未知").ToList();
        Assert.Equal(FirewallRuntime.MaxUnknownRecentRows, unknowns.Count);
        Assert.Contains(snap.Recent, r => r.Program == "Claude Desktop" && r.Target == "claude.ai:443");
        Assert.Contains(snap.Recent, r => r.Program == "自检");
    }

    [Fact]
    public void UnknownConnection_同目标合并递增Count并保留最新结果()
    {
        using var runtime = new FirewallRuntime();
        runtime.OnUnknownConnection(new ConnectionRecord(DateTime.Now, "未知", "203.0.113.5:443", "源端口 50001", true));
        runtime.OnUnknownConnection(new ConnectionRecord(DateTime.Now, "未知", "203.0.113.5:443", "源端口 50002", true));
        runtime.OnUnknownConnection(new ConnectionRecord(DateTime.Now, "未知", "203.0.113.5:443", "源端口 50003", true));

        var snap = runtime.Snapshot();
        var row = Assert.Single(snap.Recent, r => r.Program == "未知");
        Assert.Equal(3, row.Count);
        Assert.Equal("源端口 50003", row.Outcome);
        Assert.NotNull(row.LastSeen);
    }
}
