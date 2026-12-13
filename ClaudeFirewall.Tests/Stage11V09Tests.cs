using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Net;
using Xunit;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 阶段 9（0.9.0）：覆盖 R-010（多源出口探测与时区错位醒目提醒）与 R-011（内置干净浏览器与 20 分钟登录模式）。
/// 所有测试均使用内存假注册表、临时目录与本地假代理，不触碰真实系统设置与运行中防火墙。
/// </summary>
public sealed class Stage11V09Tests
{
    // ── R-010：多源出口探测解析与兜底 ─────────────────────────────

    [Fact]
    public void 多源解析_四家探测源格式各能正确解析()
    {
        var ipApi = ExitProbe.ParseIpApi(Encoding.UTF8.GetBytes(
            """{"status":"success","country":"Singapore","city":"Singapore","query":"203.0.113.42","hosting":false,"proxy":false,"timezone":"Asia/Singapore"}"""));
        Assert.True(ipApi.Ok);
        Assert.Equal("203.0.113.42", ipApi.Address);
        Assert.Equal("Singapore", ipApi.Country);
        Assert.Equal("Asia/Singapore", ipApi.Timezone);
        Assert.False(ipApi.Hosting);

        var ipWho = ExitProbe.ParseIpWhoIs(Encoding.UTF8.GetBytes(
            """{"success":true,"ip":"203.0.113.42","country":"Singapore","city":"Singapore","timezone":{"id":"Asia/Singapore"}}"""));
        Assert.True(ipWho.Ok);
        Assert.Equal("203.0.113.42", ipWho.Address);
        Assert.Equal("Asia/Singapore", ipWho.Timezone);

        var ipInfo = ExitProbe.ParseIpInfo(Encoding.UTF8.GetBytes(
            """{"ip":"203.0.113.42","country":"SG","city":"Singapore","timezone":"Asia/Singapore"}"""));
        Assert.True(ipInfo.Ok);
        Assert.Equal("203.0.113.42", ipInfo.Address);
        Assert.Equal("SG", ipInfo.Country);
        Assert.Equal("Asia/Singapore", ipInfo.Timezone);

        var cf = ExitProbe.ParseCloudflareTrace(Encoding.UTF8.GetBytes("fl=29f12\nip=203.0.113.42\nloc=SG\ntls=TLSv1.3\n"));
        Assert.True(cf.Ok);
        Assert.Equal("203.0.113.42", cf.Address);
        Assert.Equal("SG", cf.Country);
        Assert.Null(cf.Timezone);
    }

    [Fact]
    public async Task 多源兜底_第一个源返回500时自动顺延命中第二个源()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var seenHosts = new List<string>();

        _ = Task.Run(async () =>
        {
            for (var i = 0; i < 2; i++)
            {
                using var client = await listener.AcceptTcpClientAsync();
                var stream = client.GetStream();

                // SOCKS5 无认证握手
                var greeting = new byte[3];
                await ReadExactAsync(stream, greeting);
                await stream.WriteAsync(new byte[] { 5, 0 });

                var head = new byte[4];
                await ReadExactAsync(stream, head);
                var lenBuf = new byte[1];
                await ReadExactAsync(stream, lenBuf);
                var hostBuf = new byte[lenBuf[0]];
                await ReadExactAsync(stream, hostBuf);
                var portBuf = new byte[2];
                await ReadExactAsync(stream, portBuf);
                lock (seenHosts) seenHosts.Add(Encoding.ASCII.GetString(hostBuf));

                await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
                await ReadUntilDoubleCrlfAsync(stream);

                if (i == 0)
                {
                    var err = Encoding.ASCII.GetBytes("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail");
                    await stream.WriteAsync(err);
                }
                else
                {
                    var body = """{"ip":"203.0.113.42","country":"SG","city":"Singapore","timezone":"Asia/Singapore"}""";
                    var ok = Encoding.UTF8.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}");
                    await stream.WriteAsync(ok);
                }
            }
        });

        try
        {
            var sources = new List<ExitProbe.ProbeSource>
            {
                new("source-1", "first.test", 80, "/a", false, ExitProbe.ParseIpApi),
                new("source-2", "second.test", 80, "/b", false, ExitProbe.ParseIpInfo),
            };
            var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", port, null, null);
            var res = await ExitProbe.RunAsync(proxy, sources, CancellationToken.None);

            Assert.True(res.Ok, res.Detail);
            Assert.Equal("203.0.113.42", res.Address);
            Assert.Equal("Asia/Singapore", res.Timezone);
            Assert.Equal("source-2", res.Source);
            Assert.Equal(["first.test", "second.test"], seenHosts);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task 多源兜底_代理返回407认证失败立刻短路不撞后续源()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var acceptedCount = 0;

        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    using var client = await listener.AcceptTcpClientAsync();
                    Interlocked.Increment(ref acceptedCount);
                    var stream = client.GetStream();
                    await ReadUntilDoubleCrlfAsync(stream);
                    var resp = Encoding.ASCII.GetBytes("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(resp);
                }
            }
            catch
            {
            }
        });

        try
        {
            var sources = new List<ExitProbe.ProbeSource>
            {
                new("source-1", "first.test", 80, "/a", false, ExitProbe.ParseIpApi),
                new("source-2", "second.test", 80, "/b", false, ExitProbe.ParseIpInfo),
            };
            var proxy = new ProxyEndpoint(ProxyProtocol.HttpConnect, "127.0.0.1", port, "u", "bad");
            var res = await ExitProbe.RunAsync(proxy, sources, CancellationToken.None);

            Assert.False(res.Ok);
            Assert.Contains("认证失败", res.Detail);
            Assert.Equal(1, Volatile.Read(ref acceptedCount));
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task 多源兜底_SOCKS5目标拒绝REP不为0且第二个源回ATYP3域名应答_均能成功兜底不卡死()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        _ = Task.Run(async () =>
        {
            for (var i = 0; i < 2; i++)
            {
                using var client = await listener.AcceptTcpClientAsync();
                var stream = client.GetStream();
                var greeting = new byte[3];
                await ReadExactAsync(stream, greeting);
                await stream.WriteAsync(new byte[] { 5, 0 });

                var head = new byte[4];
                await ReadExactAsync(stream, head);
                var lenBuf = new byte[1];
                await ReadExactAsync(stream, lenBuf);
                await ReadExactAsync(stream, new byte[lenBuf[0] + 2]);

                if (i == 0)
                {
                    // 第一个源目标不可达（REP = 4），属于单源故障，必须切下一个源而非短路。
                    await stream.WriteAsync(new byte[] { 5, 4, 0, 1, 0, 0, 0, 0, 0, 0 });
                    continue;
                }

                // 第二个源用 ATYP = 3（域名长度 9 + "proxy.box" + 2 字节端口）验证无 off-by-one 死锁。
                var bnd = new List<byte> { 5, 0, 0, 3, 9 };
                bnd.AddRange(Encoding.ASCII.GetBytes("proxy.box"));
                bnd.AddRange(new byte[] { 0x04, 0x38 });
                await stream.WriteAsync(bnd.ToArray());

                await ReadUntilDoubleCrlfAsync(stream);
                var body = """{"ip":"203.0.113.42","country":"SG","city":"Singapore","timezone":"Asia/Singapore"}""";
                var ok = Encoding.UTF8.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: keep-alive\r\n\r\n{body}");
                await stream.WriteAsync(ok);
                // 故意不关连接 5 秒，同时验证 ReadHttpResponseAsync 读满 Content-Length 就立刻返回。
                await Task.Delay(5000);
            }
        });

        try
        {
            var sources = new List<ExitProbe.ProbeSource>
            {
                new("source-1", "dead.test", 80, "/a", false, ExitProbe.ParseIpApi),
                new("source-2", "alive.test", 80, "/b", false, ExitProbe.ParseIpInfo),
            };
            var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", port, null, null);
            using var fastCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var res = await ExitProbe.RunAsync(proxy, sources, fastCts.Token);

            Assert.True(res.Ok, res.Detail);
            Assert.Equal("203.0.113.42", res.Address);
            Assert.Equal("source-2", res.Source);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public void ExitProbe_Dechunk遇畸形负长度不抛异常()
    {
        var malformed = Encoding.ASCII.GetBytes("FFFFFFFF\r\nabc\r\n0\r\n\r\n");
        var decoded = ExitProbe.Dechunk(malformed);
        Assert.Empty(decoded);
    }

    // ── R-010：时区比对与主结论优先级 ─────────────────────────────

    [Fact]
    public void 时区比对_新加坡匹配_同UTC8中国标准时间判对不上_跨时区判对不上_无时区不误报()
    {
        var utc = new DateTime(2025, 1, 15, 12, 0, 0, DateTimeKind.Utc);
        var sgTz = TimeZoneInfo.FindSystemTimeZoneById("Singapore Standard Time");
        var cnTz = TimeZoneInfo.FindSystemTimeZoneById("China Standard Time");

        var matched = TimezoneChecker.Evaluate("Asia/Singapore", sgTz, utc);
        Assert.True(matched.Checked);
        Assert.True(matched.Matched);

        // 同为 UTC+8 但地区时区不同（Asia/Singapore vs China Standard Time / Asia/Shanghai）也判对不上。
        var sameOffsetDifferentRegion = TimezoneChecker.Evaluate("Asia/Singapore", cnTz, utc);
        Assert.True(sameOffsetDifferentRegion.Checked);
        Assert.False(sameOffsetDifferentRegion.Matched);
        Assert.Contains("同为 UTC+8", sameOffsetDifferentRegion.Detail);

        var diffOffset = TimezoneChecker.Evaluate("America/Los_Angeles", sgTz, utc);
        Assert.True(diffOffset.Checked);
        Assert.False(diffOffset.Matched);
        Assert.Contains("16", diffOffset.Detail);

        var missing = TimezoneChecker.Evaluate(null, sgTz, utc);
        Assert.False(missing.Checked);
        Assert.True(missing.Matched);

        var unknown = TimezoneChecker.Evaluate("Mars/Olympus_Mons", sgTz, utc);
        Assert.False(unknown.Checked);
        Assert.True(unknown.Matched);
    }

    [Fact]
    public void 主结论优先级_时区对不上亮黄灯_但低于漏了与拦下本机代理()
    {
        var retired = new FallbackState(Enabled: false, RuleCount: 0, Detail: "已停用", Known: true, Retired: true);
        var proxy = new ProxyEndpoint(ProxyProtocol.HttpConnect, "127.0.0.1", 1080, null, null);
        var passed = new SelfCheckResult(true, "拦住了", DateTime.Now);
        var leaked = new SelfCheckResult(false, "漏出去了", DateTime.Now);

        var (tzHead, tzSub) = FirewallRuntime.BuildVerdict(
            false, true, false, true, retired, proxy, exitOk: true, passed, 0,
            exitChecked: true, timezoneMismatch: true, timezoneDetail: "出口在 America/Los_Angeles，本机是 Singapore");
        var tzTone = FirewallRuntime.HeadlineTone(
            false, true, false, true, retired, proxy, exitOk: true, passed, 0,
            exitChecked: true, timezoneMismatch: true);
        Assert.Equal("时区对不上。", tzHead);
        Assert.Contains("America/Los_Angeles", tzSub);
        Assert.Equal("warn", tzTone);

        // 本机代理拦截优先于时区错位
        var (lpHead, _) = FirewallRuntime.BuildVerdict(
            false, true, false, true, retired, proxy, exitOk: true, passed, 0,
            exitChecked: true, localProxyBlocked: 1, localProxyDetail: "127.0.0.1:7890", timezoneMismatch: true);
        Assert.Equal("拦下了本机代理。", lpHead);

        // 真漏了（红灯）永远优先于时区错位
        var (leakHead, _) = FirewallRuntime.BuildVerdict(
            false, true, false, true, retired, proxy, exitOk: true, leaked, 0,
            exitChecked: true, timezoneMismatch: true);
        var leakTone = FirewallRuntime.HeadlineTone(
            false, true, false, true, retired, proxy, exitOk: true, leaked, 0,
            exitChecked: true, timezoneMismatch: true);
        Assert.Equal("漏了。", leakHead);
        Assert.Equal("bad", leakTone);
    }

    // ── R-011：内置干净浏览器本地代理转发口 ────────────────────────

    [Fact]
    public async Task 干净浏览器转发口_暂停与未配代理均回503_回环目标回403_正常经上游转发()
    {
        // 起一个假上游 SOCKS5 代理，握手成功后把收到的业务数据原样回显
        var upstreamListener = new TcpListener(IPAddress.Loopback, 0);
        upstreamListener.Start();
        var upstreamPort = ((IPEndPoint)upstreamListener.LocalEndpoint).Port;
        string? seenUpstreamHost = null;

        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    using var c = await upstreamListener.AcceptTcpClientAsync();
                    var s = c.GetStream();
                    var greet = new byte[3];
                    await ReadExactAsync(s, greet);
                    await s.WriteAsync(new byte[] { 5, 0 });
                    var head = new byte[4];
                    await ReadExactAsync(s, head);
                    var len = new byte[1];
                    await ReadExactAsync(s, len);
                    var hostBytes = new byte[len[0]];
                    await ReadExactAsync(s, hostBytes);
                    var portBytes = new byte[2];
                    await ReadExactAsync(s, portBytes);
                    seenUpstreamHost = Encoding.ASCII.GetString(hostBytes);
                    await s.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 });

                    var buf = new byte[64];
                    var n = await s.ReadAsync(buf);
                    if (n > 0) await s.WriteAsync(buf.AsMemory(0, n));
                }
            }
            catch
            {
            }
        });

        var allowed = true;
        ProxyEndpoint? currentProxy = new(ProxyProtocol.Socks5, "127.0.0.1", upstreamPort, null, null);
        var portFile = Path.Combine(Path.GetTempPath(), $"cf-clean-port-{Guid.NewGuid():N}.txt");
        using var bridge = new CleanBrowserProxy(() => currentProxy, () => allowed, _ => { }, portFile);
        bridge.Start(0);

        try
        {
            Assert.True(bridge.IsRunning);
            Assert.True(bridge.Port > 0);
            Assert.Equal(bridge.Port.ToString(), File.ReadAllText(portFile).Trim());

            // 1) 正常 CONNECT 经上游 SOCKS5 转发
            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, bridge.Port);
                var s = client.GetStream();
                await s.WriteAsync(Encoding.ASCII.GetBytes("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"));
                var header = await ReadHeaderStringAsync(s);
                Assert.Contains("200 Connection Established", header);
                await s.WriteAsync(Encoding.ASCII.GetBytes("PING"));
                var echo = new byte[4];
                await ReadExactAsync(s, echo);
                Assert.Equal("PING", Encoding.ASCII.GetString(echo));
                Assert.Equal("claude.ai", seenUpstreamHost);
            }

            // 2) 目标指向本机回环 → 403 Forbidden
            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, bridge.Port);
                var s = client.GetStream();
                await s.WriteAsync(Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:7890 HTTP/1.1\r\nHost: 127.0.0.1:7890\r\n\r\n"));
                var header = await ReadHeaderStringAsync(s);
                Assert.Contains("403 Forbidden", header);
            }

            // 3) 防火墙暂停 → 503 拒连
            allowed = false;
            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, bridge.Port);
                var s = client.GetStream();
                await s.WriteAsync(Encoding.ASCII.GetBytes("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"));
                var header = await ReadHeaderStringAsync(s);
                Assert.Contains("503 Service Unavailable", header);
            }

            // 4) 未填代理 → 503 拒连
            allowed = true;
            currentProxy = null;
            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, bridge.Port);
                var s = client.GetStream();
                await s.WriteAsync(Encoding.ASCII.GetBytes("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"));
                var header = await ReadHeaderStringAsync(s);
                Assert.Contains("503 Service Unavailable", header);
            }

            bridge.Stop();
            Assert.False(File.Exists(portFile));
        }
        finally
        {
            upstreamListener.Stop();
            if (File.Exists(portFile)) File.Delete(portFile);
        }
    }

    [Fact]
    public async Task 干净浏览器转发口_切断活跃连接_上游挂掉回502_防头注入与SSRF_IPv6解析()
    {
        // 验证解析边界
        Assert.False(CleanBrowserProxy.TryParseHostPort("a\nX-Inject:1:443", 443, out _, out _));
        Assert.False(CleanBrowserProxy.TryParseHostPort("a\r\nHost:evil:443", 443, out _, out _));
        Assert.False(CleanBrowserProxy.TryParseHostPort(new string('a', 260) + ":443", 443, out _, out _));
        Assert.True(CleanBrowserProxy.TryParseHostPort("[2606:4700::1]:443", 443, out var v6Host, out var v6Port));
        Assert.Equal("2606:4700::1", v6Host);
        Assert.Equal(443, v6Port);
        Assert.True(CleanBrowserProxy.IsLoopbackHost("localhost."));
        Assert.True(CleanBrowserProxy.IsLoopbackHost("::1%1"));
        Assert.True(CleanBrowserProxy.IsLoopbackHost("::ffff:0.0.0.0"));
        Assert.False(CleanBrowserProxy.IsLoopbackHost("claude.ai"));

        // 起一个死端口用于 502 测试
        var deadListener = new TcpListener(IPAddress.Loopback, 0);
        deadListener.Start();
        var deadPort = ((IPEndPoint)deadListener.LocalEndpoint).Port;
        deadListener.Stop();

        // 起一个保活 HTTP CONNECT 上游用于验证 CutActiveConnections 立刻掐断活跃隧道
        var holdListener = new TcpListener(IPAddress.Loopback, 0);
        holdListener.Start();
        var holdPort = ((IPEndPoint)holdListener.LocalEndpoint).Port;
        var upstreamConnected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        _ = Task.Run(async () =>
        {
            try
            {
                using var c = await holdListener.AcceptTcpClientAsync();
                var s = c.GetStream();
                await ReadUntilDoubleCrlfAsync(s);
                await s.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"));
                upstreamConnected.TrySetResult();
                var buf = new byte[16];
                while (await s.ReadAsync(buf) > 0) { }
            }
            catch
            {
            }
        });

        ProxyEndpoint? proxy = new(ProxyProtocol.HttpConnect, "127.0.0.1", deadPort, null, null);
        using var bridge = new CleanBrowserProxy(() => proxy, () => true, _ => { });
        bridge.Start(0);

        try
        {
            // 1) 上游死端口 → 502 Bad Gateway，绝不直连
            using (var c = new TcpClient())
            {
                await c.ConnectAsync(IPAddress.Loopback, bridge.Port);
                var s = c.GetStream();
                await s.WriteAsync(Encoding.ASCII.GetBytes("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"));
                var head = await ReadHeaderStringAsync(s);
                Assert.Contains("502 Bad Gateway", head);
            }

            // 2) 建立活跃 HTTP CONNECT 隧道，然后调用 CutActiveConnections() → 客户端立刻读到 EOF/断链
            proxy = new(ProxyProtocol.HttpConnect, "127.0.0.1", holdPort, "u", "p");
            using (var c = new TcpClient())
            {
                await c.ConnectAsync(IPAddress.Loopback, bridge.Port);
                var s = c.GetStream();
                await s.WriteAsync(Encoding.ASCII.GetBytes("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"));
                var head = await ReadHeaderStringAsync(s);
                Assert.Contains("200 Connection Established", head);
                await upstreamConnected.Task.WaitAsync(TimeSpan.FromSeconds(3));

                bridge.CutActiveConnections();
                var readBuf = new byte[16];
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                var closed = false;
                try
                {
                    var n = await s.ReadAsync(readBuf, cts.Token);
                    closed = n == 0;
                }
                catch (IOException)
                {
                    closed = true;
                }

                Assert.True(closed);
            }
        }
        finally
        {
            holdListener.Stop();
        }
    }

    // ── R-011：默认浏览器切换/恢复/防覆盖/卸载兜底 ─────────────────

    [Fact]
    public void 默认浏览器切换_备份不覆盖_正常恢复_卸载兜底恢复()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"cf-db-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var backupFile = Path.Combine(tempDir, "default-browser-backup.json");
        var scriptFile = Path.Combine(tempDir, "open-clean-url.ps1");
        const string orig360 = "\"C:\\360\\360se.exe\" -- \"%1\"";

        try
        {
            var reg = new FakeDefaultBrowserRegistry("360seURL", orig360, hkcuExisted: true);

            // 第一次激活
            var act1 = DefaultBrowserSwitch.Activate(scriptFile, backupFile, DateTime.UtcNow.AddMinutes(20), reg);
            Assert.True(act1.Ok, act1.Message);
            Assert.Contains("open-clean-url.ps1", reg.GetEffectiveCommand("360seURL"));

            // 第二次重复激活（绝不覆盖原始 360 备份）
            var act2 = DefaultBrowserSwitch.Activate(scriptFile, backupFile, DateTime.UtcNow.AddMinutes(40), reg);
            Assert.True(act2.Ok, act2.Message);
            var loaded = DefaultBrowserSwitch.LoadBackup(backupFile);
            Assert.NotNull(loaded);
            Assert.Equal(orig360, loaded!.OriginalCommand);
            Assert.True(loaded.Active);

            // 经由安装器卸载入口自动恢复
            var restored = Installer.RestoreDefaultBrowserForUninstall(backupFile, reg);
            Assert.True(restored.Ok, restored.Message);
            Assert.True(restored.WasActive);
            Assert.Equal(orig360, reg.GetEffectiveCommand("360seURL"));

            var afterRestore = DefaultBrowserSwitch.LoadBackup(backupFile);
            Assert.NotNull(afterRestore);
            Assert.False(afterRestore!.Active);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void 默认浏览器切换_原HKCU不存在时恢复会删掉覆盖项()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"cf-db2-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var backupFile = Path.Combine(tempDir, "default-browser-backup.json");
        var scriptFile = Path.Combine(tempDir, "open-clean-url.ps1");
        const string hklmCmd = "\"C:\\Chrome\\chrome.exe\" -- \"%1\"";

        try
        {
            var reg = new FakeDefaultBrowserRegistry("ChromeHTML", hklmCmd, hkcuExisted: false);
            Assert.Null(reg.GetHkcuCommand("ChromeHTML"));

            var act = DefaultBrowserSwitch.Activate(scriptFile, backupFile, DateTime.UtcNow.AddMinutes(20), reg);
            Assert.True(act.Ok, act.Message);
            Assert.Contains("open-clean-url.ps1", reg.GetHkcuCommand("ChromeHTML"));

            var res = DefaultBrowserSwitch.RestoreIfActive(backupFile, reg);
            Assert.True(res.Ok, res.Message);
            Assert.Null(reg.GetHkcuCommand("ChromeHTML"));
            Assert.Equal(hklmCmd, reg.GetEffectiveCommand("ChromeHTML"));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void 默认浏览器切换_http与https不同ProgId各自备份不互串_含DelegateExecute与读回失败回滚()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"cf-db3-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var backupFile = Path.Combine(tempDir, "default-browser-backup.json");
        var scriptFile = Path.Combine(tempDir, "open-clean-url.ps1");
        const string cmdHttps = "\"C:\\Edge\\msedge.exe\" -- \"%1\"";
        const string cmdHttp = "\"C:\\360\\360se.exe\" -- \"%1\"";
        const string edgeDelegate = "{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}";

        try
        {
            var reg = new MultiProgIdFakeRegistry(
                httpsProgId: "MSEdgeHTM",
                httpProgId: "360seURL",
                new Dictionary<string, (string Cmd, bool InHkcu, string? DelegateExec)>
                {
                    ["MSEdgeHTM"] = (cmdHttps, false, edgeDelegate),
                    ["360seURL"] = (cmdHttp, true, null),
                });

            // 1) 双 ProgId 激活：Edge 的 DelegateExecute 被屏蔽，两个命令各自记录
            var act = DefaultBrowserSwitch.Activate(scriptFile, backupFile, DateTime.UtcNow.AddMinutes(20), reg);
            Assert.True(act.Ok, act.Message);
            Assert.Contains("open-clean-url.ps1", reg.GetEffectiveCommand("MSEdgeHTM"));
            Assert.Contains("open-clean-url.ps1", reg.GetEffectiveCommand("360seURL"));
            Assert.Equal(string.Empty, reg.GetHkcuDelegateExecute("MSEdgeHTM"));

            // 2) 恢复后各自回到自己的原始命令与 DelegateExecute，绝不互串
            var res = DefaultBrowserSwitch.RestoreIfActive(backupFile, reg);
            Assert.True(res.Ok, res.Message);
            Assert.Equal(cmdHttps, reg.GetEffectiveCommand("MSEdgeHTM"));
            Assert.Equal(cmdHttp, reg.GetEffectiveCommand("360seURL"));
            Assert.Equal(edgeDelegate, reg.GetEffectiveDelegateExecute("MSEdgeHTM"));
            Assert.Null(reg.GetHkcuCommand("MSEdgeHTM"));

            // 3) 读回校验失败时连同出错的第二个 ProgId 也必须完整回滚
            reg.CorruptCleanWriteOnceForProgId = "360seURL";
            var badAct = DefaultBrowserSwitch.Activate(scriptFile, backupFile, DateTime.UtcNow.AddMinutes(20), reg);
            Assert.False(badAct.Ok);
            Assert.Equal(cmdHttps, reg.GetEffectiveCommand("MSEdgeHTM"));
            Assert.Equal(cmdHttp, reg.GetEffectiveCommand("360seURL"));
            Assert.False(DefaultBrowserSwitch.LoadBackup(backupFile)!.Active);

            // 4) 若连回滚写入也失败，则保留 backup.Active=true 让后续启动/重试继续恢复
            reg.CorruptWriteForProgId = "360seURL";
            var badRollback = DefaultBrowserSwitch.Activate(scriptFile, backupFile, DateTime.UtcNow.AddMinutes(20), reg);
            Assert.False(badRollback.Ok);
            Assert.Contains("回滚未完全成功", badRollback.Message);
            Assert.True(DefaultBrowserSwitch.LoadBackup(backupFile)!.Active);
            reg.CorruptWriteForProgId = null;
            var recovered = DefaultBrowserSwitch.RestoreIfActive(backupFile, reg);
            Assert.True(recovered.Ok, recovered.Message);
            Assert.Equal(cmdHttp, reg.GetEffectiveCommand("360seURL"));
            Assert.False(DefaultBrowserSwitch.LoadBackup(backupFile)!.Active);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void 干净浏览器管理器_恢复失败时保留横条供重试_URL消毒与脚本不碰自动变量()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"cf-cbm2-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var profileDir = Path.Combine(tempRoot, "CleanBrowser\\");
        var backupFile = Path.Combine(tempRoot, "default-browser-backup.json");
        var scriptFile = Path.Combine(tempRoot, "open-clean-url.ps1");
        var portFile = Path.Combine(tempRoot, "clean-browser-port.txt");

        try
        {
            // URL 消毒：拒绝 javascript:/file:/换行/空格注入
            Assert.Equal(CleanBrowserManager.DefaultCleanPageUrl, CleanBrowserManager.SanitizeWebUrl("javascript:alert(1)", CleanBrowserManager.DefaultCleanPageUrl));
            Assert.Equal(CleanBrowserManager.DefaultCleanPageUrl, CleanBrowserManager.SanitizeWebUrl("file:///C:/Windows/win.ini", CleanBrowserManager.DefaultCleanPageUrl));
            Assert.Equal(CleanBrowserManager.DefaultCleanPageUrl, CleanBrowserManager.SanitizeWebUrl("https://claude.ai/a b", CleanBrowserManager.DefaultCleanPageUrl));
            Assert.Equal(CleanBrowserManager.DefaultCleanPageUrl, CleanBrowserManager.SanitizeWebUrl("https://claude.ai/\r\n--bad", CleanBrowserManager.DefaultCleanPageUrl));

            // 尾随反斜杠去除 + 脚本不赋值 PowerShell 自动变量 $profile
            var args = CleanBrowserManager.BuildChromeArguments(54321, profileDir, "https://claude.ai/");
            Assert.DoesNotContain("CleanBrowser\\\"", args);
            CleanBrowserManager.WriteOpenCleanUrlScript(@"C:\Chrome\chrome.exe", profileDir, portFile, scriptFile);
            var scriptText = File.ReadAllText(scriptFile, Encoding.UTF8);
            Assert.DoesNotContain("$profile =", scriptText);
            Assert.Contains("$profileDir =", scriptText);

            // 恢复失败时绝不隐藏登录模式横条
            var reg = new MultiProgIdFakeRegistry(
                "360seURL", "360seURL",
                new Dictionary<string, (string Cmd, bool InHkcu, string? DelegateExec)>
                {
                    ["360seURL"] = ("\"C:\\360\\360se.exe\" -- \"%1\"", true, null),
                });
            var pre = new CleanBrowserPrecondition(false, true, true, true, true, 54321);
            var mgr = new CleanBrowserManager(
                () => pre, _ => { }, profileDir,
                backupFile, scriptFile, portFile, reg,
                () => @"C:\Chrome\chrome.exe", () => DateTime.UtcNow, (_, _) => { }, _ => { });

            Assert.True(mgr.EnableLoginMode().Ok);
            reg.ThrowOnWrite = true;
            var failDisable = mgr.DisableLoginMode("测试恢复失败");
            Assert.False(failDisable.Ok);
            Assert.True(mgr.Snapshot().LoginModeActive);
            Assert.False(string.IsNullOrWhiteSpace(mgr.Snapshot().LastError));

            // 重试恢复成功后才清除激活态
            reg.ThrowOnWrite = false;
            var retryOk = mgr.DisableLoginMode("重试恢复");
            Assert.True(retryOk.Ok);
            Assert.False(mgr.Snapshot().LoginModeActive);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void 干净浏览器管理器_到期或启动恢复失败后60秒退避不5Hz狂刷_手动可立刻重试_且全失败不广播SHChangeNotify()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"cf-backoff-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var profileDir = Path.Combine(tempRoot, "CleanBrowser");
        var backupFile = Path.Combine(tempRoot, "default-browser-backup.json");
        var scriptFile = Path.Combine(tempRoot, "open-clean-url.ps1");
        var portFile = Path.Combine(tempRoot, "clean-browser-port.txt");

        try
        {
            var reg = new MultiProgIdFakeRegistry(
                "360seURL", "360seURL",
                new Dictionary<string, (string Cmd, bool InHkcu, string? DelegateExec)>
                {
                    ["360seURL"] = ("\"C:\\360\\360se.exe\" -- \"%1\"", true, null),
                });
            var now = new DateTime(2025, 1, 15, 15, 0, 0, DateTimeKind.Utc);
            var logs = new List<string>();
            var pre = new CleanBrowserPrecondition(false, true, true, true, true, 54321);
            var mgr = new CleanBrowserManager(
                () => pre, logs.Add, profileDir,
                backupFile, scriptFile, portFile, reg,
                () => @"C:\Chrome\chrome.exe", () => now, (_, _) => { }, _ => { });

            Assert.True(mgr.EnableLoginMode().Ok);
            var notifyAfterEnable = reg.NotifyCount;

            // 到期时模拟注册表拒绝写入：第一次触发失败日志，随后 50 秒内连续 20 次 CheckExpiry 不应再狂写/广播/刷日志
            now = now.AddMinutes(21);
            reg.ThrowOnWrite = true;
            var writesBefore = reg.WriteAttempts;
            var logsBefore = logs.Count;
            Assert.False(mgr.CheckExpiry());
            Assert.True(mgr.Snapshot().LoginModeActive);
            Assert.Equal(0, mgr.Snapshot().LoginModeRemainingSeconds);
            Assert.Equal(writesBefore + 1, reg.WriteAttempts);
            Assert.Equal(notifyAfterEnable, reg.NotifyCount); // 全失败时不触发 SHChangeNotify
            var logsAfterFirstFail = logs.Count;
            Assert.Equal(logsBefore + 1, logsAfterFirstFail);

            for (var i = 0; i < 20; i++)
            {
                now = now.AddMilliseconds(200);
                Assert.False(mgr.CheckExpiry());
            }

            Assert.Equal(writesBefore + 1, reg.WriteAttempts);
            Assert.Equal(notifyAfterEnable, reg.NotifyCount);
            Assert.Equal(logsAfterFirstFail, logs.Count);

            // 满 60 秒退避后允许自动复试一次，若恢复成功则立刻退出登录模式并广播关联变更
            reg.ThrowOnWrite = false;
            now = now.AddSeconds(61);
            Assert.True(mgr.CheckExpiry());
            Assert.False(mgr.Snapshot().LoginModeActive);
            Assert.Equal(notifyAfterEnable + 1, reg.NotifyCount);

            // 额外验证 ExitProbe.Dechunk 对超大 chunk 长度不发生 32 位整数溢出
            var evilChunk = Encoding.ASCII.GetBytes("7FFFFFFF\r\nabc\r\n0\r\n\r\n");
            Assert.Empty(ExitProbe.Dechunk(evilChunk));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // ── R-011：CleanBrowserManager 全生命周期（独立资料目录/20 分钟过期/崩溃自愈/无 Chrome 拒绝）──

    [Fact]
    public void 干净浏览器管理器_完整生命周期_独立目录启动_20分钟自动恢复_崩溃重启自愈()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"cf-cbm-{Guid.NewGuid():N}");
        var profileDir = Path.Combine(tempRoot, "CleanBrowser");
        var backupFile = Path.Combine(tempRoot, "default-browser-backup.json");
        var scriptFile = Path.Combine(tempRoot, "open-clean-url.ps1");
        var portFile = Path.Combine(tempRoot, "clean-browser-port.txt");
        const string fakeChrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        const string origBrowser = "\"C:\\Browser\\browser.exe\" -- \"%1\"";

        try
        {
            var reg = new FakeDefaultBrowserRegistry("ExampleBrowserURL", origBrowser, hkcuExisted: true);
            var now = new DateTime(2025, 1, 1, 14, 0, 0, DateTimeKind.Utc);
            var launched = new List<(string Exe, string Args)>();
            var openedDefaultUrls = new List<string>();
            var autoRestoredEvents = new List<string>();
            string? chromePath = null;
            var pre = new CleanBrowserPrecondition(Paused: false, ProxyConfigured: true, ExitChecked: true, ExitOk: true, BridgeReady: true, BridgePort: 54321);

            CleanBrowserManager CreateManager() => new(
                () => pre,
                _ => { },
                profileDir,
                backupFile,
                scriptFile,
                portFile,
                reg,
                () => chromePath,
                () => now,
                (exe, args) => launched.Add((exe, args)),
                url => openedDefaultUrls.Add(url));

            // 1) 没装 Chrome → 明确拒绝、不动注册表（只认 Chrome 不用 Edge）
            var mgr = CreateManager();
            var noChrome = mgr.EnableLoginMode();
            Assert.False(noChrome.Ok);
            Assert.Contains("Chrome", noChrome.Message);
            Assert.Equal(origBrowser, reg.GetEffectiveCommand("ExampleBrowserURL"));

            // 2) 代理不通 → 明确拒绝
            chromePath = fakeChrome;
            pre = pre with { ExitOk = false };
            var badProxy = mgr.OpenCleanBrowser();
            Assert.False(badProxy.Ok);
            Assert.Contains("不通", badProxy.Message);

            // 3) 正常打开干净浏览器 → 自动创建独立 CleanBrowser 资料目录并使用防泄漏参数
            pre = pre with { ExitOk = true };
            var openOk = mgr.OpenCleanBrowser();
            Assert.True(openOk.Ok, openOk.Message);
            Assert.Single(launched);
            Assert.Contains("--proxy-server=\"http://127.0.0.1:54321\"", launched[0].Args);
            Assert.Contains("MAP localhost 127.0.0.1 , MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", launched[0].Args);
            Assert.Contains("--proxy-bypass-list=\"localhost;127.0.0.1;[::1]\"", launched[0].Args);
            Assert.Contains("--disable-quic", launched[0].Args);
            Assert.True(Directory.Exists(profileDir));

            // 4) 开启登录模式（20 分钟）→ 切默认浏览器 + 自动打开一次 ipok.io 供确认 + 脚本含 UTF-8 BOM
            mgr.LoginModeAutoRestored += msg => autoRestoredEvents.Add(msg);
            var loginOn = mgr.EnableLoginMode();
            Assert.True(loginOn.Ok, loginOn.Message);
            Assert.Contains("open-clean-url.ps1", reg.GetEffectiveCommand("ExampleBrowserURL"));
            Assert.Single(openedDefaultUrls);
            Assert.Equal(CleanBrowserManager.LoginVerifyUrl, openedDefaultUrls[0]);
            var scriptBytes = File.ReadAllBytes(scriptFile);
            Assert.True(scriptBytes.Length >= 3 && scriptBytes[0] == 0xEF && scriptBytes[1] == 0xBB && scriptBytes[2] == 0xBF);
            Assert.Equal(1200, mgr.Snapshot().LoginModeRemainingSeconds);

            // 5) 过了 10 分钟续期 20 分钟 → 不重弹检测页，剩余回到 1200 秒
            now = now.AddMinutes(10);
            Assert.False(mgr.CheckExpiry());
            Assert.Equal(600, mgr.Snapshot().LoginModeRemainingSeconds);
            var ext = mgr.ExtendLoginMode();
            Assert.True(ext.Ok);
            Assert.Single(openedDefaultUrls);
            Assert.Equal(1200, mgr.Snapshot().LoginModeRemainingSeconds);

            // 6) 再过 20 分钟 → CheckExpiry 自动恢复原默认浏览器并触发气泡事件
            now = now.AddMinutes(20);
            Assert.True(mgr.CheckExpiry());
            Assert.False(mgr.Snapshot().LoginModeActive);
            Assert.Equal(origBrowser, reg.GetEffectiveCommand("ExampleBrowserURL"));
            Assert.Single(autoRestoredEvents);

            // 7) 模拟崩溃重启自愈：开启登录模式后直接丢掉实例，新实例启动应自动恢复原默认浏览器
            Assert.True(mgr.EnableLoginMode().Ok);
            Assert.Contains("open-clean-url.ps1", reg.GetEffectiveCommand("ExampleBrowserURL"));

            var restartedMgr = CreateManager();
            restartedMgr.RecoverStaleLoginModeOnStartup();
            Assert.Equal(origBrowser, reg.GetEffectiveCommand("ExampleBrowserURL"));
            Assert.False(restartedMgr.Snapshot().LoginModeActive);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // ── 测试辅助 ───────────────────────────────────────────────────

    private sealed class FakeDefaultBrowserRegistry : IDefaultBrowserRegistry
    {
        private readonly string _progId;
        private readonly string _hklmCommand;
        private readonly Dictionary<string, string> _hkcu = new(StringComparer.OrdinalIgnoreCase);

        public FakeDefaultBrowserRegistry(string progId, string initialCommand, bool hkcuExisted)
        {
            _progId = progId;
            _hklmCommand = initialCommand;
            if (hkcuExisted) _hkcu[progId] = initialCommand;
        }

        public string? GetUserChoiceProgId(string protocol) => _progId;

        public string? GetHkcuCommand(string progId) => _hkcu.TryGetValue(progId, out var v) ? v : null;

        public string? GetEffectiveCommand(string progId) =>
            _hkcu.TryGetValue(progId, out var v) ? v : string.Equals(progId, _progId, StringComparison.OrdinalIgnoreCase) ? _hklmCommand : null;

        public void SetHkcuCommand(string progId, string command) => _hkcu[progId] = command;

        public void DeleteHkcuCommand(string progId) => _hkcu.Remove(progId);
    }

    private sealed class MultiProgIdFakeRegistry : IDefaultBrowserRegistry
    {
        private readonly string _httpsProgId;
        private readonly string _httpProgId;
        private readonly Dictionary<string, string> _hklm = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _hkcu = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _hklmDelegate = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _hkcuDelegate = new(StringComparer.OrdinalIgnoreCase);

        public MultiProgIdFakeRegistry(
            string httpsProgId,
            string httpProgId,
            Dictionary<string, (string Cmd, bool InHkcu, string? DelegateExec)> initial)
        {
            _httpsProgId = httpsProgId;
            _httpProgId = httpProgId;
            foreach (var kv in initial)
            {
                _hklm[kv.Key] = kv.Value.Cmd;
                if (kv.Value.InHkcu) _hkcu[kv.Key] = kv.Value.Cmd;
                if (kv.Value.DelegateExec is not null) _hklmDelegate[kv.Key] = kv.Value.DelegateExec;
            }
        }

        public string? CorruptWriteForProgId { get; set; }
        public string? CorruptCleanWriteOnceForProgId { get; set; }
        public bool ThrowOnWrite { get; set; }
        public int WriteAttempts { get; private set; }
        public int NotifyCount { get; private set; }

        public string? GetUserChoiceProgId(string protocol) =>
            protocol.Equals("https", StringComparison.OrdinalIgnoreCase) ? _httpsProgId : _httpProgId;

        public string? GetHkcuCommand(string progId) => _hkcu.TryGetValue(progId, out var v) ? v : null;

        public string? GetEffectiveCommand(string progId) =>
            _hkcu.TryGetValue(progId, out var v) ? v : _hklm.TryGetValue(progId, out var m) ? m : null;

        public void SetHkcuCommand(string progId, string command)
        {
            WriteAttempts++;
            if (ThrowOnWrite) throw new IOException("模拟注册表拒绝写入");
            if (string.Equals(progId, CorruptCleanWriteOnceForProgId, StringComparison.OrdinalIgnoreCase))
            {
                CorruptCleanWriteOnceForProgId = null;
                _hkcu[progId] = command + "_CORRUPTED";
                return;
            }

            _hkcu[progId] = string.Equals(progId, CorruptWriteForProgId, StringComparison.OrdinalIgnoreCase)
                ? command + "_CORRUPTED"
                : command;
        }

        public void DeleteHkcuCommand(string progId)
        {
            if (ThrowOnWrite) throw new IOException("模拟注册表拒绝删除");
            _hkcu.Remove(progId);
        }

        public string? GetHkcuDelegateExecute(string progId) => _hkcuDelegate.TryGetValue(progId, out var v) ? v : null;

        public string? GetEffectiveDelegateExecute(string progId) =>
            _hkcuDelegate.TryGetValue(progId, out var v) ? v : _hklmDelegate.TryGetValue(progId, out var m) ? m : null;

        public void SetHkcuDelegateExecute(string progId, string value)
        {
            if (ThrowOnWrite) throw new IOException("模拟注册表拒绝写入");
            _hkcuDelegate[progId] = value;
        }

        public void DeleteHkcuDelegateExecute(string progId) => _hkcuDelegate.Remove(progId);

        public void NotifyAssociationsChanged() => NotifyCount++;
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buf)
    {
        var off = 0;
        while (off < buf.Length)
        {
            var n = await stream.ReadAsync(buf.AsMemory(off));
            if (n <= 0) throw new IOException("EOF");
            off += n;
        }
    }

    private static async Task ReadUntilDoubleCrlfAsync(Stream stream)
    {
        var window = new byte[4];
        var filled = 0;
        while (true)
        {
            var n = await stream.ReadAsync(window.AsMemory(filled, 1));
            if (n <= 0) return;
            filled++;
            if (filled == 4)
            {
                if (window[0] == '\r' && window[1] == '\n' && window[2] == '\r' && window[3] == '\n') return;
                window[0] = window[1];
                window[1] = window[2];
                window[2] = window[3];
                filled = 3;
            }
        }
    }

    private static async Task<string> ReadHeaderStringAsync(Stream stream)
    {
        var ms = new MemoryStream();
        var one = new byte[1];
        while (ms.Length < 4096)
        {
            var n = await stream.ReadAsync(one);
            if (n <= 0) break;
            ms.WriteByte(one[0]);
            var arr = ms.GetBuffer();
            var len = (int)ms.Length;
            if (len >= 4 && arr[len - 4] == '\r' && arr[len - 3] == '\n' && arr[len - 2] == '\r' && arr[len - 1] == '\n')
            {
                break;
            }
        }

        return Encoding.ASCII.GetString(ms.ToArray());
    }
}
