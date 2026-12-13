using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Net;
using Xunit;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 第 1 阶段：关口跑通、Claude 的流量被搬走。测试名直接写 Given-When-Then。
/// </summary>
public class Stage1Tests
{
    // ---------- 包解析与改写 ----------

    [Fact]
    public void 给定一条发往443的包_改道后源和目的都是回环且目的端口变成关口()
    {
        var packet = BuildIpv4Tcp(
            src: 0xC0A80105,        // 192.168.1.5
            dst: 0xA04F680A,        // 160.79.104.10
            sport: 51000,
            dport: 443,
            flags: 0x02);           // SYN

        Assert.True(TcpPacket.TryParse(packet, packet.Length, out var parsed));
        Assert.Equal(443, parsed.DstPort);

        TcpPacket.RewriteToGateway(packet, parsed, 43871);

        Assert.True(TcpPacket.TryParse(packet, packet.Length, out var rewritten));
        Assert.Equal(TcpPacket.Loopback, rewritten.SrcAddress);
        Assert.Equal(TcpPacket.Loopback, rewritten.DstAddress);
        Assert.Equal(43871, rewritten.DstPort);
        Assert.Equal(51000, rewritten.SrcPort);   // 关口要靠这个端口找回原目的地，不能动
    }

    [Fact]
    public void 给定一条分片包_不认它_原样放行()
    {
        var packet = BuildIpv4Tcp(0xC0A80105, 0xA04F680A, 51000, 443, 0x02, fragmentOffset: 16);

        Assert.False(TcpPacket.TryParse(packet, packet.Length, out _));
    }

    [Fact]
    public void 给定一条不够长的包_不认它()
    {
        var packet = new byte[39];

        Assert.False(TcpPacket.TryParse(packet, packet.Length, out _));
    }

    [Fact]
    public void 给定关口回来的包_地址能改回原对端和客户端()
    {
        var flow = new Flow(0xC0A80105, 51000, 0xA04F680A, 443);
        var packet = BuildIpv4Tcp(
            src: TcpPacket.Loopback,
            dst: TcpPacket.Loopback,
            sport: 43871,
            dport: 51000,
            flags: 0x12);

        Assert.True(TcpPacket.TryParse(packet, packet.Length, out var parsed));
        TcpPacket.RewriteBackToClient(packet, parsed, flow);

        Assert.True(TcpPacket.TryParse(packet, packet.Length, out var back));
        Assert.Equal(0xA04F680A, back.SrcAddress);   // 客户端看到的是 api.anthropic.com
        Assert.Equal(443, back.SrcPort);
        Assert.Equal(0xC0A80105, back.DstAddress);
        Assert.Equal(51000, back.DstPort);
    }

    [Fact]
    public void 地址转字符串是按大端读的()
    {
        Assert.Equal("160.79.104.10", TcpPacket.AddressToString(0xA04F680A));
    }

    // ---------- 连接表 ----------

    [Fact]
    public void 给定一条改道连接_能按客户端端口查回来()
    {
        var table = new FlowTable();
        var flow = new Flow(0xC0A80105, 51000, 0xA04F680A, 443);

        table.Upsert(flow);

        Assert.True(table.TryGet(51000, out var got));
        Assert.Equal(0xA04F680A, got.OriginalAddress);
        Assert.Equal(443, got.OriginalPort);
    }

    [Fact]
    public void 给定很久没动的连接_清理时会被移除()
    {
        var table = new FlowTable();
        table.Upsert(new Flow(0xC0A80105, 51000, 0xA04F680A, 443));

        Thread.Sleep(30);
        var removed = table.Sweep(TimeSpan.FromMilliseconds(10));

        Assert.Equal(1, removed);
        Assert.False(table.TryGet(51000, out _));
    }

    // ---------- 认 Claude ----------

    [Theory]
    [InlineData("claude.exe", @"C:\Users\x\AppData\Local\AnthropicClaude\claude.exe", true)]
    [InlineData("Claude.exe", @"D:\tools\Claude.exe", true)]
    [InlineData("claude.exe", null, true)]
    [InlineData("node.exe", @"C:\Program Files\nodejs\node.exe", false)]
    [InlineData("chrome.exe", @"C:\Program Files\Google\Chrome\chrome.exe", false)]
    public void 给定一个进程_认得出它是不是Claude(string name, string? path, bool expected)
    {
        Assert.Equal(expected, ClaudeDetector.IsClaude(new ProcessInfo(1, name, path)));
    }

    // ---------- 配置 ----------

    [Fact]
    public void 给定一份配置_存了能读回来_密码不明文落盘()
    {
        var path = Path.Combine(Path.GetTempPath(), "cf-test-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var config = new AppConfig();
            config.SetProxy(ProxyProtocol.Socks5, "203.0.113.10", 443, "user1", "pass1");

            ConfigStore.Save(config, path);
            var raw = File.ReadAllText(path);
            var loaded = ConfigStore.Load(path);

            Assert.DoesNotContain("pass1", raw);
            Assert.True(loaded.HasProxy);
            Assert.Equal("203.0.113.10", loaded.Host);
            Assert.Equal(443, loaded.Port);
            Assert.Equal("user1", loaded.Username);

            // 密码不明文存在文件里，读回来时由 DPAPI 解出来，用的时候才走进内存。
            var endpoint = loaded.ToEndpoint();
            Assert.NotNull(endpoint);
            Assert.Equal("pass1", endpoint!.Password);
            Assert.Equal(ProxyProtocol.Socks5, endpoint.Protocol);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    public void 给定一份坏掉的配置文件_返回空配置而不是崩掉()
    {
        var path = Path.Combine(Path.GetTempPath(), "cf-bad-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, "{ 这不是 json");
            var loaded = ConfigStore.Load(path);

            Assert.False(loaded.HasProxy);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    // ---------- 代理握手 ----------

    [Fact]
    public async Task 给定一台Socks5代理_握手和认证都按RFC发出去()
    {
        using var server = new FakeServer(async (stream, ct) =>
        {
            var greeting = await ReadExactAsync(stream, 4, ct);
            Assert.Equal(new byte[] { 5, 2, 0, 2 }, greeting);

            await stream.WriteAsync(new byte[] { 5, 2 }, ct);            // 选用户名密码
            var auth = await ReadExactAsync(stream, 13, ct);             // 1,ulen,user,plen,pass
            Assert.Equal(1, auth[0]);
            Assert.Equal(5, auth[1]);
            Assert.Equal("user1", Encoding.ASCII.GetString(auth, 2, 5));
            Assert.Equal(5, auth[7]);
            Assert.Equal("pass1", Encoding.ASCII.GetString(auth, 8, 5));

            await stream.WriteAsync(new byte[] { 1, 0 }, ct);

            var request = await ReadExactAsync(stream, 10, ct);
            Assert.Equal(new byte[] { 5, 1, 0, 1, 160, 79, 104, 10, 1, 187 }, request);

            await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0x1F, 0x90 }, ct);
            await Task.Delay(200, ct);
        });

        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", server.Port, "user1", "pass1");

        using var socket = await ProxyDialer.ConnectAsync(proxy, 0xA04F680A, 443, CancellationToken.None);

        Assert.True(socket.Connected);
    }

    [Fact]
    public async Task 给定一台Http代理_发的是CONNECT并带上认证头()
    {
        using var server = new FakeServer(async (stream, ct) =>
        {
            var request = await ReadUntilAsync(stream, "\r\n\r\n", ct);
            Assert.StartsWith("CONNECT 160.79.104.10:443 HTTP/1.1", request);
            Assert.Contains("Proxy-Authorization: Basic dXNlcjE6cGFzczE=", request); // user1:pass1

            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"), ct);
            await Task.Delay(200, ct);
        });

        var proxy = new ProxyEndpoint(ProxyProtocol.HttpConnect, "127.0.0.1", server.Port, "user1", "pass1");

        using var socket = await ProxyDialer.ConnectAsync(proxy, 0xA04F680A, 443, CancellationToken.None);

        Assert.True(socket.Connected);
    }

    [Fact]
    public async Task 给定一台会拒绝账号的Socks5代理_报错要说人话()
    {
        using var server = new FakeServer(async (stream, ct) =>
        {
            await ReadExactAsync(stream, 4, ct);
            await stream.WriteAsync(new byte[] { 5, 0xFF }, ct);         // 没有可接受的认证方式
        });

        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", server.Port, "user1", "pass1");

        var error = await Assert.ThrowsAsync<IOException>(
            () => ProxyDialer.ConnectAsync(proxy, 0xA04F680A, 443, CancellationToken.None));

        Assert.Contains("认证", error.Message);
    }

    // ---------- 关口 ----------

    [Fact]
    public async Task 给定一条没有登记过的连接_关口拒绝它_不许当开放代理()
    {
        var port = FreePort();
        var records = new List<ConnectionRecord>();
        var table = new FlowTable();
        using var gateway = new Gateway(port, table, () => null, records.Add, _ => { });
        gateway.Start();

        using (var stray = new TcpClient())
        {
            await stray.ConnectAsync(IPAddress.Loopback, port);
            var read = await ReadOrEmptyAsync(stray, TimeSpan.FromSeconds(2));
            Assert.Empty(read);
        }

        await WaitAsync(() => records.Count == 1);
        Assert.Contains("不认识", records[0].Outcome);
        Assert.False(records[0].Ok);
    }

    [Fact]
    public async Task 给定一条登记过的连接但没配代理_关口断开_Claude断网()
    {
        var port = FreePort();
        var records = new List<ConnectionRecord>();
        var table = new FlowTable();
        table.Upsert(new Flow(0xC0A80105, 51000, 0xA04F680A, 443));
        using var gateway = new Gateway(port, table, () => null, records.Add, _ => { });
        gateway.Start();

        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 51000));
        await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port));
        var read = await ReadSocketOrEmptyAsync(socket, TimeSpan.FromSeconds(3));
        Assert.Empty(read);

        await WaitAsync(() => records.Count == 1);
        Assert.Contains("没配代理", records[0].Outcome);
    }

    // ---------- 测试用小工具 ----------

    private static byte[] BuildIpv4Tcp(
        uint src, uint dst, ushort sport, ushort dport, byte flags, ushort fragmentOffset = 0)
    {
        var packet = new byte[40];
        packet[0] = 0x45;                                  // IPv4，头长 20
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), 40);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6), fragmentOffset);
        packet[8] = 64;                                    // TTL
        packet[9] = 6;                                     // TCP
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(12), src);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(16), dst);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20), sport);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22), dport);
        packet[32] = 0x50;                                 // 头长 5×4
        packet[33] = flags;
        return packet;
    }

    private static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static async Task<byte[]> ReadExactAsync(NetworkStream stream, int count, CancellationToken ct)
    {
        var buffer = new byte[count];
        var read = 0;
        while (read < count)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read, count - read), ct);
            if (n == 0) throw new IOException($"连接提前关了，只读到 {read}/{count} 字节");
            read += n;
        }

        return buffer;
    }

    private static async Task<string> ReadUntilAsync(NetworkStream stream, string marker, CancellationToken ct)
    {
        var text = new StringBuilder();
        var one = new byte[1];
        while (!text.ToString().Contains(marker))
        {
            var n = await stream.ReadAsync(one.AsMemory(), ct);
            if (n == 0) break;
            text.Append((char)one[0]);
        }

        return text.ToString();
    }

    private static async Task<byte[]> ReadOrEmptyAsync(TcpClient client, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        var stream = client.GetStream();
        var buffer = new byte[256];
        try
        {
            var n = await stream.ReadAsync(buffer.AsMemory(), cts.Token);
            return buffer.Take(n).ToArray();
        }
        catch (OperationCanceledException)
        {
            return Array.Empty<byte>();
        }
        catch (IOException)
        {
            return Array.Empty<byte>();
        }
    }

    private static async Task<byte[]> ReadSocketOrEmptyAsync(Socket socket, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        var buffer = new byte[256];
        try
        {
            var n = await socket.ReceiveAsync(buffer, SocketFlags.None, cts.Token);
            return buffer.Take(n).ToArray();
        }
        catch (OperationCanceledException)
        {
            return Array.Empty<byte>();
        }
        catch (SocketException)
        {
            return Array.Empty<byte>();
        }
    }

    private static async Task WaitAsync(Func<bool> condition, int timeoutMs = 3000)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        while (Environment.TickCount64 < deadline)
        {
            if (condition()) return;
            await Task.Delay(25);
        }
    }

    private sealed class FakeServer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly Task _loop;

        public FakeServer(Func<NetworkStream, CancellationToken, Task> handle)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(async () =>
            {
                try
                {
                    using var client = await _listener.AcceptTcpClientAsync();
                    using var stream = client.GetStream();
                    await handle(stream, CancellationToken.None);
                }
                catch
                {
                    // 测试里的假服务器，断了就断了。
                }
            });
        }

        public int Port { get; }

        public void Dispose()
        {
            _listener.Stop();
            try
            {
                _loop.Wait(TimeSpan.FromSeconds(2));
            }
            catch
            {
                // ignore
            }
        }
    }
}
