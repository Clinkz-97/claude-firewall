using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Net;
using Xunit;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 第 2 阶段：确认屏。这里测「查对外 IP」这条路——假代理按 SOCKS5 握手回话，
/// 再把一份固定的 ip-api 回复喂进去，看我们能不能读对、读错时会不会说人话。
/// </summary>
public sealed class Stage2Tests
{
    private const string Json =
        "{\"status\":\"success\",\"country\":\"Japan\",\"city\":\"Osaka\",\"query\":\"198.51.100.25\",\"hosting\":false,\"proxy\":false}";

    [Fact]
    public async Task 经代理查到出口IP_能读出地址与国家()
    {
        var (listener, port) = StartFakeSocks(FixedBody(Json));
        try
        {
            var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", port, "u1", "p1");
            var result = await ExitProbe.RunAsync(proxy, CancellationToken.None);

            Assert.True(result.Ok, result.Detail);
            Assert.Equal("198.51.100.25", result.Address);
            Assert.Equal("Japan", result.Country);
            Assert.Equal("Osaka", result.City);
            Assert.False(result.Hosting);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task 代理把回复分块发回来_也能读出地址()
    {
        var (listener, port) = StartFakeSocks(ChunkedBody(Json));
        try
        {
            var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", port, null, null);
            var result = await ExitProbe.RunAsync(proxy, CancellationToken.None);

            Assert.True(result.Ok, result.Detail);
            Assert.Equal("198.51.100.25", result.Address);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task 代理一句话不说就断开_报告查不到而不是假装成功()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        _ = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            client.Close();
        });

        try
        {
            var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", port, null, null);
            var result = await ExitProbe.RunAsync(proxy, CancellationToken.None);

            Assert.False(result.Ok);
            Assert.False(string.IsNullOrWhiteSpace(result.Detail));
            Assert.Null(result.Address);
        }
        finally
        {
            listener.Stop();
        }
    }

    private static byte[] FixedBody(string json)
    {
        var head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n" +
                   $"Content-Length: {Encoding.UTF8.GetByteCount(json)}\r\n\r\n";
        return Encoding.UTF8.GetBytes(head + json);
    }

    private static byte[] ChunkedBody(string json)
    {
        var body = Encoding.UTF8.GetBytes(json);
        var half = body.Length / 2;
        var text = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" +
                   $"{half:X}\r\n" + Encoding.UTF8.GetString(body, 0, half) + "\r\n" +
                   $"{body.Length - half:X}\r\n" + Encoding.UTF8.GetString(body, half, body.Length - half) + "\r\n" +
                   "0\r\n\r\n";
        return Encoding.UTF8.GetBytes(text);
    }

    private static (TcpListener Listener, int Port) StartFakeSocks(byte[] response)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        _ = Task.Run(async () =>
        {
            try
            {
                using var client = await listener.AcceptTcpClientAsync();
                var stream = client.GetStream();

                // 1) 问候：05 02 00 02 / 05 01 00
                var greeting = new byte[3];
                await ReadExactAsync(stream, greeting);
                await stream.WriteAsync(new byte[] { 5, 0 });

                // 2) CONNECT：版本 命令 保留 ATYP，ATYP=3 时后面是「长度 + 域名 + 端口」
                var head = new byte[4];
                await ReadExactAsync(stream, head);
                if (head[3] == 3)
                {
                    var len = new byte[1];
                    await ReadExactAsync(stream, len);
                    var host = new byte[len[0]];
                    await ReadExactAsync(stream, host);
                    var tail = new byte[2];
                    await ReadExactAsync(stream, tail);
                }
                else if (head[3] == 1)
                {
                    var rest = new byte[6];
                    await ReadExactAsync(stream, rest);
                }

                await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 });

                // 3) 把请求读掉，回一份固定内容
                await ReadUntilDoubleCrlfAsync(stream);
                await stream.WriteAsync(response);
                await stream.FlushAsync();
            }
            catch
            {
                // 测试里不需要把服务端的异常抛回去
            }
        });

        return (listener, port);
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read));
            if (n == 0) throw new IOException("对端提前断开");
            read += n;
        }
    }

    private static async Task ReadUntilDoubleCrlfAsync(Stream stream)
    {
        var window = new byte[4];
        var filled = 0;
        while (true)
        {
            var n = await stream.ReadAsync(window.AsMemory(filled, 1));
            if (n == 0) return;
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
}
