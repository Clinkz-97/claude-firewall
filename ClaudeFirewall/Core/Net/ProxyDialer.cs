using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ClaudeFirewall.Core.Net;

public enum ProxyProtocol
{
    Socks5,
    HttpConnect,
}

/// <summary>用户填的那条代理。密码在内存里是明文，落盘时用 DPAPI 加密。</summary>
public sealed record ProxyEndpoint(ProxyProtocol Protocol, string Host, int Port, string? Username, string? Password)
{
    public string Describe() => $"{Protocol.ToString().ToLowerInvariant()}://{Host}:{Port}";
}

/// <summary>
/// 关口拿它去连代理：先跟代理建立连接，再让代理替我们连目标。
/// 目标永远是 IP（改道发生在 TCP 层，域名早就被客户端自己解析掉了）。
/// </summary>
public static class ProxyDialer
{
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(10);

    public static async Task<TcpClient> ConnectAsync(ProxyEndpoint proxy, uint targetAddress, ushort targetPort, CancellationToken ct)
    {
        var client = new TcpClient { NoDelay = true };
        try
        {
            var connectTask = client.ConnectAsync(proxy.Host, proxy.Port, ct).AsTask();
            var finished = await Task.WhenAny(connectTask, Task.Delay(HandshakeTimeout, ct)).ConfigureAwait(false);
            if (finished != connectTask)
            {
                throw new TimeoutException($"连不上代理 {proxy.Host}:{proxy.Port}（10 秒没响应）");
            }

            await connectTask.ConfigureAwait(false);

            using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                handshakeCts.CancelAfter(HandshakeTimeout);
                var stream = client.GetStream();
                if (proxy.Protocol == ProxyProtocol.Socks5)
                {
                    await Socks5HandshakeAsync(stream, proxy, targetAddress, targetPort, handshakeCts.Token).ConfigureAwait(false);
                }
                else
                {
                    await HttpConnectHandshakeAsync(stream, proxy, targetAddress, targetPort, handshakeCts.Token).ConfigureAwait(false);
                }
            }

            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    /// <summary>
    /// 按域名连（不是按 IP）。本机的 Clash 把域名解析成 198.18.x.x 假地址，
    /// 拿假地址去连代理必然失败，所以能拿到域名时要按域名连。
    /// </summary>
    public static async Task<TcpClient> ConnectByHostAsync(ProxyEndpoint proxy, string host, ushort targetPort, CancellationToken ct)
    {
        var client = new TcpClient { NoDelay = true };
        try
        {
            var connectTask = client.ConnectAsync(proxy.Host, proxy.Port, ct).AsTask();
            var finished = await Task.WhenAny(connectTask, Task.Delay(HandshakeTimeout, ct)).ConfigureAwait(false);
            if (finished != connectTask)
            {
                throw new TimeoutException($"连不上代理 {proxy.Host}:{proxy.Port}（10 秒没响应）");
            }

            await connectTask.ConfigureAwait(false);

            using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            handshakeCts.CancelAfter(HandshakeTimeout);
            var stream = client.GetStream();
            if (proxy.Protocol == ProxyProtocol.Socks5)
            {
                await Socks5HandshakeByHostAsync(stream, proxy, host, targetPort, handshakeCts.Token).ConfigureAwait(false);
            }
            else
            {
                await HttpConnectByHostAsync(stream, proxy, host, targetPort, handshakeCts.Token).ConfigureAwait(false);
            }

            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task Socks5HandshakeByHostAsync(NetworkStream stream, ProxyEndpoint proxy, string host, ushort port, CancellationToken ct)
    {
        var needAuth = !string.IsNullOrEmpty(proxy.Username);
        await stream.WriteAsync(needAuth ? new byte[] { 5, 2, 0, 2 } : new byte[] { 5, 1, 0 }, ct).ConfigureAwait(false);

        var greeting = new byte[2];
        await ReadExactlyAsync(stream, greeting, ct).ConfigureAwait(false);
        if (greeting[0] != 5 || greeting[1] == 0xFF)
        {
            throw new IOException("代理不接受我们的认证方式（SOCKS5 握手被拒）");
        }

        if (greeting[1] == 2)
        {
            await Socks5AuthAsync(stream, proxy.Username ?? string.Empty, proxy.Password ?? string.Empty, ct).ConfigureAwait(false);
        }
        else if (greeting[1] != 0)
        {
            throw new IOException($"代理要求不认识的认证方式：{greeting[1]}");
        }

        var cleanHost = host.Trim().Trim('[', ']');
        var request = new List<byte> { 5, 1, 0 };
        if (IPAddress.TryParse(cleanHost, out var ip))
        {
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                request.Add(1);
                request.AddRange(ip.GetAddressBytes());
            }
            else
            {
                request.Add(4);
                request.AddRange(ip.GetAddressBytes());
            }
        }
        else
        {
            var nameBytes = Encoding.ASCII.GetBytes(cleanHost);
            if (nameBytes.Length == 0 || nameBytes.Length > 255)
            {
                throw new IOException("目标域名长度不合法");
            }

            request.Add(3);
            request.Add((byte)nameBytes.Length);
            request.AddRange(nameBytes);
        }

        request.Add((byte)(port >> 8));
        request.Add((byte)(port & 0xFF));
        await stream.WriteAsync(request.ToArray(), ct).ConfigureAwait(false);

        var reply = new byte[4];
        await ReadExactlyAsync(stream, reply, ct).ConfigureAwait(false);
        if (reply[1] != 0)
        {
            throw new IOException(DescribeSocksError(reply[1]));
        }

        var skip = reply[3] switch { 1 => 4 + 2, 4 => 16 + 2, 3 => 1 + 2, _ => 0 };
        if (reply[3] == 3)
        {
            var len = new byte[1];
            await ReadExactlyAsync(stream, len, ct).ConfigureAwait(false);
            skip = len[0] + 2;
        }

        if (skip > 0)
        {
            await ReadExactlyAsync(stream, new byte[skip], ct).ConfigureAwait(false);
        }
    }

    private static async Task HttpConnectByHostAsync(NetworkStream stream, ProxyEndpoint proxy, string host, ushort port, CancellationToken ct)
    {
        var auth = string.Empty;
        if (!string.IsNullOrEmpty(proxy.Username))
        {
            var raw = $"{proxy.Username}:{proxy.Password}";
            auth = $"Proxy-Authorization: Basic {Convert.ToBase64String(Encoding.UTF8.GetBytes(raw))}\r\n";
        }

        var formattedHost = host.Trim();
        if (formattedHost.Contains(':') && !formattedHost.StartsWith('['))
        {
            formattedHost = $"[{formattedHost}]";
        }

        var request = $"CONNECT {formattedHost}:{port} HTTP/1.1\r\nHost: {formattedHost}:{port}\r\n{auth}\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request), ct).ConfigureAwait(false);

        var header = new StringBuilder();
        var one = new byte[1];
        while (!header.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            await ReadExactlyAsync(stream, one, ct).ConfigureAwait(false);
            header.Append((char)one[0]);
            if (header.Length > 8 * 1024)
            {
                throw new IOException("代理回的响应头太长，不认识");
            }
        }

        var firstLine = header.ToString().Split("\r\n")[0];
        if (firstLine.Contains(" 407"))
        {
            throw new IOException("代理拒绝账号密码（认证失败）");
        }

        if (!firstLine.Contains(" 200"))
        {
            throw new IOException("代理不肯连： " + firstLine);
        }
    }

    private static async Task Socks5HandshakeAsync(NetworkStream stream, ProxyEndpoint proxy, uint address, ushort port, CancellationToken ct)
    {
        var needAuth = !string.IsNullOrEmpty(proxy.Username);

        var greeting = needAuth ? new byte[] { 0x05, 0x02, 0x00, 0x02 } : new byte[] { 0x05, 0x01, 0x00 };
        await stream.WriteAsync(greeting, ct).ConfigureAwait(false);

        var reply = new byte[2];
        await ReadExactlyAsync(stream, reply, ct).ConfigureAwait(false);
        if (reply[0] != 0x05) throw new IOException("代理不是 SOCKS5（应答版本号不对）");

        switch (reply[1])
        {
            case 0x00:
                break;
            case 0x02:
                await Socks5AuthAsync(stream, proxy.Username!, proxy.Password ?? string.Empty, ct).ConfigureAwait(false);
                break;
            case 0xFF:
                throw new IOException("代理不接受我们给的认证方式");
            default:
                throw new IOException($"代理要求不认识的认证方式：{reply[1]}");
        }

        var request = new byte[10];
        request[0] = 0x05; // 版本
        request[1] = 0x01; // CONNECT
        request[2] = 0x00;
        request[3] = 0x01; // IPv4
        request[4] = (byte)(address >> 24);
        request[5] = (byte)(address >> 16);
        request[6] = (byte)(address >> 8);
        request[7] = (byte)address;
        request[8] = (byte)(port >> 8);
        request[9] = (byte)port;
        await stream.WriteAsync(request, ct).ConfigureAwait(false);

        var head = new byte[4];
        await ReadExactlyAsync(stream, head, ct).ConfigureAwait(false);
        if (head[0] != 0x05) throw new IOException("代理回了看不懂的应答");

        var skip = head[3] switch
        {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => -1,
            _ => throw new IOException($"代理回了不认识的地址类型：{head[3]}"),
        };

        if (skip == -1)
        {
            var len = new byte[1];
            await ReadExactlyAsync(stream, len, ct).ConfigureAwait(false);
            skip = len[0] + 2;
        }

        if (skip > 0)
        {
            var tail = new byte[skip];
            await ReadExactlyAsync(stream, tail, ct).ConfigureAwait(false);
        }

        if (head[1] != 0x00)
        {
            throw new IOException($"代理拒绝连接：{DescribeSocksError(head[1])}");
        }
    }

    private static async Task Socks5AuthAsync(NetworkStream stream, string user, string password, CancellationToken ct)
    {
        var userBytes = Encoding.UTF8.GetBytes(user);
        var passBytes = Encoding.UTF8.GetBytes(password);
        if (userBytes.Length > 255 || passBytes.Length > 255) throw new IOException("代理账号或密码太长");

        var buffer = new byte[3 + userBytes.Length + passBytes.Length];
        buffer[0] = 0x01;
        buffer[1] = (byte)userBytes.Length;
        userBytes.CopyTo(buffer, 2);
        buffer[2 + userBytes.Length] = (byte)passBytes.Length;
        passBytes.CopyTo(buffer, 3 + userBytes.Length);
        await stream.WriteAsync(buffer, ct).ConfigureAwait(false);

        var reply = new byte[2];
        await ReadExactlyAsync(stream, reply, ct).ConfigureAwait(false);
        if (reply[1] != 0x00) throw new IOException("代理拒绝了账号密码（认证失败）");
    }

    private static async Task HttpConnectHandshakeAsync(NetworkStream stream, ProxyEndpoint proxy, uint address, ushort port, CancellationToken ct)
    {
        var hostPort = $"{TcpPacket.AddressToString(address)}:{port}";
        var builder = new StringBuilder();
        builder.Append("CONNECT ").Append(hostPort).Append(" HTTP/1.1\r\n");
        builder.Append("Host: ").Append(hostPort).Append("\r\n");
        if (!string.IsNullOrEmpty(proxy.Username))
        {
            var raw = $"{proxy.Username}:{proxy.Password ?? string.Empty}";
            builder.Append("Proxy-Authorization: Basic ")
                .Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(raw)))
                .Append("\r\n");
        }

        builder.Append("Proxy-Connection: Keep-Alive\r\n\r\n");
        await stream.WriteAsync(Encoding.ASCII.GetBytes(builder.ToString()), ct).ConfigureAwait(false);

        var head = new List<byte>(256);
        var one = new byte[1];
        while (true)
        {
            await ReadExactlyAsync(stream, one, ct).ConfigureAwait(false);
            head.Add(one[0]);
            var n = head.Count;
            if (n >= 4 && head[n - 4] == '\r' && head[n - 3] == '\n' && head[n - 2] == '\r' && head[n - 1] == '\n') break;
            if (n > 8192) throw new IOException("代理的应答头太长");
        }

        var text = Encoding.ASCII.GetString(head.ToArray());
        var statusLine = text.Split("\r\n", 2)[0];
        var parts = statusLine.Split(' ');
        if (parts.Length < 2 || !int.TryParse(parts[1], out var code))
        {
            throw new IOException("代理回了看不懂的状态行：" + statusLine);
        }

        if (code is 407) throw new IOException("代理拒绝账号密码（认证失败）");
        if (code is < 200 or >= 300) throw new IOException($"代理拒绝连接：{statusLine}");
    }

    private static async Task ReadExactlyAsync(NetworkStream stream, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset), ct).ConfigureAwait(false);
            if (read == 0) throw new IOException("代理提前把连接关了");
            offset += read;
        }
    }

    private static string DescribeSocksError(byte code) => code switch
    {
        0x01 => "代理内部错误",
        0x02 => "代理规则不允许",
        0x03 => "网络不可达",
        0x04 => "目标不可达",
        0x05 => "目标拒绝连接",
        0x06 => "TTL 过期",
        0x07 => "代理不支持这种命令",
        0x08 => "代理不支持这种地址类型",
        _ => "错误码 " + code,
    };
}
