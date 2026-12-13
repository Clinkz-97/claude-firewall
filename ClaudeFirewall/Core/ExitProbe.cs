using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Core;

/// <summary>经代理出去看到的自己：出口 IP、在哪个国家、是不是机房、出口时区与本次命中的探测源。</summary>
public sealed record ExitProbeResult(
    bool Ok,
    string? Address,
    string? Country,
    string? City,
    bool? Hosting,
    bool? IsProxy,
    string Detail,
    string? Timezone = null,
    string? Source = null);

/// <summary>
/// 经配置里的代理探测「外面看到的自己是谁」（R-010 多源兜底）：
///   1) ip-api.com（HTTP:80，带 hosting/proxy/timezone）
///   2) ipwho.is（HTTPS:443，带 timezone.id）
///   3) ipinfo.io（HTTPS:443，带 timezone）
///   4) www.cloudflare.com/cdn-cgi/trace（HTTPS:443，终极兜底，不含时区字段）
///
/// 全部探测均强制经用户代理发出、域名交给代理解析，本机绝不直连、绝不做本机 DNS（Q-020）。
/// 只有代理连通/认证本身正常、单个目标站失败/被代理目标拒绝或限流时才顺延试下一个源；
/// 代理连不上、认证失败（407 / SOCKS5 认证被拒 / 非 SOCKS5 握手断链）立刻短路返回失败。
/// </summary>
public static class ExitProbe
{
    private const int MaxResponseBytes = 256 * 1024;
    private static readonly TimeSpan PerSourceTimeout = TimeSpan.FromSeconds(7);

    internal sealed record ProbeSource(
        string Name,
        string Host,
        ushort Port,
        string Path,
        bool UseTls,
        Func<byte[], ExitProbeResult> Parser);

    internal static readonly IReadOnlyList<ProbeSource> DefaultSources =
    [
        new("ip-api.com", "ip-api.com", 80, "/json/?fields=status,country,city,query,hosting,proxy,timezone", false, ParseIpApi),
        new("ipwho.is", "ipwho.is", 443, "/", true, ParseIpWhoIs),
        new("ipinfo.io", "ipinfo.io", 443, "/json", true, ParseIpInfo),
        new("cloudflare", "www.cloudflare.com", 443, "/cdn-cgi/trace", true, ParseCloudflareTrace),
    ];

    public static Task<ExitProbeResult> RunAsync(ProxyEndpoint proxy, CancellationToken ct) =>
        RunAsync(proxy, DefaultSources, ct);

    internal static async Task<ExitProbeResult> RunAsync(
        ProxyEndpoint proxy,
        IReadOnlyList<ProbeSource> sources,
        CancellationToken ct)
    {
        ExitProbeResult? lastFailure = null;

        foreach (var source in sources)
        {
            ct.ThrowIfCancellationRequested();
            var (result, fatalProxyError) = await ProbeOneAsync(proxy, source, ct).ConfigureAwait(false);
            if (result.Ok) return result;

            lastFailure = result;
            if (fatalProxyError) return result;
        }

        return lastFailure ?? new ExitProbeResult(false, null, null, null, null, null, "所有出口探测源都没查到结果");
    }

    private static async Task<(ExitProbeResult Result, bool FatalProxyError)> ProbeOneAsync(
        ProxyEndpoint proxy,
        ProbeSource source,
        CancellationToken ct)
    {
        var proxyConnected = false;

        try
        {
            // 双栈 TcpClient：同时支持 IPv4、IPv6 与域名形式的代理主机。
            using var tcp = new TcpClient { NoDelay = true };
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(PerSourceTimeout);

            await tcp.ConnectAsync(proxy.Host, proxy.Port, timeout.Token).ConfigureAwait(false);
            proxyConnected = true;

            using var netStream = tcp.GetStream();
            Stream transport = netStream;
            SslStream? sslStream = null;

            try
            {
                if (proxy.Protocol == ProxyProtocol.Socks5)
                {
                    await SocksHandshakeAsync(netStream, proxy, source.Host, source.Port, timeout.Token).ConfigureAwait(false);
                }
                else if (source.UseTls)
                {
                    await HttpConnectAsync(netStream, proxy, source.Host, source.Port, timeout.Token).ConfigureAwait(false);
                }

                if (source.UseTls)
                {
                    sslStream = new SslStream(netStream, leaveInnerStreamOpen: true);
                    await sslStream.AuthenticateAsClientAsync(
                        new SslClientAuthenticationOptions { TargetHost = source.Host },
                        timeout.Token).ConfigureAwait(false);
                    transport = sslStream;
                }

                string request;
                if (!source.UseTls && proxy.Protocol == ProxyProtocol.HttpConnect)
                {
                    // HTTP 80 走绝对地址模式，同时带 Proxy-Connection: close 防止 HTTP/1.1 代理保活挂住。
                    var auth = string.IsNullOrEmpty(proxy.Username)
                        ? string.Empty
                        : $"Proxy-Authorization: Basic {Convert.ToBase64String(Encoding.UTF8.GetBytes(proxy.Username + ":" + proxy.Password))}\r\n";
                    request = $"GET http://{source.Host}:{source.Port}{source.Path} HTTP/1.1\r\nHost: {source.Host}\r\n{auth}Proxy-Connection: close\r\nConnection: close\r\nAccept: application/json,text/plain\r\nUser-Agent: claude-firewall/0.9\r\n\r\n";
                }
                else
                {
                    request = $"GET {source.Path} HTTP/1.1\r\nHost: {source.Host}\r\nConnection: close\r\nAccept: application/json,text/plain\r\nUser-Agent: claude-firewall/0.9\r\n\r\n";
                }

                var bytes = Encoding.ASCII.GetBytes(request);
                await transport.WriteAsync(bytes, timeout.Token).ConfigureAwait(false);
                await transport.FlushAsync(timeout.Token).ConfigureAwait(false);

                var (statusCode, body) = await ReadHttpResponseAsync(transport, timeout.Token).ConfigureAwait(false);
                if (statusCode == 407)
                {
                    return (new ExitProbeResult(false, null, null, null, null, null, "代理拒绝了账号密码（认证失败）", Source: source.Name), true);
                }

                if (statusCode is < 200 or >= 300)
                {
                    return (new ExitProbeResult(false, null, null, null, null, null, $"探测源 {source.Name} 返回了 HTTP {statusCode}", Source: source.Name), false);
                }

                if (body.Length == 0)
                {
                    return (new ExitProbeResult(false, null, null, null, null, null, $"探测源 {source.Name} 没回内容", Source: source.Name), false);
                }

                var parsed = source.Parser(body);
                return (parsed with { Source = source.Name }, false);
            }
            finally
            {
                sslStream?.Dispose();
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // 连代理本身都没通就超时，属于代理不可达，立刻短路；已连上代理但目标站慢则尝试下一个兜底源。
            var fatal = !proxyConnected;
            return (new ExitProbeResult(false, null, null, null, null, null, "代理没回话（超时）", Source: source.Name), fatal);
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            return (new ExitProbeResult(false, null, null, null, null, null, "代理没开：这个端口上没人接。检查地址和端口有没有填对。", Source: source.Name), true);
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.HostNotFound or SocketError.NoData)
        {
            return (new ExitProbeResult(false, null, null, null, null, null, "找不到这个代理地址，检查地址有没有写错。", Source: source.Name), true);
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.TimedOut or SocketError.HostUnreachable or SocketError.NetworkUnreachable)
        {
            return (new ExitProbeResult(false, null, null, null, null, null, "代理没回话（连不上/超时）。它可能挂了，或者本机网络把它挡住了。", Source: source.Name), !proxyConnected);
        }
        catch (ProxyFatalException ex)
        {
            return (new ExitProbeResult(false, null, null, null, null, null, ex.Message, Source: source.Name), true);
        }
        catch (Exception ex)
        {
            // 已显式把代理问候/认证阶段错误归类为 ProxyFatalException；其余目标级错误允许兜底切下一个源。
            return (new ExitProbeResult(false, null, null, null, null, null, "查不到：" + ex.Message, Source: source.Name), !proxyConnected);
        }
    }

    internal static ExitProbeResult ParseIpApi(byte[] body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            var status = GetString(root, "status");
            if (!string.Equals(status, "success", StringComparison.OrdinalIgnoreCase))
            {
                return new ExitProbeResult(false, null, null, null, null, null, "查出口的那家站拒绝了这次查询");
            }

            var ip = NormalizeIp(GetString(root, "query"));
            if (ip is null)
            {
                return new ExitProbeResult(false, null, null, null, null, null, "ip-api.com 没返回有效的出口 IP");
            }

            return new ExitProbeResult(
                Ok: true,
                Address: ip,
                Country: GetString(root, "country"),
                City: GetString(root, "city"),
                Hosting: GetBool(root, "hosting"),
                IsProxy: GetBool(root, "proxy"),
                Detail: "查到了",
                Timezone: GetString(root, "timezone"),
                Source: "ip-api.com");
        }
        catch (Exception ex)
        {
            return new ExitProbeResult(false, null, null, null, null, null, "解析 ip-api.com 失败：" + ex.Message);
        }
    }

    internal static ExitProbeResult ParseIpWhoIs(byte[] body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.TryGetProperty("success", out var okProp) && okProp.ValueKind == JsonValueKind.False)
            {
                return new ExitProbeResult(false, null, null, null, null, null, "ipwho.is 拒绝了这次查询");
            }

            var ip = NormalizeIp(GetString(root, "ip"));
            if (ip is null)
            {
                return new ExitProbeResult(false, null, null, null, null, null, "ipwho.is 没返回有效的出口 IP");
            }

            string? tz = null;
            if (root.TryGetProperty("timezone", out var tzEl))
            {
                if (tzEl.ValueKind == JsonValueKind.Object) tz = GetString(tzEl, "id");
                else if (tzEl.ValueKind == JsonValueKind.String) tz = tzEl.GetString();
            }

            return new ExitProbeResult(
                Ok: true,
                Address: ip,
                Country: GetString(root, "country"),
                City: GetString(root, "city"),
                Hosting: null,
                IsProxy: null,
                Detail: "查到了",
                Timezone: tz,
                Source: "ipwho.is");
        }
        catch (Exception ex)
        {
            return new ExitProbeResult(false, null, null, null, null, null, "解析 ipwho.is 失败：" + ex.Message);
        }
    }

    internal static ExitProbeResult ParseIpInfo(byte[] body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            var ip = NormalizeIp(GetString(root, "ip"));
            if (ip is null)
            {
                return new ExitProbeResult(false, null, null, null, null, null, "ipinfo.io 没返回有效的出口 IP");
            }

            return new ExitProbeResult(
                Ok: true,
                Address: ip,
                Country: GetString(root, "country"),
                City: GetString(root, "city"),
                Hosting: null,
                IsProxy: null,
                Detail: "查到了",
                Timezone: GetString(root, "timezone"),
                Source: "ipinfo.io");
        }
        catch (Exception ex)
        {
            return new ExitProbeResult(false, null, null, null, null, null, "解析 ipinfo.io 失败：" + ex.Message);
        }
    }

    internal static ExitProbeResult ParseCloudflareTrace(byte[] body)
    {
        var text = Encoding.UTF8.GetString(body);
        string? ip = null;
        string? loc = null;

        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("ip=", StringComparison.OrdinalIgnoreCase))
            {
                ip = NormalizeIp(line[3..]);
            }
            else if (line.StartsWith("loc=", StringComparison.OrdinalIgnoreCase))
            {
                var v = line[4..].Trim();
                if (v.Length > 0 && !v.Equals("XX", StringComparison.OrdinalIgnoreCase)) loc = v;
            }
        }

        if (ip is null)
        {
            return new ExitProbeResult(false, null, null, null, null, null, "Cloudflare trace 没返回有效的出口 IP");
        }

        return new ExitProbeResult(
            Ok: true,
            Address: ip,
            Country: loc,
            City: null,
            Hosting: null,
            IsProxy: null,
            Detail: "查到了（兜底源无时区信息）",
            Timezone: null,
            Source: "cloudflare");
    }

    private static string? GetString(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var prop) || prop.ValueKind != JsonValueKind.String) return null;
        var val = prop.GetString()?.Trim();
        return string.IsNullOrEmpty(val) ? null : val;
    }

    private static bool? GetBool(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var prop)) return null;
        return prop.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null,
        };
    }

    private static string? NormalizeIp(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var trimmed = raw.Trim();
        return IPAddress.TryParse(trimmed, out var parsed) ? parsed.ToString() : null;
    }

    private sealed class ProxyFatalException(string message) : IOException(message);

    private static async Task SocksHandshakeAsync(Stream stream, ProxyEndpoint proxy, string host, ushort port, CancellationToken ct)
    {
        // 阶段 1：SOCKS5 问候与认证——这里的断开或报错属于「代理本身异常」，抛出 ProxyFatalException 立刻短路。
        var needAuth = !string.IsNullOrEmpty(proxy.Username);
        await stream.WriteAsync(needAuth ? new byte[] { 5, 2, 0, 2 } : new byte[] { 5, 1, 0 }, ct).ConfigureAwait(false);

        var reply = new byte[2];
        try
        {
            await ReadExactAsync(stream, reply, ct).ConfigureAwait(false);
        }
        catch (IOException ex)
        {
            throw new ProxyFatalException("代理在 SOCKS5 握手时断开了：" + ex.Message);
        }

        if (reply[0] != 5) throw new ProxyFatalException("代理回的不是 SOCKS5");

        if (reply[1] == 2)
        {
            var user = Encoding.UTF8.GetBytes(proxy.Username ?? string.Empty);
            var pass = Encoding.UTF8.GetBytes(proxy.Password ?? string.Empty);
            if (user.Length > 255 || pass.Length > 255)
            {
                throw new ProxyFatalException("代理账号或密码超过 SOCKS5 协议上限（255 字节）");
            }

            var auth = new byte[3 + user.Length + pass.Length];
            auth[0] = 1;
            auth[1] = (byte)user.Length;
            user.CopyTo(auth, 2);
            auth[2 + user.Length] = (byte)pass.Length;
            pass.CopyTo(auth, 3 + user.Length);
            await stream.WriteAsync(auth, ct).ConfigureAwait(false);

            var authReply = new byte[2];
            try
            {
                await ReadExactAsync(stream, authReply, ct).ConfigureAwait(false);
            }
            catch (IOException ex)
            {
                throw new ProxyFatalException("代理在认证阶段断开了：" + ex.Message);
            }

            if (authReply[1] != 0) throw new ProxyFatalException("代理拒绝了账号密码（认证失败）");
        }
        else if (reply[1] != 0)
        {
            throw new ProxyFatalException("代理不接受这次的认证方式");
        }

        // 阶段 2：向具体探测目标发起 CONNECT——这里的拒绝（如 REP != 0）可能是单个探测站不可达，抛普通 IOException 允许兜底。
        var hostBytes = Encoding.ASCII.GetBytes(host);
        if (hostBytes.Length > 255) throw new IOException("探测域名过长");

        var connect = new byte[5 + hostBytes.Length + 2];
        connect[0] = 5;
        connect[1] = 1;
        connect[2] = 0;
        connect[3] = 3; // 域名：交给代理去解析
        connect[4] = (byte)hostBytes.Length;
        hostBytes.CopyTo(connect, 5);
        connect[5 + hostBytes.Length] = (byte)(port >> 8);
        connect[6 + hostBytes.Length] = (byte)(port & 0xFF);
        await stream.WriteAsync(connect, ct).ConfigureAwait(false);

        var head = new byte[4];
        await ReadExactAsync(stream, head, ct).ConfigureAwait(false);
        if (head[1] != 0) throw new IOException(DescribeSocksError(head[1]));

        // ATYP=3：ReadByteAsync 已经读走了 1 字节域名长度 L，后面只需再读 L 字节域名 + 2 字节端口。
        var skip = head[3] switch
        {
            1 => 4,
            4 => 16,
            3 => await ReadByteAsync(stream, ct).ConfigureAwait(false),
            _ => throw new IOException("代理回的地址类型不认识"),
        };
        var tail = new byte[skip + 2];
        await ReadExactAsync(stream, tail, ct).ConfigureAwait(false);
    }

    private static async Task HttpConnectAsync(Stream stream, ProxyEndpoint proxy, string host, ushort port, CancellationToken ct)
    {
        var head = new StringBuilder();
        head.Append($"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
        if (!string.IsNullOrEmpty(proxy.Username))
        {
            var raw = $"{proxy.Username}:{proxy.Password}";
            head.Append("Proxy-Authorization: Basic ").Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(raw))).Append("\r\n");
        }

        head.Append("\r\n");
        await stream.WriteAsync(Encoding.ASCII.GetBytes(head.ToString()), ct).ConfigureAwait(false);

        string status;
        try
        {
            status = await ReadLineAsync(stream, ct).ConfigureAwait(false);
        }
        catch (IOException ex)
        {
            throw new ProxyFatalException("代理在 CONNECT 握手时断开了：" + ex.Message);
        }

        if (!status.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
        {
            throw new ProxyFatalException("代理回的不是 HTTP 响应：" + status.Trim());
        }

        if (status.Contains(" 407", StringComparison.Ordinal))
        {
            throw new ProxyFatalException("代理拒绝了账号密码（认证失败）");
        }

        // 502/503/504/403 等目标站连不上错误属于单源失败，抛普通 IOException 允许切换兜底源。
        if (!status.Contains(" 200", StringComparison.Ordinal))
        {
            throw new IOException("代理没同意 CONNECT：" + status.Trim());
        }

        while (true)
        {
            var line = await ReadLineAsync(stream, ct).ConfigureAwait(false);
            if (line is "\r\n" or "\n" or "") break;
        }
    }

    internal static async Task<(int StatusCode, byte[] Body)> ReadHttpResponseAsync(Stream stream, CancellationToken ct)
    {
        var raw = new MemoryStream();
        var chunk = new byte[4096];
        var headerEnd = -1;
        string? headerText = null;
        int? contentLength = null;
        var isChunked = false;

        while (true)
        {
            var read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false);
            if (read <= 0) break;

            if (raw.Length + read > MaxResponseBytes)
            {
                throw new IOException("探测源回复过大");
            }

            raw.Write(chunk, 0, read);

            if (headerEnd < 0)
            {
                headerEnd = FindHeaderEnd(raw.GetBuffer(), (int)raw.Length);
                if (headerEnd >= 0)
                {
                    headerText = Encoding.ASCII.GetString(raw.GetBuffer(), 0, headerEnd);
                    isChunked = headerText.Contains("Transfer-Encoding: chunked", StringComparison.OrdinalIgnoreCase);
                    if (!isChunked)
                    {
                        contentLength = ParseContentLength(headerText);
                    }
                }
            }

            if (headerEnd >= 0)
            {
                var bodyBytesReceived = (int)raw.Length - (headerEnd + 4);
                // 读满 Content-Length 或收齐 chunked 终止块后立刻结束读取，不等 HTTP/1.1 保活连接超时。
                if (contentLength is { } expected && bodyBytesReceived >= expected)
                {
                    break;
                }

                if (isChunked && HasCompleteChunkedBody(raw.GetBuffer(), headerEnd + 4, bodyBytesReceived))
                {
                    break;
                }
            }
        }

        if (headerEnd < 0 || headerText is null)
        {
            return (0, Array.Empty<byte>());
        }

        var all = raw.ToArray();
        var statusCode = ParseStatusCode(headerText);
        var bodyOffset = headerEnd + 4;
        var bodyLength = all.Length - bodyOffset;
        if (contentLength is { } exact && exact < bodyLength)
        {
            bodyLength = exact;
        }

        var body = new byte[bodyLength];
        Buffer.BlockCopy(all, bodyOffset, body, 0, bodyLength);

        if (isChunked)
        {
            body = Dechunk(body);
        }

        return (statusCode, body);
    }

    private static int? ParseContentLength(string headerText)
    {
        foreach (var line in headerText.Split("\r\n"))
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
            {
                var val = line["Content-Length:".Length..].Trim();
                if (int.TryParse(val, out var len) && len >= 0 && len <= MaxResponseBytes)
                {
                    return len;
                }
            }
        }

        return null;
    }

    private static bool HasCompleteChunkedBody(byte[] buffer, int offset, int length)
    {
        var pos = offset;
        var end = offset + length;
        while (pos < end)
        {
            var lf = Array.IndexOf(buffer, (byte)'\n', pos, end - pos);
            if (lf < 0) return false;
            var line = Encoding.ASCII.GetString(buffer, pos, lf - pos).Trim();
            if (!int.TryParse(line.Split(';')[0], System.Globalization.NumberStyles.HexNumber, null, out var size) || size < 0)
            {
                return false;
            }

            pos = lf + 1;
            if (size == 0)
            {
                // 结束块后面至少有 \r\n（无 trailer）或 \r\n\r\n
                return pos + 2 <= end && buffer[pos] == '\r' && buffer[pos + 1] == '\n';
            }

            if (pos > end - 2 || size > end - pos - 2) return false;
            pos += size + 2;
        }

        return false;
    }

    private static int FindHeaderEnd(byte[] data, int length)
    {
        for (var i = 0; i <= length - 4; i++)
        {
            if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n')
            {
                return i;
            }
        }

        return -1;
    }

    private static int ParseStatusCode(string headerText)
    {
        var lineEnd = headerText.IndexOf('\n');
        var statusLine = lineEnd >= 0 ? headerText[..lineEnd].Trim() : headerText.Trim();
        var parts = statusLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 && int.TryParse(parts[1], out var code) ? code : 0;
    }

    internal static byte[] Dechunk(byte[] raw)
    {
        var output = new MemoryStream();
        var position = 0;
        while (position < raw.Length)
        {
            var lineEnd = Array.IndexOf(raw, (byte)'\n', position);
            if (lineEnd < 0) break;
            var line = Encoding.ASCII.GetString(raw, position, lineEnd - position).Trim();
            if (line.Length == 0) break;
            if (!int.TryParse(line.Split(';')[0], System.Globalization.NumberStyles.HexNumber, null, out var size) || size < 0)
            {
                break;
            }

            position = lineEnd + 1;
            if (size == 0) break;
            if (size > raw.Length - position) break;
            output.Write(raw, position, size);
            position += size + 2;
        }

        return output.ToArray();
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (read <= 0) throw new IOException("代理把连接关了");
            offset += read;
        }
    }

    private static async Task<int> ReadByteAsync(Stream stream, CancellationToken ct)
    {
        var one = new byte[1];
        await ReadExactAsync(stream, one, ct).ConfigureAwait(false);
        return one[0];
    }

    private static async Task<string> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var line = new StringBuilder();
        while (true)
        {
            var b = await ReadByteAsync(stream, ct).ConfigureAwait(false);
            line.Append((char)b);
            if (line.Length >= 2 && line[^2] == '\r' && line[^1] == '\n') return line.ToString();
            if (line.Length > 8192) throw new IOException("代理回的头太长");
        }
    }

    private static string DescribeSocksError(byte code) => code switch
    {
        1 => "代理说目标连不上",
        2 => "代理说规则不许",
        3 => "代理说网络不可达",
        4 => "代理说目标主机不可达",
        5 => "代理说连接被拒",
        6 => "代理说目标地址过期",
        7 => "代理说不支持这个命令",
        8 => "代理说不支持这种地址",
        _ => "代理给了个没见过的错误码 " + code,
    };
}
