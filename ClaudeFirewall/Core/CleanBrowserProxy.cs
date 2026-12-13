using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Core;

/// <summary>
/// 防火墙内置的「干净浏览器」专用本地代理转发口（R-011）：
///   - 仅监听 127.0.0.1 随机空闲端口，绝不暴露给局域网；
///   - 免本地密码，上游实时读取防火墙配置里 DPAPI 加密保存的干净代理（HTTP CONNECT / SOCKS5 均支持）；
///   - 所有域名交给上游代理解析，本机不做 DNS；
///   - 防火墙暂停、退出、未填代理或代理连不上时，立刻拒连并切断活跃隧道，绝不退回本机直连（Fail-Closed）。
/// </summary>
public sealed class CleanBrowserProxy : IDisposable
{
    private const int MaxHeaderBytes = 16 * 1024;
    private static readonly TimeSpan HeaderTimeout = TimeSpan.FromSeconds(10);

    private readonly Func<ProxyEndpoint?> _getProxy;
    private readonly Func<bool> _isAllowed;
    private readonly Action<string> _log;
    private readonly string? _portFilePath;
    private readonly ConcurrentDictionary<long, Socket> _activeSockets = new();
    private readonly object _lifecycle = new();

    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;
    private long _nextSocketId;
    private volatile bool _running;

    public CleanBrowserProxy(
        Func<ProxyEndpoint?> getProxy,
        Func<bool> isAllowed,
        Action<string> log,
        string? portFilePath = null)
    {
        _getProxy = getProxy;
        _isAllowed = isAllowed;
        _log = log;
        _portFilePath = portFilePath;
    }

    public int Port { get; private set; }

    public int LastPort { get; private set; }

    public bool IsRunning => _running && _listener is not null && Port > 0;

    public string? FaultReason { get; private set; }

    public void Start(int preferredPort = 0)
    {
        lock (_lifecycle)
        {
            if (_running) return;
            FaultReason = null;

            TcpListener? listener = null;
            try
            {
                listener = new TcpListener(IPAddress.Loopback, preferredPort);
                listener.Start();
            }
            catch (SocketException) when (preferredPort != 0)
            {
                listener?.Stop();
                listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
            }

            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            LastPort = Port;
            _listener = listener;
            _cts = new CancellationTokenSource();
            _running = true;
            WritePortFile(Port);
            var ct = _cts.Token;
            _acceptLoop = Task.Run(() => AcceptLoopAsync(listener, ct));
        }
    }

    public void Stop()
    {
        Task? loop;
        CancellationTokenSource? ctsToDispose;
        lock (_lifecycle)
        {
            if (!_running && _listener is null) return;
            _running = false;
            ClearPortFile();

            try { _cts?.Cancel(); } catch { }
            try { _listener?.Stop(); } catch { }
            _listener = null;
            Port = 0;

            ctsToDispose = _cts;
            _cts = null;
            loop = _acceptLoop;
            _acceptLoop = null;
        }

        CutActiveConnections();
        try { loop?.Wait(500); } catch { }
        try { ctsToDispose?.Dispose(); } catch { }
    }

    /// <summary>暂停、换代理或停止时立刻切断所有正在走这条转发口的浏览器连接。</summary>
    public void CutActiveConnections()
    {
        foreach (var pair in _activeSockets)
        {
            if (_activeSockets.TryRemove(pair.Key, out var sock))
            {
                CloseQuietly(sock);
            }
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested && _running)
            {
                var client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandleClientAsync(client, ct), CancellationToken.None);
            }
        }
        catch (OperationCanceledException)
        {
            // 正常退出
        }
        catch (ObjectDisposedException)
        {
            // listener 已关闭
        }
        catch (SocketException) when (!_running || ct.IsCancellationRequested)
        {
            // Stop() 引起的正常中断
        }
        catch (Exception ex)
        {
            FaultReason = ex.Message;
            _running = false;
            ClearPortFile();
            _log("[失败] 干净浏览器本地转发口停了：" + ex.Message);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        long clientId = 0;
        long upstreamId = 0;
        TcpClient? upstream = null;

        try
        {
            if (ct.IsCancellationRequested) return;
            client.NoDelay = true;
            clientId = TrackSocket(client.Client);
            var clientStream = client.GetStream();

            CancellationTokenSource headCts;
            try
            {
                headCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            string headerText;
            byte[] extra;
            using (headCts)
            {
                headCts.CancelAfter(HeaderTimeout);
                (headerText, extra) = await ReadHeaderAsync(clientStream, headCts.Token).ConfigureAwait(false);
            }

            if (string.IsNullOrEmpty(headerText)) return;

            if (!_isAllowed())
            {
                await WriteErrorAsync(clientStream, "503 Service Unavailable", "Firewall paused or stopped", ct).ConfigureAwait(false);
                return;
            }

            var proxy = _getProxy();
            if (proxy is null)
            {
                await WriteErrorAsync(clientStream, "503 Service Unavailable", "Proxy not configured", ct).ConfigureAwait(false);
                return;
            }

            var lines = headerText.Split("\r\n", StringSplitOptions.None);
            if (lines.Length == 0 || HasControlLineInjection(lines))
            {
                await WriteErrorAsync(clientStream, "400 Bad Request", "Invalid HTTP header", ct).ConfigureAwait(false);
                return;
            }

            var parts = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 3)
            {
                await WriteErrorAsync(clientStream, "400 Bad Request", "Invalid request line", ct).ConfigureAwait(false);
                return;
            }

            var method = parts[0];
            var target = parts[1];

            if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
            {
                if (!TryParseHostPort(target, 443, out var host, out var port))
                {
                    await WriteErrorAsync(clientStream, "400 Bad Request", "Invalid CONNECT target", ct).ConfigureAwait(false);
                    return;
                }

                // 绝不替浏览器把代理目标转发到本机回环（正常 Chrome 已通过 --proxy-bypass-list 直连本机 localhost）。
                if (IsLoopbackHost(host))
                {
                    await WriteErrorAsync(clientStream, "403 Forbidden", "Loopback proxy target blocked", ct).ConfigureAwait(false);
                    return;
                }

                try
                {
                    upstream = await ProxyDialer.ConnectByHostAsync(proxy, host, port, ct).ConfigureAwait(false);
                }
                catch
                {
                    await WriteErrorAsync(clientStream, "502 Bad Gateway", "Upstream proxy failed", ct).ConfigureAwait(false);
                    return;
                }

                upstreamId = TrackSocket(upstream.Client);
                var upstreamStream = upstream.GetStream();

                // 建连期间可能刚点了暂停，发送前必须再查一次。
                if (!_isAllowed())
                {
                    await WriteErrorAsync(clientStream, "503 Service Unavailable", "Firewall paused", ct).ConfigureAwait(false);
                    return;
                }

                var okBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                await clientStream.WriteAsync(okBytes, ct).ConfigureAwait(false);
                if (extra.Length > 0)
                {
                    await upstreamStream.WriteAsync(extra, ct).ConfigureAwait(false);
                }

                await PumpBidirectionalAsync(client.Client, clientStream, upstream.Client, upstreamStream, ct).ConfigureAwait(false);
                return;
            }

            // 明文 HTTP 代理请求（如 http://ip-api.com/...）
            if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) ||
                !uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) ||
                uri.Port is <= 0 or > 65535)
            {
                await WriteErrorAsync(clientStream, "400 Bad Request", "Only HTTP/CONNECT proxy requests supported", ct).ConfigureAwait(false);
                return;
            }

            var cleanUriHost = uri.Host.Trim('[', ']');
            if (IsLoopbackHost(cleanUriHost))
            {
                await WriteErrorAsync(clientStream, "403 Forbidden", "Loopback proxy target blocked", ct).ConfigureAwait(false);
                return;
            }

            if (proxy.Protocol == ProxyProtocol.HttpConnect)
            {
                upstream = new TcpClient { NoDelay = true };
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                connectCts.CancelAfter(TimeSpan.FromSeconds(10));
                try
                {
                    await upstream.ConnectAsync(proxy.Host, proxy.Port, connectCts.Token).ConfigureAwait(false);
                }
                catch
                {
                    await WriteErrorAsync(clientStream, "502 Bad Gateway", "Upstream HTTP proxy connect failed", ct).ConfigureAwait(false);
                    return;
                }

                upstreamId = TrackSocket(upstream.Client);
                if (!_isAllowed())
                {
                    await WriteErrorAsync(clientStream, "503 Service Unavailable", "Firewall paused", ct).ConfigureAwait(false);
                    return;
                }

                var upstreamStream = upstream.GetStream();
                var forwarded = RewriteHttpRequestForHttpProxy(lines, proxy);
                await upstreamStream.WriteAsync(Encoding.Latin1.GetBytes(forwarded), ct).ConfigureAwait(false);
                if (extra.Length > 0)
                {
                    await upstreamStream.WriteAsync(extra, ct).ConfigureAwait(false);
                }

                await PumpBidirectionalAsync(client.Client, clientStream, upstream.Client, upstreamStream, ct).ConfigureAwait(false);
            }
            else
            {
                try
                {
                    upstream = await ProxyDialer.ConnectByHostAsync(proxy, cleanUriHost, (ushort)uri.Port, ct).ConfigureAwait(false);
                }
                catch
                {
                    await WriteErrorAsync(clientStream, "502 Bad Gateway", "Upstream SOCKS5 proxy failed", ct).ConfigureAwait(false);
                    return;
                }

                upstreamId = TrackSocket(upstream.Client);
                if (!_isAllowed())
                {
                    await WriteErrorAsync(clientStream, "503 Service Unavailable", "Firewall paused", ct).ConfigureAwait(false);
                    return;
                }

                var upstreamStream = upstream.GetStream();
                var forwarded = RewriteHttpRequestForOrigin(lines, method, uri);
                await upstreamStream.WriteAsync(Encoding.Latin1.GetBytes(forwarded), ct).ConfigureAwait(false);
                if (extra.Length > 0)
                {
                    await upstreamStream.WriteAsync(extra, ct).ConfigureAwait(false);
                }

                await PumpBidirectionalAsync(client.Client, clientStream, upstream.Client, upstreamStream, ct).ConfigureAwait(false);
            }
        }
        catch
        {
            // 客户端提前断开、取消或暂停断链均属正常。
        }
        finally
        {
            if (clientId != 0) _activeSockets.TryRemove(clientId, out _);
            if (upstreamId != 0) _activeSockets.TryRemove(upstreamId, out _);
            upstream?.Dispose();
            client.Dispose();
        }
    }

    private static async Task PumpBidirectionalAsync(
        Socket clientSock,
        NetworkStream clientStream,
        Socket upstreamSock,
        NetworkStream upstreamStream,
        CancellationToken ct)
    {
        var c2u = Task.Run(async () =>
        {
            try
            {
                await clientStream.CopyToAsync(upstreamStream, ct).ConfigureAwait(false);
            }
            catch
            {
            }
            finally
            {
                try { upstreamSock.Shutdown(SocketShutdown.Send); } catch { }
            }
        }, CancellationToken.None);

        var u2c = Task.Run(async () =>
        {
            try
            {
                await upstreamStream.CopyToAsync(clientStream, ct).ConfigureAwait(false);
            }
            catch
            {
            }
            finally
            {
                try { clientSock.Shutdown(SocketShutdown.Send); } catch { }
            }
        }, CancellationToken.None);

        await Task.WhenAll(c2u, u2c).ConfigureAwait(false);
    }

    private static async Task<(string Header, byte[] Extra)> ReadHeaderAsync(NetworkStream stream, CancellationToken ct)
    {
        var ms = new MemoryStream();
        var buf = new byte[4096];

        while (ms.Length < MaxHeaderBytes)
        {
            var read = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
            if (read <= 0) return (string.Empty, Array.Empty<byte>());
            ms.Write(buf, 0, read);

            var data = ms.GetBuffer();
            var len = (int)ms.Length;
            for (var i = 0; i <= len - 4; i++)
            {
                if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n')
                {
                    var header = Encoding.Latin1.GetString(data, 0, i);
                    var extraLen = len - (i + 4);
                    var extra = extraLen > 0 ? new byte[extraLen] : Array.Empty<byte>();
                    if (extraLen > 0) Buffer.BlockCopy(data, i + 4, extra, 0, extraLen);
                    return (header, extra);
                }
            }
        }

        throw new IOException("请求头过长");
    }

    private static bool HasControlLineInjection(string[] lines)
    {
        foreach (var line in lines)
        {
            foreach (var ch in line)
            {
                if (ch is '\r' or '\n' or '\0') return true;
            }
        }

        return false;
    }

    internal static bool TryParseHostPort(string target, ushort defaultPort, out string host, out ushort port)
    {
        host = string.Empty;
        port = defaultPort;
        if (string.IsNullOrWhiteSpace(target)) return false;

        // 拒绝任何控制字符、空白字符或超长主机（防 HTTP 头注入与 SOCKS5 1 字节长度截断）。
        foreach (var ch in target)
        {
            if (ch <= 0x20 || ch == 0x7F || ch == '/') return false;
        }

        if (target.StartsWith('['))
        {
            var close = target.IndexOf(']');
            if (close <= 1) return false;
            var literal = target[1..close];
            if (!IPAddress.TryParse(literal, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }

            if (close + 1 < target.Length)
            {
                if (target[close + 1] != ':' || !ushort.TryParse(target[(close + 2)..], out port) || port == 0)
                {
                    return false;
                }
            }

            host = literal;
            return true;
        }

        var colon = target.LastIndexOf(':');
        if (colon > 0)
        {
            host = target[..colon];
            if (!ushort.TryParse(target[(colon + 1)..], out port) || port == 0) return false;
        }
        else
        {
            host = target;
            port = defaultPort;
        }

        if (host.Length == 0 || host.Length > 255 || host.Contains(':')) return false;
        return true;
    }

    internal static bool IsLoopbackHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return true;
        var h = host.Trim().Trim('[', ']');
        var scopeIdx = h.IndexOf('%');
        if (scopeIdx >= 0) h = h[..scopeIdx];
        var noDot = h.TrimEnd('.');

        if (noDot.Length == 0 ||
            noDot.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            noDot.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(h, out var ip))
        {
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return true;
            if (ip.IsIPv4MappedToIPv6)
            {
                var v4 = ip.MapToIPv4();
                if (IPAddress.IsLoopback(v4) || v4.Equals(IPAddress.Any)) return true;
            }
        }

        return false;
    }

    private static string RewriteHttpRequestForHttpProxy(string[] lines, ProxyEndpoint proxy)
    {
        var sb = new StringBuilder();
        sb.Append(lines[0]).Append("\r\n");
        for (var i = 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (string.IsNullOrEmpty(line)) continue;
            if (line.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            sb.Append(line).Append("\r\n");
        }

        if (!string.IsNullOrEmpty(proxy.Username))
        {
            var raw = $"{proxy.Username}:{proxy.Password}";
            sb.Append("Proxy-Authorization: Basic ")
              .Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(raw)))
              .Append("\r\n");
        }

        sb.Append("Proxy-Connection: close\r\n");
        sb.Append("Connection: close\r\n\r\n");
        return sb.ToString();
    }

    private static string RewriteHttpRequestForOrigin(string[] lines, string method, Uri uri)
    {
        var sb = new StringBuilder();
        var path = string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery;
        sb.Append($"{method} {path} HTTP/1.1\r\n");
        var hasHost = false;
        for (var i = 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (string.IsNullOrEmpty(line)) continue;
            if (line.StartsWith("Proxy-", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase)) hasHost = true;
            sb.Append(line).Append("\r\n");
        }

        if (!hasHost)
        {
            sb.Append("Host: ").Append(uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}").Append("\r\n");
        }

        sb.Append("Connection: close\r\n\r\n");
        return sb.ToString();
    }

    private static async Task WriteErrorAsync(NetworkStream stream, string status, string body, CancellationToken ct)
    {
        try
        {
            var payload = Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {Encoding.ASCII.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}");
            await stream.WriteAsync(payload, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private long TrackSocket(Socket socket)
    {
        var id = Interlocked.Increment(ref _nextSocketId);
        _activeSockets[id] = socket;
        return id;
    }

    private static void CloseQuietly(Socket socket)
    {
        try { socket.Shutdown(SocketShutdown.Both); } catch { }
        try { socket.Close(); } catch { }
    }

    private void WritePortFile(int port)
    {
        if (string.IsNullOrWhiteSpace(_portFilePath)) return;
        try
        {
            var dir = Path.GetDirectoryName(_portFilePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = _portFilePath + ".tmp";
            File.WriteAllText(tmp, port.ToString());
            File.Move(tmp, _portFilePath, overwrite: true);
        }
        catch
        {
        }
    }

    private void ClearPortFile()
    {
        if (string.IsNullOrWhiteSpace(_portFilePath)) return;
        try
        {
            if (File.Exists(_portFilePath)) File.Delete(_portFilePath);
        }
        catch
        {
        }
    }

    public void Dispose() => Stop();
}
