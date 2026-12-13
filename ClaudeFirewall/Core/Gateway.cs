using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Core;

/// <summary>确认屏明细表里的一行。</summary>
/// <param name="Count">
/// 同一件事连着发生了多少次。一个卡住的组件会每 1–2 秒重连一次，若一条一条列出来，明细表就废了；
/// 所以连续相同的失败会并成一行，界面显示「×N」。第一次就是 1。
/// </param>
/// <param name="LastSeen">最后一次发生的时间；没合并过就是 null。</param>
public sealed record ConnectionRecord(DateTime Time, string Program, string Target, string Outcome, bool Ok, int Count = 1, DateTime? LastSeen = null);

/// <summary>
/// 本地关口：Claude 的流量被改道到这里，由它转给用户填的代理。
///
/// 一条连接的走法：客户端 → 关口(127.0.0.1:43871) → 代理 → 目标。
/// 关口只知道 IP（改道发生在 TCP 层），目标地址来自改道表。
/// 没配代理、或者代理连不上 → 这条连接直接关掉，Claude 就没网了。这条是硬要求（R-006）。
/// </summary>
public sealed class Gateway : IDisposable
{
    private readonly FlowTable _flows;
    private readonly Func<ProxyEndpoint?> _proxyProvider;
    private readonly Action<ConnectionRecord> _onRecord;
    private readonly Action<string> _log;
    private readonly Action<string>? _logMemory;
    private readonly Func<uint, ushort, string?>? _listenerNameProvider;
    private readonly RepeatGuard _guard = new();
    private readonly object _localProxySync = new();
    private readonly List<long> _localProxyBlockedAt = new();
    private string? _lastLocalProxyBlockedDetail;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;

    /// <summary>拦下「试图走本机代理」后的黄灯提醒窗口。</summary>
    public const long LocalProxyBlockWindowMs = 10 * 60_000;

    private static readonly string[] KnownLocalProxyPrefixes =
    [
        "flclash",
        "clash",
        "clashmeta",
        "clashverge",
        "clashn",
        "clashparty",
        "mihomo",
        "verge-mihomo",
        "v2ray",
        "v2rayn",
        "v2rayu",
        "v2raya",
        "qv2ray",
        "xray",
        "sing-box",
        "singbox",
        "hysteria",
        "trojan",
        "shadowsocks",
        "shadowsocksr",
        "ssr",
        "ss-local",
        "sslocal",
        "nekoray",
        "nekoraycore",
        "nekobox",
        "karing",
        "hiddify",
        "privoxy",
        "polipo",
        "squid",
        "tinyproxy",
        "gost",
        "mitmproxy",
        "mitmdump",
        "fiddler",
        "charles",
        "proxifier",
        "whistle",
    ];

    public Gateway(
        int port,
        FlowTable flows,
        Func<ProxyEndpoint?> proxyProvider,
        Action<ConnectionRecord> onRecord,
        Action<string> log,
        Action<string>? logMemory = null,
        Func<uint, ushort, string?>? listenerNameProvider = null)
    {
        Port = port;
        _flows = flows;
        _proxyProvider = proxyProvider;
        _onRecord = onRecord;
        _log = log;
        _logMemory = logMemory;
        _listenerNameProvider = listenerNameProvider;
    }

    /// <summary>最近 10 分钟内拦下了几次「Claude 试图连向本机代理」。超过 10 分钟自动归零。</summary>
    public long RecentLocalProxyBlockedCount => CountRecentLocalProxyBlocks(Environment.TickCount64);

    /// <summary>最近一次被拦下的本机代理目标与原因（窗内有效，过期返回 null）。</summary>
    public string? LastLocalProxyBlockedDetail
    {
        get
        {
            lock (_localProxySync)
            {
                PruneLocalProxyBlocks(Environment.TickCount64);
                return _localProxyBlockedAt.Count > 0 ? _lastLocalProxyBlockedDetail : null;
            }
        }
    }

    internal void NoteLocalProxyBlockedAt(long now, string detail)
    {
        lock (_localProxySync)
        {
            _localProxyBlockedAt.Add(now);
            _lastLocalProxyBlockedDetail = detail;
            PruneLocalProxyBlocks(now);
        }
    }

    internal long CountRecentLocalProxyBlocks(long now)
    {
        lock (_localProxySync)
        {
            PruneLocalProxyBlocks(now);
            return _localProxyBlockedAt.Count;
        }
    }

    private void PruneLocalProxyBlocks(long now)
    {
        while (_localProxyBlockedAt.Count > 0 && now - _localProxyBlockedAt[0] > LocalProxyBlockWindowMs)
        {
            _localProxyBlockedAt.RemoveAt(0);
        }
    }

    public int Port { get; private set; }

    /// <summary>
    /// 关口是不是真的在接连接。中-7：以前只看「listener 建过没有」，
    /// 接连接的循环其实已经死掉了（端口还在听、内核还在排队，但没人 accept），界面照样写「在听」。
    /// </summary>
    public bool IsRunning => _listener is not null && !_faulted;

    /// <summary>关口死掉的原因。没死就是 null。</summary>
    public string? FaultReason { get; private set; }

    private readonly object _startLock = new();
    private volatile bool _faulted;

    public int AcceptedCount => _accepted;

    private int _accepted;

    // 自检跑过哪些端口：客户端端口 → 一次命中。自检要的不是「连不通」，
    // 而是「关口确实把这条连接接住了」——改道成功后客户端的 connect 反而会成功。
    private readonly System.Collections.Concurrent.ConcurrentDictionary<ushort, byte> _selfCheckHits = new();

    public bool WasSelfCheckSeen(ushort port) => _selfCheckHits.ContainsKey(port);

    public void ForgetSelfCheck(ushort port) => _selfCheckHits.TryRemove(port, out _);

    public void Start() => Start(Port);

    /// <summary>
    /// 起关口，返回实际用的端口。中-6：先试习惯用的那个，被占了就跟系统要一个空闲的。
    /// 以前端口被占（或者被 Hyper-V 保留段占住）会直接抛出、整个程序无声崩掉——这正是「双击没反应」的来源。
    /// 起不来时抛异常，由调用方写进界面，不许假装在管。
    /// </summary>
    public int Start(int preferredPort)
    {
        lock (_startLock)
        {
            if (_listener is not null) return Port;

            // 先老老实实探一下这个端口有没有人用。不能只靠「带 ReuseAddress 去绑」来判断：
            // Windows 上带着它绑一个别人正在听的端口也可能成功，那样就永远发现不了占用。
            var target = IsPortFree(preferredPort) ? preferredPort : 0;
            var listener = TryBind(target) ?? TryBind(0)
                ?? throw new IOException($"本地关口起不来：127.0.0.1:{preferredPort} 和系统给的任意空闲端口都试过了");

            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            _faulted = false;
            FaultReason = null;
            _listener = listener;
            _cts = new CancellationTokenSource();
            _acceptLoop = Task.Run(() => AcceptLoopAsync(listener, _cts.Token));

            if (Port != preferredPort)
            {
                // 不用含糊其辞：界面上、日志里都要能看见实际端口。
                _log($"[通过] {preferredPort} 端口被占用了，本地关口改用 {Port}");
            }

            return Port;
        }
    }

    /// <summary>这个端口现在有没有人在听。探完立刻放开，不留占用。</summary>
    internal static bool IsPortFree(int port)
    {
        var probe = new TcpListener(IPAddress.Loopback, port);
        try
        {
            probe.Start(1);
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
        finally
        {
            try
            {
                probe.Stop();
            }
            catch
            {
                // 探完就放，停不掉也不影响结论。
            }
        }
    }

    private static TcpListener? TryBind(int port)
    {
        var listener = new TcpListener(IPAddress.Loopback, port);
        try
        {
            listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            listener.Start(64);
            return listener;
        }
        catch (SocketException)
        {
            try
            {
                listener.Stop();
            }
            catch
            {
                // 没起来就没什么可停的。
            }

            return null;
        }
    }

    public void Stop()
    {
        _cts?.Cancel();
        try
        {
            _listener?.Stop();
        }
        catch
        {
            // 停的时候抛错不影响退出。
        }

        _listener = null;
        _cts = null;
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                // 正常停止时 listener 会先关掉，走到这里不算故障。
                return;
            }
            catch (Exception ex)
            {
                if (ct.IsCancellationRequested) return;

                // 中-7：以前这里只有一句 catch { return; }，循环死了没人知道，
                // 界面继续写「在听 43871」，Claude 却永远连不出去。现在必须承认。
                Fault($"关口不再接受新连接：{ex.Message}");
                return;
            }

            Interlocked.Increment(ref _accepted);
            _ = Task.Run(() => HandleAsync(client), CancellationToken.None);
        }
    }

    /// <summary>关口自己坏了：记下来、写日志，让上层把它当成「没在管」。</summary>
    internal void Fault(string message)
    {
        _faulted = true;
        FaultReason = message;
        _log("[失败] " + message + "——这段时间 Claude 连不出去");
    }

    /// <summary>
    /// 会反复发生的那类诊断行（连不上、同一个域名反复被看首段）只留一条，次数写在那一条里面（就地往上加），
    /// 不再隔一会儿补一句。用户 的原话：「只记一条，但要记录次数」。见 <see cref="RepeatGuard"/>。
    /// </summary>
    private void LogRepeat(string key, string line)
    {
        var decision = _guard.Check(key, Environment.TickCount64, out var count);
        if (decision == RepeatGuard.Decision.Log) _logMemory?.Invoke(line);
        FirewallRuntime.WriteRepeatingLine(key, line, count);
    }

    private async Task HandleAsync(TcpClient client)
    {
        var record = (ConnectionRecord?)null;
        try
        {
            client.NoDelay = true;
            var remote = (IPEndPoint)client.Client.RemoteEndPoint!;
            var clientPort = (ushort)remote.Port;

            if (!_flows.TryGet(clientPort, out var flow))
            {
                // 改道表里没有这条连接：不是我们改过去的，直接关掉，免得关口变成开放代理。
                record = new ConnectionRecord(DateTime.Now, "未知", "-", "关口不认识这条连接，已拒绝", false);
                return;
            }

            _flows.Touch(clientPort);
            var target = $"{TcpPacket.AddressToString(flow.OriginalAddress)}:{flow.OriginalPort}";
            var proxy = _proxyProvider();
            var program = string.IsNullOrWhiteSpace(flow.Program) ? "Claude" : flow.Program;

            // 自检：工具拿自己的名义往外连了一次，必须被关口接住。
            // 接住就说明「除了关口，别的路走不通」这件事成立，所以这里不转发、直接断开。
            if (program == "自检")
            {
                _selfCheckHits[clientPort] = 1;
                record = new ConnectionRecord(DateTime.Now, "自检", target, "自检：被关口接住并断开", true);
                return;
            }

            // 本机地址（127.0.0.0/8）：普通本机通信（如 Claude 内部 WebSocket、本地回调）不出这台电脑，照常直连放行。
            // 绝不许 Claude 借本机代理端口（例如 FlClash 7890）绕出去！
            // 两道防线命中任一条就立刻掐断并触发 10 分钟黄灯提醒：
            //   ① 目标本机地址+端口的监听进程是已知代理软件（FlClashCore/Clash/Mihomo/v2ray/xray 等）；
            //   ② 客户端首帧代理闸门（全异步，支持拆包、SOCKS5 粘包、延迟 >300ms 发送）：在确认非代理前绝不向本机端口转发任何客户端字节。
            if (IsLoopback(flow.OriginalAddress))
            {
                var local = $"{TcpPacket.AddressToString(flow.OriginalAddress)}:{flow.OriginalPort}";

                var listenerName = _listenerNameProvider?.Invoke(flow.OriginalAddress, flow.OriginalPort);
                if (IsKnownLocalProxyProcess(listenerName))
                {
                    var who = listenerName!.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                        ? listenerName[..^4] : listenerName;
                    BlockLocalProxy(program, local, $"本机代理进程 {who}", out record);
                    return;
                }

                Task<int>? inFlightRead = null;
                try
                {
                    using var pending = new MemoryStream(128);
                    var readBuf = new byte[4096];
                    var clientStream = client.GetStream();

                    // 先异步等客户端首段（最多等 300ms 区分客户端先说话与服务端先说话），绝不同步阻塞线程池，
                    // 也不对 ReadAsync 传取消令牌（免得销毁 socket）；超 300ms 时把 inFlightRead 交给后台首帧闸门继续盯。
                    var decidedNotProxy = false;

                    while (pending.Length < 128)
                    {
                        var readTask = clientStream.ReadAsync(readBuf, 0, readBuf.Length);
                        var winner = await Task.WhenAny(readTask, Task.Delay(300)).ConfigureAwait(false);
                        if (winner != readTask)
                        {
                            inFlightRead = readTask;
                            break;
                        }

                        var n = await readTask.ConfigureAwait(false);
                        if (n <= 0) return;

                        pending.Write(readBuf, 0, n);
                        var verdict = ClassifyProxyPrefix(pending.GetBuffer().AsSpan(0, (int)pending.Length), out var proxyKind);
                        if (verdict == ProxyInspectResult.IsProxy)
                        {
                            BlockLocalProxy(program, local, proxyKind, out record);
                            return;
                        }

                        if (verdict == ProxyInspectResult.NotProxy)
                        {
                            decidedNotProxy = true;
                            break;
                        }
                    }

                    if (!decidedNotProxy && inFlightRead is null && pending.Length >= 128)
                    {
                        decidedNotProxy = true;
                    }

                    using var direct = new TcpClient { NoDelay = true };
                    await direct.ConnectAsync(LoopbackAddress(flow.OriginalAddress), flow.OriginalPort).ConfigureAwait(false);
                    var directStream = direct.GetStream();

                    if (decidedNotProxy)
                    {
                        _log($"[直连] {program} → {local}：本机地址，不经过代理");
                        record = new ConnectionRecord(DateTime.Now, program, local, "允许（本机直连，不经过代理）", true);
                        using (client)
                        {
                            if (pending.Length > 0)
                            {
                                await directStream.WriteAsync(pending.GetBuffer().AsMemory(0, (int)pending.Length)).ConfigureAwait(false);
                                await directStream.FlushAsync().ConfigureAwait(false);
                            }

                            var t1 = clientStream.CopyToAsync(directStream);
                            var t2 = directStream.CopyToAsync(clientStream);
                            await Task.WhenAny(t1, t2).ConfigureAwait(false);
                        }
                    }
                    else
                    {
                        // 服务端先说话或慢客户端：服务端→客户端先放行，但客户端→服务端首帧闸门持续武装，
                        // 客户端即便几秒后才分包发 CONNECT/SOCKS，也会在首字节入本机端口前被掐断。
                        string? blockedKind = null;
                        var handoffRead = inFlightRead;
                        inFlightRead = null;
                        using (client)
                        {
                            var serverToClient = directStream.CopyToAsync(clientStream);
                            var clientToServer = Task.Run(async () =>
                            {
                                var first = handoffRead;
                                var gateOpen = false;
                                while (true)
                                {
                                    var n = first is not null
                                        ? await first.ConfigureAwait(false)
                                        : await clientStream.ReadAsync(readBuf, 0, readBuf.Length).ConfigureAwait(false);
                                    first = null;
                                    if (n <= 0) break;

                                    if (!gateOpen)
                                    {
                                        pending.Write(readBuf, 0, n);
                                        var v = ClassifyProxyPrefix(pending.GetBuffer().AsSpan(0, (int)pending.Length), out var k);
                                        if (v == ProxyInspectResult.IsProxy)
                                        {
                                            Volatile.Write(ref blockedKind, k);
                                            try { direct.Close(); } catch { }
                                            try { client.Close(); } catch { }
                                            return;
                                        }

                                        if (v == ProxyInspectResult.NeedMore && pending.Length < 128)
                                        {
                                            continue;
                                        }

                                        gateOpen = true;
                                        await directStream.WriteAsync(pending.GetBuffer().AsMemory(0, (int)pending.Length)).ConfigureAwait(false);
                                        await directStream.FlushAsync().ConfigureAwait(false);
                                        pending.SetLength(0);
                                    }
                                    else
                                    {
                                        await directStream.WriteAsync(readBuf.AsMemory(0, n)).ConfigureAwait(false);
                                    }
                                }
                            });

                            // 任一方向结束后先关双端再等两任务都彻底退出，
                            // 确保不会在释放 pending 或读 blockedKind 时撞上仍在跑的 clientToServer。
                            await Task.WhenAny(clientToServer, serverToClient).ConfigureAwait(false);
                            try { direct.Close(); } catch { }
                            try { client.Close(); } catch { }
                            try { await Task.WhenAll(clientToServer, serverToClient).ConfigureAwait(false); } catch { }
                        }

                        var caught = Volatile.Read(ref blockedKind);
                        if (caught is not null)
                        {
                            BlockLocalProxy(program, local, caught, out record);
                        }
                        else
                        {
                            _log($"[直连] {program} → {local}：本机地址，不经过代理");
                            record = new ConnectionRecord(DateTime.Now, program, local, "允许（本机直连，不经过代理）", true);
                        }
                    }
                }
                catch (Exception ex)
                {
                    if (inFlightRead is not null)
                    {
                        try { client.Close(); } catch { }
                        _ = inFlightRead.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                    }

                    record = new ConnectionRecord(DateTime.Now, program, local, "本机端口连不上：" + Short(ex.Message), false);
                    LogRepeat(
                        $"{program} → {local}：本机端口连不上",
                        $"[拒绝] {program} → {local}：本机端口连不上（{ex.Message}）");
                }

                return;
            }

            if (proxy is null)
            {
                record = new ConnectionRecord(DateTime.Now, program, target, "没配代理，断网", false);
                LogRepeat(
                    $"{program}：还没填代理",
                    $"[拒绝] {program} → {target}：还没填代理");
                return;
            }

            // 先把第一段读出来：里面通常就是 TLS ClientHello，能拿到真实域名。
            // 为什么非要域名：本机 Clash 把域名解析成 198.18.x.x 假地址，拿假地址去连代理必然失败。
            var head = Array.Empty<byte>();
            string? sni = null;
            try
            {
                using var peekCts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                head = await ReadHeadAsync(client.GetStream(), peekCts.Token).ConfigureAwait(false);
                sni = TlsSni.TryExtract(head);
                var domain = sni ?? "没读到";
                LogRepeat(
                    $"查看 → {domain}",
                    $"[查看] 首段 {head.Length} 字节，前8={BitConverter.ToString(head, 0, Math.Min(8, head.Length))}，域名={domain}");
            }
            catch
            {
                // 读不出就退回按 IP 连，老路子还在。
            }

            if (sni is not null)
            {
                target = $"{sni}:{flow.OriginalPort}";
            }

            TcpClient upstream;
            try
            {
                // 这条静态代理一被并发挤就当场关连接，连一次失败很常见；重试两次能救回大半。
                upstream = await ConnectWithRetryAsync(proxy, sni, flow.OriginalAddress, flow.OriginalPort).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                record = new ConnectionRecord(DateTime.Now, program, target, "代理连不上：" + Short(ex.Message), false);
                LogRepeat(
                    $"{program} → {target}：代理没通",
                    $"[拒绝] {program} → {target}：代理没通（{ex.Message}）");
                return;
            }

            record = new ConnectionRecord(DateTime.Now, program, target, "允许（走代理）", true);
            _log($"[放行] {program} → {target}");

            using (client)
            using (upstream)
            {
                var a = client.GetStream();
                var b = upstream.GetStream();
                if (head.Length > 0)
                {
                    await b.WriteAsync(head).ConfigureAwait(false);
                    await b.FlushAsync().ConfigureAwait(false);
                }

                var t1 = a.CopyToAsync(b);
                var t2 = b.CopyToAsync(a);
                await Task.WhenAny(t1, t2).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            record ??= new ConnectionRecord(DateTime.Now, "-", "-", "出错了：" + Short(ex.Message), false);
            _log("[错误] 关口处理连接失败：" + ex.Message);
        }
        finally
        {
            if (record is not null) _onRecord(record);
            try
            {
                client.Dispose();
            }
            catch
            {
            }
        }
    }

    private void BlockLocalProxy(string program, string local, string reason, out ConnectionRecord record)
    {
        NoteLocalProxyBlockedAt(Environment.TickCount64, $"{local}，{reason}");
        record = new ConnectionRecord(DateTime.Now, program, local, $"已拦：试图走本机代理（{reason}）", false);
        LogRepeat(
            $"{program} → {local}：试图走本机代理",
            $"[拒绝] {program} → {local}：试图走本机代理（{reason}），已掐断");
    }

    /// <summary>这个监听进程是不是常见的本机代理软件（FlClash/Clash/Mihomo/v2ray/xray/sing-box 等）。</summary>
    internal static bool IsKnownLocalProxyProcess(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        var name = processName.Trim();
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name = name[..^4];
        if (name.Length == 0) return false;
        if (name.Equals("ClaudeFirewall", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("claude", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (var prefix in KnownLocalProxyPrefixes)
        {
            if (name.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(prefix + " ", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(prefix + "-", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(prefix + "_", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(prefix + ".", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(prefix + "core", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(prefix + "cli", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal enum ProxyInspectResult
    {
        NotProxy,
        NeedMore,
        IsProxy,
    }

    private static readonly string[] HttpProxyMethods =
    [
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH",
    ];

    /// <summary>
    /// 流式判断已收到的客户端首段字节：确认是代理握手 / 还需要更多字节（拆包时）/ 确认不是代理。
    /// 覆盖 HTTP CONNECT、HTTP 绝对地址代理转发、SOCKS5（含粘包/管线化）和 SOCKS4/4a。
    /// </summary>
    internal static ProxyInspectResult ClassifyProxyPrefix(ReadOnlySpan<byte> head, out string kind)
    {
        kind = string.Empty;
        if (head.IsEmpty) return ProxyInspectResult.NeedMore;

        // SOCKS5 greeting: 0x05, nMethods (1..16), methods[nMethods] (+ 可选粘包的后续 0x05 请求帧)
        if (head[0] == 0x05)
        {
            if (head.Length < 2) return ProxyInspectResult.NeedMore;
            var nMethods = head[1];
            if (nMethods < 1 || nMethods > 16) return ProxyInspectResult.NotProxy;

            var checkLen = Math.Min((int)nMethods, head.Length - 2);
            for (var i = 0; i < checkLen; i++)
            {
                var m = head[2 + i];
                if (m > 0x09 && (m < 0x80 || m > 0xFE)) return ProxyInspectResult.NotProxy;
            }

            if (head.Length < 2 + nMethods) return ProxyInspectResult.NeedMore;

            if (head.Length == 2 + nMethods)
            {
                kind = "SOCKS5 代理握手";
                return ProxyInspectResult.IsProxy;
            }

            // 粘包 / 管线化场景：greeting 后紧跟的第二个帧应以 0x05 开头。
            if (head[2 + nMethods] == 0x05)
            {
                kind = "SOCKS5 代理握手";
                return ProxyInspectResult.IsProxy;
            }

            return ProxyInspectResult.NotProxy;
        }

        // SOCKS4 / SOCKS4a: 0x04, 0x01|0x02, port(2, non-zero), ip(4), userid..., 0x00
        if (head[0] == 0x04)
        {
            if (head.Length < 2) return ProxyInspectResult.NeedMore;
            if (head[1] != 0x01 && head[1] != 0x02) return ProxyInspectResult.NotProxy;
            if (head.Length < 4) return ProxyInspectResult.NeedMore;
            var dstPort = (head[2] << 8) | head[3];
            if (dstPort == 0) return ProxyInspectResult.NotProxy;
            if (head.Length < 9) return ProxyInspectResult.NeedMore;
            if (head[8..].IndexOf((byte)0) >= 0)
            {
                kind = "SOCKS4 代理握手";
                return ProxyInspectResult.IsProxy;
            }

            return head.Length >= 128 ? ProxyInspectResult.NotProxy : ProxyInspectResult.NeedMore;
        }

        // HTTP 代理首行（纯可打印 ASCII）
        var lineLen = Math.Min(head.Length, 128);
        var actualLen = 0;
        var hasLineEnd = false;
        for (; actualLen < lineLen; actualLen++)
        {
            var b = head[actualLen];
            if (b == (byte)'\r' || b == (byte)'\n')
            {
                hasLineEnd = true;
                break;
            }

            if (b < 0x20 || b > 0x7E) return ProxyInspectResult.NotProxy;
        }

        var line = Encoding.ASCII.GetString(head[..actualLen]);

        // 1) HTTP CONNECT 隧道
        if (line.StartsWith("CONNECT ", StringComparison.OrdinalIgnoreCase))
        {
            kind = "HTTP CONNECT 代理握手";
            return ProxyInspectResult.IsProxy;
        }

        if (!hasLineEnd && "CONNECT ".StartsWith(line, StringComparison.OrdinalIgnoreCase))
        {
            return ProxyInspectResult.NeedMore;
        }

        // 2) HTTP 绝对地址代理转发（GET http://... / POST https://...）
        var sp = line.IndexOf(' ');
        if (sp < 0)
        {
            if (!hasLineEnd)
            {
                foreach (var m in HttpProxyMethods)
                {
                    if (m.StartsWith(line, StringComparison.OrdinalIgnoreCase)) return ProxyInspectResult.NeedMore;
                }
            }

            return ProxyInspectResult.NotProxy;
        }

        var method = line[..sp];
        var methodMatched = false;
        foreach (var m in HttpProxyMethods)
        {
            if (method.Equals(m, StringComparison.OrdinalIgnoreCase))
            {
                methodMatched = true;
                break;
            }
        }

        if (!methodMatched) return ProxyInspectResult.NotProxy;

        var target = line[(sp + 1)..];
        if (target.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            target.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            kind = "HTTP 代理转发请求";
            return ProxyInspectResult.IsProxy;
        }

        if (!hasLineEnd &&
            ("http://".StartsWith(target, StringComparison.OrdinalIgnoreCase) ||
             "https://".StartsWith(target, StringComparison.OrdinalIgnoreCase)))
        {
            return ProxyInspectResult.NeedMore;
        }

        return ProxyInspectResult.NotProxy;
    }

    /// <summary>单帧便捷封装（供已有单测和调用方用）。</summary>
    internal static bool LooksLikeProxyRequest(ReadOnlySpan<byte> head, out string kind)
        => ClassifyProxyPrefix(head, out kind) == ProxyInspectResult.IsProxy;

    private static string Short(string message) => message.Length <= 40 ? message : message[..40] + "…";

    /// <summary>
    /// 目标是本机（127.0.0.0/8）。这种连接出不了本机，不产生对外流量，所以不交给代理。
    /// 范围只认 127/8：内网（192.168.x、10.x）和公网照旧全部走代理，别因为这条把范围放大。
    /// </summary>
    internal static bool IsLoopback(uint address) => (address >> 24) == 127;

    /// <summary>把 127.x.y.z 还原成可连的 IPAddress（不是一律连 127.0.0.1）。</summary>
    internal static IPAddress LoopbackAddress(uint address) => new(new[]
    {
        (byte)(address >> 24), (byte)(address >> 16), (byte)(address >> 8), (byte)address,
    });

    /// <summary>
    /// 读客户端发来的第一段（最多 8KB）。够解析出 SNI 就走，等不到就先把已读到的交出去。
    /// </summary>
    private static async Task<byte[]> ReadHeadAsync(NetworkStream stream, CancellationToken ct)
    {
        var buffer = new byte[8192];
        var filled = 0;
        while (filled < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(filled), ct).ConfigureAwait(false);
            if (read <= 0)
            {
                break;
            }

            filled += read;
            if (filled >= 5)
            {
                // TLS 记录头里写着整条记录多长，凑够一条就能解析了。
                var recordLength = (buffer[3] << 8) | buffer[4];
                if (filled >= 5 + recordLength)
                {
                    break;
                }
            }
        }

        return buffer[..filled];
    }

    /// <summary>
    /// 连代理，失败就重试。并发一高，静态代理会直接关掉新连接（不发别的、就关），
    /// 隔一小会儿再来一次基本都能过——这里最多试三次。
    /// </summary>
    private static async Task<TcpClient> ConnectWithRetryAsync(ProxyEndpoint proxy, string? sni, uint address, ushort port)
    {
        Exception? last = null;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (attempt > 0)
            {
                await Task.Delay(120 * attempt).ConfigureAwait(false);
            }

            try
            {
                return sni is null
                    ? await ProxyDialer.ConnectAsync(proxy, address, port, CancellationToken.None).ConfigureAwait(false)
                    : await ProxyDialer.ConnectByHostAsync(proxy, sni, port, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                last = ex;
            }
        }

        throw last ?? new IOException("代理连不上");
    }

    /// <summary>从 TLS ClientHello 里挖出服务器名字（SNI）。挖不到返回 null。</summary>
    private static class TlsSni
    {
        public static string? TryExtract(byte[] data)
        {
            try
            {
                if (data.Length < 43 || data[0] != 0x16)
                {
                    return null;
                }

                var pos = 5 + 4 + 2 + 32;   // 记录头 + 握手头 + 版本 + random
                var sessionIdLength = data[pos];
                pos += 1 + sessionIdLength;
                var cipherLength = (data[pos] << 8) | data[pos + 1];
                pos += 2 + cipherLength;
                var compressionLength = data[pos];
                pos += 1 + compressionLength;
                var extensionsLength = (data[pos] << 8) | data[pos + 1];
                pos += 2;

                var end = Math.Min(data.Length, pos + extensionsLength);
                while (pos + 4 <= end)
                {
                    var type = (data[pos] << 8) | data[pos + 1];
                    var length = (data[pos + 2] << 8) | data[pos + 3];
                    pos += 4;
                    if (type == 0x00 && pos + length <= end && length >= 5)
                    {
                        // extensions 里 server_name 的身子：[列表长度 2][名字类型 1][名字长度 2][名字]
                        var nameType = data[pos + 2];
                        var nameLength = (data[pos + 3] << 8) | data[pos + 4];
                        var nameStart = pos + 5;
                        if (nameType == 0 && nameLength > 0 && nameStart + nameLength <= data.Length)
                        {
                            return System.Text.Encoding.ASCII.GetString(data, nameStart, nameLength);
                        }
                    }

                    pos += length;
                }
            }
            catch
            {
                // 解析失败就当没读到。
            }

            return null;
        }
    }

    public void Dispose() => Stop();
}
