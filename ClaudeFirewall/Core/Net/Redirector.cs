using System.Net;
using System.Runtime.InteropServices;
using ClaudeFirewall.Core.Cli;

namespace ClaudeFirewall.Core.Net;

/// <summary>
/// 改道器：把 Claude 的每一条出站 TCP 连接搬到本机关口上去，别的程序的流量原样放行。
///
/// 为什么能这么做：WinDivert 在网络层拿到包，改掉源和目的地址再送回去，
/// 客户端和服务器都察觉不到——TLS 照常握手，证书照常验（第 0 阶段已经验过）。
///
/// 三条纪律（第 0 阶段吃过亏，这里必须守住）：
///   1. 不认识的包一律原样放行，绝不长时间扣着——扣久了整机都没网；
///   2. 关口自己发出去的包（去代理的）要认得出，绝不能又被抓回来，否则死循环；
///   3. 驱动打不开就把错误报清楚，界面必须知道「现在其实没在管」。
/// </summary>
public sealed class Redirector : IDisposable
{
    private readonly Func<ushort> _gatewayPort;
    private readonly FlowTable _flows;
    private readonly ProcessTable _processes;
    private readonly Action<string> _log;
    private readonly Func<CliScan>? _cliScan;
    private readonly Func<string?>? _manualCliPath;
    private readonly Action<ConnectionRecord>? _onUnknownConnection;

    private IntPtr _handle;
    private Thread? _thread;
    private volatile bool _running;
    private volatile bool _fatal;
    private int _consecutiveRecvFailures;
    private long _recvFailures;
    private long _lastPacketTicks;
    private volatile bool _sawPacket;

    /// <summary>Start/Stop 互斥。两个线程同时重开会漏掉一个句柄，那个句柄继续过滤出站包，
    /// 而读它的线程已经换成新句柄——驱动服务就永远挂着，正是这次重开要治的病。</summary>
    private readonly object _lifecycle = new();

    /// <summary>每次 Start 一个代号。旧线程醒来时发现代号变了，就不许再给新句柄判死。</summary>
    private int _generation;

    /// <summary>本线程正在用的句柄。改道线程里发包必须用「自己那一代」的句柄，不能读字段。</summary>
    [ThreadStatic] private static IntPtr _currentHandle;

    public Redirector(
        Func<ushort> gatewayPort,
        FlowTable flows,
        ProcessTable processes,
        Action<string> log,
        Func<CliScan>? cliScan = null,
        Func<string?>? manualCliPath = null,
        Action<ConnectionRecord>? onUnknownConnection = null)
    {
        _gatewayPort = gatewayPort;
        _flows = flows;
        _processes = processes;
        _log = log;
        _cliScan = cliScan;
        _manualCliPath = manualCliPath;
        _onUnknownConnection = onUnknownConnection;
    }

    public bool IsRunning => _running && !_fatal;

    public int DriverErrorCode { get; private set; }

    public string? LastError { get; private set; }

    /// <summary>最近一次真收到包的时刻（TickCount64）。驱动「开着但不再收包」时这个时间会停住。</summary>
    public long LastPacketTicks => Interlocked.Read(ref _lastPacketTicks);

    /// <summary>收包失败过几次。不是给用户看的数字，是给日志和复核用的证据。</summary>
    public long RecvFailureCount => Interlocked.Read(ref _recvFailures);

    /// <summary>
    /// 这一次启动以来收到过包没有。
    /// 分辨「驱动半死不收包」和「这台电脑本来就没在联网」：后者不该报红。
    /// </summary>
    public bool HasSeenPacket => _sawPacket;

    /// <summary>连续收包失败几次就认定驱动已经不管用了：50 次按 2 毫秒一次算约 100 毫秒，足够区分「忙」和「死了」。</summary>
    public const int FatalAfterConsecutiveFailures = 50;

    /// <summary>
    /// 收包失败算不算「驱动已经不管用了」。
    /// 句柄被关、驱动服务停掉这几种立刻算（错误码是确定的）；其它错误连续出现才算，
    /// 免得把一次瞬时抖动说成「没在管」。这是高-3 的核心：过去任何错误都只是 Sleep(2) 再来，
    /// 驱动明明不再收包，IsRunning 还是真，界面照样写「在」。
    /// </summary>
    public static bool IsRecvFailureFatal(int error, int consecutiveFailures) => error switch
    {
        0 or 997 => false,                                  // 没错误 / 重叠 IO 还在等，正常
        6 or 232 or 995 or 1054 or 1058 or 1060 or 109 => true,  // 句柄无效 / 没数据（已关）/ 被扯断 / 服务已停
        _ => consecutiveFailures >= FatalAfterConsecutiveFailures,
    };

    private long _redirected;
    private long _passed;
    private long _returned;
    private long _blocked;
    private readonly object _unknownSync = new();
    private readonly List<long> _unknownNodeAt = new();

    /// <summary>被搬到关口的连接数。</summary>
    public long RedirectedCount => Interlocked.Read(ref _redirected);

    /// <summary>不是 Claude、原样放行的包数。</summary>
    public long PassedCount => Interlocked.Read(ref _passed);

    /// <summary>关口回来、被改回原地址的包数。</summary>
    public long ReturnedCount => Interlocked.Read(ref _returned);

    /// <summary>被直接扔掉的包（Claude 的 UDP/QUIC）。</summary>
    public long BlockedCount => Interlocked.Read(ref _blocked);

    /// <summary>用驱动只认包不认进程，所以要按源端口反查主人；这里给个过滤器让上层可调。</summary>
    /// <summary>
    /// 出站的 IPv4 全要（不只要 TCP）：Claude 走 QUIC 时是 UDP，只看 TCP 就等于留了个后门。
    /// 每条连接的主人都要用源端口去系统连接表里反查，见 ProcessTable。
    /// </summary>
    public const string DefaultFilter = "outbound";

    /// <summary>
    /// IPv6 上的 DNS（UDP 53）必须放过去：IPv4 那边一直这么做，IPv6 漏了这条的后果是
    /// 双栈机器上 Claude 连域名都解析不出来，直接打不开。
    /// </summary>
    public static bool IsIPv6Dns(byte protocol, ushort dstPort) => protocol == 17 && dstPort == 53;

    public bool Start(string filter = DefaultFilter)
    {
        if (IsRunning) return true;

        // 上一轮已经死了（或者正在停）：先清干净再重开。过去这里只要 _running 还挂着就直接返回 true，
        // 驱动死了以后 Start 永远报成功，界面上就一直是「在」——高-3。
        if (_running || _fatal || _handle != IntPtr.Zero || _thread is not null) Stop();

        lock (_lifecycle)
        {
            if (IsRunning) return true;

            var handle = WinDivertApi.OpenWithRetry(filter, out var openLog);
            if (handle == IntPtr.Zero)
            {
                DriverErrorCode = Marshal.GetLastWin32Error();
                LastError = openLog;
                _log("[失败] 网络过滤驱动打不开：" + openLog);
                return false;
            }

            _handle = handle;
            DriverErrorCode = 0;
            LastError = null;
            _consecutiveRecvFailures = 0;
            Interlocked.Exchange(ref _lastPacketTicks, Environment.TickCount64);
            _fatal = false;
            _running = true;

            var generation = Interlocked.Increment(ref _generation);
            _thread = new Thread(() => DivertLoop(handle, generation))
            {
                IsBackground = true,
                Name = "claude-firewall-divert",
            };
            _thread.Start();
            _log("[通过] 驱动已加载，开始盯着出站 TCP");
            return true;
        }
    }

    public void Stop()
    {
        Thread? thread;
        lock (_lifecycle)
        {
            _running = false;

            // 代号 +1：还阻塞在 Recv 里的旧线程醒来时会发现「世代变了」，不再给新句柄判死。
            Interlocked.Increment(ref _generation);

            thread = _thread;
            _thread = null;

            if (_handle != IntPtr.Zero)
            {
                // 先 Shutdown 再 Close：Shutdown 负责把阻塞的 Recv 踢醒，Close 只释放句柄。
                WinDivertApi.Shutdown(_handle);
                WinDivertApi.Close(_handle);
                _handle = IntPtr.Zero;
            }
        }

        // 等旧线程真的退出再走：它还握着收包缓冲，早走一步就会和下一次 Start 抢字段。
        if (thread is not null && thread != Thread.CurrentThread) thread.Join(1000);
    }

    private void DivertLoop(IntPtr handle, int generation)
    {
        const int capacity = 65535;
        _currentHandle = handle;
        var buffer = Marshal.AllocHGlobal(capacity);
        try
        {
            while (_running && generation == Volatile.Read(ref _generation))
            {
                var address = default(WinDivertApi.Address);
                if (!WinDivertApi.Recv(handle, buffer, capacity, out var length, ref address))
                {
                    // 代号变了 / 已经停了：这是 Stop 关掉的旧句柄，不是驱动坏了。
                    // 不加这一句，旧线程醒来会把刚装好的新句柄判死，变成每 30 秒重开一次的死循环。
                    if (!_running || generation != Volatile.Read(ref _generation)) return;

                    // 高-3：Recv 失败过去只是 Sleep(2) 再转一圈。驱动真的不干了，这里就一直在空转，
                    // IsRunning 还是真，界面照样说「过滤组件 在」——最坏的情况是把「没在管」说成「在管」。
                    var error = Marshal.GetLastWin32Error();
                    var consecutive = ++_consecutiveRecvFailures;
                    Interlocked.Increment(ref _recvFailures);

                    if (IsRecvFailureFatal(error, consecutive))
                    {
                        Fail($"驱动不再收包（错误码 {error}，连续 {consecutive} 次）——现在没在管");
                        return;
                    }

                    Thread.Sleep(2);
                    continue;
                }

                _consecutiveRecvFailures = 0;
                Interlocked.Exchange(ref _lastPacketTicks, Environment.TickCount64);
                // 「这台机器本身有没有在联网」和「驱动是不是还活着」要分开说：
                // 过滤器是全机出站，一个包都收不到多半是这台机器没在用网。
                _sawPacket = true;

                // IPv6：不改写（没有 fake-ip 那套），但必须认主人——认得出是 Claude 就扔掉，
                // 否则 Claude 走 IPv6 就绕过了整个关口。认不出照常放行，不误伤别人的连接。
                // 高-6：这里过去只查 TCP6 表、只认「紧跟着就是 TCP/UDP」的包，IPv6 的 QUIC（UDP）
                // 和带扩展头的包全都当「不认识」放行——现在按协议分派，UDP 也有 IPv6 表可查。
                if (address.IsIPv6)
                {
                    if (!TcpPacket.TryReadIp6Transport(buffer, length, out var v6Protocol, out var v6Offset))
                    {
                        // 非首片、ESP 加密、头坏了：读不出端口就没法认主人，原样放行（不误伤，也不假装认得出）。
                        Pass(buffer, length, ref address);
                        continue;
                    }

                    var v6SrcPort = ReadU16BigEndian(buffer, v6Offset);
                    var v6DstPort = ReadU16BigEndian(buffer, v6Offset + 2);
                    var v6NewSyn = v6Protocol == 6 && IsNewSyn(buffer, v6Offset, length);

                    // DNS（53）必须放过去。IPv4 那边一直是这么做的，高-6 把 IPv6 UDP 接进来时漏了这条：
                    // 双栈机器上 Claude 用 IPv6 的 DNS 时域名全解析不出来，Claude 直接打不开，界面还写「没漏」。
                    if (IsIPv6Dns(v6Protocol, v6DstPort))
                    {
                        Pass(buffer, length, ref address);
                        continue;
                    }

                    // 先查一遍不刷新表：每个包都强制刷表等于把 CPU 交给 P/Invoke。
                    int v6Pid = 0;
                    var v6Found = v6Protocol == 6
                        ? _processes.TryGetTcp6Pid(v6SrcPort, out v6Pid, refreshOnMiss: false)
                        : _processes.TryGetUdp6Pid(v6SrcPort, out v6Pid, refreshOnMiss: false);

                    if (!v6Found)
                    {
                        // 只刷一次表（第二次查带 refresh），之后几轮只看表。
                        // 每轮都强制刷表 = 每个认不出的新连接都起四次 P/Invoke，还扣住整条改道线程。
                        v6Found = v6Protocol == 6
                            ? _processes.TryGetTcp6Pid(v6SrcPort, out v6Pid, refreshOnMiss: true)
                            : _processes.TryGetUdp6Pid(v6SrcPort, out v6Pid, refreshOnMiss: true);

                        // 新连接的 SYN 等 3ms 后真刷一次目标表（0.9.1 起按表精刷仅 ~0.1ms），最多 2 次共 6ms：
                        // 过去循环里写 refreshOnMiss: false 一直查旧缓存，并发新连接容易误报「认不出」。
                        for (var attempt = 0; attempt < 2 && !v6Found && v6NewSyn; attempt++)
                        {
                            Thread.Sleep(3);
                            v6Found = v6Protocol == 6
                                ? _processes.TryGetTcp6Pid(v6SrcPort, out v6Pid, refreshOnMiss: true)
                                : _processes.TryGetUdp6Pid(v6SrcPort, out v6Pid, refreshOnMiss: true);
                        }
                    }

                    if (v6Found
                        && _processes.GetInfo(v6Pid) is { } v6Owner
                        && ClaudeDetector.IsClaude(v6Owner, _cliScan?.Invoke(), _manualCliPath?.Invoke()))
                    {
                        // 暂停也好、在管也好，IPv6 这条对 Claude 一律扔掉：没有能绕出去的路。
                        Interlocked.Increment(ref _blocked);
                        continue;
                    }

                    // 认不出主人的新 IPv6 连接也要留痕并送进明细表，让界面能看到具体去向。
                    if (!v6Found && v6Protocol == 6 && v6NewSyn)
                    {
                        _processes.NoteUnknown();
                        var v6Target = FormatIpv6Target(buffer, length, v6Offset);
                        _onUnknownConnection?.Invoke(new ConnectionRecord(
                            DateTime.Now,
                            "未知",
                            v6Target,
                            $"认不出主人（IPv6 连接表里没有，源端口 {v6SrcPort}），已原样放行",
                            Ok: true));
                    }

                    Pass(buffer, length, ref address);
                    continue;
                }

                // 放行的包一律不碰内存：直接在非托管缓冲区上读几个字节，
                // 只有真要改写时才复制成托管数组（第 1 阶段实测：每包都复制会吃掉一半吞吐）。
                if (!TryReadIpHeader(buffer, length, out var ihl, out var protocol, out var srcAddress, out var dstAddress))
                {
                    Pass(buffer, length, ref address);
                    continue;
                }

                // UDP：Claude 走 QUIC 就是这条。认出来就丢掉，不让它出去。
                // 但 DNS（53）必须放过去：不放的话 Claude 连域名都解析不了，直接打不开。
                if (protocol == 17)
                {
                    var udpSrcPort = ReadU16BigEndian(buffer, ihl);
                    var udpDstPort = ReadU16BigEndian(buffer, ihl + 2);
                    var udpInfo = _processes.TryGetUdpPid(udpSrcPort, out var udpPid) ? _processes.GetInfo(udpPid) : null;
                    if (udpInfo is { } udpOwner &&
                        ClaudeDetector.IsClaude(udpOwner, _cliScan?.Invoke(), _manualCliPath?.Invoke()))
                    {
                        if (udpDstPort == 53)
                        {
                            Pass(buffer, length, ref address);
                            continue;
                        }

                        Interlocked.Increment(ref _blocked);
                        continue;   // 不 Send，等于把包扔了
                    }

                    Pass(buffer, length, ref address);
                    continue;
                }

                if (protocol != 6)
                {
                    Pass(buffer, length, ref address);
                    continue;
                }

                var srcPort = ReadU16BigEndian(buffer, ihl);
                var dstPort = ReadU16BigEndian(buffer, ihl + 2);

                // 1) 关口回给客户端的包：把地址改回真对端。
                //    暂停中也丢掉——暂停是断网，不是只断出站（否则已建立的连接还能继续收数据）。
                if (srcAddress == TcpPacket.Loopback && srcPort == _gatewayPort())
                {
                    if (Paused)
                    {
                        Interlocked.Increment(ref _blocked);
                        continue;
                    }

                    if (_flows.TryGet(dstPort, out var flow))
                    {
                        Rewrite(buffer, length, ref address, packet =>
                        {
                            TcpPacket.TryParse(packet, length, out var tcp);
                            TcpPacket.RewriteBackToClient(packet, tcp, flow);
                        });
                        Interlocked.Increment(ref _returned);
                        continue;
                    }

                    Pass(buffer, length, ref address);
                    continue;
                }

                // 2) 已经指向关口的包（客户端重传、关口自己的连接）：放行。
                if (dstAddress == TcpPacket.Loopback && dstPort == _gatewayPort())
                {
                    Pass(buffer, length, ref address);
                    continue;
                }

                // 3) 客户端发出去的包：先看这条连接的主人是不是 Claude（自检时我们自己冒充一次）。
                var selfCheck = IsSelfCheckPort(srcPort);
                string owner;

                if (selfCheck)
                {
                    owner = "自检";
                }
                else
                {
                    var isNewTcp = IsNewSyn(buffer, ihl, length);
                    var isNewHttps = isNewTcp && dstPort == 443;

                    // 新连接的 SYN 常常抢在系统连接表登记之前到：查不到就先扣住几毫秒再看几遍，
                    // 别直接把 Claude 的包当「不认识」放过去。
                    // 中-3：这段原来只对 443 生效，别的端口（比如 80、8080、自定义端口）一样会漏，所以按「凡是新 TCP」来。
                    var pidFound = _processes.TryGetPid(srcPort, out var pid, refreshOnMiss: false, countUnknown: false);
                    if (!pidFound && isNewTcp)
                    {
                        // 0.10.1 修复：0.9.1 已把刷表改为单表精刷（~0.1ms），重试等待 3ms 后必须带 refreshOnMiss: true
                        // 才真的读到刚登记进系统连接表的新端口；最多重试 2 次（6ms），比原先 4 次空等更快且大幅减少误报。
                        pidFound = _processes.TryGetPid(srcPort, out pid, refreshOnMiss: true, countUnknown: false);
                        for (var attempt = 0; attempt < 2 && !pidFound; attempt++)
                        {
                            Thread.Sleep(3);
                            pidFound = _processes.TryGetPid(srcPort, out pid, refreshOnMiss: true, countUnknown: false);
                        }
                    }

                    if (!pidFound)
                    {
                        // 认不出主人的新连接要被看见，不能悄悄放行：同时送进连接明细（带上限保护不挤掉 Claude 记录）。
                        if (isNewTcp)
                        {
                            _processes.NoteUnknown();
                            var unknownTarget = $"{TcpPacket.AddressToString(dstAddress)}:{dstPort}";
                            _onUnknownConnection?.Invoke(new ConnectionRecord(
                                DateTime.Now,
                                "未知",
                                unknownTarget,
                                $"认不出主人（连接表里没有，源端口 {srcPort}），已原样放行",
                                Ok: true));
                            if (isNewHttps)
                            {
                                _log?.Invoke($"[认不出] 端口 {srcPort} → {unknownTarget} 查不到是谁的（连接表里没有），已放行");
                            }
                        }

                        Pass(buffer, length, ref address);
                        continue;
                    }

                    var info = _processes.GetInfo(pid);

                    var scan = _cliScan?.Invoke();
                    var manual = _manualCliPath?.Invoke();
                    if (info is null || !ClaudeDetector.IsClaude(info.Value, scan, manual))
                    {
                        // 只有「读不到命令行」或「疑似 Claude 却没命中」的 Node 才算身份不明（R-002）；
                        // 已经读出命令行且确认是 Codex、Cursor、npm 装包等正常 Node 进程，不再把面板染黄。
                        if (isNewHttps && info is { } known && ClaudeDetector.IsUnidentifiedNonClaudeNode(known))
                        {
                            NoteUnknownNode();
                            var cmd = known.CommandLine;
                            _log?.Invoke($"[节点] pid={pid} 命令行={(string.IsNullOrWhiteSpace(cmd) ? "读不到" : Redact(cmd))}");
                        }

                        Pass(buffer, length, ref address);
                        continue;
                    }

                    owner = ClaudeDetector.Describe(info.Value, scan, manual);
                }

                // 暂停中：Claude 的包到这儿直接扔掉，不 Send。
                // 客户端看到的是「连不上」，不是「悄悄走了直连」——这就是 R-007 要的断网。
                if (Paused)
                {
                    Interlocked.Increment(ref _blocked);
                    continue;
                }

                Rewrite(buffer, length, ref address, packet =>
                {
                    TcpPacket.TryParse(packet, length, out var tcp);
                    if (tcp.IsConnectionStart || !_flows.TryGet(tcp.SrcPort, out _))
                    {
                        _flows.Upsert(new Flow(tcp.SrcAddress, tcp.SrcPort, tcp.DstAddress, tcp.DstPort, owner));
                    }
                    else
                    {
                        _flows.Touch(tcp.SrcPort);
                    }

                    TcpPacket.RewriteToGateway(packet, tcp, _gatewayPort());
                });
                Interlocked.Increment(ref _redirected);
            }
        }
        catch (Exception ex)
        {
            // 旧代次的线程崩溃不能给新句柄判死刑：Stop() 的 Join(1000) 超时后旧线程可能还活着
            // 。代次变了就只写日志、不动状态。
            if (generation != Volatile.Read(ref _generation))
            {
                _log("[失败] 上一代改道线程退出时崩了（已不归它管）：" + ex.Message);
                return;
            }

            LastError = ex.Message;
            _fatal = true;   // 线程死了就不能再自称「在管」
            _log("[失败] 改道线程崩了：" + ex.Message);
        }
        finally
        {
            _currentHandle = IntPtr.Zero;
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>握手第一步：SYN 且不带 ACK。长度不够就当不是，别越界读内存。</summary>
    private static bool IsNewSyn(IntPtr buffer, int tcpOffset, int length)
    {
        if (tcpOffset + 14 > length) return false;
        var flags = Marshal.ReadByte(buffer, tcpOffset + 13);
        return (flags & 0x02) != 0 && (flags & 0x10) == 0;
    }

    /// <summary>认输：驱动已经不管用了。从这一刻起 IsRunning 必须是假的，界面才不会再写「在管」。</summary>
    private void Fail(string message)
    {
        LastError = message;
        _fatal = true;   // 线程已经退出，不能再自称「在管」
        _log("[失败] " + message);
    }

    /// <summary>非要改写时才复制出来改，改完重算校验和再发。</summary>
    private void Rewrite(IntPtr buffer, int length, ref WinDivertApi.Address address, Action<byte[]> change)
    {
        var packet = new byte[length];
        Marshal.Copy(buffer, packet, 0, length);
        change(packet);
        Marshal.Copy(packet, 0, buffer, length);
        WinDivertApi.CalcChecksums(buffer, length, ref address);
        WinDivertApi.Send(_currentHandle, buffer, length, ref address);
    }

    /// <summary>
    /// 写日志前把命令行裁短并盖掉像凭据的片段：node 的命令行里可能带 token，日志是要落盘给用户发过来的。
    /// </summary>
    private static string Redact(string commandLine)
    {
        var text = commandLine;
        foreach (var marker in new[] { "--token", "--api-key", "ANTHROPIC_API_KEY=", "--password" })
        {
            var at = text.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (at < 0) continue;
            var end = text.IndexOf(' ', at + marker.Length);
            var stop = end < 0 ? text.Length : end;
            text = text[..at] + marker + "=***" + text[stop..];
        }

        return text.Length <= 160 ? text : text[..160] + "…";
    }

    /// <summary>
    /// 「认得出是 Node、认不出是不是 Claude」的新 HTTPS 连接，只算最近这段时间。
    /// 累加不清零的话，跑两天以后数字永远是个脏数，界面就一直挂着「有问号」，
    /// 和「没漏」自相矛盾——等于把「没漏」这个承诺废掉。
    /// </summary>
    public const long UnknownWindowMs = 10 * 60_000;

    public long UnknownNodeCount
    {
        get
        {
            lock (_unknownSync)
            {
                PruneUnknown(Environment.TickCount64);
                return _unknownNodeAt.Count;
            }
        }
    }

    private void NoteUnknownNode()
    {
        lock (_unknownSync)
        {
            var now = Environment.TickCount64;
            _unknownNodeAt.Add(now);
            PruneUnknown(now);
        }
    }

    private void PruneUnknown(long now)
    {
        while (_unknownNodeAt.Count > 0 && now - _unknownNodeAt[0] > UnknownWindowMs) _unknownNodeAt.RemoveAt(0);
    }


    /// <summary>
    /// 暂停中：Claude 的包直接扔掉（不 Send），所以「暂停」是真的断网，不是放行。
    /// 别的程序照常放行——暂停只针对 Claude。
    /// </summary>
    public bool Paused { get; set; }

    private readonly HashSet<ushort> _selfCheckPorts = new();

    /// <summary>自检用：把这个本地端口当成 Claude 的，让它也被改道（工具拿自己冒充一次 Claude）。</summary>
    public void AddSelfCheckPort(ushort port)
    {
        lock (_selfCheckPorts) _selfCheckPorts.Add(port);
    }

    public void RemoveSelfCheckPort(ushort port)
    {
        lock (_selfCheckPorts) _selfCheckPorts.Remove(port);
    }

    private bool IsSelfCheckPort(ushort port)
    {
        lock (_selfCheckPorts) return _selfCheckPorts.Contains(port);
    }

    private static bool TryReadIpHeader(IntPtr buffer, int length, out int headerLength, out byte protocol, out uint srcAddress, out uint dstAddress)
    {
        headerLength = 0;
        protocol = 0;
        srcAddress = 0;
        dstAddress = 0;

        if (length < 20) return false;

        var first = Marshal.ReadByte(buffer, 0);
        if ((first >> 4) != 4) return false;

        headerLength = (first & 0x0F) * 4;
        if (headerLength < 20 || length < headerLength) return false;

        var fragment = ReadU16BigEndian(buffer, 6);
        if ((fragment & 0x1FFF) != 0) return false;   // 分片的后续片段：不认，放行

        protocol = Marshal.ReadByte(buffer, 9);
        srcAddress = ReadU32BigEndian(buffer, 12);
        dstAddress = ReadU32BigEndian(buffer, 16);
        return true;
    }

    private static string FormatIpv6Target(IntPtr buffer, int length, int transportOffset)
    {
        if (length < 40 || length < transportOffset + 4) return "[IPv6]";
        var dstBytes = new byte[16];
        Marshal.Copy(IntPtr.Add(buffer, 24), dstBytes, 0, 16);
        var dstPort = ReadU16BigEndian(buffer, transportOffset + 2);
        return $"[{new IPAddress(dstBytes)}]:{dstPort}";
    }

    private static ushort ReadU16BigEndian(IntPtr buffer, int offset) =>
        (ushort)((Marshal.ReadByte(buffer, offset) << 8) | Marshal.ReadByte(buffer, offset + 1));

    private static uint ReadU32BigEndian(IntPtr buffer, int offset) =>
        (uint)((Marshal.ReadByte(buffer, offset) << 24)
               | (Marshal.ReadByte(buffer, offset + 1) << 16)
               | (Marshal.ReadByte(buffer, offset + 2) << 8)
               | Marshal.ReadByte(buffer, offset + 3));

    private void Pass(IntPtr buffer, int length, ref WinDivertApi.Address address)
    {
        Interlocked.Increment(ref _passed);
        WinDivertApi.Send(_currentHandle, buffer, length, ref address);
    }

    public void Dispose() => Stop();
}
