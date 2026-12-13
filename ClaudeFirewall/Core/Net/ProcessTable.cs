using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace ClaudeFirewall.Core.Net;

/// <summary>一个进程的身份：名字和可执行文件全路径。</summary>
public readonly record struct ProcessInfo(int Pid, string Name, string? Path, string? CommandLine = null, long StartTicks = 0);

/// <summary>
/// 从系统的 TCP 连接表里查「这个本地端口属于哪个进程」。
///
/// Windows 的过滤驱动只认包、不认进程，所以只能这样反查：
/// 抓到一个包，用它的源端口去连接表里找主人，再看主人是不是 Claude。
/// 表要常刷（200 毫秒），因为连接是一直在开合变的。
/// </summary>
public sealed class ProcessTable
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;
    private const uint TcpStateListen = 2;
    private const uint NoError = 0;

    /// <summary>缓冲区不够：两次调用之间表变长了（忙机器上很常见）。</summary>
    private const uint InsufficientBuffer = 122;
    private const uint ProcessQueryLimitedInformation = 0x1000;

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibUdpRowOwnerPid
    {
        public uint LocalAddr;
        public uint LocalPort;
        public uint OwningPid;
    }

    /// <summary>MIB_UDP6ROW_OWNER_PID：本地地址 16 字节 + 作用域 4 + 本地端口 4 + PID 4 = 28 字节。</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct MibUdp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] LocalAddr;

        public uint LocalScopeId;
        public uint LocalPort;
        public uint OwningPid;
    }

    /// <summary>MIB_TCP6ROW_OWNER_PID：本地地址 16 字节 + 作用域 4 + 本地端口 4 + 远端地址 16 + 作用域 4 + 远端端口 4 + 状态 4 + PID 4 = 56 字节。</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] LocalAddr;

        public uint LocalScopeId;
        public uint LocalPort;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] RemoteAddr;

        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public uint OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(
        IntPtr pUdpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(
        IntPtr hProcess,
        out long creationTime,
        out long exitTime,
        out long kernelTime,
        out long userTime);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess,
        uint dwFlags,
        [Out] char[] lpExeName,
        ref uint lpdwSize);

    private readonly object _sync = new();

    // 四张表都是整表换，不是就地清空再填：读失败的时候旧表得原样留着。
    private Dictionary<ushort, int> _portToPid = new();
    // 本机监听表：保留 LocalAddr（主机字节序：0=0.0.0.0，127.x.y.z=精确回环），
    // 不收录只绑在局域网 IP 上的监听，免得局域网服务遮蔽双栈 [::]:7890 的 FlClash/Clash。
    private Dictionary<(uint Addr, ushort Port), int> _loopbackListen4 = new();
    private Dictionary<ushort, int> _udpPortToPid = new();
    private Dictionary<ushort, int> _tcp6PortToPid = new();
    private Dictionary<ushort, int> _loopbackListen6 = new();
    private Dictionary<ushort, int> _udp6PortToPid = new();
    private readonly Dictionary<int, ProcessInfo> _pidInfo = new();
    private readonly Dictionary<int, long> _pidInfoStamp = new();
    private long _lastRefreshTicks;
    private long _refreshFailures;
    private int _consecutiveFailures;

    /// <summary>最近一次刷新算出来有多少条连接。</summary>
    public int LastRowCount { get; private set; }

    /// <summary>最近一次刷新算出来有多少条 UDP 端点。</summary>
    public int LastUdpRowCount { get; private set; }

    /// <summary>最近一次刷新算出来有多少条 IPv6 UDP 端点（QUIC 走这条路）。</summary>
    public int LastUdp6RowCount { get; private set; }

    /// <summary>读系统连接表失败过几次。数字在长就说明识别链在掉链子，界面该说话。</summary>
    public long RefreshFailures => Interlocked.Read(ref _refreshFailures);

    /// <summary>
    /// 「SYN 到了、连接表里还查不到主人」的次数，只算最近 10 分钟。
    /// 只增不清零的话它会一直涨，界面上的问号就永久挂着，和「没漏」自相矛盾；
    /// 手动自检通过就清零也不行——那等于把「不知道」擦掉。
    /// 所以改成按时间窗口自然过期。
    /// </summary>
    public const long UnknownWindowMs = 10 * 60_000;

    private readonly object _unknownSync = new();
    private readonly List<long> _unknownAt = new();

    public long UnknownAtSynCount
    {
        get
        {
            lock (_unknownSync)
            {
                PruneUnknown(Environment.TickCount64);
                return _unknownAt.Count;
            }
        }
    }

    /// <summary>记一笔「这条新连接查不到主人」（给界面上的问号用）。</summary>
    public void NoteUnknown() => NoteUnknownAt(Environment.TickCount64);

    private void NoteUnknownAt(long now)
    {
        lock (_unknownSync)
        {
            _unknownAt.Add(now);
            PruneUnknown(now);
        }
    }

    /// <summary>
    /// 不提供「清零」了：以前手点一次自检就把「认不出是谁」的计数抹掉，等于把证据藏进「没漏」里
    /// 。现在只按 10 分钟窗口自然过期。
    /// </summary>
    private void PruneUnknown(long now)
    {
        while (_unknownAt.Count > 0 && now - _unknownAt[0] > UnknownWindowMs) _unknownAt.RemoveAt(0);
    }

    /// <summary>连着刷两次的最小间隔，太密没意义还费 CPU。</summary>
    public static readonly TimeSpan MinInterval = TimeSpan.FromMilliseconds(100);

    public void Refresh(bool force = false)
    {
        var now = Environment.TickCount64;
        if (!force && now - Interlocked.Read(ref _lastRefreshTicks) < (long)MinInterval.TotalMilliseconds) return;

        // 先读，四张都读完了才动表。高-7：这里原来先清空再判断读没读成功，
        // 一次瞬时失败（表刚变长、缓冲区不够）就把四张表全清光，接下来所有包都认不出主人、全部放行。
        var tcp4 = ReadRows();
        var udp4 = ReadUdpRows();
        var tcp6 = ReadTcp6Rows();
        var udp6 = ReadUdp6Rows();

        if (tcp4 is null && udp4 is null && tcp6 is null && udp6 is null)
        {
            Interlocked.Increment(ref _refreshFailures);
            _consecutiveFailures++;

            // 全失败：旧表比空表有用，一律留着。前三次立刻重试，之后按正常节拍来，别把 CPU 空转掉。
            if (_consecutiveFailures <= 3) return;
            Interlocked.Exchange(ref _lastRefreshTicks, now);
            return;
        }

        _consecutiveFailures = 0;

        lock (_sync)
        {
            // 四张表各换各的：哪张没读成就留着上一版，不连带把别的表清掉。
            _portToPid = MergePorts(_portToPid, tcp4?.All);
            _loopbackListen4 = MergeLoopbackListeners(_loopbackListen4, tcp4?.Listen);
            _udpPortToPid = MergePorts(_udpPortToPid, udp4);
            _tcp6PortToPid = MergePorts(_tcp6PortToPid, tcp6?.All);
            _loopbackListen6 = MergePorts(_loopbackListen6, tcp6?.Listen);
            _udp6PortToPid = MergePorts(_udp6PortToPid, udp6);
        }

        if (tcp4 is not null) LastRowCount = tcp4.Value.All.Count;
        if (udp4 is not null) LastUdpRowCount = udp4.Count;
        if (udp6 is not null) LastUdp6RowCount = udp6.Count;

        Interlocked.Exchange(ref _lastRefreshTicks, now);
    }

    /// <summary>
    /// 换表的唯一入口：读成功（rows 非 null）就整表换新，读失败（null）就原样留着旧表。
    /// 单拎出来是因为「失败时不许清空」这条要被单测钉住——它是高-7 的根因。
    /// </summary>
    public static Dictionary<ushort, int> MergePorts(
        IReadOnlyDictionary<ushort, int> previous,
        IReadOnlyList<(ushort Port, int Pid)>? rows)
    {
        if (rows is null) return previous as Dictionary<ushort, int> ?? new Dictionary<ushort, int>(previous);

        var next = new Dictionary<ushort, int>(rows.Count);
        foreach (var (port, pid) in rows)
        {
            if (port != 0) next[port] = pid;
        }

        return next;
    }

    /// <summary>查这个本地 UDP 端口属于哪个进程（QUIC 走的就是这条路）。查不到就先刷一次表。</summary>
    public bool TryGetUdpPid(ushort localPort, out int pid, bool refreshOnMiss = true)
    {
        lock (_sync)
        {
            if (_udpPortToPid.TryGetValue(localPort, out pid)) return true;
        }

        if (!refreshOnMiss) return false;

        RefreshUdp4();
        lock (_sync)
        {
            return _udpPortToPid.TryGetValue(localPort, out pid);
        }
    }

    /// <summary>
    /// 查这个 IPv6 TCP 本地端口属于哪个进程。只用来判断「是不是 Claude」，判到了就把包扔掉。
    /// 查不到默认先刷一次再查（和 IPv4 那条一样）：过去这里不刷，IPv6 的新连接基本都认得晚一步。
    /// </summary>
    public bool TryGetTcp6Pid(ushort localPort, out int pid, bool refreshOnMiss = true)
    {
        lock (_sync)
        {
            if (_tcp6PortToPid.TryGetValue(localPort, out pid)) return true;
        }

        if (!refreshOnMiss) return false;

        RefreshTcp6();
        lock (_sync)
        {
            return _tcp6PortToPid.TryGetValue(localPort, out pid);
        }
    }

    /// <summary>查这个 IPv6 UDP 本地端口属于哪个进程。</summary>
    public bool TryGetUdp6Pid(ushort localPort, out int pid, bool refreshOnMiss = true)
    {
        lock (_sync)
        {
            if (_udp6PortToPid.TryGetValue(localPort, out pid)) return true;
        }

        if (!refreshOnMiss) return false;

        RefreshUdp6();
        lock (_sync)
        {
            return _udp6PortToPid.TryGetValue(localPort, out pid);
        }
    }

    internal static Dictionary<(uint Addr, ushort Port), int> MergeLoopbackListeners(
        IReadOnlyDictionary<(uint Addr, ushort Port), int> previous,
        IReadOnlyList<(uint Addr, ushort Port, int Pid)>? rows)
    {
        if (rows is null)
        {
            return previous as Dictionary<(uint, ushort), int> ?? new Dictionary<(uint, ushort), int>(previous);
        }

        var next = new Dictionary<(uint, ushort), int>(rows.Count);
        foreach (var (addr, port, pid) in rows)
        {
            if (port != 0) next[(addr, port)] = pid;
        }

        return next;
    }

    /// <summary>按优先级挑出真正接住目标本机地址+端口的监听进程：精确 127.x.y.z → 通配 0.0.0.0 → 双栈 [::]。</summary>
    internal static bool SelectLoopbackListener(
        IReadOnlyDictionary<(uint Addr, ushort Port), int> listen4,
        IReadOnlyDictionary<ushort, int> listen6,
        uint dstAddress,
        ushort dstPort,
        out int pid)
    {
        if (listen4.TryGetValue((dstAddress, dstPort), out pid)) return true;
        if (listen4.TryGetValue((0u, dstPort), out pid)) return true;
        return listen6.TryGetValue(dstPort, out pid);
    }

    /// <summary>查这个本机目标地址+端口是谁在监听（精确 127/8 → 0.0.0.0 → 双栈 [::]），用来辨认本机代理。</summary>
    public bool TryGetListeningPid(uint dstAddress, ushort localPort, out int pid, bool refreshOnMiss = true)
    {
        lock (_sync)
        {
            if (SelectLoopbackListener(_loopbackListen4, _loopbackListen6, dstAddress, localPort, out pid)) return true;
        }

        if (!refreshOnMiss) return false;

        RefreshTcp4();
        RefreshTcp6();
        lock (_sync)
        {
            return SelectLoopbackListener(_loopbackListen4, _loopbackListen6, dstAddress, localPort, out pid);
        }
    }

    // 0.9.1 按表精刷：热路径单表 miss 时只刷那一张表，不再同步全刷 4 张 TCP/UDP 表；失败照旧保留旧表。
    private void RefreshTcp4()
    {
        var tcp4 = ReadRows();
        if (tcp4 is null)
        {
            Interlocked.Increment(ref _refreshFailures);
            return;
        }

        lock (_sync)
        {
            _portToPid = MergePorts(_portToPid, tcp4.Value.All);
            _loopbackListen4 = MergeLoopbackListeners(_loopbackListen4, tcp4.Value.Listen);
        }

        LastRowCount = tcp4.Value.All.Count;
    }

    private void RefreshTcp6()
    {
        var tcp6 = ReadTcp6Rows();
        if (tcp6 is null)
        {
            Interlocked.Increment(ref _refreshFailures);
            return;
        }

        lock (_sync)
        {
            _tcp6PortToPid = MergePorts(_tcp6PortToPid, tcp6.Value.All);
            _loopbackListen6 = MergePorts(_loopbackListen6, tcp6.Value.Listen);
        }
    }

    private void RefreshUdp4()
    {
        var udp4 = ReadUdpRows();
        if (udp4 is null)
        {
            Interlocked.Increment(ref _refreshFailures);
            return;
        }

        lock (_sync)
        {
            _udpPortToPid = MergePorts(_udpPortToPid, udp4);
        }

        LastUdpRowCount = udp4.Count;
    }

    private void RefreshUdp6()
    {
        var udp6 = ReadUdp6Rows();
        if (udp6 is null)
        {
            Interlocked.Increment(ref _refreshFailures);
            return;
        }

        lock (_sync)
        {
            _udp6PortToPid = MergePorts(_udp6PortToPid, udp6);
        }

        LastUdp6RowCount = udp6.Count;
    }

    /// <summary>查这个本机目标地址+端口的监听进程名（如 FlClashCore.exe），查不到返回 null。</summary>
    public string? GetListeningProcessName(uint dstAddress, ushort localPort)
    {
        if (!TryGetListeningPid(dstAddress, localPort, out var pid)) return null;
        return GetInfo(pid)?.Name;
    }

    /// <summary>端口在系统结构体里是网络序（大端）塞进 uint 的低 16 位，读出来要换一下。</summary>
    private static ushort SwapPort(uint localPort) =>
        (ushort)(((localPort & 0xFF) << 8) | ((localPort >> 8) & 0xFF));

    /// <summary>MIB_TCPROW_OWNER_PID 的 LocalAddr 是网络字节序 DWORD，翻成与 Flow.OriginalAddress 一致的主机序 uint。</summary>
    internal static uint SwapAddress(uint networkAddr) =>
        ((networkAddr & 0x000000FFu) << 24)
        | ((networkAddr & 0x0000FF00u) << 8)
        | ((networkAddr & 0x00FF0000u) >> 8)
        | ((networkAddr & 0xFF000000u) >> 24);

    private static bool IsAllZeroIpv6(byte[]? addr)
    {
        if (addr is null || addr.Length < 16) return false;
        for (var i = 0; i < 16; i++)
        {
            if (addr[i] != 0) return false;
        }

        return true;
    }

    private (List<(ushort Port, int Pid)> All, List<(ushort Port, int Pid)> Listen)? ReadTcp6Rows()
    {
        var size = 0;
        var first = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet6, TcpTableOwnerPidAll, 0);
        if (first != NoError && size <= 0) return null;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var result = GetExtendedTcpTable(buffer, ref size, false, AfInet6, TcpTableOwnerPidAll, 0);
            if (result == InsufficientBuffer)
            {
                // 按系统回写的新大小再读一次。过去这里直接判失败，整族表就停在旧版；旧表里的端口
                // 早被别的进程复用了，于是要么误拦别人的包、要么放过 Claude 的包。
                Marshal.FreeHGlobal(buffer);
                buffer = Marshal.AllocHGlobal(size);
                result = GetExtendedTcpTable(buffer, ref size, false, AfInet6, TcpTableOwnerPidAll, 0);
            }

            if (result != NoError) return null;

            var count = Marshal.ReadInt32(buffer);
            var rows = new List<(ushort, int)>(count);
            var listen = new List<(ushort, int)>();
            var rowSize = Marshal.SizeOf<MibTcp6RowOwnerPid>();
            var start = buffer + 4;
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibTcp6RowOwnerPid>(start + i * rowSize);
                var entry = (SwapPort(row.LocalPort), (int)row.OwningPid);
                rows.Add(entry);
                // 只有绑定在通配 [::] 的双栈监听器才能接 IPv4 127.x.y.z 连接。
                if (row.State == TcpStateListen && IsAllZeroIpv6(row.LocalAddr)) listen.Add(entry);
            }

            return (rows, listen);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>IPv6 UDP 表：Claude 的 QUIC 走 IPv6 时只有这张表认得出主人。</summary>
    private List<(ushort Port, int Pid)>? ReadUdp6Rows()
    {
        var size = 0;
        var first = GetExtendedUdpTable(IntPtr.Zero, ref size, false, AfInet6, UdpTableOwnerPid, 0);
        if (first != NoError && size <= 0) return null;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var result = GetExtendedUdpTable(buffer, ref size, false, AfInet6, UdpTableOwnerPid, 0);
            if (result == InsufficientBuffer)
            {
                Marshal.FreeHGlobal(buffer);
                buffer = Marshal.AllocHGlobal(size);
                result = GetExtendedUdpTable(buffer, ref size, false, AfInet6, UdpTableOwnerPid, 0);
            }

            if (result != NoError) return null;

            var count = Marshal.ReadInt32(buffer);
            var rows = new List<(ushort, int)>(count);
            var rowSize = Marshal.SizeOf<MibUdp6RowOwnerPid>();
            var start = buffer + 4;
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibUdp6RowOwnerPid>(start + i * rowSize);
                rows.Add((SwapPort(row.LocalPort), (int)row.OwningPid));
            }

            return rows;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private List<(ushort Port, int Pid)>? ReadUdpRows()
    {
        var size = 0;
        var first = GetExtendedUdpTable(IntPtr.Zero, ref size, false, AfInet, UdpTableOwnerPid, 0);
        if (first != NoError && size <= 0) return null;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var result = GetExtendedUdpTable(buffer, ref size, false, AfInet, UdpTableOwnerPid, 0);
            if (result == InsufficientBuffer)
            {
                Marshal.FreeHGlobal(buffer);
                buffer = Marshal.AllocHGlobal(size);
                result = GetExtendedUdpTable(buffer, ref size, false, AfInet, UdpTableOwnerPid, 0);
            }

            if (result != NoError) return null;

            var count = Marshal.ReadInt32(buffer);
            var rows = new List<(ushort, int)>(count);
            var rowSize = Marshal.SizeOf<MibUdpRowOwnerPid>();
            var start = buffer + 4;
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibUdpRowOwnerPid>(start + i * rowSize);
                rows.Add((SwapPort(row.LocalPort), (int)row.OwningPid));
            }

            return rows;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private (List<(ushort Port, int Pid)> All, List<(uint Addr, ushort Port, int Pid)> Listen)? ReadRows()
    {
        var size = 0;
        var first = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
        if (first != NoError && size <= 0) return null;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var result = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
            if (result == InsufficientBuffer)
            {
                Marshal.FreeHGlobal(buffer);
                buffer = Marshal.AllocHGlobal(size);
                result = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
            }

            if (result != NoError) return null;

            var count = Marshal.ReadInt32(buffer);
            var rows = new List<(ushort, int)>(count);
            var listen = new List<(uint, ushort, int)>();
            var rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
            var start = buffer + 4;
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(start + i * rowSize);
                var port = SwapPort(row.LocalPort);
                var pid = (int)row.OwningPid;
                rows.Add((port, pid));
                if (row.State == TcpStateListen)
                {
                    var hostAddr = SwapAddress(row.LocalAddr);
                    // 只收能接住 127.0.0.0/8 的监听（0.0.0.0 通配或 127.x.y.z），局域网 IP 不进表。
                    if (hostAddr == 0 || (hostAddr >> 24) == 127)
                    {
                        listen.Add((hostAddr, port, pid));
                    }
                }
            }

            return (rows, listen);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>查这个本地端口属于哪个进程。查不到就先刷一次表再查。</summary>
    /// <param name="countUnknown">
    /// 只给「一条新的 HTTPS 连接」记一笔查不到。SYN/RST/杂包查不到是常态
    /// （连接刚建、刚关、代理软件自己的包），都算进来会把「身份不明」这个数灌成噪音。
    /// </param>
    public bool TryGetPid(ushort localPort, out int pid, bool refreshOnMiss = true, bool countUnknown = true)
    {
        if (TryRead(localPort, out pid)) return true;
        if (!refreshOnMiss) return false;

        RefreshTcp4();
        if (TryRead(localPort, out pid)) return true;

        if (countUnknown) NoteUnknown();
        return false;
    }

    private bool TryRead(ushort localPort, out int pid)
    {
        lock (_sync)
        {
            return _portToPid.TryGetValue(localPort, out pid);
        }
    }

    /// <summary>
    /// 缓存里的这条记录还算不算数：编号一样还不够，出生时间也得一样。
    /// 编号会被系统复用：老三号被 Claude 用过、退出后新程序又拿到三号，
    /// 只看编号就会把新程序当成 Claude（反方向是 Claude 被当成别人、直接放行出去——那是漏）。
    /// 读不到出生时间（0）时一律不算数，宁可重新查一次。
    /// </summary>
    internal static bool IsSameProcess(long cachedStartTicks, long currentStartTicks) =>
        cachedStartTicks != 0 && cachedStartTicks == currentStartTicks;

    /// <summary>进程的出生时间（UTC ticks）。读不到返回 0——读不到就是读不到，不猜。</summary>
    internal static long StartTicksOf(int pid)
    {
        if (pid <= 0) return 0;
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero) return 0;
        try
        {
            return StartTicksOfHandle(handle);
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private static long StartTicksOfHandle(IntPtr handle)
    {
        try
        {
            if (handle == IntPtr.Zero || !GetProcessTimes(handle, out var creationTime, out _, out _, out _) || creationTime <= 0)
            {
                return 0;
            }

            return DateTime.FromFileTimeUtc(creationTime).Ticks;
        }
        catch
        {
            return 0;
        }
    }

    private static string? QueryImagePath(IntPtr handle)
    {
        if (handle == IntPtr.Zero) return null;

        uint capacity = 512;
        while (capacity <= 32768)
        {
            var buf = new char[capacity];
            var size = capacity;
            if (QueryFullProcessImageNameW(handle, 0, buf, ref size))
            {
                return size > 0 ? new string(buf, 0, (int)size) : null;
            }

            if ((uint)Marshal.GetLastWin32Error() != InsufficientBuffer || capacity >= 32768)
            {
                return null;
            }

            capacity *= 2;
        }

        return null;
    }

    /// <summary>进程名和路径。进程可能刚好退出了，所以失败要能返回 null。</summary>
    public ProcessInfo? GetInfo(int pid)
    {
        if (pid <= 0) return null;

        ProcessInfo? known = null;
        lock (_sync)
        {
            if (_pidInfo.TryGetValue(pid, out var cached) &&
                Environment.TickCount64 - _pidInfoStamp[pid] < 5000)
            {
                known = cached;
            }
        }

        // 单次 OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) 完成出生时间核验、可执行路径与命令行直读（0.9.1）：
        // 避免 Process.MainModule 枚举全部 DLL 和 WMI 查询把改道线程卡住几百毫秒。
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
        {
            return null;
        }

        ProcessInfo? info;
        try
        {
            var startTicks = StartTicksOfHandle(handle);

            // 中-4：编号一样、出生时间不一样 → 这是另一个程序了，旧记录不能拿来认人。
            if (known is { } hit && IsSameProcess(hit.StartTicks, startTicks))
            {
                return hit;
            }

            var path = QueryImagePath(handle);
            var name = !string.IsNullOrEmpty(path) ? Path.GetFileName(path) : null;
            if (string.IsNullOrEmpty(name))
            {
                try
                {
                    using var process = Process.GetProcessById(pid);
                    name = process.ProcessName + ".exe";
                }
                catch
                {
                    return null;
                }
            }

            var cmdLine = CommandLineReader.TryReadFromHandle(handle, pid, name, startTicks);
            info = new ProcessInfo(pid, name, path, cmdLine, startTicks);
        }
        finally
        {
            CloseHandle(handle);
        }

        // Node 进程若本次没读出命令行（瞬时失败/进程退出中），绝不写入 5 秒缓存，
        // 否则真 Claude CLI 会被缓存成 CommandLine=null 漏放整整 5 秒。
        if (ShouldCacheProcessInfo(info.Value))
        {
            lock (_sync)
            {
                _pidInfo[pid] = info.Value;
                _pidInfoStamp[pid] = Environment.TickCount64;
            }
        }

        return info;
    }

    /// <summary>这条进程信息能不能放进 5 秒缓存：读不到命令行的 Node 进程不缓存，让下一次连接立刻重试原生直读。</summary>
    internal static bool ShouldCacheProcessInfo(in ProcessInfo info) =>
        !(CommandLineReader.IsNodeProcess(info.Name) && string.IsNullOrWhiteSpace(info.CommandLine));
}
