using System.Runtime.InteropServices;

namespace ClaudeFirewall.Core.Net;

/// <summary>
/// 主程序不在的时候顶上：认得出是 Claude 的出站包直接扔掉，别的照原样放回去。
///
/// 为什么需要它：商店版 Claude 没法用系统防火墙规则兜底（试过，见开发计划），工具进程一死，
/// 驱动句柄随之释放，拦截就没了。以前只靠看门狗每 2 分钟拉起一次，中间这段 Claude 能直连出网。
/// 现在看门狗自己接管：秒级发现主程序不在了，就先把 Claude 的出站丢掉，等主程序回来再交还。
///
/// 它刻意做得很窄：不转发、不看内容、不记「谁连了哪儿」，只回答一个问题——这个包是不是
/// 认得出主人的 Claude。认不出主人的包照样放行（和主程序一个口径：不误伤别的程序）。
/// </summary>
public sealed class Blocker : IDisposable
{
    private const int Capacity = 65535;

    private readonly ProcessTable _processes = new();
    private readonly Action<string> _log;
    private IntPtr _handle;
    private Thread? _thread;
    private volatile bool _running;
    private long _dropped;
    private long _passed;
    private int _consecutiveRecvFailures;

    public Blocker(Action<string> log) => _log = log;

    public bool IsRunning => _running;

    public long Dropped => Interlocked.Read(ref _dropped);

    public long Passed => Interlocked.Read(ref _passed);

    /// <summary>
    /// 判断一个包该怎么办。抽出来是为了能写用例：认不出主人放行、认得出是 Claude 才丢、DNS 一律放行。
    /// </summary>
    internal static bool ShouldDrop(bool ownerFound, bool isClaude, bool isDns)
    {
        if (isDns) return false;
        return ownerFound && isClaude;
    }

    public bool Start()
    {
        if (_running) return true;

        var handle = WinDivertApi.OpenWithRetry("outbound", out var openLog);
        if (handle == IntPtr.Zero)
        {
            _log("[失败] 接管不了：过滤组件没起来（" + openLog + "）——这段空窗里 Claude 能直接出网");
            return false;
        }

        _handle = handle;
        _consecutiveRecvFailures = 0;
        _running = true;
        _thread = new Thread(Loop)
        {
            IsBackground = true,
            Name = "claude-firewall-blocker",
        };
        _thread.Start();
        _log("[接管] 主程序不在，先把认得出的 Claude 出站丢掉（这段时间它连不出去；认不出主人的照样放行）");
        return true;
    }

    public void Stop()
    {
        if (!_running && _handle == IntPtr.Zero) return;

        _running = false;
        var thread = _thread;
        _thread = null;

        if (_handle != IntPtr.Zero)
        {
            // 先 Shutdown 再 Close：只 Close 不会把阻塞在 Recv 上的线程踢醒。
            WinDivertApi.Shutdown(_handle);
            WinDivertApi.Close(_handle);
            _handle = IntPtr.Zero;
        }

        if (thread is not null && thread != Thread.CurrentThread) thread.Join(1000);
        _log($"[接管] 交还了（这段时间丢了 {Dropped} 个 Claude 的包，放行 {Passed} 个别的包）");
    }

    private void Loop()
    {
        var buffer = Marshal.AllocHGlobal(Capacity);
        try
        {
            while (_running)
            {
                var address = default(WinDivertApi.Address);
                if (!WinDivertApi.Recv(_handle, buffer, Capacity, out var length, ref address))
                {
                    if (!_running) return;

                    var error = Marshal.GetLastWin32Error();
                    var consecutive = ++_consecutiveRecvFailures;
                    if (Redirector.IsRecvFailureFatal(error, consecutive))
                    {
                        _log($"[失败] 接管期间驱动不再收包（错误码 {error}，连续 {consecutive} 次）——现在又没人管了");
                        _running = false;
                        return;
                    }

                    Thread.Sleep(2);
                    continue;
                }

                _consecutiveRecvFailures = 0;

                if (ShouldDropPacket(buffer, length, address))
                {
                    Interlocked.Increment(ref _dropped);
                    continue;
                }

                Interlocked.Increment(ref _passed);
                WinDivertApi.Send(_handle, buffer, length, ref address);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>
    /// 一个包该不该丢。拆成纯函数（找主人、认不认得出都由外面传进来）是为了能写用例：
    /// 真去开驱动收包只有管理员、还得有流量，测不出「IPv4 偏移算错没」这种事。
    /// </summary>
    internal static bool ShouldDropPacket(
        IntPtr buffer,
        int length,
        bool isIPv6,
        Func<bool, byte, ushort, int> findPid,
        Func<int, bool> isClaude)
    {
        if (isIPv6)
        {
            if (!TcpPacket.TryReadIp6Transport(buffer, length, out var protocol6, out var offset)) return false;

            var srcPort6 = ReadU16(buffer, offset);
            var dstPort6 = ReadU16(buffer, offset + 2);
            if (Redirector.IsIPv6Dns(protocol6, dstPort6)) return false;

            var pid6 = findPid(true, protocol6, srcPort6);
            return ShouldDrop(pid6 != 0, pid6 != 0 && isClaude(pid6), isDns: false);
        }

        if (length < 20) return false;

        var versionAndHeader = Marshal.ReadByte(buffer, 0);
        if ((versionAndHeader >> 4) != 4) return false;

        var headerLength = (versionAndHeader & 0x0F) * 4;
        if (headerLength < 20 || length < headerLength + 4) return false;

        var protocol = Marshal.ReadByte(buffer, 9);
        if (protocol != 6 && protocol != 17) return false;

        var srcPort = ReadU16(buffer, headerLength);
        var dstPort = ReadU16(buffer, headerLength + 2);
        if (protocol == 17 && dstPort == 53) return false;

        var pid = findPid(false, protocol, srcPort);
        return ShouldDrop(pid != 0, pid != 0 && isClaude(pid), isDns: false);
    }

    private bool ShouldDropPacket(IntPtr buffer, int length, in WinDivertApi.Address address)
        => ShouldDropPacket(buffer, length, address.IsIPv6, FindPid, IsClaude);

    /// <summary>按本地端口反查主人：先查现成的表，查不到再强制刷一次（新连接慢一拍是常态）。</summary>
    private int FindPid(bool isIPv6, byte protocol, ushort srcPort)
    {
        if (isIPv6)
        {
            if (protocol == 6)
            {
                if (_processes.TryGetTcp6Pid(srcPort, out var tcp6, refreshOnMiss: false) ||
                    _processes.TryGetTcp6Pid(srcPort, out tcp6, refreshOnMiss: true)) return tcp6;
                return 0;
            }

            if (_processes.TryGetUdp6Pid(srcPort, out var udp6, refreshOnMiss: false) ||
                _processes.TryGetUdp6Pid(srcPort, out udp6, refreshOnMiss: true)) return udp6;
            return 0;
        }

        if (_processes.TryGetPid(srcPort, out var pid, refreshOnMiss: false, countUnknown: false) ||
            _processes.TryGetPid(srcPort, out pid, refreshOnMiss: true, countUnknown: false)) return pid;
        return 0;
    }

    private bool IsClaude(int pid)
    {
        var info = _processes.GetInfo(pid);
        return info is not null && ClaudeDetector.IsClaude(info.Value);
    }

    private static ushort ReadU16(IntPtr buffer, int offset)
    {
        var high = Marshal.ReadByte(buffer, offset);
        var low = Marshal.ReadByte(buffer, offset + 1);
        return (ushort)((high << 8) | low);
    }

    public void Dispose() => Stop();
}