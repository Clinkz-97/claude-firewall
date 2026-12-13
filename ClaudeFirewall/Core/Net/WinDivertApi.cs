using System.ComponentModel;
using System.Runtime.InteropServices;

namespace ClaudeFirewall.Core.Net;

/// <summary>
/// WinDivert 2.2.2 的最小封装。只包这里用得上的五个函数。
/// 文档在 tools/windivert/WinDivert-2.2.2-A/doc/WinDivert.html。
/// </summary>
public static class WinDivertApi
{
    private const string Dll = "WinDivert.dll";

    public const int LayerNetwork = 0;

    /// <summary>WINDIVERT_ADDRESS 是 64 字节：8 时间戳 + 4 位域 + 4 保留 + 48 union。</summary>
    [StructLayout(LayoutKind.Sequential, Size = 64)]
    public struct Address
    {
        public long Timestamp;
        public uint Flags;
        public uint Reserved;

        /// <summary>bit 0-7：层。</summary>
        public readonly int Layer => (int)(Flags & 0xFF);

        /// <summary>bit 17：出站。</summary>
        public readonly bool Outbound => (Flags & (1u << 17)) != 0;

        /// <summary>bit 20：IPv6。</summary>
        public readonly bool IsIPv6 => (Flags & (1u << 20)) != 0;
    }

    [DllImport(Dll, SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr WinDivertOpen(
        [MarshalAs(UnmanagedType.LPStr)] string filter, int layer, short priority, ulong flags);

    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertRecv(
        IntPtr handle, IntPtr packet, uint packetLen, out uint recvLen, ref Address addr);

    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertSend(
        IntPtr handle, IntPtr packet, uint packetLen, out uint sendLen, ref Address addr);

    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertClose(IntPtr handle);

    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertShutdown(IntPtr handle, int how);

    /// <summary>WINDIVERT_SHUTDOWN_BOTH：收发都停。</summary>
    public const int ShutdownBoth = 3;

    /// <summary>
    /// 让正阻塞在 Recv 上的线程立刻醒过来。
    /// 只 Close 不保险：文档承诺能中止阻塞调用的是 Shutdown，Close 只说句柄被释放。
    /// 不先 Shutdown 的话，旧线程可能在新句柄装好之后才拿到失败返回，把新句柄判死。
    /// </summary>
    public static bool Shutdown(IntPtr handle, int how = ShutdownBoth)
        => handle != IntPtr.Zero && WinDivertShutdown(handle, how);

    /// <summary>让驱动重算 IP 头和 TCP 头的校验和——改过地址不重算，包会被对端丢掉。</summary>
    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertHelperCalcChecksums(
        IntPtr packet, uint packetLen, ref Address addr, ulong flags);

    /// <summary>
    /// 打开过滤器。这台机器上驱动第一次起不来会报「系统资源不足」（1450），
    /// 隔一下重试就能起来，所以这里重试三次，并把每次的错记进返回信息。
    /// </summary>
    public static IntPtr OpenWithRetry(string filter, out string log, int attempts = 3)
    {
        var lines = new List<string>();
        for (var i = 1; i <= attempts; i++)
        {
            var handle = WinDivertOpen(filter, LayerNetwork, 0, 0);
            if (handle != IntPtr.Zero)
            {
                if (i > 1) lines.Add($"第 {i} 次尝试才打开驱动");
                log = string.Join("；", lines);
                return handle;
            }

            lines.Add($"第 {i} 次打开驱动失败：{LastError()}");
            if (i < attempts) Thread.Sleep(800);
        }

        log = string.Join("；", lines);
        return IntPtr.Zero;
    }

    public static bool Recv(IntPtr handle, IntPtr packet, int capacity, out int length, ref Address addr)
    {
        var ok = WinDivertRecv(handle, packet, (uint)capacity, out var len, ref addr);
        length = (int)len;
        return ok;
    }

    public static bool Send(IntPtr handle, IntPtr packet, int length, ref Address addr)
        => WinDivertSend(handle, packet, (uint)length, out _, ref addr);

    public static bool CalcChecksums(IntPtr packet, int length, ref Address addr)
        => WinDivertHelperCalcChecksums(packet, (uint)length, ref addr, 0);

    public static bool Close(IntPtr handle) => handle != IntPtr.Zero && WinDivertClose(handle);

    public static string LastError() => new Win32Exception(Marshal.GetLastWin32Error()).Message;
}
