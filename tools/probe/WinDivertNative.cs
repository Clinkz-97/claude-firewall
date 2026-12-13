using System.Runtime.InteropServices;
using System.Text;

namespace Probe;

/// <summary>
/// WinDivert 2.2.2 的最小 P/Invoke 封装。只包探针用得上的五个函数。
/// 文档见 tools/windivert/WinDivert-2.2.2-A/doc/WinDivert.html
/// </summary>
internal static class WinDivertNative
{
    private const string Dll = "WinDivert.dll";

    public const int LayerNetwork = 0;
    public const int LayerNetworkForward = 1;
    public const int LayerFlow = 2;
    public const int LayerSocket = 3;

    /// <summary>WINDIVERT_ADDRESS 是 64 字节：8 字节时间戳 + 4 字节位域 + 4 字节保留 + 48 字节 union。</summary>
    [StructLayout(LayoutKind.Sequential, Size = 64)]
    public struct Address
    {
        public long Timestamp;
        public uint Flags;
        public uint Reserved;

        /// <summary>bit 0-7：层（0=网络层）。</summary>
        public readonly int Layer => (int)(Flags & 0xFF);

        /// <summary>bit 17：出站。</summary>
        public readonly bool Outbound => (Flags & (1u << 17)) != 0;

        /// <summary>bit 20：IPv6。</summary>
        public readonly bool IsIPv6 => (Flags & (1u << 20)) != 0;
    }

    [DllImport(Dll, SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr WinDivertOpen(
        [MarshalAs(UnmanagedType.LPStr)] string filter,
        int layer, short priority, ulong flags);

    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertRecv(
        IntPtr handle, IntPtr packet, uint packetLen, out uint recvLen, ref Address addr);

    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertSend(
        IntPtr handle, IntPtr packet, uint packetLen, out uint sendLen, ref Address addr);

    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertClose(IntPtr handle);

    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertHelperCalcChecksums(
        IntPtr packet, uint packetLen, ref Address addr, ulong flags);

    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertHelperParseIPv4Address(
        [MarshalAs(UnmanagedType.LPStr)] string addrStr, out uint addr);

    public static IntPtr Open(string filter)
    {
        // 优先级 0、标志 0：不排他、不开嗅探，只是普通地劫持。
        var handle = WinDivertOpen(filter, LayerNetwork, 0, 0);
        return handle == new IntPtr(-1) ? IntPtr.Zero : handle;
    }

    public static bool Recv(IntPtr handle, IntPtr packet, int capacity, out int length, ref Address addr)
    {
        var ok = WinDivertRecv(handle, packet, (uint)capacity, out var len, ref addr);
        length = (int)len;
        return ok;
    }

    public static bool Send(IntPtr handle, IntPtr packet, int length, ref Address addr)
    {
        return WinDivertSend(handle, packet, (uint)length, out _, ref addr);
    }

    public static bool CalcChecksums(IntPtr packet, int length, ref Address addr)
    {
        return WinDivertHelperCalcChecksums(packet, (uint)length, ref addr, 0);
    }

    public static uint ParseIPv4(string text)
    {
        if (!WinDivertHelperParseIPv4Address(text, out var value))
        {
            throw new ArgumentException("不是合法的 IPv4 地址：" + text);
        }

        return value;
    }

    public static bool Close(IntPtr handle) => WinDivertClose(handle);

    public static string LastError() => new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()).Message;
}
