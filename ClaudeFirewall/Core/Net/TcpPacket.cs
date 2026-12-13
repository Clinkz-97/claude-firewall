using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace ClaudeFirewall.Core.Net;

/// <summary>
/// 一条被改道的连接：客户端原来的四元组。
/// 关口把字节转给代理，回来时按这张表把地址改回去，客户端始终以为自己在跟对端说话。
/// </summary>
public readonly record struct Flow(
    uint ClientAddress,
    ushort ClientPort,
    uint OriginalAddress,
    ushort OriginalPort,
    string Program = "Claude");

/// <summary>解析出来的 IPv4 + TCP 头位置。</summary>
public readonly record struct ParsedTcp(
    int IpHeaderLength,
    int TcpOffset,
    uint SrcAddress,
    uint DstAddress,
    ushort SrcPort,
    ushort DstPort,
    byte Flags)
{
    public bool IsSyn => (Flags & 0x02) != 0;
    public bool IsAck => (Flags & 0x10) != 0;
    public bool IsRst => (Flags & 0x04) != 0;

    /// <summary>握手第一步：SYN 且不带 ACK。</summary>
    public bool IsConnectionStart => IsSyn && !IsAck;
}

/// <summary>只看 IP 头：判断这个包是不是分片、属于哪个协议、从哪到哪。</summary>
public readonly record struct ParsedIp(int HeaderLength, byte Protocol, uint SrcAddress, uint DstAddress);

/// <summary>
/// 改道用的纯函数：把包拆开看、把地址改掉。不碰驱动、不碰 socket，方便单测。
/// </summary>
public static class TcpPacket
{
    public static readonly uint Loopback = 0x7F000001; // 127.0.0.1

    /// <summary>IPv4 头：协议号、源和目的地址。分片包（非首片）返回 false。</summary>
    public static bool TryParseIp(ReadOnlySpan<byte> packet, int length, out ParsedIp parsed)
    {
        parsed = default;
        if (length < 20 || packet.Length < length) return false;
        if ((packet[0] >> 4) != 4) return false;

        var ihl = (packet[0] & 0x0F) * 4;
        if (ihl < 20 || length < ihl) return false;

        var fragment = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2));
        if ((fragment & 0x1FFF) != 0) return false;

        parsed = new ParsedIp(
            ihl,
            packet[9],
            BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(12, 4)),
            BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(16, 4)));
        return true;
    }

    /// <summary>读一个 TCP/UDP 头最前面的两个端口。</summary>
    public static void ReadPorts(ReadOnlySpan<byte> packet, int offset, out ushort srcPort, out ushort dstPort)
    {
        srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
        dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
    }
    /// <summary>只认 IPv4 + TCP；分片包、别的协议一律不认，交回给驱动原样放行。</summary>
    public static bool TryParse(ReadOnlySpan<byte> packet, int length, out ParsedTcp parsed)
    {
        parsed = default;
        if (length < 40 || packet.Length < length) return false;
        if ((packet[0] >> 4) != 4) return false;

        var ihl = (packet[0] & 0x0F) * 4;
        if (ihl < 20 || length < ihl + 20) return false;
        if (packet[9] != 6) return false;

        // 分片包不带完整 TCP 头，改不了，放行。
        var fragment = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2));
        if ((fragment & 0x1FFF) != 0) return false;

        var src = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(12, 4));
        var dst = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(16, 4));
        var sport = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ihl, 2));
        var dport = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ihl + 2, 2));
        var flags = packet[ihl + 13];

        parsed = new ParsedTcp(ihl, ihl, src, dst, sport, dport, flags);
        return true;
    }

    /// <summary>客户端 → 关口：源和目的都换成 127.0.0.1，目的端口换成关口端口。</summary>
    public static void RewriteToGateway(Span<byte> packet, in ParsedTcp t, ushort gatewayPort)
    {
        WriteAddresses(packet, t.TcpOffset, Loopback, Loopback);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(t.TcpOffset + 2, 2), gatewayPort);
    }

    /// <summary>关口 → 客户端：源改回真对端，目的改回客户端。</summary>
    public static void RewriteBackToClient(Span<byte> packet, in ParsedTcp t, in Flow flow)
    {
        WriteAddresses(packet, t.TcpOffset, flow.OriginalAddress, flow.ClientAddress);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(t.TcpOffset, 2), flow.OriginalPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(t.TcpOffset + 2, 2), flow.ClientPort);
    }

    /// <summary>把客户端的包改成能发回自己的一条：地址换成关口那头，端口换回客户端端口。</summary>
    public static void RewriteFromGateway(Span<byte> packet, in ParsedTcp t, in Flow flow, uint gatewayAddress, ushort gatewayPort)
    {
        WriteAddresses(packet, t.TcpOffset, gatewayAddress, flow.ClientAddress);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(t.TcpOffset, 2), gatewayPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(t.TcpOffset + 2, 2), flow.ClientPort);
    }

    private static void WriteAddresses(Span<byte> packet, int tcpOffset, uint src, uint dst)
    {
        BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(tcpOffset - 8, 4), src);
        BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(tcpOffset - 4, 4), dst);
    }

    public static string AddressToString(uint address)
        => $"{address >> 24 & 0xFF}.{address >> 16 & 0xFF}.{address >> 8 & 0xFF}.{address & 0xFF}";

    /// <summary>
    /// 从 IPv6 包里走到传输层，给出协议号（6=TCP / 17=UDP）和传输层头的偏移。
    ///
    /// 逐跳、路由、目的选项、分片、AH 这些扩展头要挨个跳过去：过去遇到扩展头就返回 false 直接放行，
    /// 等于「Claude 只要在 IPv6 包里加个扩展头就绕过整个关口」。
    /// 跳不过去（非首片、ESP 加密、头坏了）就返回 false，调用方照常放行但会记一笔，不再一声不响。
    /// </summary>
    public static bool TryReadIp6Transport(IntPtr buffer, int length, out byte protocol, out int transportOffset)
    {
        protocol = 0;
        transportOffset = 0;

        if (length < 40) return false;
        if ((Marshal.ReadByte(buffer, 0) >> 4) != 6) return false;

        var next = Marshal.ReadByte(buffer, 6);   // 固定头里的 Next Header
        var offset = 40;

        // 最多跳 6 个扩展头：正常包 0～2 个，给足余量又不至于被构造的链子绕住。
        for (var i = 0; i < 6; i++)
        {
            switch (next)
            {
                case 6:     // TCP
                case 17:    // UDP
                    if (length < offset + 4) return false;
                    protocol = next;
                    transportOffset = offset;
                    return true;

                case 0:     // 逐跳选项
                case 43:    // 路由
                case 60:    // 目的选项
                {
                    if (length < offset + 8) return false;
                    var headerLength = (Marshal.ReadByte(buffer, offset + 1) + 1) * 8;
                    next = Marshal.ReadByte(buffer, offset);
                    offset += headerLength;
                    break;
                }

                case 44:    // 分片头：只有首片带传输层头，后续片段没有端口可读
                {
                    if (length < offset + 8) return false;
                    var fragmentField = (Marshal.ReadByte(buffer, offset + 2) << 8) | Marshal.ReadByte(buffer, offset + 3);
                    if ((fragmentField & 0xFFF8) != 0) return false;
                    next = Marshal.ReadByte(buffer, offset);
                    offset += 8;
                    break;
                }

                case 51:    // AH：长度单位 4 字节，值要减 2
                {
                    if (length < offset + 8) return false;
                    var headerLength = (Marshal.ReadByte(buffer, offset + 1) + 2) * 4;
                    next = Marshal.ReadByte(buffer, offset);
                    offset += headerLength;
                    break;
                }

                default:
                    // ESP(50)、ICMPv6(58)、以及各种不认识的：没有端口可读，交回给调用方放行。
                    return false;
            }
        }

        return false;
    }
}