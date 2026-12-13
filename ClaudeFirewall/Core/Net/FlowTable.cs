using System.Collections.Concurrent;

namespace ClaudeFirewall.Core.Net;

/// <summary>
/// 正在改道的连接表：客户端端口 → 原来的四元组。
/// 关口接住一条连接时按客户端端口把目标查出来；回来时把地址改回去。
/// </summary>
public sealed class FlowTable
{
    private readonly ConcurrentDictionary<ushort, Flow> _flows = new();
    private readonly ConcurrentDictionary<ushort, long> _touched = new();

    public int Count => _flows.Count;

    /// <summary>新连接（SYN）登记；同一个端口重复握手就覆盖成新的目标。</summary>
    public void Upsert(in Flow flow)
    {
        _flows[flow.ClientPort] = flow;
        _touched[flow.ClientPort] = Environment.TickCount64;
    }

    public bool TryGet(ushort clientPort, out Flow flow) => _flows.TryGetValue(clientPort, out flow);

    public void Touch(ushort clientPort) => _touched[clientPort] = Environment.TickCount64;

    public void Remove(ushort clientPort)
    {
        _flows.TryRemove(clientPort, out _);
        _touched.TryRemove(clientPort, out _);
    }

    /// <summary>把超过两分钟没动静的连接清掉，防止表越涨越大。</summary>
    public int Sweep(TimeSpan idle)
    {
        var now = Environment.TickCount64;
        var removed = 0;
        foreach (var (port, stamp) in _touched)
        {
            if (now - stamp > (long)idle.TotalMilliseconds && _touched.TryRemove(port, out _))
            {
                _flows.TryRemove(port, out _);
                removed++;
            }
        }

        return removed;
    }
}
