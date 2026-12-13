using System;
using System.Collections.Generic;

namespace ClaudeFirewall.Core;

/// <summary>
/// 同一件事反复发生时只留一条记录，次数写在那一条里面（就地往上加），不再隔一会儿补一句。
///
/// 为什么要有它：Claude 桌面版里的客服组件（Intercom）会一直重连
/// `nexus-websocket-a.intercom.io`，代理那边每次都把它掐掉，于是日志每 1–2 秒就多一条
/// 「[拒绝] … 代理没通」和一条「[查看] … 域名=nexus-websocket-a.intercom.io」，一天一万七千多条，
/// 明细首页几乎全是它。判断逻辑一个字没改，只是同一件事不再重复写。
///
/// 所以这里只回答两件事：
/// 这次是第一次（该新写一条），还是又发生了（去把已有的那条次数加一）。
///
/// 窗口 10 分钟：同一个 key 静默超过 10 分钟再出现，就当新的一件事、重新记第一次。
/// </summary>
internal sealed class RepeatGuard
{
    internal enum Decision
    {
        /// <summary>第一次见到（或隔了窗口又出现）：新写一条。</summary>
        Log,

        /// <summary>窗口内又来了：不新写，把已有那条的次数改成 count。</summary>
        Repeat
    }

    internal static readonly TimeSpan Window = TimeSpan.FromMinutes(10);

    /// <summary>键的上限：正常机器上不会有这么多不同的事，满了就清掉最旧的一半，保证内存有顶。</summary>
    private const int MaxEntries = 200;

    private sealed class Entry
    {
        public long LastTicks;
        public int Count;
    }

    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly object _sync = new();

    /// <summary>问一句「这次要不要新写一条」。count 是这件事从第一次到现在的总次数（含这一次）。</summary>
    internal Decision Check(string key, long nowTicks, out int count)
    {
        lock (_sync)
        {
            if (!_entries.TryGetValue(key, out var entry) || IsStale(entry, nowTicks))
            {
                if (entry is null && _entries.Count >= MaxEntries) Prune(nowTicks);
                _entries[key] = new Entry { LastTicks = nowTicks, Count = 1 };
                count = 1;
                return Decision.Log;
            }

            entry.LastTicks = nowTicks;
            entry.Count++;
            count = entry.Count;
            return Decision.Repeat;
        }
    }

    internal int Size
    {
        get
        {
            lock (_sync) return _entries.Count;
        }
    }

    private static bool IsStale(Entry entry, long nowTicks)
        => nowTicks - entry.LastTicks > (long)Window.TotalMilliseconds;

    private void Prune(long nowTicks)
    {
        var stale = new List<string>();
        foreach (var pair in _entries)
        {
            if (IsStale(pair.Value, nowTicks)) stale.Add(pair.Key);
        }

        foreach (var key in stale) _entries.Remove(key);
        if (_entries.Count < MaxEntries) return;

        // 还是满的：按「最久没动」扔掉一半，宁可多记一次也不让字典无限长。
        var ordered = new List<KeyValuePair<string, Entry>>(_entries);
        ordered.Sort((a, b) => a.Value.LastTicks.CompareTo(b.Value.LastTicks));
        for (var i = 0; i < ordered.Count / 2; i++) _entries.Remove(ordered[i].Key);
    }
}
