using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace Probe;

/// <summary>
/// 第 0 阶段探针：回答一件事——能不能把一个 HTTPS 连接悄悄改道到本机某个端口，
/// 并且让客户端完全不知道（TLS 不破、证书照验）。
///
/// 做法：WinDivert 在网络层捕获出站的 443 连接，把源和目的都改成 127.0.0.1，
/// 目的端口换成探针自己的监听端口；探针接住这条连接，再真的连回原来的服务器转发字节。
/// 回来的包把源地址改回原来的服务器，客户端看到的仍然是「我和 xx.com:443 说话」。
///
/// 三条必须守住的纪律（第一版吃过亏）：
///   1. 只劫持目标站点的 IP，别碰整机 443——否则自己的会话、别人的下载全被卷进来；
///   2. 探针自己转发出去的连接必须放行，否则接住→再转发→又被接住，死循环；
///   3. 必须有总时长上限，出问题自己能停下来。
///
/// 跑起来要管理员权限（装驱动）。用法：Probe.exe [主机名]
/// </summary>
internal static class Program
{
    private const int ListenPort = 55001;
    private const int TargetPort = 443;
    private const int RelayPortMin = 56000;
    private const int RelayPortMax = 56999;

    private static readonly Dictionary<int, Flow> Flows = new();
    private static readonly HashSet<int> RelayPorts = new();
    private static readonly object Sync = new();

    private static volatile bool _running = true;
    private static int _intercepted;
    private static int _relayed;
    private static readonly object LogLock = new();
    private static readonly List<string> Log = new();

    private sealed class Flow
    {
        public byte[] OrigSrc { get; } = new byte[4];
        public byte[] OrigDst { get; } = new byte[4];
    }

    private static void Say(string line)
    {
        lock (LogLock)
        {
            Log.Add(line);
        }

        Console.WriteLine(line);
    }

    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("== Claude 防火墙 · 第 0 阶段探针 ==");

        if (!IsAdministrator())
        {
            Console.WriteLine("[失败] 需要管理员权限才能装网络过滤驱动。");
            return 2;
        }

        var host = args.Length > 0 ? args[0] : "www.baidu.com";
        var ips = ResolveIPv4(host);
        if (ips.Count == 0)
        {
            Console.WriteLine($"[失败] 解析不出 {host} 的 IPv4 地址，机器可能没网。");
            return 3;
        }

        Console.WriteLine($"目标站点：{host} → {string.Join(", ", ips)}");
        Console.WriteLine($"[纪律] 只劫持这几个地址的 443，其余流量一律不碰");

        var dstClause = string.Join(" or ", ips.Select(ip => $"ip.DstAddr == {ip}"));
        var filter = $"outbound and ip and tcp and (tcp.SrcPort == {ListenPort} or (tcp.DstPort == {TargetPort} and ({dstClause})))";
        Console.WriteLine($"过滤器：{filter}");

        var url = $"https://{host}/";

        // 基线必须在打开过滤器之前跑：WinDivert 一打开就开始拦截，那时候的流量会被扣住。
        var results = new List<(string Label, string Outcome, bool Ok)>
        {
            TryCurl("基线（真直连一次）", url, TimeSpan.FromSeconds(20)),
        };

        var handle = OpenWithRetry(filter);
        if (handle == IntPtr.Zero)
        {
            Console.WriteLine("[失败] WinDivert 驱动打不开，见上面的错误。");
            return 3;
        }

        Console.WriteLine("[通过] 驱动已加载，过滤器已挂上");

        var listener = new TcpListener(IPAddress.Loopback, ListenPort);
        try
        {
            listener.Start();
            Console.WriteLine($"[通过] 本机监听已就绪：127.0.0.1:{ListenPort}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[失败] 端口 {ListenPort} 起不来：{ex.Message}");
            WinDivertNative.Close(handle);
            return 3;
        }

        var divertThread = new Thread(() => DivertLoop(handle)) { IsBackground = true };
        divertThread.Start();
        var acceptThread = new Thread(() => AcceptLoop(listener)) { IsBackground = true };
        acceptThread.Start();

        Thread.Sleep(300);
        results.Add(TryCurl("经改道", url, TimeSpan.FromSeconds(20)));
        results.Add(TryCurl("再来一次", url, TimeSpan.FromSeconds(20)));

        Thread.Sleep(300);
        _running = false;
        WinDivertNative.Close(handle);
        listener.Stop();

        Console.WriteLine();
        Console.WriteLine("== 结果 ==");
        foreach (var (label, outcome, ok) in results)
        {
            Console.WriteLine($"{(ok ? "[通过]" : "[失败]")} {label} → {outcome}");
        }

        Console.WriteLine($"[信息] 接住的连接：{_intercepted}，成功转发：{_relayed}");

        var allOk = results.All(r => r.Ok);
        var redirected = _relayed > 0;
        Console.WriteLine();
        if (allOk && redirected)
        {
            Console.WriteLine("[结论] 能拦住、能改道、TLS 没破——这条路走得通。");
            return 0;
        }

        Console.WriteLine("[结论] 路还没走通，看上面的失败项。");
        return 4;
    }

    /// <summary>
    /// 这台机器上驱动第一次起不来会报「系统资源不足」（错误 1450），
    /// 隔一下再试就能起来，所以重试两次并记下来。
    /// </summary>
    private static IntPtr OpenWithRetry(string filter)
    {
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            var handle = WinDivertNative.Open(filter);
            if (handle != IntPtr.Zero)
            {
                if (attempt > 1) Say($"[通过] 第 {attempt} 次尝试才打开驱动");
                return handle;
            }

            Say($"[警告] 第 {attempt} 次打开驱动失败：{WinDivertNative.LastError()}");
            Thread.Sleep(800);
        }

        return IntPtr.Zero;
    }

    private static List<string> ResolveIPv4(string host)
    {
        try
        {
            return Dns.GetHostAddresses(host)
                .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                .Select(a => a.ToString())
                .Distinct()
                .ToList();
        }
        catch
        {
            return [];
        }
    }

    /// <summary>接住被改道的连接，连着真服务器转发字节。</summary>
    private static void AcceptLoop(TcpListener listener)
    {
        while (_running)
        {
            TcpClient client;
            try
            {
                client = listener.AcceptTcpClient();
            }
            catch
            {
                return;
            }

            var clientPort = ((IPEndPoint)client.Client.RemoteEndPoint!).Port;
            Flow? flow;
            lock (Sync)
            {
                Flows.TryGetValue(clientPort, out flow);
            }

            if (flow is null)
            {
                client.Close();
                continue;
            }

            Interlocked.Increment(ref _intercepted);
            var target = new IPEndPoint(new IPAddress(flow.OrigDst), TargetPort);
            ThreadPool.QueueUserWorkItem(_ => Relay(client, target));
        }
    }

    private static void Relay(TcpClient client, IPEndPoint target)
    {
        TcpClient? server = null;
        var localPort = 0;
        try
        {
            server = new TcpClient();
            localPort = BindRelayPort(server);
            server.Connect(target);
            Interlocked.Increment(ref _relayed);
            Say($"[改道] 接住一条 → {target}（本机中转端口 {localPort}）");

            using (client)
            using (server)
            {
                var a = client.GetStream();
                var b = server.GetStream();
                var t1 = a.CopyToAsync(b);
                var t2 = b.CopyToAsync(a);
                Task.WaitAny(t1, t2);
            }
        }
        catch (Exception ex)
        {
            client.Dispose();
            server?.Dispose();
            Say($"[警告] 转发到 {target} 失败：{ex.Message}");
        }
        finally
        {
            if (localPort > 0)
            {
                lock (Sync)
                {
                    RelayPorts.Remove(localPort);
                }
            }
        }
    }

    /// <summary>
    /// 先把端口占好、记进放行名单，再去连——这样探针自己发出的 SYN
    /// 在过滤器里就已经认得出来，不会被再次抓回来。
    /// </summary>
    private static int BindRelayPort(TcpClient client)
    {
        lock (Sync)
        {
            for (var port = RelayPortMin; port <= RelayPortMax; port++)
            {
                if (RelayPorts.Contains(port)) continue;
                try
                {
                    client.Client.Bind(new IPEndPoint(IPAddress.Any, port));
                    RelayPorts.Add(port);
                    return port;
                }
                catch (SocketException)
                {
                    // 被别的程序占了，换下一个
                }
            }
        }

        client.Client.Bind(new IPEndPoint(IPAddress.Any, 0));
        return ((IPEndPoint)client.Client.LocalEndPoint!).Port;
    }

    private static void DivertLoop(IntPtr handle)
    {
        const int Capacity = 65535;
        var buffer = Marshal.AllocHGlobal(Capacity);
        try
        {
            while (_running)
            {
                var addr = default(WinDivertNative.Address);
                if (!WinDivertNative.Recv(handle, buffer, Capacity, out var length, ref addr))
                {
                    if (!_running) return;
                    Thread.Sleep(5);
                    continue;
                }

                if (length < 40 || addr.IsIPv6)
                {
                    WinDivertNative.Send(handle, buffer, length, ref addr);
                    continue;
                }

                var bytes = new byte[length];
                Marshal.Copy(buffer, bytes, 0, length);

                if (!TryRewrite(bytes, length))
                {
                    WinDivertNative.Send(handle, buffer, length, ref addr);
                    continue;
                }

                Marshal.Copy(bytes, 0, buffer, length);
                WinDivertNative.CalcChecksums(buffer, length, ref addr);
                WinDivertNative.Send(handle, buffer, length, ref addr);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool TryRewrite(byte[] p, int length)
    {
        if ((p[0] >> 4) != 4) return false;

        var ihl = (p[0] & 0x0F) * 4;
        if (ihl < 20 || length < ihl + 20) return false;
        if (p[9] != 6) return false;

        var tcp = ihl;
        var sport = (p[tcp] << 8) | p[tcp + 1];
        var dport = (p[tcp + 2] << 8) | p[tcp + 3];
        var flags = p[tcp + 13];
        var syn = (flags & 0x02) != 0;
        var ack = (flags & 0x10) != 0;

        // 出去的：客户端 → 目标站点:443
        if (dport == TargetPort && sport != ListenPort)
        {
            // 探针自己转发用的连接，一律放行，否则死循环
            lock (Sync)
            {
                if (RelayPorts.Contains(sport)) return false;
            }

            Flow flow;
            lock (Sync)
            {
                if (!Flows.TryGetValue(sport, out flow!))
                {
                    if (!syn || ack) return false;
                    flow = new Flow();
                    Array.Copy(p, 12, flow.OrigSrc, 0, 4);
                    Array.Copy(p, 16, flow.OrigDst, 0, 4);
                    Flows[sport] = flow;
                }
            }

            p[12] = 127; p[13] = 0; p[14] = 0; p[15] = 1;
            p[16] = 127; p[17] = 0; p[18] = 0; p[19] = 1;
            p[tcp + 2] = (byte)(ListenPort >> 8);
            p[tcp + 3] = (byte)(ListenPort & 0xFF);
            return true;
        }

        // 回来的：探针 → 客户端，把源改回原来的服务器
        if (sport == ListenPort)
        {
            Flow? flow;
            lock (Sync)
            {
                Flows.TryGetValue(dport, out flow);
            }

            if (flow is null) return false;

            Array.Copy(flow.OrigDst, 0, p, 12, 4);
            Array.Copy(flow.OrigSrc, 0, p, 16, 4);
            p[tcp] = (byte)(TargetPort >> 8);
            p[tcp + 1] = (byte)(TargetPort & 0xFF);
            return true;
        }

        return false;
    }

    private static (string Label, string Outcome, bool Ok) TryCurl(string label, string url, TimeSpan timeout)
    {
        var psi = new ProcessStartInfo("curl.exe")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var a in new[] { "-sS", "-o", "NUL", "-w", "%{http_code} %{time_total} %{ssl_verify_result} %{remote_ip}", "--max-time", ((int)timeout.TotalSeconds).ToString(), url })
        {
            psi.ArgumentList.Add(a);
        }

        try
        {
            using var proc = Process.Start(psi)!;
            var output = proc.StandardOutput.ReadToEnd().Trim();
            var error = proc.StandardError.ReadToEnd().Trim();
            proc.WaitForExit((int)timeout.TotalMilliseconds + 5000);

            var parts = output.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var code = parts.FirstOrDefault() ?? "?";
            var total = parts.Length > 1 ? parts[1] : "?";
            var cert = parts.Length > 2 ? parts[2] : "?";
            var peer = parts.Length > 3 ? parts[3] : "?";
            var ok = proc.ExitCode == 0 && code.StartsWith('2');
            var outcome = ok
                ? $"HTTP {code}，用时 {total} 秒，证书校验 {cert}，对端 {peer}"
                : $"退出码 {proc.ExitCode}{(error.Length > 0 ? "：" + error : "")}";
            return (label, outcome, ok);
        }
        catch (Exception ex)
        {
            return (label, "跑不起来 curl：" + ex.Message, false);
        }
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
