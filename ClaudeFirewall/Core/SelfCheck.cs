using System.Net;
using System.Net.Sockets;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Core;

/// <summary>
/// 自检结论。
/// Inconclusive = 这次根本没测出结果（探针连都没连上、或者挑不到端口）：
/// 既不能说「拦住了」，也不能说「漏了」——两种情况都算把不确定说成确定。
/// </summary>
public sealed record SelfCheckResult(bool Passed, string Detail, DateTime Time, bool Inconclusive = false);

/// <summary>
/// 自检：拿工具自己的名义，往一个真实的外部地址连一次，看关口接不接得住。
///
/// 做法：先占一个本地端口，告诉改道器「这个端口算 Claude 的」，再用它去连
/// Anthropic 的地址。**判据不是「连不通」**——改道成功后客户端的 connect
/// 反而会成功（SYN-ACK 是关口回的），所以要看关口有没有记下这条连接。
/// 关口接住了＝规则在管；真连到外面去了＝还有别的路。
/// </summary>
public static class SelfCheck
{
    // 160.79.104.10 = api.anthropic.com 的地址之一，连得上不代表什么，要的是「这条连接被关口拿住」。
    private static readonly IPAddress Target = new(new byte[] { 160, 79, 104, 10 });
    private const int TargetPort = 443;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan HitWindow = TimeSpan.FromMilliseconds(1500);

    /// <param name="wasCaught">问关口：这个客户端端口，你接住过吗。</param>
    public static async Task<SelfCheckResult> RunAsync(
        Redirector redirector,
        Func<ushort, bool> wasCaught,
        Action<ushort> forget,
        CancellationToken ct)
    {
        var port = PickFreePort(out var error);
        if (port == 0)
        {
            return new SelfCheckResult(
                false,
                "自检没跑成：挑不到空闲端口（" + error + "）。这不算拦住，也不算漏了。",
                DateTime.Now,
                Inconclusive: true);
        }

        forget(port);
        redirector.AddSelfCheckPort(port);
        var connected = false;
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.Any, port));

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(Timeout);

            try
            {
                await socket.ConnectAsync(new IPEndPoint(Target, TargetPort), timeout.Token).ConfigureAwait(false);
                connected = true;
            }
            catch (OperationCanceledException)
            {
                // 没连上也不等于拦住了，交给下面的「关口有没有接住」来判。
            }
            catch (SocketException)
            {
                // 同上：被断开、被拒绝，都还要看关口记没记。
            }

            // 关口那边的记录是异步落下的，给它一点时间。
            var deadline = DateTime.UtcNow + HitWindow;
            while (DateTime.UtcNow < deadline)
            {
                if (wasCaught(port))
                {
                    return new SelfCheckResult(true, "拦住了：这次探针的连接被关口接住并断开。它测的是「关口在不在拦」，不等于每条 Claude 连接都被认出来了。", DateTime.Now);
                }

                await Task.Delay(100, CancellationToken.None).ConfigureAwait(false);
            }

            // 探针根本没连上外面：这次什么也没测出来。以前这里直接写「真的到了外面」，
            // 上游不可达、机器刚断网都会撞上，等于把「没测出来」说成「漏了」。
            if (!connected)
            {
                return new SelfCheckResult(
                    false,
                    "没测出来：这次探针连都没连上外面（可能是网络本身不通），既不能算拦住，也不能算漏了。过一会儿再点「自检一遍」。",
                    DateTime.Now,
                    Inconclusive: true);
            }

            return new SelfCheckResult(
                false,
                "没拦住：这次探针的连接真的到了外面，关口没接到。先别信任何「没漏」的说法，去看明细。",
                DateTime.Now);
        }
        finally
        {
            redirector.RemoveSelfCheckPort(port);
            forget(port);
        }
    }

    private static ushort PickFreePort(out string error)
    {
        error = string.Empty;
        try
        {
            using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            probe.Bind(new IPEndPoint(IPAddress.Any, 0));
            return (ushort)((IPEndPoint)probe.LocalEndPoint!).Port;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return 0;
        }
    }
}
