using System.Diagnostics;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Core;

public sealed record ProxyTestResult(
    bool Ok,
    int LatencyMs,
    string? ExitAddress,
    string? Country,
    string? City,
    bool? Hosting,
    string Message);

/// <summary>
/// 「测试连接」：同时验两件事——
///   1) 这条代理能不能连到 Claude 的服务器（api.anthropic.com:443）——决定 Claude 能不能用；
///   2) 经它出去，外面看到的是谁（出口 IP）——决定确认屏上那个 IP 是不是它。
/// 只看第 1 条会把「能连但出口不对」的代理放过去，所以两条都测（R-008）。
/// </summary>
public static class ProxyTest
{
    // api.anthropic.com 的地址之一；走 IP 是为了不让本机可能被污染的 DNS 掺和进来。
    private static readonly uint AnthropicAddress = 0xA04F680A; // 160.79.104.10
    private const ushort AnthropicPort = 443;

    public static async Task<ProxyTestResult> RunAsync(ProxyEndpoint proxy, CancellationToken ct)
    {
        var watch = Stopwatch.StartNew();
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(12));

            using var upstream = await ProxyDialer.ConnectAsync(proxy, AnthropicAddress, AnthropicPort, timeout.Token)
                .ConfigureAwait(false);
            watch.Stop();
        }
        catch (OperationCanceledException)
        {
            return new ProxyTestResult(false, 0, null, null, null, null, "代理没回话（12 秒超时）。检查地址、端口，或者它挂了。");
        }
        catch (Exception ex)
        {
            return new ProxyTestResult(false, 0, null, null, null, null, Short(ex.Message));
        }

        var latency = (int)watch.ElapsedMilliseconds;
        var exit = await ExitProbe.RunAsync(proxy, ct).ConfigureAwait(false);

        if (!exit.Ok)
        {
            // 能连到 Anthropic，但查不到出口：先把「能连」这条好消息说清楚，别让人以为代理是坏的。
            return new ProxyTestResult(true, latency, null, null, null, null,
                "连得上 Claude 的服务器（" + latency + " ms），但没查到出口 IP：" + exit.Detail);
        }

        return new ProxyTestResult(true, latency, exit.Address, exit.Country, exit.City, exit.Hosting, "通了");
    }

    private static string Short(string message)
    {
        if (message.Contains("认证", StringComparison.Ordinal)) return message;
        if (message.Contains("SOCKS", StringComparison.OrdinalIgnoreCase)) return message;

        if (message.Contains("积极拒绝", StringComparison.Ordinal) ||
            message.Contains("Connection refused", StringComparison.OrdinalIgnoreCase))
        {
            return "代理没开：这个端口上没人接。检查地址和端口有没有填对。";
        }

        if (message.Contains("超时", StringComparison.Ordinal) ||
            message.Contains("timed out", StringComparison.OrdinalIgnoreCase))
        {
            return "代理没回话（超时）。它可能挂了，或者本机网络把它挡住了。";
        }

        if (message.Contains("找不到", StringComparison.Ordinal) ||
            message.Contains("not found", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("No such host", StringComparison.OrdinalIgnoreCase))
        {
            return "找不到这个代理地址，检查地址有没有写错。";
        }

        return message;
    }
}
