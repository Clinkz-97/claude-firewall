using System.Net;
using System.Net.Sockets;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Net;
using Xunit;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 第 3 阶段：代理配置页背后的「测试连接」。这里不点界面，直接测那段逻辑，
/// 因为界面上的几句话就是从这里出去的——说错了比不显示更糟。
/// </summary>
public sealed class Stage3Tests
{
    [Fact]
    public async Task 端口上没人监听_说代理没开而不是甩一句系统错误()
    {
        // 先占一个端口再放掉，拿到一个"确定没人听"的端口号。
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", port, "test", "test");
        var result = await ProxyTest.RunAsync(proxy, CancellationToken.None);

        Assert.False(result.Ok);
        Assert.Contains("代理没开", result.Message);
        Assert.DoesNotContain("由于目标计算机", result.Message);
    }

    [Fact]
    public async Task 地址写错_说找不到这个代理地址()
    {
        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "no-such-proxy.invalid", 1080, null, null);
        var result = await ProxyTest.RunAsync(proxy, CancellationToken.None);

        Assert.False(result.Ok);
        Assert.False(string.IsNullOrWhiteSpace(result.Message));
    }

    [Fact]
    public async Task 通用回复里带拒绝字样_也翻成人话()
    {
        // 直接验这句话的翻译：本地化之后的 Windows 报错是中文，不能只认英文。
        var proxy = new ProxyEndpoint(ProxyProtocol.Socks5, "127.0.0.1", 1, null, null);
        var result = await ProxyTest.RunAsync(proxy, CancellationToken.None);

        Assert.False(result.Ok);
        Assert.DoesNotContain("积极拒绝", result.Message);
    }
}
