using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 0.9.1：验证原生 NtQueryInformationProcess(60) 命令行直读、QueryFullProcessImageNameW 路径读取、
/// 超 4KB 命令行扩容重试、非法 PID 容错，以及按表精刷在 IPv4/IPv6 回环上的正确性与微秒级延迟。
/// </summary>
public sealed class FastProcessLookupTests
{
    [Fact]
    public void 原生命令行直读_当前进程与非法PID不抛错且耗时远低于50ms()
    {
        var selfCmd = CommandLineReader.ReadCommandLineNativeByPid(Environment.ProcessId);
        Assert.False(string.IsNullOrWhiteSpace(selfCmd));

        // 连续 20 次原生直读（绕过缓存）应只需几毫秒，绝不退回 WMI 的 300ms/次。
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 20; i++)
        {
            var c = CommandLineReader.ReadCommandLineNativeByPid(Environment.ProcessId);
            Assert.Equal(selfCmd, c);
        }

        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds < 200, $"20 次原生直读耗时过长：{sw.ElapsedMilliseconds}ms");

        Assert.Null(CommandLineReader.ReadCommandLineNativeByPid(0));
        Assert.Null(CommandLineReader.ReadCommandLineNativeByPid(-1));
        Assert.Null(CommandLineReader.ReadCommandLineNativeByPid(int.MaxValue));
        Assert.Null(CommandLineReader.TryRead(int.MaxValue, "node.exe", startTicks: 12345));
    }

    [Fact]
    public void 原生命令行直读_超4KB长命令行自动扩容读全()
    {
        // 构造超过 InitialBufferBytes(4096) 的命令行（约 5200 字节 UTF-16），验证自动扩容分支。
        var pad = new string('A', 2600);
        const string tailMarker = "CF_LONG_CMD_TAIL_091";
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/c \"rem {pad} {tailMarker} & ping -n 10 127.0.0.1 >nul\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        });

        Assert.NotNull(proc);
        try
        {
            var cmd = CommandLineReader.ReadCommandLineNativeByPid(proc!.Id);
            Assert.False(string.IsNullOrWhiteSpace(cmd));
            Assert.Contains(tailMarker, cmd!, StringComparison.Ordinal);

            var table = new ProcessTable();
            var info = table.GetInfo(proc.Id);
            Assert.NotNull(info);
            Assert.Equal("cmd.exe", info.Value.Name, ignoreCase: true);
            Assert.False(string.IsNullOrWhiteSpace(info.Value.Path));
            Assert.True(info.Value.StartTicks > 0);
        }
        finally
        {
            try { if (!proc!.HasExited) proc.Kill(entireProcessTree: true); } catch { }
        }
    }

    [Fact]
    public void 进程表查真实Node进程_单次GetInfo含命令行毫秒级完成且支持缓存与出生时间核验()
    {
        // 如果测试机装了 node，用真实 node.exe 测整条 Claude CLI 识别链路；未装则退用当前进程测 GetInfo。
        var nodeExe = TryFindNodeExe();
        if (nodeExe is null)
        {
            var table = new ProcessTable();
            var selfInfo = table.GetInfo(Environment.ProcessId);
            Assert.NotNull(selfInfo);
            Assert.True(selfInfo.Value.StartTicks > 0);
            Assert.False(string.IsNullOrWhiteSpace(selfInfo.Value.Path));
            return;
        }

        const string marker = "--cf-fast-node-marker-091";
        using var nodeProc = Process.Start(new ProcessStartInfo
        {
            FileName = nodeExe,
            Arguments = $"-e \"setTimeout(()=>{{}}, 15000)\" {marker}",
            UseShellExecute = false,
            CreateNoWindow = true,
        });

        Assert.NotNull(nodeProc);
        try
        {
            var table = new ProcessTable();
            var sw = Stopwatch.StartNew();
            var first = table.GetInfo(nodeProc!.Id);
            sw.Stop();

            Assert.NotNull(first);
            Assert.Equal("node.exe", first.Value.Name, ignoreCase: true);
            Assert.EndsWith("node.exe", first.Value.Path ?? string.Empty, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(marker, first.Value.CommandLine ?? string.Empty, StringComparison.Ordinal);
            Assert.True(first.Value.StartTicks > 0);
            // 原 WMI 需要 300–759ms；原生内核接口冷查也应远低于 100ms。
            Assert.True(sw.ElapsedMilliseconds < 100, $"冷查真实 node 进程耗时过长：{sw.ElapsedMilliseconds}ms");

            // 二次命中缓存 + 出生时间一致
            var second = table.GetInfo(nodeProc.Id);
            Assert.NotNull(second);
            Assert.Equal(first.Value.StartTicks, second.Value.StartTicks);
            Assert.Equal(first.Value.CommandLine, second.Value.CommandLine);
            Assert.False(ClaudeDetector.IsClaude(first.Value));
            Assert.False(ClaudeDetector.IsUnidentifiedNonClaudeNode(first.Value));
        }
        finally
        {
            try { if (!nodeProc!.HasExited) nodeProc.Kill(entireProcessTree: true); } catch { }
        }
    }

    [Fact]
    public void 进程表按表精刷_能精确命中本机IPv4与IPv6回环监听端口()
    {
        var table = new ProcessTable();
        using var v4 = new TcpListener(IPAddress.Loopback, 0);
        v4.Start();
        var port4 = (ushort)((IPEndPoint)v4.LocalEndpoint).Port;

        using var v6 = new TcpListener(IPAddress.IPv6Loopback, 0);
        v6.Start();
        var port6 = (ushort)((IPEndPoint)v6.LocalEndpoint).Port;

        Assert.True(table.TryGetPid(port4, out var pid4, refreshOnMiss: true, countUnknown: false));
        Assert.Equal(Environment.ProcessId, pid4);

        Assert.True(table.TryGetListeningPid(TcpPacket.Loopback, port4, out var listenPid4, refreshOnMiss: true));
        Assert.Equal(Environment.ProcessId, listenPid4);

        Assert.True(table.TryGetTcp6Pid(port6, out var pid6, refreshOnMiss: true));
        Assert.Equal(Environment.ProcessId, pid6);
    }

    private static string? TryFindNodeExe()
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var candidate = Path.Combine(dir.Trim(), "node.exe");
                if (File.Exists(candidate)) return candidate;
            }
            catch
            {
            }
        }

        return null;
    }
}
