using System.Diagnostics;
using System.IO;

namespace ClaudeFirewall.Core;

/// <summary>开机自启的现状。</summary>
public sealed record AutostartState(bool Enabled, string Detail);

/// <summary>
/// 开机自启走「任务计划程序」而不是注册表 Run 键：
/// 这个程序必须以管理员权限启动才能挂网络过滤器，而 Run 键起的进程提不了权。
/// 用管理员跑一次 schtasks，把这个任务注册成「登录时以最高权限运行」，之后开机不用再点 UAC。
/// </summary>
public static class Autostart
{
    public const string TaskName = "ClaudeFirewall";

    /// <summary>登录后等 20 秒再起：别和系统刚启动时那一堆东西抢。</summary>
    private const string Delay = "0000:20";

    public static AutostartState Query()
    {
        var (code, _) = Run(["/Query", "/TN", TaskName]);
        return code == 0
            ? new AutostartState(true, "任务计划程序里在，开机自动起（最高权限）")
            : new AutostartState(false, "还没登记开机自启");
    }

    public static AutostartState Enable(string? exePath = null)
    {
        var exe = exePath ?? Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
        {
            return new AutostartState(false, "找不到自己的程序路径，没法登记开机自启");
        }

        var (code, output) = Run(BuildCreateArguments(exe));
        if (code != 0)
        {
            return new AutostartState(false, "登记开机自启失败：" + FirstLine(output));
        }

        return new AutostartState(true, "任务计划程序里在，开机自动起（最高权限）");
    }

    public static AutostartState Disable()
    {
        // 任务本来就不在：也算关成功了，别拿这个吓用户。
        var (code, output) = Run(["/Delete", "/TN", TaskName, "/F"]);
        if (code != 0 && !output.Contains("不存在", StringComparison.OrdinalIgnoreCase) &&
            !output.Contains("cannot find", StringComparison.OrdinalIgnoreCase))
        {
            return new AutostartState(true, "撤开机自启失败：" + FirstLine(output));
        }

        return new AutostartState(false, "关了：开机不会自己起来（要手动打开工具）");
    }

    /// <summary>拼 schtasks 的参数。单独拿出来是为了能测——不用真去建一个计划任务。</summary>
    public static string[] BuildCreateArguments(string exePath) =>
    [
        "/Create",
        "/TN", TaskName,
        "/TR", $"\"{exePath}\"",
        "/SC", "ONLOGON",
        "/RL", "HIGHEST",
        "/DELAY", Delay,
        "/F",
    ];

    internal static (int Code, string Output) Run(string[] args)
    {
        var info = new ProcessStartInfo("schtasks.exe")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WindowStyle = ProcessWindowStyle.Hidden,
        };

        foreach (var arg in args) info.ArgumentList.Add(arg);

        try
        {
            using var process = Process.Start(info);
            if (process is null) return (-1, "schtasks 起不来");

            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(15_000))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return (-1, "schtasks 超时（15 秒没回话）");
            }

            return (process.ExitCode, (stdout.Result + stderr.Result).Trim());
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    private static string FirstLine(string text)
    {
        var line = text.Split('\n', '\r')
            .Select(l => l.Trim())
            .FirstOrDefault(l => l.Length > 0);
        return string.IsNullOrEmpty(line) ? "没有返回原因" : line;
    }
}
