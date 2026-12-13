namespace ClaudeFirewall.Core;

/// <summary>
/// 看门狗那条计划任务的登记与撤除。
///
/// 单独拆出来是因为安装器要链接这个文件（安装包不引用主程序项目），
/// 而常驻看门狗本身要开驱动、要认进程，依赖重得多——安装器不该把那一整套拖进来。
/// </summary>
public static class WatchdogTask
{
    /// <summary>计划任务名。卸载时要按这个名字删掉。</summary>
    public const string TaskName = "ClaudeFirewall Watchdog";

    /// <summary>启动参数：进看门狗模式，不开主窗口。</summary>
    public const string WatchdogArg = "--watchdog";

    /// <summary>登记计划任务用的参数。和开机自启同一个写法（`schtasks`），不再多引一个依赖。</summary>
    public static string[] BuildCreateArguments(string exePath) => new[]
    {
        "/Create",
        "/TN", TaskName,
        "/TR", $"\"{exePath}\" {WatchdogArg}",
        "/SC", "ONLOGON",
        "/RL", "HIGHEST",
        "/F",
    };

    public static string[] BuildDeleteArguments() => new[] { "/Delete", "/TN", TaskName, "/F" };

    public static string[] BuildRunArguments() => new[] { "/Run", "/TN", TaskName };

    public static string[] BuildEndArguments() => new[] { "/End", "/TN", TaskName };

    /// <summary>安装时登记：登录就起，管理员权限；登记完立刻起一份，不用等下次登录。</summary>
    public static (bool Ok, string Detail) Ensure(string exePath)
    {
        var (code, output) = Autostart.Run(BuildCreateArguments(exePath));
        if (code != 0) return (false, "登记不上：" + FirstLine(output));

        var (runCode, runOutput) = Autostart.Run(BuildRunArguments());
        return runCode == 0
            ? (true, "已登记（登录时自动起），现在就拉起来了一份")
            : (false, "登记上了，但没起来：" + FirstLine(runOutput));
    }

    /// <summary>卸载时先撤掉：不然它会在卸载过程中把主程序又拉回来。</summary>
    public static (bool Ok, string Detail) Remove()
    {
        Autostart.Run(BuildEndArguments());

        var (code, output) = Autostart.Run(BuildDeleteArguments());
        if (code == 0) return (true, "看门狗计划任务已删");

        // 任务本来就不在（比如从没装过）也算撤干净了。
        var missing = output.Contains("不存在", StringComparison.Ordinal) ||
                      output.Contains("cannot find", StringComparison.OrdinalIgnoreCase);
        return missing ? (true, "本来就没有看门狗任务") : (false, "删不掉：" + FirstLine(output));
    }

    private static string FirstLine(string text)
    {
        var line = text.Replace("\r", string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        return string.IsNullOrWhiteSpace(line) ? "（没有输出）" : line.Trim();
    }
}
