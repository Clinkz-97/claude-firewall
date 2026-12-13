using System.Diagnostics;
using System.IO;

namespace ClaudeFirewall.Core;

/// <summary>
/// 兜底规则做完之后的状态。Known=false 表示「压根没问出来」（PowerShell 起不来 / 报错）——
/// 这时 Enabled=false 绝不能当成「已经撤掉了」，否则卸载会在规则还在的情况下把程序删掉。
/// </summary>
public sealed record FallbackState(bool Enabled, int RuleCount, string Detail, bool Known = true, bool Retired = false);

/// <summary>
/// 兜底规则（R-003）的历史与现状。
///
/// 原来：用 Windows 防火墙给 Claude 的每个程序加「出站一律拦」的规则，指望工具没起来时
/// 系统自己兜着。这条路走不通：Windows 在「连接建立那一刻」按程序 + 目的地判定，
/// 这条 Block 规则连 Claude 去 127.0.0.1:43871 的那次 connect 也一起判死（改道是把包改写后重注入，
/// 连接在上层看来还是连公网），结果是工具明明在跑、Claude 整页报 ERR_NETWORK_ACCESS_DENIED。
/// 也就是说「按程序拦」和「改道到本机关口」在同一个程序上不能共存。
///
/// 现在：不再写静态规则；工具不在时由常驻看门狗（<see cref="Watchdog"/>）接管，它盯着主程序的
/// 进程句柄，主程序一没就立刻开始丢 Claude 的包。
/// 本类现在只保留两件事：撤掉旧版本写进去的规则、报告系统里还剩几条。
/// </summary>
public static class NetworkRules
{
    private const string Prefix = "ClaudeFirewall 拦截";

    /// <summary>停用之后统一用这句话解释——界面、安装摘要、日志都引用它，免得各处说法不一。</summary>
    internal const string RetiredDetail =
        "静态兜底规则已停用：它会把 Claude 拦在自己的关口外面；工具不在时改由看门狗立刻接管";

    /// <summary>找 Claude Desktop 的可执行文件（安装目录固定，升级换版本也不换目录名）。</summary>
    public static IReadOnlyList<string> FindClaudePrograms()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var candidates = new List<string>
        {
            Path.Combine(local, "AnthropicClaude"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "AnthropicClaude"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "AnthropicClaude"),
        };

        var found = new List<string>();
        foreach (var dir in candidates)
        {
            try
            {
                if (!Directory.Exists(dir)) continue;
                foreach (var exe in Directory.EnumerateFiles(dir, "*.exe", SearchOption.AllDirectories))
                {
                    // 只拦主程序，别把更新器、卸载器也拦了（拦了反而没法更新/卸载）。
                    var name = Path.GetFileNameWithoutExtension(exe);
                    if (name.Contains("unins", StringComparison.OrdinalIgnoreCase)) continue;
                    if (name.Contains("update", StringComparison.OrdinalIgnoreCase)) continue;
                    found.Add(exe);
                }
            }
            catch
            {
                // 某个目录读不了不影响别的目录。
            }
        }

        return found.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Claude Desktop 默认装在这几个位置。规则可以先写好——文件还不存在也照样生效，装上了立刻挡住。</summary>
    public static IReadOnlyList<string> CanonicalPrograms()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        return new[]
        {
            Path.Combine(local, "AnthropicClaude", "claude.exe"),
            Path.Combine(pf, "AnthropicClaude", "claude.exe"),
            Path.Combine(pf86, "AnthropicClaude", "claude.exe"),
        };
    }

    /// <summary>
    /// 安装时调用。**不再写静态规则，只负责把旧版本写进去的撤干净。**
    /// 按程序拦（Block）和改道到本机关口在同一程序上不能共存——
    /// Windows 在连接建立那一刻判定，Block 连「去关口」那次 connect 一起判死，
    /// 结果工具在跑、Claude 整页 ERR_NETWORK_ACCESS_DENIED。tool 不在时改由看门狗接管。
    /// </summary>
    public static FallbackState Apply(IReadOnlyList<string>? programs = null)
    {
        _ = programs;   // 留着这个参数只为不大改调用方；现在写不出任何规则了。
        var cleared = Remove();
        if (!cleared.Known)
        {
            return new FallbackState(false, cleared.RuleCount,
                "撤旧静态规则时没查清：" + cleared.Detail, Known: false);
        }

        if (cleared.Enabled)
        {
            return new FallbackState(true, cleared.RuleCount,
                $"系统里还剩 {cleared.RuleCount} 条旧静态规则没撤掉——它们可能把 Claude 拦在关口外面，请重装一次安装包再来一次");
        }

        return new FallbackState(false, 0, RetiredDetail, Known: true, Retired: true);
    }

    /// <summary>
    /// 商店版（WindowsApps 下的 Claude_*）也算装了。静态规则管不到它，但不能因此说「Claude 没装」——
    /// 这台机器上就装的是商店版，安装屏幕上写「还没装」是骗人的。
    /// </summary>
    public static bool IsStoreVersionInstalled()
    {
        try
        {
            var windowsApps = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
            if (!Directory.Exists(windowsApps)) return false;
            foreach (var dir in Directory.EnumerateDirectories(windowsApps))
            {
                var name = Path.GetFileName(dir);
                if (name.StartsWith("Claude_", StringComparison.OrdinalIgnoreCase)) return true;
            }
        }
        catch
        {
            // 读不了就按没装算（这条只影响一句话的说法，不影响规则本身）。
        }

        return false;
    }

    /// <summary>撤掉全部兜底规则。卸载第一步就是它。</summary>
    public static FallbackState Remove()
    {
        var result = RunPowerShell(
            $"Get-NetFirewallRule -DisplayName '{Escape(Prefix)}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue");
        if (result.Code != 0)
        {
            return new FallbackState(false, 0, "撤兜底规则失败：" + FirstLine(result.Output), Known: false);
        }

        return Query();
    }

    /// <summary>看看现在有几条。</summary>
    public static FallbackState Query()
    {
        var result = RunPowerShell(
            $"(Get-NetFirewallRule -DisplayName '{Escape(Prefix)}*' -ErrorAction SilentlyContinue | Measure-Object).Count");
        if (result.Code != 0)
        {
            return new FallbackState(false, 0, "查兜底规则失败：" + FirstLine(result.Output), Known: false);
        }

        var text = result.Output.Trim();
        var count = int.TryParse(text, out var n) ? n : 0;
        return count > 0
            ? new FallbackState(true, count,
                $"系统里还有 {count} 条按程序拦的旧静态规则（0.8.6/0.8.7 写的）——它们可能把 Claude 拦在关口外面，重装一次安装包会撤掉")
            : new FallbackState(false, 0, RetiredDetail, Known: true, Retired: true);
    }

    private static string Escape(string text) => text.Replace("'", "''");

    private static string ShortHash(string text)
    {
        var hash = 0;
        foreach (var ch in text.ToUpperInvariant()) hash = (hash * 31 + ch) & 0x7FFFFFF;
        return hash.ToString("X");
    }

    private static (int Code, string Output) RunPowerShell(string script)
    {
        var info = new ProcessStartInfo("powershell.exe")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WindowStyle = ProcessWindowStyle.Hidden,
        };

        info.ArgumentList.Add("-NoProfile");
        info.ArgumentList.Add("-NonInteractive");
        info.ArgumentList.Add("-ExecutionPolicy");
        info.ArgumentList.Add("Bypass");
        info.ArgumentList.Add("-Command");
        info.ArgumentList.Add(script);

        try
        {
            using var process = Process.Start(info);
            if (process is null) return (-1, "powershell 起不来");
            // 先挂异步读、再等退出：原来「先 ReadToEnd 再 WaitForExit」等于超时永远不生效，命令卡住就一起卡住。
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(30_000))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return (-1, "powershell 超时（30 秒没回话），可能被安全软件拦住了");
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
        var line = text.Split('\n', '\r').Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0);
        return string.IsNullOrEmpty(line) ? "没有返回原因" : line;
    }
}
