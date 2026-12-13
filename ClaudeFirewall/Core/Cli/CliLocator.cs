using System.IO;
using System.Text.Json;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Core.Cli;

/// <summary>某一种装法认出来的一处 Claude CLI。</summary>
/// <param name="Kind">装法：npm / native / winget / scoop / manual。</param>
/// <param name="EntryPath">外面敲的那个入口（claude.cmd、claude.exe）。</param>
/// <param name="ScriptPath">真正跑起来的脚本（npm 装法下是 cli.js），命令行里认它。</param>
/// <param name="Source">从哪儿找到的，界面上要给用户看。</param>
/// <param name="Version">能读到版本号就读。</param>
public sealed record CliInstall(string Kind, string EntryPath, string? ScriptPath, string Source, string? Version);

/// <summary>
/// 一次扫描的结果。认 CLI 要靠它：命令行里出现这些脚本路径，才算 Claude CLI。
/// </summary>
public sealed class CliScan
{
    public static readonly CliScan Empty = new([], null, DateTime.MinValue);

    public CliScan(IReadOnlyList<CliInstall> installs, string? error, DateTime time)
    {
        Installs = installs;
        Error = error;
        Time = time;
    }

    public IReadOnlyList<CliInstall> Installs { get; }
    public string? Error { get; }
    public DateTime Time { get; }

    public bool Found => Installs.Count > 0;
}

/// <summary>
/// 自己去找 Claude CLI 装在哪：不让用户填路径（R-002，用户要「自动检测」）。
/// 找完只当线索用，真正认一条连接还得看命令行里挂的是不是这里的脚本。
/// </summary>
public static class CliLocator
{
    /// <summary>npm 包名，新版就是这个（老版叫 claude-code）。</summary>
    private const string NpmScope = "@anthropic-ai";

    private const string NpmPackage = "claude-code";

    public static CliScan Scan(string? manualPath)
    {
        var installs = new List<CliInstall>();
        var problems = new List<string>();

        try
        {
            if (!string.IsNullOrWhiteSpace(manualPath))
            {
                var add = FromManual(manualPath!);
                if (add is null) problems.Add("你指定的位置没找到文件");
                else installs.Add(add);
            }

            foreach (var dir in SearchPathDirectories())
            {
                TryAddFromDirectory(dir, "PATH", installs);
            }

            foreach (var root in NpmRoots())
            {
                TryAddNpm(root, installs);
            }

            TryAddLocalBin(installs);
            TryAddWinget(installs);
            TryAddScoop(installs);
        }
        catch (Exception ex)
        {
            problems.Add(ex.Message);
            return new CliScan(installs, string.Join("；", problems), DateTime.Now);
        }

        return new CliScan(Dedupe(installs), problems.Count == 0 ? null : string.Join("；", problems), DateTime.Now);
    }

    private static List<CliInstall> Dedupe(List<CliInstall> installs)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<CliInstall>();
        foreach (var item in installs)
        {
            var key = item.ScriptPath ?? item.EntryPath;
            if (seen.Add(key)) result.Add(item);
        }

        return result;
    }

    private static CliInstall? FromManual(string path)
    {
        if (!File.Exists(path)) return null;
        var dir = System.IO.Path.GetDirectoryName(path) ?? path;
        var script = path.EndsWith(".js", StringComparison.OrdinalIgnoreCase) ? path : null;
        return new CliInstall("manual", path, script, "你指定的位置", ReadVersionFrom(dir));
    }

    private static IEnumerable<string> SearchPathDirectories()
    {
        var path = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var raw in path.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string dir;
            try
            {
                dir = Environment.ExpandEnvironmentVariables(raw).Trim('"');
            }
            catch
            {
                continue;
            }

            if (dir.Length > 0 && Directory.Exists(dir)) yield return dir;
        }
    }

    private static void TryAddFromDirectory(string dir, string source, List<CliInstall> installs)
    {
        foreach (var name in new[] { "claude.cmd", "claude.exe", "claude.ps1", "claude" })
        {
            string full;
            try
            {
                full = System.IO.Path.Combine(dir, name);
            }
            catch
            {
                continue;
            }

            if (!File.Exists(full)) continue;

            // claude.cmd 只是个壳，真正跑的是同目录或 node_modules 里的 cli.js。
            var script = FindScriptNear(full);
            installs.Add(new CliInstall("native", full, script, source, ReadVersionFrom(System.IO.Path.GetDirectoryName(full) ?? dir)));
            return;
        }
    }

    /// <summary>npm 的全局根目录：%APPDATA%\npm\node_modules 这类。</summary>
    private static IEnumerable<string> NpmRoots()
    {
        var roots = new List<string>();
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (!string.IsNullOrEmpty(appData))
        {
            roots.Add(System.IO.Path.Combine(appData, "npm", "node_modules"));
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrEmpty(programFiles))
        {
            roots.Add(System.IO.Path.Combine(programFiles, "nodejs", "node_modules"));
        }

        foreach (var dir in SearchPathDirectories())
        {
            if (dir.EndsWith(@"\npm", StringComparison.OrdinalIgnoreCase) ||
                dir.EndsWith(@"\node_modules", StringComparison.OrdinalIgnoreCase))
            {
                roots.Add(dir.EndsWith(@"\node_modules", StringComparison.OrdinalIgnoreCase)
                    ? dir
                    : System.IO.Path.Combine(dir, "node_modules"));
            }
        }

        foreach (var root in roots)
        {
            if (Directory.Exists(root)) yield return root;
        }
    }

    private static void TryAddNpm(string root, List<CliInstall> installs)
    {
        string pkg;
        try
        {
            pkg = System.IO.Path.Combine(root, NpmScope, NpmPackage);
        }
        catch
        {
            return;
        }

        if (!Directory.Exists(pkg)) return;

        var script = System.IO.Path.Combine(pkg, "cli.js");
        var entry = FindEntryForNpm() ?? script;
        installs.Add(new CliInstall("npm", entry, File.Exists(script) ? script : null, "npm 全局目录", ReadVersionFrom(pkg)));
    }

    private static string? FindEntryForNpm()
    {
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (string.IsNullOrEmpty(appData)) return null;
        foreach (var name in new[] { "claude.cmd", "claude.exe", "claude.ps1" })
        {
            var candidate = System.IO.Path.Combine(appData, "npm", name);
            if (File.Exists(candidate)) return candidate;
        }

        return null;
    }

    private static string? FindScriptNear(string entry)
    {
        var dir = System.IO.Path.GetDirectoryName(entry);
        if (string.IsNullOrEmpty(dir)) return null;

        var sibling = System.IO.Path.Combine(dir, "cli.js");
        if (File.Exists(sibling)) return sibling;

        var nested = System.IO.Path.Combine(dir, "node_modules", NpmScope, NpmPackage, "cli.js");
        return File.Exists(nested) ? nested : null;
    }

    /// <summary>官方原生安装脚本（install.ps1）默认把 claude.exe 放在 %USERPROFILE%\.local\bin\。</summary>
    private static void TryAddLocalBin(List<CliInstall> installs)
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        TryAddLocalBin(home, installs);
    }

    internal static void TryAddLocalBin(string? userProfile, List<CliInstall> installs)
    {
        if (string.IsNullOrEmpty(userProfile)) return;
        var bin = System.IO.Path.Combine(userProfile, ".local", "bin");
        if (!Directory.Exists(bin)) return;
        var exe = System.IO.Path.Combine(bin, "claude.exe");
        if (File.Exists(exe))
        {
            installs.Add(new CliInstall("native", exe, null, "官方默认目录（.local\\bin）", ReadVersionFrom(bin)));
        }
    }

    private static void TryAddWinget(List<CliInstall> installs)
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrEmpty(local)) return;
        var links = System.IO.Path.Combine(local, "Microsoft", "WinGet", "Links");
        if (!Directory.Exists(links)) return;
        var exe = System.IO.Path.Combine(links, "claude.exe");
        if (File.Exists(exe))
        {
            installs.Add(new CliInstall("winget", exe, null, "WinGet 链接", ReadVersionFrom(links)));
        }
    }

    private static void TryAddScoop(List<CliInstall> installs)
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(home)) return;
        var current = System.IO.Path.Combine(home, "scoop", "apps", "claude", "current");
        if (!Directory.Exists(current)) return;
        foreach (var name in new[] { "claude.exe", "claude.cmd" })
        {
            var exe = System.IO.Path.Combine(current, name);
            if (File.Exists(exe))
            {
                installs.Add(new CliInstall("scoop", exe, FindScriptNear(exe), "Scoop", ReadVersionFrom(current)));
                return;
            }
        }
    }

    /// <summary>读 package.json 的版本号，读不到就算了（版本只用来显示）。</summary>
    public static string? ReadVersionFrom(string dir)
    {
        try
        {
            var pkg = System.IO.Path.Combine(dir, "package.json");
            if (!File.Exists(pkg)) return null;
            using var stream = File.OpenRead(pkg);
            using var doc = JsonDocument.Parse(stream);
            return doc.RootElement.TryGetProperty("version", out var version) ? version.GetString() : null;
        }
        catch
        {
            return null;
        }
    }
}
