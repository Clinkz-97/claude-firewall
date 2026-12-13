using ClaudeFirewall.Core.Cli;
using System.IO;
using System.Security.Cryptography.X509Certificates;

namespace ClaudeFirewall.Core.Net;

/// <summary>
/// 什么算 Claude：Desktop（按安装目录认）和 CLI（按命令行上挂的脚本认，认不出再看签名）。
/// 只看进程名不够——CLI 跑在 node.exe 里，跟别的 Node 程序长得一模一样。
/// </summary>
public static class ClaudeDetector
{
    private static readonly Dictionary<string, bool> SignatureCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Lock SignatureGate = new();

    public static bool IsClaude(in ProcessInfo info, CliScan? scan = null, string? manualPath = null)
    {
        var name = info.Name;
        if (string.IsNullOrEmpty(name)) return false;

        // 官方 CLI 的可执行壳，名字就叫 claude.exe。
        if (name.Equals("claude.exe", StringComparison.OrdinalIgnoreCase)) return true;

        if (ClaudeMatchRules.IsDesktopPath(info.Path) || ClaudeMatchRules.IsEmbeddedCliPath(info.Path))
        {
            return true;
        }

        if (LooksLikeCliInCommandLine(info.CommandLine, scan, manualPath)) return true;

        // 最后一道：所在目录是我们找到的那几处，而且文件确实是 Anthropic 签的。
        return IsSignedClaude(info.Path, scan, manualPath);
    }

    /// <summary>命令行里有没有挂 Claude CLI 的脚本。纯字符串判断，单测直接打这个。</summary>
    public static bool LooksLikeCliInCommandLine(string? commandLine, CliScan? scan, string? manualPath)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return false;

        // 低-1：npm/pnpm/yarn 安装或查询 Claude 包时，参数里会带着 @anthropic-ai/claude-code 或 claude-agent-sdk，
        // 但实际跑的是包管理器自己的安装/查询命令，不是 Claude CLI。
        if (ClaudeMatchRules.IsPackageManagerCommand(commandLine)) return false;

        if (ClaudeMatchRules.ContainsCliMarker(commandLine)) return true;

        if (scan is not null)
        {
            foreach (var install in scan.Installs)
            {
                if (!string.IsNullOrEmpty(install.ScriptPath) &&
                    commandLine.Contains(install.ScriptPath, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                if (!string.IsNullOrEmpty(install.EntryPath) &&
                    commandLine.Contains(install.EntryPath, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(manualPath) &&
            commandLine.Contains(manualPath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    /// <summary>是不是「包管理器在装/查包」（转调共享规则，方便单测直接验证）。</summary>
    public static bool IsPackageManagerCommand(string? commandLine) =>
        ClaudeMatchRules.IsPackageManagerCommand(commandLine);

    /// <summary>
    /// 是不是「身份不明、需要黄灯提醒的 Node 进程」（R-002）。
    /// 只有两类才记：①命令行读不到；②命令行里带 claude/anthropic 却没被认成 Claude
    /// （且不是 npm/pnpm 装包）。已明确读出命令行且无关的正常 Node（Codex 等）不再把面板染黄。
    /// </summary>
    public static bool IsUnidentifiedNode(in ProcessInfo info, CliScan? scan = null, string? manualPath = null)
    {
        if (!IsNode(info)) return false;
        if (IsClaude(info, scan, manualPath)) return false;
        return IsUnidentifiedNonClaudeNode(info);
    }

    /// <summary>给调用方已确认「不是 Claude」后的热路径用，避免重复算一遍 IsClaude。</summary>
    internal static bool IsUnidentifiedNonClaudeNode(in ProcessInfo info)
    {
        if (!IsNode(info)) return false;
        var cmd = info.CommandLine;
        if (string.IsNullOrWhiteSpace(cmd)) return true;
        if (ClaudeMatchRules.IsPackageManagerCommand(cmd)) return false;

        return cmd.Contains("claude", StringComparison.OrdinalIgnoreCase) ||
               cmd.Contains("anthropic", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>明细表里给这条连接挂个名字：认得出就说清楚是哪一个 Claude。</summary>
    public static string Describe(in ProcessInfo info, CliScan? scan = null, string? manualPath = null)
    {
        var name = info.Name ?? string.Empty;

        // 先按安装目录认：官方 exe 版的进程名也叫 claude.exe，跟 CLI 的壳撞名，
        // 光看名字会把桌面版写成「Claude CLI」。
        if (ClaudeMatchRules.IsDesktopPath(info.Path))
        {
            return "Claude Desktop";
        }

        if (ClaudeMatchRules.IsEmbeddedCliPath(info.Path) || name.Equals("claude.exe", StringComparison.OrdinalIgnoreCase))
        {
            return "Claude CLI";
        }

        if (LooksLikeCliInCommandLine(info.CommandLine, scan, manualPath) || IsSignedClaude(info.Path, scan, manualPath))
        {
            return "Claude CLI";
        }

        return string.IsNullOrEmpty(name) ? "Claude" : name;
    }

    /// <summary>是不是一个 Node 进程（认不出身份的 Node 要单独提醒，不按漏洞算）。</summary>
    public static bool IsNode(in ProcessInfo info)
    {
        return CommandLineReader.IsNodeProcess(info.Name);
    }

    private static bool IsSignedClaude(string? path, CliScan? scan, string? manualPath)
    {
        if (string.IsNullOrEmpty(path) || scan is null) return false;

        var underKnownRoot = false;
        foreach (var install in scan.Installs)
        {
            var root = install.ScriptPath is { Length: > 0 } script
                ? System.IO.Path.GetDirectoryName(script)
                : System.IO.Path.GetDirectoryName(install.EntryPath);
            if (!string.IsNullOrEmpty(root) && path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            {
                underKnownRoot = true;
                break;
            }
        }

        if (!underKnownRoot && !string.IsNullOrWhiteSpace(manualPath))
        {
            var manualDir = System.IO.Path.GetDirectoryName(manualPath);
            if (!string.IsNullOrEmpty(manualDir) && path.StartsWith(manualDir, StringComparison.OrdinalIgnoreCase))
            {
                underKnownRoot = true;
            }
        }

        if (!underKnownRoot || !File.Exists(path)) return false;
        return IsSignedByAnthropic(path);
    }

    /// <summary>文件签名的主体里有没有 Anthropic。没签名、读不到，都算不是。</summary>
    public static bool IsSignedByAnthropic(string path)
    {
        lock (SignatureGate)
        {
            if (SignatureCache.TryGetValue(path, out var cached)) return cached;
        }

        bool signed;
        try
        {
            // 签过名的 PE 文件没有别的新 API 能读签署证书，只能用这个（.NET 10 标了过时）。
#pragma warning disable SYSLIB0057
            using var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            signed = cert.Subject.Contains("Anthropic", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            signed = false;
        }

        lock (SignatureGate)
        {
            if (SignatureCache.Count > 256) SignatureCache.Clear();
            SignatureCache[path] = signed;
        }

        return signed;
    }

    public static void ClearSignatureCache()
    {
        lock (SignatureGate)
        {
            SignatureCache.Clear();
        }
    }
}
