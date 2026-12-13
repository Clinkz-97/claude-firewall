using System.IO;

namespace ClaudeFirewall.Core.Net;

/// <summary>
/// 主程序与安装器共用的 Claude 进程识别规则（无外部依赖，直接供两处编译链接）。
/// 避免两处手抄同一份白名单/黑名单导致口径分裂。
/// </summary>
internal static class ClaudeMatchRules
{
    /// <summary>桌面版（官方 exe / 商店版）安装目录特征。</summary>
    internal static readonly string[] DesktopPathMarkers =
    [
        @"\anthropicclaude\",
        @"\claude desktop\",
        @"\windowsapps\claude_",
    ];

    /// <summary>桌面版内置 Claude Code 组件目录特征。</summary>
    internal static readonly string[] EmbeddedCliPathMarkers =
    [
        @"\claude\claude-code\",
    ];

    /// <summary>Node 命令行里命中这些包名说明跟 Claude CLI / Agent SDK 有关。</summary>
    internal static readonly string[] CliCommandLineMarkers =
    [
        @"@anthropic-ai\claude-code",
        "@anthropic-ai/claude-code",
        @"\anthropic-ai\claude-code\",
        @"@anthropic-ai\claude-agent-sdk",
        "@anthropic-ai/claude-agent-sdk",
        @"\anthropic-ai\claude-agent-sdk\",
    ];

    /// <summary>纯包管理器入口脚本（不含 npx-cli.js，npx 本质是执行命令，不能当装包放行）。</summary>
    private static readonly string[] PackageManagerScripts =
    [
        "npm-cli.js",
        "npm.js",
        "pnpm.cjs",
        "pnpm.js",
        "yarn.js",
        "yarn.cjs",
        "corepack.js",
    ];

    /// <summary>明确只做下载/安装/卸载/查询的子命令白名单；绝不含 exec / dlx / run / start。</summary>
    private static readonly HashSet<string> SafePackageManagerSubcommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "install", "i", "ci", "add",
        "uninstall", "un", "remove", "rm",
        "update", "up", "upgrade",
        "view", "info", "show", "search",
        "list", "ls", "outdated", "audit",
        "pack", "cache", "why", "prune", "dedupe",
        "link", "unlink", "config", "root", "prefix", "bin", "store", "fetch",
    };

    /// <summary>包管理器子命令前面常见的无值短/长选项。</summary>
    private static readonly HashSet<string> SafePmLeadingFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "-g", "--global", "-s", "--silent", "-q", "--quiet", "-v", "--verbose",
        "-d", "--loglevel=info", "--no-fund", "--no-audit", "--offline",
    };

    /// <summary>Node 入口脚本之前已知安全的无值标志；未知无值标志一律保守不放行，防止像 --title npm-cli.js 那样错位绕过。</summary>
    private static readonly HashSet<string> SafeNodeNoValueFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--no-deprecation", "--no-warnings", "--trace-deprecation", "--trace-warnings",
        "--enable-source-maps", "--preserve-symlinks", "--preserve-symlinks-main",
        "--use-openssl-ca", "--use-system-ca", "--no-experimental-fetch",
        "--experimental-vm-modules", "--experimental-detect-module",
    };

    /// <summary>Node 执行/加载类危险标志前缀（无论带不带 = 都立刻判为非安全装包）。</summary>
    private static readonly string[] DangerousNodeFlagPrefixes =
    [
        "-e", "--eval",
        "-p", "--print",
        "-r", "--require",
        "--import",
        "--loader",
        "--experimental-loader",
        "--env-file",
        "--env-file-if-exists",
    ];

    internal static bool IsDesktopPath(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        foreach (var marker in DesktopPathMarkers)
        {
            if (path.Contains(marker, StringComparison.OrdinalIgnoreCase)) return true;
        }

        return false;
    }

    internal static bool IsEmbeddedCliPath(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        foreach (var marker in EmbeddedCliPathMarkers)
        {
            if (path.Contains(marker, StringComparison.OrdinalIgnoreCase)) return true;
        }

        return false;
    }

    internal static bool ContainsCliMarker(string? text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        foreach (var marker in CliCommandLineMarkers)
        {
            if (text.Contains(marker, StringComparison.OrdinalIgnoreCase)) return true;
        }

        return false;
    }

    /// <summary>
    /// 严格判断一条 Node 命令行是不是「包管理器在装/查包」：
    ///   1. 绝不允许 --require=/--import=/--loader=/--eval 等执行注入标志；
    ///   2. 入口脚本前遇到未知的不带 = 的选项直接保守返回 false，防 --title npm-cli.js 错位绕过；
    ///   3. 入口脚本必须是已知包管理器（不含 npx）；
    ///   4. 入口脚本后的首个子命令必须在安装/查询白名单内，绝不放行 exec/dlx/run/start。
    /// </summary>
    internal static bool IsPackageManagerCommand(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return false;

        var tokens = SplitCommandLinePrefix(commandLine, maxTokens: 16);
        if (tokens.Count < 3) return false;

        // 任何位置前置标志如果含危险加载/执行选项（含等号形式），立刻保守返回 false。
        var entryIndex = -1;
        for (var i = 1; i < tokens.Count; i++)
        {
            var token = tokens[i];
            if (token.Length == 0) continue;
            if (token.StartsWith('-'))
            {
                if (IsDangerousNodeFlag(token)) return false;

                // 含 = 的非危险标志（如 --max-old-space-size=4096）不吃下一个参数，可跳过；
                // 不含 = 的标志只跳过明确已知的无值标志，未知标志保守返回 false 防止吃掉下一个参数造成错位。
                if (token.Contains('=')) continue;
                if (SafeNodeNoValueFlags.Contains(token)) continue;
                return false;
            }

            entryIndex = i;
            break;
        }

        if (entryIndex < 0) return false;
        var entryScript = tokens[entryIndex];
        if (ContainsCliMarker(entryScript)) return false;

        var fileName = Path.GetFileName(entryScript.Replace('/', '\\'));
        var isPmScript = false;
        foreach (var pm in PackageManagerScripts)
        {
            if (fileName.Equals(pm, StringComparison.OrdinalIgnoreCase))
            {
                isPmScript = true;
                break;
            }
        }

        if (!isPmScript) return false;

        // 找包管理器后面的第一个子命令：必须在安装/查询白名单内，exec/dlx/run 等一律不放行。
        for (var i = entryIndex + 1; i < tokens.Count; i++)
        {
            var token = tokens[i];
            if (token.Length == 0) continue;
            if (token.StartsWith('-'))
            {
                if (token.Contains('=') || SafePmLeadingFlags.Contains(token)) continue;
                return false;
            }

            return SafePackageManagerSubcommands.Contains(token);
        }

        return false;
    }

    private static bool IsDangerousNodeFlag(string token)
    {
        foreach (var prefix in DangerousNodeFlagPrefixes)
        {
            if (token.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                token.StartsWith(prefix + "=", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static List<string> SplitCommandLinePrefix(string commandLine, int maxTokens)
    {
        var result = new List<string>(maxTokens);
        var i = 0;
        var len = commandLine.Length;
        while (i < len && result.Count < maxTokens)
        {
            while (i < len && char.IsWhiteSpace(commandLine[i])) i++;
            if (i >= len) break;

            int start;
            if (commandLine[i] == '"')
            {
                start = ++i;
                while (i < len && commandLine[i] != '"') i++;
                result.Add(commandLine[start..i]);
                if (i < len && commandLine[i] == '"') i++;
            }
            else
            {
                start = i;
                while (i < len && !char.IsWhiteSpace(commandLine[i])) i++;
                result.Add(commandLine[start..i]);
            }
        }

        return result;
    }
}
