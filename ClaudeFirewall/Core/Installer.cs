using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Core;

/// <summary>安装/卸载里的一步。</summary>
public sealed record InstallStep(string Name, bool Ok, string Detail);

/// <summary>安装/卸载的结果。ClaudeCanReachInternet 是要明确告诉用户的那一句。</summary>
public sealed record InstallResult(
    bool Ok,
    IReadOnlyList<InstallStep> Steps,
    string Summary,
    bool ClaudeCanReachInternet,
    bool BlockedByRunningClaude = false);

/// <summary>安装前检查到的、正在运行的 Claude 相关进程。</summary>
public sealed record RunningClaudeProcess(int Pid, string Name, string? Detail);

/// <summary>安装前扫描运行中 Claude 进程的结果。Error 非空时必须按保守策略拦住安装（Fail-Closed）。</summary>
public sealed record ClaudeProcessScan(IReadOnlyList<RunningClaudeProcess> Processes, string? Error = null);

/// <summary>
/// 装 / 卸的全部动作。安装器（Setup.exe）和卸载都走这里，避免两套逻辑走岔。
///
/// 安装顺序是有讲究的：先装程序 → 再写兜底规则（写完 Claude 就断网了）→ 再建快捷方式。
/// 中途失败要区分「组件装上了、规则没写上」（Claude 现在还能联网，得告诉用户）
/// 和「组件都没装上」（Claude 跟没装一样）。
/// </summary>
public static class Installer
{
    public const string InstallDirName = "ClaudeFirewall";
    public const string AppExeName = "ClaudeFirewall.exe";
    private const string ReleaseArg = "--release-network";

    public static string InstallDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), InstallDirName);

    public static string InstalledExe => Path.Combine(InstallDir, AppExeName);

    public static bool IsInstalled => File.Exists(InstalledExe);

    /// <summary>安装：payload 是安装器旁边那份程序目录。</summary>
    public static InstallResult Install(
        string payloadDir,
        string version,
        Func<ClaudeProcessScan>? scanRunningClaude = null,
        Func<bool>? isFirewallRunning = null)
    {
        var steps = new List<InstallStep>();
        steps.Add(new InstallStep("检查安装包", Directory.Exists(payloadDir) && File.Exists(Path.Combine(payloadDir, AppExeName)),
            Directory.Exists(payloadDir) ? payloadDir : "找不到要安装的程序文件：" + payloadDir));

        if (!steps[^1].Ok)
        {
            return new InstallResult(false, steps, "没装成：安装包不完整，什么都没写进系统。", ClaudeCanReachInternet: true);
        }

        // // 安装/升级需要短暂停掉运行中的防火墙和驱动；如果此刻 Claude 还在跑（或查不清 Node 进程里有没有 Claude），
        // 必须在动任何服务前拦住（Fail-Closed），并如实报告当前 Claude 能不能联网（首次安装 ≠ 升级）。
        var scan = (scanRunningClaude ?? FindRunningClaudeProcesses)();
        var protecting = (isFirewallRunning ?? IsFirewallRunning)();
        var untouchedNote = protecting
            ? "你原来的防火墙没有被改动。"
            : "系统没有被改动（防火墙尚未运行，Claude 当前仍可联网）。";

        if (scan.Processes.Count > 0)
        {
            var preview = string.Join("、", scan.Processes.Take(3).Select(p => $"{p.Name} (PID {p.Pid})"));
            if (scan.Processes.Count > 3) preview += $" 等共 {scan.Processes.Count} 个进程";
            steps.Add(new InstallStep("检查运行中的 Claude", false, $"仍有 Claude 在运行：{preview}"));
            return new InstallResult(
                Ok: false,
                Steps: steps,
                Summary: $"已暂停安装：检测到 {scan.Processes.Count} 个 Claude 相关进程仍在运行。升级安装必须短暂停掉防护驱动，开着 Claude 会在这几秒空窗里泄露。请先彻底退出 Claude（桌面版与命令行），再点重试——{untouchedNote}",
                ClaudeCanReachInternet: !protecting,
                BlockedByRunningClaude: true);
        }

        if (!string.IsNullOrWhiteSpace(scan.Error))
        {
            steps.Add(new InstallStep("检查运行中的 Claude", false, scan.Error));
            return new InstallResult(
                Ok: false,
                Steps: steps,
                Summary: $"已暂停安装：{scan.Error}。无法确认有没有运行中的 Node 版 Claude CLI，为防停驱动空窗泄露已拒绝继续。请关闭相关 Claude/Node 进程后再点重试——{untouchedNote}",
                ClaudeCanReachInternet: !protecting,
                BlockedByRunningClaude: true);
        }

        steps.Add(new InstallStep("检查运行中的 Claude", true, "没有正在运行的 Claude 进程，可以安全安装"));

        // 升级时先杀旧进程再替换文件。
        KillRunning();
        var upgradeBackupFile = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ClaudeFirewall",
            "default-browser-backup.json");
        RestoreDefaultBrowserForUninstall(upgradeBackupFile);
        StopDriver();

        try
        {
            Directory.CreateDirectory(InstallDir);
            CopyDirectory(payloadDir, InstallDir);
            steps.Add(new InstallStep("复制程序", true, InstallDir));
        }
        catch (Exception ex)
        {
            steps.Add(new InstallStep("复制程序", false, ex.Message));
            return new InstallResult(false, steps, "没装成：程序没复制过去，系统没被改动。", ClaudeCanReachInternet: true);
        }

        // 兜底这一步现在做的是「撤掉旧版本的静态规则」。
        // 成功 = 没有残留；Retired 表示按新方案走（看门狗接管），也算成功。
        var rules = NetworkRules.Apply();
        steps.Add(new InstallStep("兜底（撤旧静态规则）", rules.Known && !rules.Enabled, rules.Detail));

        var auto = Autostart.Enable(InstalledExe);
        steps.Add(new InstallStep("登记开机自启", auto.Enabled, auto.Detail));

        // 看门狗：工具被关掉/崩掉时，由它先断 Claude、再把主程序拉回来。
        // 商店版 Claude 没有系统防火墙兜底，少了这一步，中间那段空窗 Claude 能直连出网。
        var watchdog = WatchdogTask.Ensure(InstalledExe);
        steps.Add(new InstallStep("登记看门狗", watchdog.Ok, watchdog.Detail));

        var shortcut = CreateShortcuts();
        steps.Add(new InstallStep("开始菜单快捷方式", shortcut.Ok, shortcut.Detail));

        TryWriteMarker(version);

        if (!rules.Enabled && !rules.Retired)
        {
            // 低-2：别写一句「现在 Claude 还能联网」了事。到底是「确实没有规则」还是「查不到」，
            // 要说的是系统里现在的实际情况——这句话是用户在安装失败时唯一的依据。
            return new InstallResult(false, steps,
                "装到一半：程序装上了、开机自启也登记了，但旧静态规则没撤干净（" + rules.Detail + "）。" +
                DescribeRulesForInstall(rules) + "可以再点一次安装补齐，或者点「紧急解除」确认现在的状态。",
                ClaudeCanReachInternet: true);
        }

        return new InstallResult(true, steps,
            "装好了。Claude 现在是断网的，填好代理才通。开始菜单里有「紧急解除 Claude 断网」。",
            ClaudeCanReachInternet: false);
    }

    /// <summary>
    /// 安装没走完时，「兜底现在到底怎样」那句。低-2：
    /// 「查不到」和「确实没有」必须分开说——前者不能当成「没拦」，后者也不能说成「拦住了」。
    /// 静态规则已停用（会和关口打架），正常状态是「看门狗接管」，不是「能直连」。
    /// </summary>
    internal static string DescribeRulesForInstall(FallbackState rules) => !rules.Known
        ? "现在查不到系统里到底有没有旧静态规则——不能当成「没有」。"
        : rules.Retired
            ? "静态兜底规则已停用（它会把 Claude 拦在自己的关口外面）；工具不在时由看门狗立刻接管。"
            : rules.RuleCount > 0
                ? $"现在系统里还留着 {rules.RuleCount} 条旧静态规则——它们可能把 Claude 拦在关口外面。"
                : "现在系统里没有兜底规则，Claude 可以直连上网。";

    /// <summary>卸载：第一步恢复可能未关的登录模式默认浏览器并撤规则，最后删文件。</summary>
    public static InstallResult Uninstall(bool skipCurrentPid = false, Action? beforeStopDriver = null, bool deferSelfDelete = false)
    {
        var steps = new List<InstallStep>();

        var dataRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ClaudeFirewall");
        var backupFile = Path.Combine(dataRoot, "default-browser-backup.json");
        var browserRestore = RestoreDefaultBrowserForUninstall(backupFile);
        if (browserRestore.WasActive)
        {
            steps.Add(new InstallStep("恢复默认浏览器", browserRestore.Ok, browserRestore.Message));
        }

        var rules = NetworkRules.Remove();
        // 「问不出来」和「确实撤掉了」必须分开：问不出来时不能删程序。
        var rulesStillOn = rules.Enabled || !rules.Known;
        steps.Add(new InstallStep("撤兜底规则", !rulesStillOn,
            rules.Known ? (rules.Enabled ? rules.Detail : "已撤（Claude 恢复用你本来的网络）") : rules.Detail));

        // 规则没撤掉是最坏的情况：这时删程序等于把唯一的出口也删了，Claude 还连着旧规则被拦着，
        // 用户却找不到界面。所以这里直接停下，把程序和快捷方式都留着。
        if (rulesStillOn)
        {
            return new InstallResult(false, steps,
                rules.Known
                    ? "没卸干净：兜底规则没撤掉，所以程序和快捷方式都先留着。现在 Claude 仍然被规则拦着，联网不了。可以再点一次卸载，或者用开始菜单的「紧急解除 Claude 断网」先把规则撤了。"
                    : "没卸干净：查不到兜底规则的状态（系统没回话），不敢删程序——万一规则还在，Claude 会被永久挡住。等一下再点一次卸载。",
                ClaudeCanReachInternet: false);
        }

        var auto = Autostart.Disable();
        steps.Add(new InstallStep("撤开机自启", !auto.Enabled, auto.Detail));

        var shortcuts = RemoveShortcuts();
        steps.Add(new InstallStep("删快捷方式", shortcuts.Ok, shortcuts.Detail));

        // 先撤看门狗再杀进程：反过来的话，它会在卸载过程中把主程序又拉起来。
        var watchdogTask = WatchdogTask.Remove();
        steps.Add(new InstallStep("撤看门狗", watchdogTask.Ok, watchdogTask.Detail));

        // 停掉运行中的主程序后再兜底复核一次默认浏览器备份：
        // 避免卸载中途主程序又开了登录模式，或前面第一次恢复因主程序占锁失败。
        KillRunning(skipCurrentPid);
        beforeStopDriver?.Invoke();
        var postKillRestore = RestoreDefaultBrowserForUninstall(backupFile);
        if (postKillRestore.WasActive)
        {
            browserRestore = postKillRestore;
            var idx = steps.FindIndex(static s => s.Name == "恢复默认浏览器");
            var step = new InstallStep("恢复默认浏览器", postKillRestore.Ok, postKillRestore.Message);
            if (idx >= 0) steps[idx] = step;
            else steps.Add(step);
        }

        StopDriver();

        try
        {
            if (Directory.Exists(InstallDir) && !deferSelfDelete)
            {
                // 程序自己删不掉自己所在目录：留一个延迟删除的批处理，退出后删。
                ScheduleSelfDelete(InstallDir);
            }

            steps.Add(new InstallStep("删程序文件", true, InstallDir + "（退出后自动删）"));
        }
        catch (Exception ex)
        {
            steps.Add(new InstallStep("删程序文件", false, ex.Message));
        }

        var cleanBrowserDir = Path.Combine(dataRoot, "CleanBrowser");
        var cleanBrowserNote = Directory.Exists(cleanBrowserDir)
            ? $" 干净浏览器资料保留在 {cleanBrowserDir}（含登录态，如不需要可自行删除）。"
            : string.Empty;

        if (browserRestore.WasActive && !browserRestore.Ok)
        {
            return new InstallResult(false, steps,
                "程序已卸、兜底规则已撤，但原默认浏览器未能自动恢复：" + browserRestore.Message + "。请在 Windows「默认应用」里重新选回你常用的浏览器。" + cleanBrowserNote,
                ClaudeCanReachInternet: true);
        }

        return new InstallResult(true, steps,
            "卸载了。兜底规则已撤，Claude 不再受管。重启一次更稳。" + cleanBrowserNote,
            ClaudeCanReachInternet: true);
    }

    internal static (bool Ok, bool WasActive, string Message) RestoreDefaultBrowserForUninstall(
        string backupFilePath,
        IDefaultBrowserRegistry? registry = null) =>
        DefaultBrowserSwitch.RestoreIfActive(backupFilePath, registry);

    // ── 快捷方式 ──────────────────────────────────────────────

    private static (bool Ok, string Detail) CreateShortcuts()
    {
        var menu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms));
        var dir = Path.Combine(menu, "Claude 防火墙");
        var main = Path.Combine(dir, "Claude 防火墙.lnk");
        var release = Path.Combine(dir, "紧急解除 Claude 断网.lnk");

        var script = new StringBuilder();
        script.AppendLine("$ErrorActionPreference='Stop'");
        script.AppendLine($"New-Item -ItemType Directory -Force -Path '{Esc(dir)}' | Out-Null");
        script.AppendLine("$s = New-Object -ComObject WScript.Shell");
        script.AppendLine($"$l = $s.CreateShortcut('{Esc(main)}'); $l.TargetPath='{Esc(InstalledExe)}'; $l.WorkingDirectory='{Esc(InstallDir)}'; $l.Description='Claude 防火墙'; $l.Save()");
        script.AppendLine($"$r = $s.CreateShortcut('{Esc(release)}'); $r.TargetPath='{Esc(InstalledExe)}'; $r.Arguments='{ReleaseArg}'; $r.WorkingDirectory='{Esc(InstallDir)}'; $r.Description='紧急解除：撤掉 Claude 的断网规则'; $r.Save()");

        var result = RunPowerShell(script.ToString());
        return result.Code == 0
            ? (true, "开始菜单里有「Claude 防火墙」和「紧急解除 Claude 断网」")
            : (false, "快捷方式没建成：" + FirstLine(result.Output));
    }

    private static (bool Ok, string Detail) RemoveShortcuts()
    {
        var menu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms));
        var dir = Path.Combine(menu, "Claude 防火墙");

        try
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
            return (true, "开始菜单里的快捷方式已删");
        }
        catch (Exception ex)
        {
            return (false, "快捷方式没删掉：" + ex.Message);
        }
    }

    /// <summary>「紧急解除 Claude 断网」：只撤规则，不动程序。</summary>
    public static FallbackState EmergencyRelease() => NetworkRules.Remove();

    // ── 安装前安全检查：检测正在运行的 Claude 进程 ────────────

    /// <summary>
    /// 判断一个运行中的进程是不是 Claude（桌面版、桌面版内置 claude-code、商店版、原生 CLI 或 Node 版 CLI）。
    /// 复用主程序同一份 <see cref="ClaudeMatchRules"/>，确保识别口径完全一致。
    /// </summary>
    internal static bool IsRunningClaudeProcess(string? processName, string? executablePath, string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        var name = processName.Trim();
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name = name[..^4];

        // 防火墙和安装器自己绝不能拦自己。
        if (name.Equals("ClaudeFirewall", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("ClaudeFirewall.Setup", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (name.Equals("claude", StringComparison.OrdinalIgnoreCase)) return true;

        if (ClaudeMatchRules.IsDesktopPath(executablePath) || ClaudeMatchRules.IsEmbeddedCliPath(executablePath))
        {
            return true;
        }

        if (name.StartsWith("node", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(commandLine))
        {
            if (ClaudeMatchRules.IsPackageManagerCommand(commandLine)) return false;
            if (ClaudeMatchRules.ContainsCliMarker(commandLine)) return true;
        }

        return false;
    }

    /// <summary>防火墙进程现在是不是正在这台机器上跑（用于区分首次安装与升级被拦时的断网结论）。</summary>
    internal static bool IsFirewallRunning()
    {
        try
        {
            var procs = Process.GetProcessesByName("ClaudeFirewall");
            var running = procs.Length > 0;
            foreach (var p in procs) p.Dispose();
            return running;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 解析 PowerShell ConvertTo-Json 输出的 Node 进程列表。
    /// 兼容单个对象 `{...}`、数组 `[{...}]` 和空输出；命令行里的换行符由 JSON 原生转义，不会再拆断。
    /// </summary>
    internal static ClaudeProcessScan ParseNodeScanJson(string? stdout)
    {
        if (string.IsNullOrWhiteSpace(stdout)) return new ClaudeProcessScan([]);

        try
        {
            using var doc = JsonDocument.Parse(stdout);
            var list = new List<RunningClaudeProcess>();

            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in doc.RootElement.EnumerateArray())
                {
                    TryCollectJsonProcess(item, list);
                }
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                TryCollectJsonProcess(doc.RootElement, list);
            }
            else
            {
                return new ClaudeProcessScan([], "Node 进程检查结果格式异常");
            }

            return new ClaudeProcessScan(list);
        }
        catch (Exception ex)
        {
            return new ClaudeProcessScan([], "解析 Node 进程列表失败：" + ex.Message);
        }
    }

    private static void TryCollectJsonProcess(JsonElement item, List<RunningClaudeProcess> target)
    {
        if (item.ValueKind != JsonValueKind.Object) return;
        if (!item.TryGetProperty("Pid", out var pidEl) || !pidEl.TryGetInt32(out var pid)) return;
        var name = item.TryGetProperty("Name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String
            ? nameEl.GetString()
            : "node.exe";
        var path = item.TryGetProperty("Path", out var pathEl) && pathEl.ValueKind == JsonValueKind.String
            ? pathEl.GetString()
            : null;
        var cmd = item.TryGetProperty("Cmd", out var cmdEl) && cmdEl.ValueKind == JsonValueKind.String
            ? cmdEl.GetString()
            : null;

        if (IsRunningClaudeProcess(name, path, cmd))
        {
            target.Add(new RunningClaudeProcess(pid, name ?? "node.exe", cmd ?? path));
        }
    }

    /// <summary>扫描当前机器上正在运行的 Claude 相关进程（Desktop、商店版、内置组件、原生 CLI、Node 版 CLI）。</summary>
    public static ClaudeProcessScan FindRunningClaudeProcesses()
    {
        var found = new Dictionary<int, RunningClaudeProcess>();
        var hasNode = false;

        Process[] processes;
        try
        {
            processes = Process.GetProcesses();
        }
        catch (Exception ex)
        {
            return new ClaudeProcessScan([], $"读取正在运行的进程列表失败（{ex.Message}）");
        }

        foreach (var process in processes)
        {
            try
            {
                var name = process.ProcessName;
                if (name.StartsWith("node", StringComparison.OrdinalIgnoreCase)) hasNode = true;

                string? path = null;
                try
                {
                    path = process.MainModule?.FileName;
                }
                catch
                {
                    // 读不到路径没关系，名字也能先判一轮。
                }

                if (IsRunningClaudeProcess(name, path, commandLine: null))
                {
                    found[process.Id] = new RunningClaudeProcess(process.Id, name + ".exe", path);
                }
            }
            catch
            {
                // 扫描瞬间进程已退出，跳过。
            }
            finally
            {
                process.Dispose();
            }
        }

        if (hasNode)
        {
            // PowerShell 5.1 里 Get-CimInstance 非终止错误退出码仍可能是 0 且输出 '[]'，
            // 必须加 $ErrorActionPreference='Stop' 和 -ErrorAction Stop，且只要 stderr 非空也走 Fail-Closed。
            var (code, stdout, stderr) = RunToolSplit(
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "$ErrorActionPreference='Stop'; $rows = @(Get-CimInstance Win32_Process -Filter \"Name LIKE 'node%'\" -ErrorAction Stop | Select-Object @{N='Pid';E={$_.ProcessId}}, Name, @{N='Path';E={$_.ExecutablePath}}, @{N='Cmd';E={$_.CommandLine}}); if ($rows.Count -eq 0) { '[]' } else { $rows | ConvertTo-Json -Compress }");
            var nodeScan = EvaluateNodeToolResult(code, stdout, stderr);
            if (!string.IsNullOrWhiteSpace(nodeScan.Error))
            {
                return new ClaudeProcessScan(found.Values.OrderBy(p => p.Pid).ToList(), nodeScan.Error);
            }

            foreach (var p in nodeScan.Processes)
            {
                found.TryAdd(p.Pid, p);
            }
        }

        return new ClaudeProcessScan(found.Values.OrderBy(p => p.Pid).ToList());
    }

    /// <summary>判断 PowerShell Node 进程查询的返回：退出码非零或 stderr 有错误一律 Fail-Closed。</summary>
    internal static ClaudeProcessScan EvaluateNodeToolResult(int code, string stdout, string stderr)
    {
        if (code != 0 || !string.IsNullOrWhiteSpace(stderr))
        {
            var reason = !string.IsNullOrWhiteSpace(stderr) ? FirstLine(stderr) : $"退出码 {code}";
            return new ClaudeProcessScan([], $"检查正在运行的 Node 进程失败（{reason}）");
        }

        return ParseNodeScanJson(stdout);
    }

    // ── 杂项 ──────────────────────────────────────────────────

    private static void KillRunning(bool skipCurrentPid = false)
    {
        var selfPid = Environment.ProcessId;
        foreach (var process in Process.GetProcessesByName("ClaudeFirewall"))
        {
            try
            {
                if (skipCurrentPid && process.Id == selfPid) continue;
                process.Kill();
                process.WaitForExit(5000);
            }
            catch
            {
                // 杀不掉就让文件复制去报错，别在这儿吞掉真正的原因。
            }
            finally
            {
                process.Dispose();
            }
        }
    }

    /// <summary>
    /// 停掉 WinDivert 驱动再复制文件：驱动文件被加载的时候系统锁着它，复制会报
    /// 「being used by another process」，用户看到的是「没装成」而不知道为什么。
    /// 没人在用时能停；停不下来就让复制去报错，不在这里假装成功。
    /// </summary>
    private static void StopDriver()
    {
        RunTool("sc.exe", "stop", "WinDivert");

        // 服务停止是异步的：等它真的停下来（最多 5 秒），不然复制照样撞锁。
        for (var i = 0; i < 25; i++)
        {
            if (!IsDriverRunning()) return;
            Thread.Sleep(200);
        }
    }

    private static bool IsDriverRunning()
    {
        var (_, output) = RunTool("sc.exe", "query", "WinDivert");
        return output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("PENDING", StringComparison.OrdinalIgnoreCase);
    }

    private static (int Code, string Output) RunTool(string file, params string[] args)
    {
        var (code, stdout, stderr) = RunToolSplit(file, args);
        return (code, (stdout + (stdout.Length > 0 && stderr.Length > 0 ? Environment.NewLine : string.Empty) + stderr).Trim());
    }

    private static (int Code, string Stdout, string Stderr) RunToolSplit(string file, params string[] args)
    {
        try
        {
            var info = new ProcessStartInfo(file)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            };

            foreach (var arg in args) info.ArgumentList.Add(arg);

            using var process = Process.Start(info);
            if (process is null) return (-1, string.Empty, file + " 起不来");

            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(15_000))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return (-1, string.Empty, file + " 超时（15 秒没回话）");
            }

            return (process.ExitCode, stdout.Result.Trim(), stderr.Result.Trim());
        }
        catch (Exception ex)
        {
            return (-1, string.Empty, ex.Message);
        }
    }

    private static void CopyDirectory(string from, string to)
    {
        foreach (var dir in Directory.GetDirectories(from, "*", SearchOption.AllDirectories))
        {
            Directory.CreateDirectory(dir.Replace(from, to, StringComparison.OrdinalIgnoreCase));
        }

        foreach (var file in Directory.GetFiles(from, "*", SearchOption.AllDirectories))
        {
            var target = file.Replace(from, to, StringComparison.OrdinalIgnoreCase);
            File.Copy(file, target, overwrite: true);
        }
    }

    private static void TryWriteMarker(string version)
    {
        try
        {
            File.WriteAllText(Path.Combine(InstallDir, "install.json"),
                $"{{\"version\":\"{version}\",\"installedAt\":\"{DateTime.Now:yyyy-MM-dd HH:mm:ss}\"}}");
        }
        catch
        {
            // 记号写不上不影响安装。
        }
    }

    /// <summary>供应用内卸载在关闭提示框后、进程退出前触发延迟自删。</summary>
    public static void ScheduleInstallDirDelete()
    {
        try
        {
            if (Directory.Exists(InstallDir)) ScheduleSelfDelete(InstallDir);
        }
        catch
        {
        }
    }

    private static void ScheduleSelfDelete(string dir)
    {
        var bat = Path.Combine(Path.GetTempPath(), $"cf-uninstall-{Guid.NewGuid():N}.cmd");
        // 最多重试 12 次（每次间隔 1 秒），兜住主程序与 WebView2 子进程释放句柄稍慢的情况。
        File.WriteAllText(bat,
            "@echo off\r\n" +
            "for /L %%i in (1,1,12) do (\r\n" +
            "  timeout /t 1 /nobreak >nul\r\n" +
            $"  rmdir /s /q \"{dir}\" >nul 2>&1\r\n" +
            $"  if not exist \"{dir}\" goto done\r\n" +
            ")\r\n" +
            ":done\r\n" +
            "del \"%~f0\"\r\n",
            Encoding.Default);

        using var _ = Process.Start(new ProcessStartInfo("cmd.exe", $"/c \"{bat}\"")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            WindowStyle = ProcessWindowStyle.Hidden,
        });
    }

    private static string Esc(string text) => text.Replace("'", "''");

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
            var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
            process.WaitForExit(30_000);
            return (process.HasExited ? process.ExitCode : -1, output.Trim());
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
