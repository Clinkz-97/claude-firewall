using System.IO;

namespace ClaudeFirewall;

/// <summary>
/// 程序用到的固定目录与固定端口。写死在这里，界面上不让用户改。
/// </summary>
public static class AppPaths
{
    /// <summary>本地关口监听的端口，Claude 的流量只能落这个端口。</summary>
    public const int GatewayPort = 43871;

    /// <summary>程序自己的数据目录：%LOCALAPPDATA%\ClaudeFirewall。</summary>
    public static string DataRoot { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "ClaudeFirewall");

    /// <summary>配置文件位置。</summary>
    public static string ConfigFile => Path.Combine(DataRoot, "config.json");

    /// <summary>日志文件。出问题时让人能把这一份发过来，不用凭猜。</summary>
    public static string LogFile => Path.Combine(DataRoot, "firewall.log");

    /// <summary>单个日志文件的上限，超过就换下一个（5 MB 大约够记几周）。</summary>
    public const long LogMaxBytes = 5 * 1024 * 1024;

    /// <summary>留几份旧日志。留 2 份：够看最近一次故障，又不至于把硬盘吃满。</summary>
    public const int LogArchiveCount = 2;

    /// <summary>第几份旧日志：1 = firewall.1.log（最新那份旧日志）。</summary>
    public static string LogArchiveFile(int index) => Path.Combine(DataRoot, $"firewall.{index}.log");

    /// <summary>
    /// 用户在托盘里主动退出时留的标记：看门狗看到它就不再自动拉起主程序（接管照旧，Claude 仍然没网）。
    /// 没有它的话「退出」会被看门狗两秒后撤销——那等于这个菜单项骗人。
    /// </summary>
    public static string WatchdogHoldOffFile => Path.Combine(DataRoot, "watchdog.holdoff");

    /// <summary>看门狗现在该不该停手（该停手 = 用户主动退出了）。</summary>
    public static bool WatchdogHoldOff
    {
        get
        {
            try { return File.Exists(WatchdogHoldOffFile); } catch { return false; }
        }
    }

    /// <summary>用户主动退出：让看门狗别拉。</summary>
    public static void HoldOffWatchdog()
    {
        try
        {
            Directory.CreateDirectory(DataRoot);
            File.WriteAllText(WatchdogHoldOffFile, DateTime.Now.ToString("O"));
        }
        catch
        {
            // 写不下就算了：最坏是「退出」被看门狗撤销，比因此崩掉强。
        }
    }

    /// <summary>主程序自己起来了：撤销上面的标记，看门狗恢复自动拉起。</summary>
    public static void ResumeWatchdog()
    {
        try
        {
            if (File.Exists(WatchdogHoldOffFile)) File.Delete(WatchdogHoldOffFile);
        }
        catch
        {
            // 删不掉就下次再删；只影响「崩溃后自动拉起」这一件。
        }
    }

    /// <summary>
    /// 主程序把自己的进程号写在这里，看门狗照着它开一个进程句柄、守着——主程序一退，
    /// 内核立刻唤醒看门狗，不用等轮询。
    /// </summary>
    public static string MainPidFile => MainPidFileOverride ?? Path.Combine(DataRoot, "main.pid");

    /// <summary>测试用：把进程号文件指到临时目录。</summary>
    internal static string? MainPidFileOverride { get; set; }

    /// <summary>主程序起来时写自己的进程号。写不下就算了，看门狗会退回轮询。</summary>
    public static void WriteMainPid()
    {
        try
        {
            Directory.CreateDirectory(DataRoot);
            File.WriteAllText(MainPidFile, Environment.ProcessId.ToString());
        }
        catch
        {
            // 写不下不影响拦截；只是看门狗退回「慢一点发现」。
        }
    }

    /// <summary>正常退出时把进程号删掉（崩溃时删不掉也无妨：看门狗会核对进程路径）。</summary>
    public static void ClearMainPid() => ClearOwned(MainPidFile);

    /// <summary>
    /// 主程序「驱动真的装好了、正在改道」时把自己的进程号写在这里。
    /// 看门狗只在看到这个标记之后，才撤掉自己的临时接管（<c>Blocker</c>）。
    /// 主程序被拉起来到驱动装好之间还有 1~2 秒，那段时间没人拦，
    /// Claude 的新连接会直接走真实网络——所以「进程活着」不能当成「在改了」。
    /// </summary>
    public static string DivertingFile => DivertingFileOverride ?? Path.Combine(DataRoot, "diverting.pid");

    /// <summary>测试用：把标记文件指到临时目录（跟日志的覆盖口子一个道理）。</summary>
    internal static string? DivertingFileOverride { get; set; }

    /// <summary>开始改道。</summary>
    public static void MarkDiverting()
    {
        try
        {
            var folder = Path.GetDirectoryName(DivertingFile);
            if (!string.IsNullOrEmpty(folder)) Directory.CreateDirectory(folder);
            File.WriteAllText(DivertingFile, Environment.ProcessId.ToString());
        }
        catch
        {
            // 写不下不影响改道本身；只是看门狗会继续接管（宁可多拦一层）。
        }
    }

    /// <summary>不再改道了（退出、暂停、驱动挂了）：撤掉标记，让看门狗重新顶上。</summary>
    public static void ClearDiverting() => ClearOwned(DivertingFile);

    /// <summary>
    /// 只删自己写的标记。两个实例同时启动时，没抢到单实例的那个退出时
    /// 会把「活着那个」的 main.pid / diverting.pid 一起删掉——看门狗于是以为主程序不在，
    /// 一边接管一边把 Claude 的包全丢掉，用户看到的就是「工具开着、Claude 却上不了网」。
    /// </summary>
    private static void ClearOwned(string path)
    {
        try
        {
            if (!File.Exists(path)) return;
            var text = File.ReadAllText(path).Trim();
            if (int.TryParse(text, out var pid) && pid != Environment.ProcessId) return;
            File.Delete(path);
        }
        catch
        {
            // 删不掉就下次再删；看门狗会核对进程号，对不上就不认。
        }
    }

    /// <summary>这个进程号是不是已经标记为「正在改道」。</summary>
    public static bool IsDiverting(int pid)
    {
        if (pid <= 0) return false;
        try
        {
            var text = File.ReadAllText(DivertingFile).Trim();
            return int.TryParse(text, out var marked) && marked == pid;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>日志满了就往前挪：firewall.log → firewall.1.log → firewall.2.log（最老的直接扔掉）。
    /// 不挪的话这个文件会一直长——一天几十 KB，长年开着就是无限增长。
    /// 挪不动就算了：日志坏了不能影响防火墙本身。
    /// 返回值：这次到底挪了没有。挪过之后文件里所有位置都变了，靠位置改「次数」的那几条记录要作废。
    /// </summary>
    public static bool RotateLogIfNeeded() => RotateLogIfNeeded(DataRoot, LogMaxBytes, LogArchiveCount);

    /// <summary>同上，但目录和上限都能指定——测试用临时目录，不用碰用户真正的日志。</summary>
    internal static bool RotateLogIfNeeded(string directory, long maxBytes, int archiveCount)
    {
        try
        {
            var current = Path.Combine(directory, "firewall.log");
            if (!File.Exists(current)) return false;

            if (new FileInfo(current).Length < maxBytes) return false;

            // 从最老的一份开始挪，免得把还没挪的覆盖掉。
            for (var i = archiveCount; i >= 1; i--)
            {
                var source = i == 1 ? current : Path.Combine(directory, $"firewall.{i - 1}.log");
                var target = Path.Combine(directory, $"firewall.{i}.log");
                if (!File.Exists(source)) continue;
                if (File.Exists(target)) File.Delete(target);
                File.Move(source, target);
            }

            return true;
        }
        catch
        {
            // 挪不动就继续往当前文件里写：日志不完整，也强过防火墙因为写日志出错。
            return false;
        }
    }

    /// <summary>WebView2 的缓存目录，放在数据目录里，不污染程序安装目录。</summary>
    public static string WebView2DataDir => Path.Combine(DataRoot, "WebView2");

    /// <summary>内置干净浏览器（Chrome）的独立资料目录（R-011）。卸载时默认保留，防止误删登录态。</summary>
    public static string CleanBrowserDataDir => Path.Combine(DataRoot, "CleanBrowser");

    /// <summary>默认浏览器临时切换的备份与状态文件（R-011，支持崩溃重启与卸载自动恢复）。</summary>
    public static string DefaultBrowserBackupFile => Path.Combine(DataRoot, "default-browser-backup.json");

    /// <summary>普通用户权限的默认浏览器拉起脚本（不弹 UAC，R-011）。</summary>
    public static string OpenCleanUrlScriptFile => Path.Combine(DataRoot, "open-clean-url.ps1");

    /// <summary>防火墙内置干净浏览器代理转发口的当前监听端口（停机/暂停时移除，R-011）。</summary>
    public static string CleanBrowserPortFile => Path.Combine(DataRoot, "clean-browser-port.txt");

    /// <summary>界面静态文件目录，跟着 exe 走。</summary>
    public static string WebRoot { get; } = Path.Combine(AppContext.BaseDirectory, "wwwroot");
}
