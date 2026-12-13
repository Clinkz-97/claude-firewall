using System.Diagnostics;
using System.IO;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Core;

/// <summary>
/// 常驻看门狗：主程序不在的每一刻，都由它顶着。
///
/// 两件事：
///   1. 认得出的 Claude 先断掉（<see cref="Blocker"/>）；
///   2. 把主程序拉回来（`--ensure`）。
///
/// ///   以前每 2 秒轮询一次「主程序还在不在」，工具被杀到接管之间最多空 2 秒，
///   这段时间 Claude 的新连接能直接走真实网络（真实 IP 会暴露给对端）。
///   现在改成：主程序启动时把进程号写进 main.pid，看门狗照着它开一个进程句柄，
///   用 WaitForExit 守着——主程序一死，内核立刻唤醒看门狗，接管延迟降到几十毫秒。
///   进程号对不上（旧文件、编号被别的进程复用）时退回「问单实例互斥体 + 短间隔轮询」，
///   始终不会因为「认错了进程」而漏拦。
///
/// 兜底这层为什么不再是「系统防火墙规则」：，按程序写的 Block 规则
/// 会把 Claude 去本机关口（127.0.0.1:43871）的那次 connect 一起拦死——工具在跑，
/// Claude 却整页 ERR_NETWORK_ACCESS_DENIED。所以静态规则整套停用，只保留这个常驻接管。
/// </summary>
public static class Watchdog
{
    private const string MainMutexName = @"Local\ClaudeFirewall.SingleInstance";
    private const string WatchdogMutexName = @"Local\ClaudeFirewall.Watchdog";

    /// <summary>拿不到主程序句柄时的退路轮询间隔（正常路径根本用不到它）。</summary>
    internal static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(300);

    /// <summary>守着句柄时每次最多等多久——只为定期看一眼 token 有没有被取消，不影响发现速度。</summary>
    private const int WatchSliceMs = 1000;

    /// <summary>拉主程序的间隔。太密会把没起来的进程反复拉一遍，太疏空窗就长。</summary>
    internal static readonly TimeSpan RestartInterval = TimeSpan.FromSeconds(10);

    /// <summary>主程序在不在跑：它在启动时会占住这个单实例互斥体。</summary>
    public static bool IsMainRunning()
    {
        try
        {
            using var mutex = Mutex.OpenExisting(MainMutexName);
            return true;
        }
        catch (WaitHandleCannotBeOpenedException)
        {
            return false;
        }
        catch
        {
            // 查不出来时当成不在：宁可多拉起一次（互斥体会让它自己安静退出），也别在空窗里装没事。
            return false;
        }
    }

    /// <summary>该不该现在拉一次主程序。用户在托盘里主动退出时（`holdOff`）不拉——那是他的意思，不是崩溃。</summary>
    internal static bool ShouldRestart(bool mainRunning, long nowTicks, long lastRestartTicks, TimeSpan interval, bool holdOff = false)
        => !mainRunning && !holdOff && nowTicks - lastRestartTicks >= (long)interval.TotalMilliseconds;

    /// <summary>「main.pid」里写的进程号。空白、负数、非数字都当没写（返回 0）。</summary>
    internal static int ParsePid(string? text) =>
        int.TryParse((text ?? string.Empty).Trim(), out var pid) && pid > 0 ? pid : 0;

    /// <summary>这个进程路径是不是主程序。用来防「进程号被别的程序复用」：路径不对就不认。</summary>
    internal static bool LooksLikeMain(string? processPath, string exePath)
    {
        if (string.IsNullOrWhiteSpace(processPath) || string.IsNullOrWhiteSpace(exePath)) return false;
        try
        {
            return string.Equals(
                Path.GetFullPath(processPath),
                Path.GetFullPath(exePath),
                StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 常驻循环。一直跑到进程被杀（卸载、重启），或者 token 被取消。
    /// </summary>
    public static int Run(string exePath, CancellationToken token)
    {
        using var single = new Mutex(initiallyOwned: true, WatchdogMutexName, out var isFirst);
        if (!isFirst)
        {
            WriteLogLine("[看门狗] 已经有一个在跑了，这个直接退出");
            return 0;
        }

        using var blocker = new Blocker(WriteLogLine);
        WriteLogLine("[看门狗] 起来了：盯着主程序的进程句柄，它一没就立刻接管（接管延迟几十毫秒）");

        long lastRestart = 0;
        var holdOffLogged = false;
        Process? watched = null;

        while (!token.IsCancellationRequested)
        {
            // 1) 拿到主程序的句柄：拿到了就能「一退就醒」，拿不到说明它没在跑。
            if (watched is null) watched = TryOpenMain(exePath);

            if (watched is null)
            {
                // 先断、再拉：顺序反过来的话，主程序起来到装好驱动之间还有一段没拦住的空窗。
                if (!blocker.IsRunning) blocker.Start();

                var mainRunning = IsMainRunning();

                // 用户在托盘里点了「退出」：别再把它拉起来，但接管照旧——退出之后 Claude 仍然没网（R-003）。
                var holdOff = AppPaths.WatchdogHoldOff;
                if (holdOff && !holdOffLogged)
                {
                    WriteLogLine("[看门狗] 你是从托盘里退出的：不自动拉起主程序（Claude 仍然没网），再双击图标就恢复");
                    holdOffLogged = true;
                }
                else if (!holdOff && holdOffLogged)
                {
                    holdOffLogged = false;
                    WriteLogLine("[看门狗] 主程序又起来了，恢复自动拉起");
                }

                var now = Environment.TickCount64;
                if (ShouldRestart(mainRunning, now, lastRestart, RestartInterval, holdOff))
                {
                    lastRestart = now;
                    TryStartMain(exePath);
                }

                token.WaitHandle.WaitOne(PollInterval);
                continue;
            }

            // 2) 主程序在跑：看它到底有没有在改道（drive 装好了没有），装好了才撤接管。
            //    ：光看「进程活着」就撤，驱动装好之前那 1~2 秒没人拦，
            //    Claude 的新连接直接走真实网络。
            var diverting = AppPaths.IsDiverting(watched.Id);
            if (diverting)
            {
                if (blocker.IsRunning) blocker.Stop();
            }
            else if (!blocker.IsRunning)
            {
                blocker.Start();
            }

            if (holdOffLogged)
            {
                holdOffLogged = false;
                WriteLogLine("[看门狗] 主程序又起来了，恢复自动拉起");
            }

            // 3) 守着这个句柄。主程序一退，WaitForExit 立刻返回——这就是「几十毫秒接管」的来源。
            if (watched.WaitForExit(WatchSliceMs))
            {
                WriteLogLine("[看门狗] 主程序没了，立刻接管");
                watched.Dispose();
                watched = null;
                // 崩溃后马上拉一次，不用等 10 秒节流：正常退出走的是「托盘退出」那条路（holdOff）。
                lastRestart = 0;
            }
        }

        watched?.Dispose();
        blocker.Stop();
        WriteLogLine("[看门狗] 退出了");
        return 0;
    }

    /// <summary>
    /// 照 main.pid 打开主程序进程。进程号过期/被复用、或者压根没写，返回 null
    /// （调用方会退回「问互斥体 + 短轮询」那条慢路径）。
    /// </summary>
    private static Process? TryOpenMain(string exePath)
    {
        var pid = 0;
        try
        {
            pid = ParsePid(File.ReadAllText(AppPaths.MainPidFile));
        }
        catch
        {
            // 文件不存在或读不了：走下面的退化路径。
        }

        if (pid == 0) return null;

        try
        {
            var process = Process.GetProcessById(pid);
            var path = process.MainModule?.FileName;
            if (LooksLikeMain(path, exePath)) return process;

            process.Dispose();
            return null;
        }
        catch
        {
            // 进程已经没了，或者拿不到路径：当成没在跑。
            return null;
        }
    }

    private static void TryStartMain(string exePath)
    {
        try
        {
            Process.Start(new ProcessStartInfo(exePath, "--ensure") { UseShellExecute = false });
            WriteLogLine("[看门狗] 主程序不在，拉了一次");
        }
        catch (Exception ex)
        {
            WriteLogLine("[失败] 看门狗拉不起主程序：" + ex.Message);
        }
    }

    private static void WriteLogLine(string line) => FirewallRuntime.WriteLogLine(line);
}
