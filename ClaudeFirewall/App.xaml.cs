using System.IO;
using System.Windows;

namespace ClaudeFirewall;

public partial class App : Application
{
    private const string SingleInstanceName = @"Local\ClaudeFirewall.SingleInstance";
    private Mutex? _instanceMutex;

    /// <summary>
    /// 看门狗（`--ensure`）拉起来的时候为 true：主窗口建好就藏起来，只在托盘里出现。
    /// 不这样的话，被看门狗拉起来时窗口会突然弹到脸上。
    /// </summary>
    public static bool StartHidden { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        // 「紧急解除 Claude 断网」：开始菜单那个快捷方式会用这个参数启动我们。
        // 只撤兜底规则，不动程序——这是给「工具坏了、卸载也跑不动」时留的一道门。
        if (e.Args.Contains("--release-network", StringComparer.OrdinalIgnoreCase))
        {
            var result = Core.Installer.EmergencyRelease();
            // 「没问出来」必须当成没撤干净：这时候说「撤掉了」，用户就以为 Claude 能上网了。
            var failed = result.Enabled || !result.Known;
            MessageBox.Show(
                failed
                    ? "没撤干净：" + result.Detail + "\n\n先别删这个工具。可以再用管理员权限点一次「紧急解除」。"
                    : "撤掉了。Claude 现在用你本来的网络，不再受这个工具管。\n\n装回去的话，重新跑一次安装包。",
                "紧急解除 Claude 断网", MessageBoxButton.OK,
                failed ? MessageBoxImage.Warning : MessageBoxImage.Information);
            Shutdown();
            return;
        }

        // 看门狗模式：常驻盯着主程序，不开窗口、不进单实例逻辑（它不是主程序）。
        if (e.Args.Contains(Core.WatchdogTask.WatchdogArg, StringComparer.OrdinalIgnoreCase))
        {
            var exePath = Environment.ProcessPath
                          ?? Path.Combine(AppContext.BaseDirectory, Core.Installer.AppExeName);
            var code = Core.Watchdog.Run(exePath, CancellationToken.None);
            Shutdown(code);
            return;
        }

        // 看门狗用：只保证「有它在跑」，已经在跑就安静退出，不弹框。
        var ensureOnly = e.Args.Contains("--ensure", StringComparer.OrdinalIgnoreCase);
        StartHidden = ensureOnly;

        // 单实例：两个同时跑会抢同一个关口端口，Claude 会被反复断开，
        // 现象和「代理不通」一模一样，排查起来很费劲。
        _instanceMutex = new Mutex(initiallyOwned: true, SingleInstanceName, out var isFirst);
        if (!isFirst)
        {
            if (!ensureOnly)
            {
                MessageBox.Show(
                    "Claude 防火墙已经在后台跑了，别再开第二个。\n\n看右下角任务栏托盘里的图标。",
                    "Claude 防火墙", MessageBoxButton.OK, MessageBoxImage.Information);
            }

            Shutdown();
            return;
        }

        // 主程序真的跑起来了：撤掉「别拉我」的标记，看门狗恢复自动拉起（崩溃后还能自动回来）。
        AppPaths.ResumeWatchdog();

        // 把自己的进程号写给看门狗：它照这个开一个进程句柄守着，我们一退它立刻接管，
        // 不用等 2 秒轮询。
        AppPaths.WriteMainPid();

        base.OnStartup(e);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        // 先撤「在改道」的标记，再撤进程号：顺序反过来的话，看门狗可能先看见进程号没了、
        // 后看见标记仍在，反而要等一轮轮询才接管。
        AppPaths.ClearDiverting();
        AppPaths.ClearMainPid();

        if (_instanceMutex is not null)
        {
            try { _instanceMutex.ReleaseMutex(); } catch (ApplicationException) { }
            _instanceMutex.Dispose();
        }

        base.OnExit(e);
    }
}
