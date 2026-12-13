using System.IO;
using System.Text;
using ClaudeFirewall.Core.Cli;
using ClaudeFirewall.Core.Net;
using Microsoft.Win32;

namespace ClaudeFirewall.Core;

/// <summary>左栏那五条检查里的一条。</summary>
public sealed record CheckRow(string Key, string Label, string Value, string Level);

/// <summary>设置页里「认出这几个 Claude CLI」列表的一行。</summary>
public sealed record CliRow(string Kind, string Entry, string? Script, string Source, string? Version);

/// <summary>界面要的一屏状态。全部是简单值，直接发给网页。</summary>
public sealed record StatusSnapshot(
    string Version,
    int Stage,
    bool DriverReady,
    string? DriverError,
    bool GatewayReady,
    int GatewayPort,
    bool ProxyConfigured,
    string? ProxyDescription,
    string? ProxyProtocol,
    string? ProxyHost,
    int ProxyPort,
    string? ProxyUser,
    long Redirected,
    long Passed,
    long Returned,
    long Blocked,
    int ActiveFlows,
    int Accepted,
    bool SelfChecking,
    bool? SelfCheckPassed,
    string? SelfCheckDetail,
    string? ExitAddress,
    string? ExitCountry,
    bool? ExitHosting,
    string? ExitDetail,
    long UnknownConnections,
    IReadOnlyList<CheckRow> Checks,
    string Headline,
    string Subline,
    IReadOnlyList<ConnectionRecord> Recent,
    bool CliFound,
    long UnknownNodeConnections,
    IReadOnlyList<CliRow> CliInstalls,
    string? CliDetail,
    bool Paused,
    bool AutoStartEnabled,
    string AutoStartDetail,
    bool DriverSilent = false,
    bool SelfCheckInconclusive = false,
    string HeadlineLevel = "mute",
    bool FallbackKnown = false,
    bool FallbackEnabled = false,
    bool DriverSawPacket = false,
    bool FallbackChecked = false,
    bool ExitChecked = false,
    string? GatewayError = null,
    string? StartupError = null,
    long LocalProxyBlockedCount = 0,
    string? LocalProxyBlockedDetail = null,
    string? ExitTimezone = null,
    string? ExitSource = null,
    string? LocalTimezone = null,
    bool TimezoneMismatch = false,
    string? TimezoneDetail = null,
    bool CleanChromeFound = false,
    bool CleanBridgeReady = false,
    int CleanBridgePort = 0,
    bool LoginModeActive = false,
    int LoginModeRemainingSeconds = 0,
    string? CleanBrowserNotice = null,
    string? CleanBrowserError = null,
    bool ProxyHasPassword = false,
    string? ConfigDir = null,
    DateTime? SelfCheckTime = null,
    string? ExitCity = null,
    string? CliPath = null);

/// <summary>
/// 把改道器、关口、连接表串起来，对外只有一个「防火墙在不在管」的状态。
/// 界面每秒读一次这个状态；以后几个阶段都在这里加东西（确认屏、暂停、代理配置）。
/// </summary>
public sealed class FirewallRuntime : IDisposable
{
    private readonly object _sync = new();
    private readonly List<ConnectionRecord> _recent = new();
    private readonly ProcessTable _processes = new();
    private readonly FlowTable _flows = new();
    private readonly List<string> _log = new();
    private Thread? _maintenance;
    private volatile bool _running;
    private long _lastSweep;
    private long _lastCliScan;
    private long _lastExitProbe;
    private long _lastRulesCheck;
    /// <summary>兜底规则查完过没有（0 没查过 / 1 查过）。「还没查」不能说成「查不到」。</summary>
    private int _fallbackChecked;
    private long _lastDriverRetry;
    private long _lastGatewayRetry;
    private long _lastCleanBridgeRetry;

    /// <summary>上一次同步给看门狗的「在改道」状态，避免每 200 毫秒都去碰文件。</summary>
    private bool _divertingMarked;
    private long _lastSelfCheckAt;
    private int _rulesCheckBusy;
    private int _quietSelfCheckFailures;
    private FallbackState _fallback = new(false, 0, "还没查");
    private volatile CliScan _cliScan = CliScan.Empty;
    private int _selfCheckBusy;
    private volatile bool _paused;
    private SelfCheckResult? _lastSelfCheck;
    private ExitProbeResult? _exit;
    /// <summary>出口探针的代次：换代理时加一，让在飞的那次旧结论作废。</summary>
    private int _exitProbeGen;
    private AutostartState _autostart = new(false, "还没查");

    public FirewallRuntime()
    {
        Config = ConfigStore.Load();
        Gateway = new Gateway(
            AppPaths.GatewayPort,
            _flows,
            () => Config.ToEndpoint(),
            OnConnection,
            AppendLog,
            AppendMemoryLog,
            _processes.GetListeningProcessName);
        Redirector = new Redirector(
            // 中-6：关口端口开起来才定得下来（被占用时会换一个），所以这里传函数、不传死值。
            () => (ushort)Gateway.Port,
            _flows,
            _processes,
            AppendLog,
            () => _cliScan,
            () => Config.CliPath,
            OnUnknownConnection);
        CleanBrowserProxy = new CleanBrowserProxy(
            () => Config.ToEndpoint(),
            () => _running && !_paused,
            AppendLog,
            AppPaths.CleanBrowserPortFile);
        CleanBrowser = new CleanBrowserManager(
            GetCleanBrowserPrecondition,
            AppendLog);
        CleanBrowser.LoginModeAutoRestored += msg => LoginModeAutoRestored?.Invoke(msg);
        // R-010：用户改完 Windows 时区后，.NET 会缓存旧 TimeZoneInfo.Local；订阅时间变化事件及时清缓存。
        SystemEvents.TimeChanged += OnSystemTimeChanged;
        RescanCli();
    }

    private static void OnSystemTimeChanged(object? sender, EventArgs e)
    {
        try { TimeZoneInfo.ClearCachedData(); } catch { }
    }

    public Gateway Gateway { get; }

    public Redirector Redirector { get; }

    public CleanBrowserProxy CleanBrowserProxy { get; }

    public CleanBrowserManager CleanBrowser { get; }

    /// <summary>登录模式 20 分钟自动到期恢复原默认浏览器时触发（供托盘弹一次性提示）。</summary>
    public event Action<string>? LoginModeAutoRestored;

    public AppConfig Config { get; private set; }

    public bool IsRunning => _running;

    /// <summary>暂停中：Claude 出不去（不是放行，是断网），直到点恢复。</summary>
    public bool IsPaused => _paused;

    /// <summary>
    /// 暂停 / 恢复。暂停是「立刻断网」不是「放行」：改道器见到 Claude 的包直接扔掉，
    /// 所以连明细都不会长出来——屏上写的就是真的没有连接，不是没显示。
    /// 暂停状态不落盘：重启之后一律回到「在管」（R-007）。
    /// </summary>
    private long _lastToggleAt;

    /// <summary>
    /// 从托盘或界面来的「暂停/恢复」请求。0.5 秒内的重复请求直接忽略：
    /// 之前日志里出现过没人点却连发五次的 [暂停]，带防抖把它挡住。
    /// </summary>
    public bool TryTogglePause(string source)
    {
        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastToggleAt);
        if (now - last < 500)
        {
            AppendLog($"[忽略] 0.5 秒内又来了一次暂停/恢复请求（来源：{source}）");
            return false;
        }

        Interlocked.Exchange(ref _lastToggleAt, now);
        AppendLog($"[操作] 暂停/恢复请求，来源：{source}");
        SetPaused(!_paused);
        return true;
    }

    public void SetPaused(bool paused)
    {
        if (_paused == paused) return;


        _paused = paused;
        Redirector.Paused = paused;

        lock (_sync)
        {
            _recent.Clear();
        }

        // 两种状态下自检结论都不作数：暂停时测不了，恢复后要重新测。
        _lastSelfCheck = null;

        if (paused)
        {
            CleanBrowserProxy.CutActiveConnections();
            CleanBrowser.DisableLoginMode("防火墙已暂停");
            AppendLog("[暂停] 已暂停：认得出的 Claude 连接一条都出不去（认不出主人的新连接会放行，明细里记着）；按程序写的旧规则已停用，主程序不在时靠看门狗接管");
        }
        else
        {
            CleanBrowser.ClearTransientError();
            AppendLog("[恢复] 已恢复：Claude 重新只走填好的那条代理");
            _ = RunSelfCheckAsync();
        }
    }

    /// <summary>启动失败的原因（关口或过滤组件起不来）。起得来就是 null。</summary>
    public string? StartupError { get; private set; }

    public void Start()
    {
        lock (_sync)
        {
            if (_running) return;
            Config = ConfigStore.Load();
            StartupError = null;

            // R-011 崩溃/断电兜底：如果上次异常退出时还挂着登录模式，启动第一时间把默认浏览器还原回来。
            CleanBrowser.RecoverStaleLoginModeOnStartup();

            try
            {
                CleanBrowserProxy.Start(0);
            }
            catch (Exception ex)
            {
                AppendLog("[提示] 内置干净浏览器转发口起不来：" + ex.Message + "——不影响 Claude 防火墙拦截，30 秒后会自动再试");
            }

            // 中-6：起不来的原因必须落在屏幕上。过去这里任何一步抛出都会让整个程序无声退出——
            // 用户双击图标什么都没发生，还以为它在管。
            try
            {
                Gateway.Start(AppPaths.GatewayPort);
            }
            catch (Exception ex)
            {
                StartupError = "本地关口没起来：" + ex.Message;
                AppendLog("[失败] " + StartupError + "——这段时间 Claude 连不出去，30 秒后会自动再试");
            }

            // 不看返回值就把 _running 打开，是过去最要命的一处：驱动压根没起来，界面照样写「在管」。
            try
            {
                if (!Redirector.Start())
                {
                    AppendLog("[失败] 过滤组件没起来：Claude 现在没被拦着。30 秒后会自动再试一次");
                }
            }
            catch (Exception ex)
            {
                StartupError ??= "过滤组件没起来：" + ex.Message;
                AppendLog("[失败] 过滤组件起不来：" + ex.Message + "——Claude 现在没被拦着");
            }

            _running = true;

            // 告诉看门狗「我这边真的在改道了」，它才好把临时接管（Blocker）交还给我。
            // 主程序刚起来、驱动还没装好那 1~2 秒里，看门狗只看「进程活着」就撤了接管，
            // 那段时间 Claude 的新连接能直接走真实网络。所以撤接管的判据必须是「驱动真的在跑」。
            SyncDivertingMarker();

            // 打开时界面会跑一次自检；这里把「上次自检」的时刻记成现在，
            // 免维护线程 200 毫秒后又抢跑一次，两条并行各写一行日志。
            Interlocked.Exchange(ref _lastSelfCheckAt, Environment.TickCount64);

            _maintenance = new Thread(MaintenanceLoop) { IsBackground = true, Name = "claude-firewall-maintenance" };
            _maintenance.Start();
        }

        // 兜底规则先查一次，别让界面挂着「还没查」。
        TryStartFallbackCheck(Environment.TickCount64, force: true);
        SyncAutostart();
    }

    /// <summary>
    /// 开机自启和配置对齐：配置说开、任务不在就补上（用户可能重装过系统、或者任务被删了）；
    /// 配置说关、任务还在就撤掉。两种都写日志，界面上也看得见。
    /// </summary>
    private void SyncAutostart()
    {
        try
        {
            var current = Autostart.Query();
            if (Config.AutoStart && !current.Enabled)
            {
                _autostart = Autostart.Enable();
                AppendLog(_autostart.Enabled ? "[自启] 开机自启已登记（任务计划程序，最高权限）" : "[自启] " + _autostart.Detail);
            }
            else if (!Config.AutoStart && current.Enabled)
            {
                _autostart = Autostart.Disable();
                AppendLog("[自启] 按设置撤掉了开机自启");
            }
            else
            {
                _autostart = current;
            }
        }
        catch (Exception ex)
        {
            _autostart = new AutostartState(false, "查开机自启时出错：" + ex.Message);
        }
    }

    /// <summary>用户在设置页点开关。</summary>
    public AutostartState SetAutoStart(bool enabled)
    {
        Config.AutoStart = enabled;
        ConfigStore.Save(Config);
        _autostart = enabled ? Autostart.Enable() : Autostart.Disable();
        AppendLog("[自启] " + (enabled ? "打开" : "关闭") + "：" + _autostart.Detail);
        return _autostart;
    }

    public AutostartState RefreshAutostart()
    {
        _autostart = Autostart.Query();
        return _autostart;
    }

    public void Stop()
    {
        // 先标记停机并停止转发口，再关闭登录模式，防止并发 EnableLoginMode 在退出后重开。
        lock (_sync)
        {
            _running = false;
            Redirector.Stop();
            Gateway.Stop();
            CleanBrowserProxy.Stop();
            _maintenance = null;
        }

        CleanBrowser.DisableLoginMode("防火墙退出");
    }

    /// <summary>
    /// 改道器 200 毫秒刷一次连接表；表一直不刷，新连接就认不出主人。
    /// 高-4：这个循环里过去同步跑 `NetworkRules.Query()`（每秒约 5 个 powershell），
    /// 一圈几百毫秒，连接表跟着停更，包全变成「认不出」——所以这里只留刷新和清扫，
    /// 凡是起外部进程、走网络、读文件系统的事，一律丢到别的线程去，30 秒节流。
    /// </summary>
    private void MaintenanceLoop()
    {
        while (_running)
        {
            try
            {
                _processes.Refresh();
                SyncDivertingMarker();
                var now = Environment.TickCount64;
                if (now - _lastSweep > 30_000)
                {
                    _lastSweep = now;
                    _flows.Sweep(TimeSpan.FromMinutes(2));
                }

                // 兜底规则：30 秒查一次，且不许两遍叠着跑。规则没了就等于「工具一死 Claude 就能直连」，界面必须说出来。
                TryStartFallbackCheck(now, force: false);

                // 驱动死了（服务被停、句柄坏了）不是世界末日：30 秒重开一次，别一直挂着「没在管」。
                // 挪到 Task.Run：OpenWithRetry 最坏 3×800ms，同步跑会把连接表刷新一起卡住。
                if (!Redirector.IsRunning && !_paused)
                {
                    _ = Task.Run(() => TryRestartDriver());
                }

                // 中-7：关口的接连接循环死掉也是同一个道理——自己修，别一直挂着红字。
                if (!Gateway.IsRunning && !_paused)
                {
                    _ = Task.Run(TryStartGateway);
                }

                // R-011：登录模式 20 分钟自动到期恢复 + 干净浏览器转发口自愈（优先复用原端口免断已开浏览器）。
                CleanBrowser.CheckExpiry();
                if (!CleanBrowserProxy.IsRunning && !_paused && now - Interlocked.Read(ref _lastCleanBridgeRetry) > 30_000)
                {
                    Interlocked.Exchange(ref _lastCleanBridgeRetry, now);
                    _ = Task.Run(() =>
                    {
                        try { CleanBrowserProxy.Start(CleanBrowserProxy.LastPort); } catch { }
                    });
                }

                // 每 60 秒经代理查一次出口：代理中途失效了，屏幕上不能还挂着「连得上」。
                if (now - Interlocked.Read(ref _lastExitProbe) > 60_000)
                {
                    Interlocked.Exchange(ref _lastExitProbe, now);
                    _ = Task.Run(RefreshExitAsync);
                }

                // 每 30 秒重找一次 CLI：用户可能刚 npm i -g 装上，也可能刚升级换了目录。
                if (now - Interlocked.Read(ref _lastCliScan) > 30_000)
                {
                    Interlocked.Exchange(ref _lastCliScan, now);
                    _ = Task.Run(() => RescanCli());
                }

                // 每 60 秒自动重跑一次自检。驱动开着但不再收包时，旧结论不能一直挂在屏上。
                if (!_paused && Redirector.IsRunning
                    && now - Interlocked.Read(ref _lastSelfCheckAt) > 60_000)
                {
                    Interlocked.Exchange(ref _lastSelfCheckAt, now);
                    _ = RunSelfCheckAsync(quiet: true);
                }
            }
            catch (Exception ex)
            {
                AppendLog("[警告] 维护线程出错：" + ex.Message);
            }

            Thread.Sleep(200);
        }
    }

    /// <summary>
    /// 起一次兜底规则查询。同一时间只许一跑——启动时的那一次和维护线程的那一次如果叠在一起，
    /// 两边都会看到「从没查过」，同一件事就会记两遍日志。
    /// </summary>
    private bool TryStartFallbackCheck(long now, bool force)
    {
        if (!force && now - Interlocked.Read(ref _lastRulesCheck) <= 30_000) return false;
        if (Interlocked.CompareExchange(ref _rulesCheckBusy, 1, 0) != 0) return false;

        Interlocked.Exchange(ref _lastRulesCheck, now);
        _ = Task.Run(RefreshFallbackRulesAsync);
        return true;
    }

    /// <summary>查一遍兜底规则。跑在别的线程上，不占维护循环。</summary>
    private async Task RefreshFallbackRulesAsync()
    {
        try
        {
            var previous = _fallback;
            var fresh = await Task.Run(NetworkRules.Query).ConfigureAwait(false);
            _fallback = fresh;
            Volatile.Write(ref _fallbackChecked, 1);

            // 只在「在/不在」或者「查得到/查不到」变了的时候写日志，不然每 30 秒刷一行没意义。
            if (previous.Enabled != fresh.Enabled || previous.Known != fresh.Known)
            {
                AppendLog(fresh.Known
                    ? (fresh.Enabled ? $"[兜底] 规则在（{fresh.RuleCount} 条）" : "[兜底] 规则不在了——工具一关 Claude 就能直连")
                    : "[兜底] 规则查不到（" + fresh.Detail + "），不能当成不在");
            }
        }
        catch (Exception ex)
        {
            _fallback = new FallbackState(false, 0, "查规则时出错：" + ex.Message, Known: false);
            Volatile.Write(ref _fallbackChecked, 1);   // 查过、没查到：这才叫「查不到」
            AppendLog("[警告] 查兜底规则出错：" + ex.Message);
        }
        finally
        {
            Interlocked.Exchange(ref _rulesCheckBusy, 0);
        }
    }

    /// <summary>
    /// 把驱动关掉再开一次（维护线程或自检失败时调用）。
    /// 为什么必须「关掉再开」：WinDivert 句柄只要还开着，驱动服务就永远停在 STOP_PENDING，
    /// 界面看它「在」，其实一个包都收不到——这正是高-3 说的那种假「在管」。
    /// 重开之后不直接宣布「好了」：能不能真拦住，得靠紧接着的复测说了算。
    /// </summary>
    private void TryRestartDriver(bool force = false)
    {
        if (!force && Redirector.IsRunning) return;

        // 30 秒最多重开一次，免得「复测没过 → 重开 → 复测」在原地转圈。
        // 用 CAS 抢名额，不是「读—判断—写」：维护线程和「静默自检失败」那条 Task 会在同一个 30 秒
        // 边界上同时通过判断，两个 Start 交错就会漏掉一个句柄。
        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastDriverRetry);
        // force 表示「这次不看 30 秒节流」（静默自检连着失败两次时用），但仍要过 CAS 防并发。
        if (!force && now - last < 30_000) return;
        if (Interlocked.CompareExchange(ref _lastDriverRetry, now, last) != last) return;

        Redirector.Stop();
        if (Redirector.Start())
        {
            // 重开成功了才算「救回来」，这时候才清连续失败计数；起不来就留着。
            Interlocked.Exchange(ref _quietSelfCheckFailures, 0);
            AppendLog("[通过] 过滤组件重开了，正在复测——复测过了才算真在拦");
            _ = RunSelfCheckAsync(quiet: true);
        }
        else
        {
            AppendLog("[失败] 过滤组件还是起不来：" + (Redirector.LastError ?? "没给原因"));
        }
    }

    /// <summary>
    /// 把「驱动真的在改道」这件事写在 diverting.pid 里，看门狗靠它决定什么时候交还接管。
    /// 只写不删不行：驱动挂了/被暂停时必须撤掉标记，看门狗才会重新顶上。
    /// </summary>
    private void SyncDivertingMarker()
    {
        var diverting = Redirector.IsRunning;
        if (diverting == _divertingMarked) return;
        _divertingMarked = diverting;
        if (diverting)
        {
            AppPaths.MarkDiverting();
        }
        else
        {
            AppPaths.ClearDiverting();
        }
    }

    /// <summary>
    /// 关口的接连接循环死掉之后重开。同样 30 秒最多一次，用 CAS 抢名额。
    /// 端口沿用启动时定下来的那个：换端口会让改道器把包改写到一个没人听的端口上。
    /// </summary>
    private void TryStartGateway()
    {
        if (Gateway.IsRunning) return;

        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastGatewayRetry);
        if (now - last < 30_000) return;
        if (Interlocked.CompareExchange(ref _lastGatewayRetry, now, last) != last) return;

        try
        {
            Gateway.Start(Gateway.Port);
            AppendLog($"[通过] 本地关口重新起来了（在听 {Gateway.Port}）——要不要信「没漏」，看接下来那次自检");
            _ = RunSelfCheckAsync(quiet: true);
        }
        catch (Exception ex)
        {
            AppendLog("[失败] 本地关口还是起不来：" + ex.Message + "——这段时间 Claude 连不出去");
        }
    }

    /// <summary>重新找一遍 Claude CLI 装在哪（自动检测，不让用户填路径）。</summary>
    public CliScan RescanCli()
    {
        var scan = CliLocator.Scan(Config.CliPath);
        _cliScan = scan;
        _lastCliScan = Environment.TickCount64;
        return scan;
    }

    /// <summary>用户手动指定 CLI 位置（自动检测失败时的兜底）。传 null 表示清掉。</summary>
    public CliScan SaveCliPath(string? path)
    {
        Config.CliPath = string.IsNullOrWhiteSpace(path) ? null : path!.Trim();
        ConfigStore.Save(Config);
        var scan = RescanCli();
        AppendLog(scan.Found
            ? $"[配置] 认到 {scan.Installs.Count} 处 Claude CLI"
            : "[配置] 指定的位置没找到 Claude CLI");
        return scan;
    }

    /// <summary>让界面层也能往同一份日志里记一笔（托盘、窗口这些不属于防火墙本身的事）。</summary>
    public void AddNote(string line) => AppendLog(line);

    /// <summary>
    /// 明细里同一件事连着发生时并成一行的时间窗。一个卡住的组件会每 1–2 秒重连一次，
    /// 若一条一行，200 条的明细表会被它占满。
    /// </summary>
    internal static readonly TimeSpan RepeatWindow = TimeSpan.FromMinutes(10);

    /// <summary>这条记录能不能并进上一条：同程序、同目标、同结果、都是失败，且在时间窗内。</summary>
    internal static bool CanMerge(ConnectionRecord last, ConnectionRecord next, DateTime now, TimeSpan window)
        => !last.Ok
           && !next.Ok
           && last.Program == next.Program
           && last.Target == next.Target
           && last.Outcome == next.Outcome
           && now - (last.LastSeen ?? last.Time) <= window;

    /// <summary>明细表里最多保留多少条「未知」记录，避免模拟器/虚拟网卡突发短连接把真实 Claude 记录挤出 200 行窗口。</summary>
    internal const int MaxUnknownRecentRows = 30;

    internal void OnUnknownConnection(ConnectionRecord record)
    {
        var now = DateTime.Now;
        lock (_sync)
        {
            for (var i = _recent.Count - 1; i >= 0; i--)
            {
                var item = _recent[i];
                if (item.Program != "未知") continue;
                if (now - (item.LastSeen ?? item.Time) > RepeatWindow) break;
                if (string.Equals(item.Target, record.Target, StringComparison.OrdinalIgnoreCase))
                {
                    _recent[i] = item with { Count = item.Count + 1, LastSeen = now, Outcome = record.Outcome };
                    return;
                }
            }

            _recent.Add(record);

            var unknownCount = 0;
            var firstUnknownIdx = -1;
            for (var i = 0; i < _recent.Count; i++)
            {
                if (_recent[i].Program == "未知")
                {
                    if (firstUnknownIdx < 0) firstUnknownIdx = i;
                    unknownCount++;
                }
            }

            if (unknownCount > MaxUnknownRecentRows && firstUnknownIdx >= 0)
            {
                _recent.RemoveAt(firstUnknownIdx);
            }

            while (_recent.Count > 200) _recent.RemoveAt(0);
        }
    }

    internal void OnConnection(ConnectionRecord record)
    {
        var now = DateTime.Now;
        lock (_sync)
        {
            if (_recent.Count > 0 && CanMerge(_recent[^1], record, now, RepeatWindow))
            {
                var last = _recent[^1];
                _recent[^1] = last with { Count = last.Count + 1, LastSeen = now };
                return;
            }

            _recent.Add(record);
            while (_recent.Count > 200) _recent.RemoveAt(0);
        }
    }

    private void AppendLog(string line)
    {
        lock (_sync)
        {
            _log.Add($"{DateTime.Now:HH:mm:ss} {line}");
            if (_log.Count > 200) _log.RemoveAt(0);
        }

        LastLogLine = line;
        WriteToFile(line);
    }

    /// <summary>只进内存那份「最近的日志」，不写盘：重复行第一次出现时用（写盘由 <see cref="WriteRepeatingLine"/> 管）。</summary>
    internal void AppendMemoryLog(string line)
    {
        lock (_sync)
        {
            _log.Add($"{DateTime.Now:HH:mm:ss} {line}");
            if (_log.Count > 200) _log.RemoveAt(0);
        }

        LastLogLine = line;
    }

    /// <summary>
    /// 测试时关掉写盘。不关的话 `dotnet test` 会把测试里的「已暂停」「自检没拦住」写进用户的真日志，
    /// 出问题时一看日志全是假线索。生产里永远是 true。
    /// </summary>
    public static bool FileLogEnabled { get; set; } = true;

    /// <summary>同时写一份到磁盘：出问题时让用户把这一个文件发过来。</summary>
    private static void WriteToFile(string line)
    {
        if (!FileLogEnabled) return;

        try
        {
            Directory.CreateDirectory(AppPaths.DataRoot);
            // 轮转之后文件里所有位置都变了：靠位置改次数的那些记录只能作废。
            if (LogFileOverride is null && AppPaths.RotateLogIfNeeded()) ForgetRepeatLines();
            File.AppendAllText(LogFilePath, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {line}{Environment.NewLine}");
        }
        catch
        {
            // 写不进日志不能影响防火墙本身。
        }
    }

    /// <summary>测试用：把日志写到临时目录，不碰用户真正的日志。</summary>
    /// <remarks>
    /// 换文件时必须把「那几行在哪」的记录一起清掉：旧记录里的偏移是上一个文件里的位置，
    /// 拿它去改下一个同名文件，改到的就是别人的字节。
    /// </remarks>
    internal static string? LogFileOverride
    {
        get => _logFileOverride;
        set
        {
            _logFileOverride = value;
            ForgetRepeatLines();
        }
    }

    private static string? _logFileOverride;

    internal static string LogFilePath => LogFileOverride ?? AppPaths.LogFile;

    /// <summary>一条日志里「第几次」那段。宽度固定 5 位，才能在原地改写时不改变这一行的长度。</summary>
    internal static string CountText(int count) => (count > 99999 ? 99999 : count).ToString("00000");

    internal static string WithCount(string baseLine, int count) => $"{baseLine}（已发生 {CountText(count)} 次）";

    private readonly record struct RepeatLine(long Offset, int Length, string Stamp, string BaseLine);

    private static readonly Dictionary<string, RepeatLine> RepeatLogLines = new(StringComparer.Ordinal);
    private static readonly object RepeatLogSync = new();

    private static void ForgetRepeatLines()
    {
        lock (RepeatLogSync) RepeatLogLines.Clear();
    }

    /// <summary>
    /// 只记一条、次数记在里面：第一次把整行写进日志；之后再发生，就把那一行里的「已发生 N 次」就地改掉，
    /// 不再另起一行。
    /// 时间戳保留第一次那条的时间，这样「什么时候开始的」看得出来。
    /// </summary>
    internal static void WriteRepeatingLine(string key, string baseLine, int count)
    {
        if (!FileLogEnabled) return;

        lock (RepeatLogSync)
        {
            if (RepeatLogLines.TryGetValue(key, out var slot) && TryReplaceLine(slot, count)) return;

            var stamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            try
            {
                var folder = Path.GetDirectoryName(LogFilePath);
                if (!string.IsNullOrEmpty(folder)) Directory.CreateDirectory(folder);
                if (LogFileOverride is null && AppPaths.RotateLogIfNeeded()) RepeatLogLines.Clear();

                var text = $"{stamp} {WithCount(baseLine, count)}{Environment.NewLine}";
                var bytes = Encoding.UTF8.GetBytes(text);
                using var stream = new FileStream(LogFilePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                var offset = stream.Position;
                stream.Write(bytes, 0, bytes.Length);
                RepeatLogLines[key] = new RepeatLine(offset, bytes.Length, stamp, baseLine);
            }
            catch
            {
                // 写不进就算了，别影响拦截本身；下次会再试一遍追加。
            }
        }
    }

    /// <summary>把已经写过的那一行原地改成新的次数。用的仍是第一次那行的正文（每次的细节可能不同，但只留第一条）。</summary>
    private static bool TryReplaceLine(RepeatLine slot, int count)
    {
        try
        {
            var text = $"{slot.Stamp} {WithCount(slot.BaseLine, count)}{Environment.NewLine}";
            var bytes = Encoding.UTF8.GetBytes(text);
            if (bytes.Length != slot.Length) return false;

            using var stream = new FileStream(LogFilePath, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
            stream.Position = slot.Offset;
            stream.Write(bytes, 0, bytes.Length);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>看门狗那种没有运行时实例的地方写日志用：走同一份文件、同一套轮转。</summary>
    public static void WriteLogLine(string line) => WriteToFile(line);

    /// <summary>界面标题栏下面那行提示用的。</summary>
    public string? LastLogLine { get; private set; }

    public IReadOnlyList<string> Log
    {
        get
        {
            lock (_sync)
            {
                return _log.ToArray();
            }
        }
    }

    /// <summary>自检结论的有效期：超过这么久没重新测过，就不能再拿它当「没漏」的证据。</summary>
    public static readonly TimeSpan SelfCheckValidity = TimeSpan.FromMinutes(3);

    /// <summary>这份自检结论还算不算数。抽成纯函数是为了能被单测钉住。</summary>
    public static bool IsSelfCheckFresh(SelfCheckResult? result, long checkedAtTicks, long nowTicks) =>
        result is not null && nowTicks - checkedAtTicks <= (long)SelfCheckValidity.TotalMilliseconds;

    public StatusSnapshot Snapshot()
    {
        List<ConnectionRecord> recent;
        lock (_sync)
        {
            recent = Enumerable.Reverse(_recent).ToList();
        }

        var driverReady = Redirector.IsRunning;

        // 高-3 剩的那半：句柄还在、Recv 也不报错，但两分钟一个包都没收到——
        // 这种情况界面不能说「在」。驱动半死不活时窗口就在这里露出来。
        // 但这台电脑本来就没联网（拔网线、合盖）也会「一个包都没收到」：那不叫假「在管」。
        var driverSilent = IsDriverSilent(driverReady, IsNetworkAvailable(), Redirector.LastPacketTicks, Environment.TickCount64);

        var gatewayReady = Gateway.IsRunning;
        var proxy = Config.ToEndpoint();
        // 同一次快照里只读一次出口结论，免得 ExitOk 和 ExitChecked 来自不同的探针。
        var exit = _exit;
        var exitOk = exit is { Ok: true };
        var tzCheck = exitOk ? TimezoneChecker.Evaluate(exit!.Timezone) : null;
        var timezoneMismatch = tzCheck is { Checked: true, Matched: false };
        var cleanBrowser = CleanBrowser.Snapshot();
        var unknown = _processes.UnknownAtSynCount;
        var unknownNode = Redirector.UnknownNodeCount;
        var localProxyBlocked = Gateway.RecentLocalProxyBlockedCount;
        var localProxyDetail = Gateway.LastLocalProxyBlockedDetail;
        var cli = _cliScan;

        // 高-3：自检结论也有保质期。三分钟没测过就不能再拿它当「没漏」的证据
        // （维护线程现在每 60 秒自动复测一次，这里只是最后一道保险）。
        var selfCheck = _lastSelfCheck;
        if (!IsSelfCheckFresh(selfCheck, Interlocked.Read(ref _lastSelfCheckAt), Environment.TickCount64))
        {
            selfCheck = null;
        }

        var checks = new List<CheckRow>
        {
            new("driver", "过滤组件",
                !driverReady ? "没起来" : driverSilent ? "在，但两分钟没收到一个包" : "在",
                !driverReady ? "bad" : driverSilent ? "warn" : "ok"),
            new("rules", "兜底规则", DescribeFallback(_fallback),
                !_fallback.Known ? "warn" : _fallback.Enabled ? "bad" : "mute"),
            new("gateway", "本地关口", DescribeGateway(gatewayReady), gatewayReady ? "ok" : "bad"),
            new("proxy", "代理",
                proxy is null ? "还没填"
                : exit is null ? "还没测"
                : exitOk ? $"连得上 {exit.Address} {string.Join("-", new[] { exit.Country, exit.City }.Where(static x => !string.IsNullOrWhiteSpace(x)))}"
                : exit.Detail,
                proxy is null ? "warn" : exit is null ? "warn" : exitOk ? "ok" : "bad"),
            new("selfcheck", "自检",
                selfCheck is null ? "还没做"
                : selfCheck.Inconclusive ? "没测出来"
                : selfCheck.Passed ? "通过" : "没过",
                selfCheck is null ? "mute" : selfCheck.Inconclusive ? "warn" : selfCheck.Passed ? "ok" : "bad"),
            new("cli", "Claude CLI",
                cli.Found ? $"认到 {cli.Installs.Count} 处" : "还没装",
                cli.Found ? "ok" : "mute"),
            new("connections", "正在跑的连接",
                localProxyBlocked > 0 ? $"{_flows.Count} 条，刚拦下 {localProxyBlocked} 次试图走本机代理"
                : unknownNode > 0 ? $"{_flows.Count} 条，另有 {unknownNode} 个 Node 认不出是谁"
                : unknown > 0 ? $"有 {unknown} 条没认出是谁"
                : $"{_flows.Count} 条，全部走代理",
                localProxyBlocked > 0 || unknownNode > 0 || unknown > 0 ? "warn" : "ok"),
        };

        if (_paused)
        {
            checks =
            [
                new("driver", "过滤组件", driverReady ? "在（兜底没撤）" : "没起来", driverReady ? "ok" : "bad"),
                new("gateway", "本地关口", DescribeGateway(gatewayReady), gatewayReady ? "ok" : "bad"),
                new("proxy", "代理", "暂停期间不查", "mute"),
                new("selfcheck", "自检", "停着，不做结论", "mute"),
                new("cli", "Claude CLI", cli.Found ? $"认到 {cli.Installs.Count} 处" : "还没装", cli.Found ? "ok" : "mute"),
                new("connections", "正在跑的连接", "0 条（认得出的 Claude 连接都扔了）", "mute"),
            ];
        }

        var (headline, subline) = BuildVerdict(_paused, driverReady, driverSilent, gatewayReady, _fallback, proxy,
            exitOk, selfCheck, unknown, exitChecked: exit is not null, gatewayError: Gateway.FaultReason ?? StartupError,
            localProxyBlocked: localProxyBlocked, localProxyDetail: localProxyDetail,
            timezoneMismatch: timezoneMismatch, timezoneDetail: tzCheck?.Detail);
        var headlineLevel = HeadlineTone(_paused, driverReady, driverSilent, gatewayReady, _fallback, proxy,
            exitOk, selfCheck, unknown, Redirector.HasSeenPacket, exitChecked: exit is not null,
            localProxyBlocked: localProxyBlocked, timezoneMismatch: timezoneMismatch);

        return new StatusSnapshot(
            Version: "0.10.1",
            Stage: 10,
            DriverReady: driverReady,
            DriverError: Redirector.LastError,
            GatewayReady: gatewayReady,
            GatewayPort: Gateway.Port,
            ProxyConfigured: proxy is not null,
            ProxyDescription: proxy?.Describe(),
            ProxyProtocol: Config.Protocol,
            ProxyHost: Config.Host,
            ProxyPort: Config.Port,
            ProxyUser: Config.Username,
            Redirected: Redirector.RedirectedCount,
            Passed: Redirector.PassedCount,
            Returned: Redirector.ReturnedCount,
            Blocked: Redirector.BlockedCount,
            ActiveFlows: _flows.Count,
            Accepted: Gateway.AcceptedCount,
            SelfChecking: Volatile.Read(ref _selfCheckBusy) == 1,
            SelfCheckPassed: selfCheck?.Passed,
            SelfCheckDetail: selfCheck?.Detail,
            ExitAddress: exit?.Address,
            ExitCountry: exit?.Country,
            ExitHosting: exit?.Hosting,
            ExitDetail: exit?.Detail,
            UnknownConnections: unknown,
            Checks: checks,
            Headline: headline,
            Subline: subline,
            Recent: recent,
            CliFound: cli.Found,
            UnknownNodeConnections: unknownNode,
            CliInstalls: cli.Installs.Select(i => new CliRow(i.Kind, i.EntryPath, i.ScriptPath, i.Source, i.Version)).ToList(),
            CliDetail: cli.Error,
            Paused: _paused,
            AutoStartEnabled: _autostart.Enabled,
            AutoStartDetail: _autostart.Detail,
            DriverSilent: driverSilent,
            SelfCheckInconclusive: selfCheck?.Inconclusive == true,
            HeadlineLevel: headlineLevel,
            FallbackKnown: _fallback.Known,
            // 「兜底这件事成立吗」：旧静态规则在、或者已经改成看门狗接管（Retired），都算成立；
            // 界面上的 proxy.html 只关心「有没有一条兜底的路」，不关心它是哪种实现。
            FallbackEnabled: _fallback.Enabled || _fallback.Retired,
            DriverSawPacket: Redirector.HasSeenPacket,
            FallbackChecked: Volatile.Read(ref _fallbackChecked) != 0,
            ExitChecked: exit is not null,
            GatewayError: Gateway.FaultReason,
            StartupError: StartupError,
            LocalProxyBlockedCount: localProxyBlocked,
            LocalProxyBlockedDetail: localProxyDetail,
            ExitTimezone: exit?.Timezone,
            ExitSource: exit?.Source,
            LocalTimezone: tzCheck is null ? TimeZoneInfo.Local.Id : TimezoneChecker.FormatLocal(tzCheck.LocalTimezoneId, tzCheck.LocalIanaTimezone),
            TimezoneMismatch: timezoneMismatch,
            TimezoneDetail: tzCheck?.Detail,
            CleanChromeFound: cleanBrowser.ChromeFound,
            CleanBridgeReady: cleanBrowser.BridgeReady,
            CleanBridgePort: cleanBrowser.BridgePort,
            LoginModeActive: cleanBrowser.LoginModeActive,
            LoginModeRemainingSeconds: cleanBrowser.LoginModeRemainingSeconds,
            CleanBrowserNotice: cleanBrowser.LastNotice,
            CleanBrowserError: cleanBrowser.LastError,
            ProxyHasPassword: Config.HasPassword,
            ConfigDir: AppPaths.DataRoot,
            SelfCheckTime: selfCheck?.Time,
            ExitCity: exit?.City,
            CliPath: Config.CliPath);
    }

    private CleanBrowserPrecondition GetCleanBrowserPrecondition()
    {
        var exit = _exit;
        return new CleanBrowserPrecondition(
            Paused: _paused,
            ProxyConfigured: Config.ToEndpoint() is not null,
            ExitChecked: exit is not null,
            ExitOk: exit is { Ok: true },
            BridgeReady: CleanBrowserProxy.IsRunning,
            BridgePort: CleanBrowserProxy.Port);
    }

    /// <summary>
    /// 自检：拿工具自己的名义往外连一次，看关口接不接得住。
    /// quiet=true 是维护线程的例行复测：结论没变就不写日志；
    /// 也不拿它去清零「认不出的连接」——那等于把证据抹掉。
    /// </summary>
    public async Task<SelfCheckResult> RunSelfCheckAsync(bool quiet = false)
    {
        // 用原子锁而不是布尔判断：两次自检同时跑的话，后一次会在 finally 里把前一次登记的端口撤掉，
        // 前一次的自检包就被当成「不认识的程序」放行——结论会变成假的「没拦住」。
        if (Interlocked.CompareExchange(ref _selfCheckBusy, 1, 0) != 0)
        {
            return _lastSelfCheck ?? new SelfCheckResult(false, "正在测", DateTime.Now, Inconclusive: true);
        }

        var previous = _lastSelfCheck;
        try
        {
            var result = await SelfCheck.RunAsync(
                Redirector,
                Gateway.WasSelfCheckSeen,
                Gateway.ForgetSelfCheck,
                CancellationToken.None).ConfigureAwait(false);
            _lastSelfCheck = result;
            Interlocked.Exchange(ref _lastSelfCheckAt, Environment.TickCount64);

            if (result.Passed)
            {
                // 通过了就清零「连续失败」的计数，下次失败重新数。
                Interlocked.Exchange(ref _quietSelfCheckFailures, 0);
            }

            // 句柄还「在」但自检没拦住：多半是驱动半死不活，关掉重开一次。
            // 但不能凭一次 1.5 秒的判定就关驱动——关掉再开的那一下，队列里所有程序的出站包都会丢，
            // 机器忙、关口刚起都可能误判。要求连续两次静默复测都没过。
            // 「没测出来」不算失败：探针自己没连上，重开一次驱动也证明不了什么。
            if (!result.Passed && !result.Inconclusive && quiet && Redirector.IsRunning
                && Interlocked.Increment(ref _quietSelfCheckFailures) >= 2)
            {
                // 计数不在这里清零：重开失败要保留证据，成功之后由 TryRestartDriver 清。
                _ = Task.Run(() => TryRestartDriver(force: true));
            }

            var changed = previous is not null
                          && (previous.Passed != result.Passed || previous.Inconclusive != result.Inconclusive);

            // 静默复测只在「结论变了」或「没通过」时写日志。启动那一下，界面自己会跑一次非静默自检把结论写下来；
            // 两边同时写就会变成「一次启动两遍序列」。
            if (!quiet || changed || !result.Passed)
            {
                // 三态：通过 / 没测出来 / 失败。把「没测出来」写成「[失败]」等于换了句话说谎。
                var tag = result.Inconclusive ? "[没测出来]" : result.Passed ? "[通过]" : "[失败]";
                AppendLog(tag + " 自检：" + result.Detail);
            }

            return result;
        }
        finally
        {
            Interlocked.Exchange(ref _selfCheckBusy, 0);
        }
    }

    /// <summary>测试一条还没保存的代理。保存前后都用它（R-008 的「测试连接」）。</summary>
    public Task<ProxyTestResult> TestProxyAsync(ProxyEndpoint candidate) =>
        ProxyTest.RunAsync(candidate, CancellationToken.None);

    /// <summary>
    /// 保存代理并立刻生效：配置落盘 → 重新查一次对外 IP。
    /// 低-3：存盘失败必须回话「没存成」——以前不管存没存上，界面都弹「已生效」。
    /// </summary>
    public async Task<(bool Ok, string Message)> SaveProxyAsync(ProxyEndpoint endpoint, bool keepExistingPassword = false)
    {
        Config.SetProxy(endpoint.Protocol, endpoint.Host, endpoint.Port, endpoint.Username, endpoint.Password, keepExistingPassword);
        try
        {
            ConfigStore.Save(Config);
        }
        catch (Exception ex)
        {
            AppendLog($"[失败] 代理没存下来：{ex.Message}——现在用的还是上一次的设置");
            return (false, "没存成：" + ex.Message + "（现在用的还是上一次的设置）");
        }

        AppendLog($"[配置] 代理改成 {endpoint.Describe()}，已生效");
        // 换代理后立刻切断干净浏览器挂在旧代理上的长连接，让新请求立即切到新代理。
        CleanBrowserProxy.CutActiveConnections();
        CleanBrowser.ClearTransientError();
        // 旧代理测出来的出口（IP、国家）不能当成新代理的结论。
        // 清掉之后界面显示「还没测出口」，等新探针回来再说话。
        // 代次加一，让此刻正在飞的那次旧探针回来时作废（否则它会覆盖新探针的结果）。
        _exit = null;
        Interlocked.Increment(ref _exitProbeGen);
        await RefreshExitAsync().ConfigureAwait(false);
        return (true, "已生效");
    }

    /// <summary>经代理出去，看外面看到的自己是谁。</summary>
    public async Task RefreshExitAsync()
    {
        // 每轮巡检刷新本机时区缓存，确保用户修改 Windows 时区后下一轮即刻恢复绿灯。
        try { TimeZoneInfo.ClearCachedData(); } catch { }

        // 收尾：探针是异步的，一次坏代理最长要跑满 12 秒。
        // 这期间用户可能已经换了代理（SaveProxyAsync 会把代次加一），
        // 那么这次的结果就是旧代理的结论，回来时不许覆盖新的。
        var gen = Interlocked.Increment(ref _exitProbeGen);

        var proxy = Config.ToEndpoint();
        if (proxy is null)
        {
            if (gen == Volatile.Read(ref _exitProbeGen)) _exit = null;
            return;
        }

        var result = await ExitProbe.RunAsync(proxy, CancellationToken.None).ConfigureAwait(false);
        if (gen == Volatile.Read(ref _exitProbeGen)) _exit = result;
    }

    /// <summary>
    /// 兜底那一行怎么写。四态：在（旧静态规则，可能误伤）/ 已停用（靠看门狗接管）/ 不在 / 查不到。
    /// 「查不到」绝不能写成「不在」——那正是高-1 骂的：把「不确定」说成「已解除」。
    /// 静态规则和改道在同一个程序上不能共存，所以正常状态是「已停用 + 看门狗接管」。
    /// </summary>
    internal static string DescribeFallback(FallbackState fallback) => !fallback.Known
        ? $"查不到（{fallback.Detail}）——不能当成不在"
        : fallback.Enabled
            ? $"在（{fallback.RuleCount} 条旧静态规则——它们可能把 Claude 拦在关口外面，重装一次安装包会撤掉）"
            : fallback.Retired
                ? "已停用（按程序拦会和关口打架）；工具不在时靠看门狗立刻接管"
                : "不在了——工具一关 Claude 就能直连";

    internal const long DriverSilentMs = 120_000;

    /// <summary>
    /// 关口那一行怎么写。中-7：端口还在听不等于有人接连接——
    /// 接连接的循环死掉时必须写「断了（原因）」，不能还挂着「在听 43871」。
    /// </summary>
    internal string DescribeGateway(bool ready)
    {
        if (ready) return $"在听 {Gateway.Port}";
        if (Gateway.FaultReason is { } fault) return $"断了（{fault}）";
        if (StartupError is { } startup) return startup;
        return "没起来";
    }

    /// <summary>这台电脑现在有没有联网。没联网时「一个包都没收到」是正常的，不是证据。</summary>
    internal static bool IsNetworkAvailable()
    {
        try
        {
            return System.Net.NetworkInformation.NetworkInterface.GetIsNetworkAvailable();
        }
        catch
        {
            // 问不出来就当成有网：宁可多报一次「没收包」，也别把真的假「在管」放过去。
            return true;
        }
    }

    /// <summary>页面上说「在」得有证据：两分钟内真的收到过包。超过就算「在，但没在收包」。</summary>
    internal static bool IsDriverSilent(bool driverReady, bool machineOnline, long lastPacketTicks, long nowTicks) =>
        driverReady && machineOnline && nowTicks - lastPacketTicks > DriverSilentMs;

    /// <summary>老签名（相当于假定有网），留给只关心「时间到了没有」的调用方与用例。</summary>
    internal static bool IsDriverSilent(bool driverReady, long lastPacketTicks, long nowTicks) =>
        IsDriverSilent(driverReady, machineOnline: true, lastPacketTicks, nowTicks);

    internal static (string Headline, string Subline) BuildVerdict(
        bool paused,
        bool driverReady,
        bool driverSilent,
        bool gatewayReady,
        FallbackState fallback,
        ProxyEndpoint? proxy,
        bool exitOk,
        SelfCheckResult? selfCheck,
        long unknown,
        bool exitChecked = true,
        string? gatewayError = null,
        long localProxyBlocked = 0,
        string? localProxyDetail = null,
        bool timezoneMismatch = false,
        string? timezoneDetail = null)
    {
        if (paused)
        {
            // 高-5：暂停只保证「认得出的 Claude」出不去。认不出主人的新连接会放行，不能替它瞒着。
            return ("已暂停", "认得出的 Claude 连接一条都出不去（等于断网）。认不出主人的新连接仍会放行，明细里记着问号——暂停不是放行。");
        }

        if (!driverReady)
        {
            return ("没在管。", "网络过滤组件没起来，Claude 现在想连哪就连哪。");
        }

        if (driverSilent)
        {
            // 句柄在、Recv 不报错、就是一个包都没收到——这种「假在」比彻底挂掉更危险。
            // 但过滤器是全机出站（DefaultFilter = "outbound"），两分钟没包也可能是这台电脑本来就没上网，
            // 所以只能说「没收到包」，不能直接判「没在管」。
            return ("两分钟没收到任何出站包。", "可能驱动不收包了，也可能这台电脑本来就没在联网——点「自检一遍」能分清。");
        }

        if (!fallback.Known)
        {
            return ("兜底规则查不到。", "这次没查到系统里的兜底规则——不能当成「在」，也不能当成「不在」。点「刷新」再查一次，或者重装一次安装包。");
        }

        if (!gatewayReady)
        {
            return ("没在管。", "本地关口没起来，Claude 连不出去。" + (string.IsNullOrWhiteSpace(gatewayError) ? "" : "（" + gatewayError + "）"));
        }

        if (proxy is null)
        {
            return ("还没配代理。", "按设计认得出的 Claude 一条都出不去，填好代理才会通（认不出主人的新连接仍会放行，明细里记着）。");
        }

        if (!exitChecked)
        {
            // 启动后这几百毫秒到十几秒里出口探针还没回来。
            // 「还没测」不能写成「代理不通」——那是拿没测到的数据下结论，方向和前两个假警报一样。
            return ("还没测出口。", "正在经代理探一下外面看到的自己——测出结果之前，先别当它在管。");
        }

        if (!exitOk)
        {
            return ("代理不通。", "认得出的 Claude 已经断网——不会退回直连。先把代理弄通。");
        }

        if (selfCheck is null)
        {
            return ("还没自检。", "点一下「自检一遍」，看关口到底接不接得住。");
        }

        if (selfCheck.Inconclusive)
        {
            // 探针本身没连上：既没测出拦住了，也没测出漏了。这时候两边都不能认。
            return ("没测出来。", "自检这次根本没连上外面（可能是网络本身不通），既不能算拦住，也不能算漏了。过一会儿再点「自检一遍」。");
        }

        if (!selfCheck.Passed)
        {
            return ("漏了。", "自检那条真的连到外面去了：除了关口，还有别的路能出去。");
        }

        if (!fallback.Enabled && !fallback.Retired)
        {
            // 第 2 条：这支过去排在自检前面，标题还带「没漏」，
            // 于是「紧急解除删了规则 + 自检真出了网」会得到大字「没漏，但兜底不在了。」——
            // 排在自检之后、标题去掉「没漏」，才不会被当成「漏了」的安慰说法。
            // 这条只在「有人手动删掉旧静态规则、但停用没生效」时才该出现；
            // 正常状态是 Retired（不用闹钟，看门狗接管），不能每次启动都跳红。
            return ("兜底规则不在了。", "按程序拦的旧规则不在，也没有标成已停用。看门狗没在跑时 Claude 可以直连。重装会清掉残留并改由看门狗接管，不会把那些拦截规则装回来。");
        }

        if (localProxyBlocked > 0)
        {
            // 拦下 Claude 试图连向本机代理（如 FlClash 系统代理端口）时，
            // 流量没漏出去，但 Claude 会连不上——黄灯醒目提醒，叫用户检查系统代理开关或代理环境变量。
            var detail = string.IsNullOrWhiteSpace(localProxyDetail) ? "" : $"（{localProxyDetail}）";
            var windowMinutes = Gateway.LocalProxyBlockWindowMs / 60_000;
            return ("拦下了本机代理。", $"刚才拦下 {localProxyBlocked} 次 Claude 试图走本机代理{detail}，流量没漏出去，但 Claude 会连不上。请检查 FlClash/Clash 的「系统代理」开关或代理环境变量，{windowMinutes} 分钟内无新尝试会自动恢复绿灯。");
        }

        if (timezoneMismatch)
        {
            // R-010 醒目提醒（只提醒、不擅自修改 Windows 系统时区）。
            var detail = string.IsNullOrWhiteSpace(timezoneDetail) ? "出口时区与本机 Windows 时区不一致" : timezoneDetail;
            return ("时区对不上。", $"{detail}。流量没漏，但时区不一致可能触发风控——请手动调整 Windows 时区，改完下一轮巡检会自动恢复绿灯。");
        }

        if (unknown > 0)
        {
            // 认不出主人的连接不算漏：它的流量没被放走（关口不认就不转发），
            // 但要让用户看见有这么几条，别把「不知道」藏进「没漏」里。
            return ("没漏，但有个问号。", $"有 {unknown} 条新连接没认出主人、已经被放行。按设计这种不算漏，但它们确实没走关口——明细里单列着。");
        }

        // 走到这里，前面每一道都过了，所以这句是算出来的，不是写死的。
        return ("没漏。", "Claude 上网只从你填的代理出去，上面每一项都过了（普通本机通信除外；试图走本机代理的会被拦下）。");
    }

    /// <summary>
    /// 结论那一块的颜色。以前主界面自己另算一套，于是文字说「没在收包」、徽章还是绿的。
    /// 现在只在这里算一次，前端和托盘都跟着这个值走。
    /// </summary>
    internal static string HeadlineTone(
        bool paused,
        bool driverReady,
        bool driverSilent,
        bool gatewayReady,
        FallbackState fallback,
        ProxyEndpoint? proxy,
        bool exitOk,
        SelfCheckResult? selfCheck,
        long unknown,
        bool driverSawPacket = true,
        bool exitChecked = true,
        long localProxyBlocked = 0,
        bool timezoneMismatch = false)
    {
        if (paused) return "mute";
        if (!driverReady) return "bad";
        // 从来就没收到过包：多半是这台机器还没联网，这时候报红太吵；真有问题会有别的红。
        if (driverSilent) return driverSawPacket ? "warn" : "mute";
        if (!fallback.Known) return "warn";
        if (!gatewayReady) return "bad";
        if (proxy is null) return "warn";
        // 「还没测出口」是「还没测」，不是「代理不通」。
        if (!exitChecked) return "warn";
        if (!exitOk) return "bad";
        // 「还没测」不是「有问题」：启动后一两秒里自检还没跑完，别让托盘先红一下。
        if (selfCheck is null) return "mute";
        if (selfCheck.Inconclusive) return "warn";
        if (!selfCheck.Passed) return "bad";
        if (!fallback.Enabled && !fallback.Retired) return "warn";
        if (localProxyBlocked > 0) return "warn";
        if (timezoneMismatch) return "warn";
        if (unknown > 0) return "warn";
        return "ok";
    }

    public void Dispose()
    {
        SystemEvents.TimeChanged -= OnSystemTimeChanged;
        Stop();
        CleanBrowserProxy.Dispose();
        Gateway.Dispose();
        Redirector.Dispose();
    }
}
