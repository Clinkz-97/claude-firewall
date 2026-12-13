using System.Drawing;
using System.IO;
using System.Windows.Forms;
using ClaudeFirewall.Core;

namespace ClaudeFirewall;

/// <summary>
/// 任务栏托盘：关闭窗口不退出，托盘里能暂停 / 恢复 / 退出，两种气泡（漏了 / 代理连不上）。
/// 图标三态：在管（绿）、已暂停（灰）、有问题（红）——一眼能看出现在 Claude 有没有被管着。
/// </summary>
public sealed class TrayService : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly ContextMenuStrip _menu;
    private readonly ToolStripMenuItem _statusItem;
    private readonly ToolStripMenuItem _showItem;
    private readonly ToolStripMenuItem _cleanBrowserItem;
    private readonly ToolStripMenuItem _loginModeItem;
    private readonly ToolStripMenuItem _pauseItem;
    private readonly ToolStripMenuItem _exitItem;
    private readonly Icon _onIcon;
    private readonly Icon _pausedIcon;
    private readonly Icon _warnIcon;
    private readonly Icon _badIcon;
    private readonly Font _statusFont;

    // 气泡只在一段状态里弹一次：漏了就一直漏着，不该每秒弹一次。
    private bool _leakNotified;
    private bool _notManagingNotified;
    private bool _silentNotified;
    private bool _inconclusiveNotified;
    private bool _proxyNotified;
    private bool _fallbackUnknownNotified;
    private bool _fallbackGoneNotified;
    private bool _localProxyBlockedNotified;
    private bool _timezoneMismatchNotified;

    public TrayService()
    {
        _onIcon = LoadIcon("tray-on.ico");
        _pausedIcon = LoadIcon("tray-paused.ico");
        _warnIcon = LoadIcon("tray-warn.ico");
        _badIcon = LoadIcon("tray-bad.ico");

        _statusFont = new Font(SystemFonts.MenuFont ?? Control.DefaultFont, FontStyle.Bold);
        _statusItem = new ToolStripMenuItem("● 正在启动")
        {
            Enabled = false,
            Font = _statusFont,
        };

        _showItem = new ToolStripMenuItem("打开主页");
        _showItem.Click += (_, _) => OpenRequested?.Invoke();

        _cleanBrowserItem = new ToolStripMenuItem("干净浏览器")
        {
            ShortcutKeyDisplayString = "走代理的 Chrome",
        };
        _cleanBrowserItem.Click += (_, _) => OpenCleanBrowserRequested?.Invoke();

        _loginModeItem = new ToolStripMenuItem("登录模式")
        {
            ShortcutKeyDisplayString = "20 分钟",
        };
        _loginModeItem.Click += (_, _) => LoginModeToggleRequested?.Invoke();

        _pauseItem = new ToolStripMenuItem("暂停")
        {
            ShortcutKeyDisplayString = "立刻断网",
        };
        _pauseItem.Click += (_, _) => PauseToggleRequested?.Invoke();

        _exitItem = new ToolStripMenuItem("退出")
        {
            ShortcutKeyDisplayString = "Claude 会断网",
            ForeColor = Color.FromArgb(173, 47, 41),
        };
        _exitItem.Click += (_, _) => ExitRequested?.Invoke();

        _menu = new ContextMenuStrip();
        _menu.Items.Add(_statusItem);
        _menu.Items.Add(new ToolStripSeparator());
        _menu.Items.Add(_showItem);
        _menu.Items.Add(_cleanBrowserItem);
        _menu.Items.Add(_loginModeItem);
        _menu.Items.Add(new ToolStripSeparator());
        _menu.Items.Add(_pauseItem);
        _menu.Items.Add(_exitItem);

        _icon = new NotifyIcon
        {
            Icon = _onIcon,
            Text = "Claude 防火墙",
            Visible = true,
            ContextMenuStrip = _menu,
        };

        // 双击图标 = 打开窗口（Windows 上的习惯）。
        _icon.DoubleClick += (_, _) => OpenRequested?.Invoke();
        _icon.BalloonTipClicked += (_, _) => OpenRequested?.Invoke();
    }

    public event Action? OpenRequested;

    public event Action? OpenCleanBrowserRequested;

    public event Action? LoginModeToggleRequested;

    public event Action? PauseToggleRequested;

    public event Action? ExitRequested;

    /// <summary>每秒跟状态同步一次：图标、菜单文案、该不该弹气泡。</summary>
    public void Update(StatusSnapshot snapshot)
    {
        // 图标只跟后端算出来的 HeadlineLevel 走：
        // 以前这里自己重算一套，主界面黄字「兜底规则查不到。」「兜底规则不在了。」时托盘还是绿「在管」。
        // 黄=要留意（不是「没漏」的结论），红=危险（没在管 / 漏了），灰=还没结论或已暂停。
        var level = snapshot.HeadlineLevel;
        _icon.Icon = snapshot.Paused ? _pausedIcon
            : level == "ok" ? _onIcon
            : level == "warn" ? _warnIcon
            : level == "mute" ? _pausedIcon
            : _badIcon;
        _icon.Text = Trim(snapshot.Paused
            ? "Claude 防火墙 · 已暂停（认得出的 Claude 已断）"
            : level == "ok" ? "Claude 防火墙 · 在管"
            : "Claude 防火墙 · " + NoPeriod(snapshot.Headline));

        // 气泡仍然按具体状态分开发：每种危险只说一次，回到正常后再出错才会再弹。
        var notManaging = !snapshot.DriverReady || !snapshot.GatewayReady;
        // 驱动在、但两分钟一个包都没收到：只有「先收到过包、之后停住」才值得弹——
        // 一台根本没在联网的电脑不该被报警。
        var notReceiving = !notManaging && snapshot.DriverSilent && snapshot.DriverSawPacket;
        // 自检「没测出来」不是漏了；漏了要真的连到外面去。
        var isLeak = snapshot.SelfCheckPassed == false && !snapshot.SelfCheckInconclusive;
        var isInconclusive = snapshot.SelfCheckPassed == false && snapshot.SelfCheckInconclusive;
        // 出口探针还没跑完时 ExitAddress 还是空的：那不是「代理连不上」，是「还没测」。
        var isProxyDown = snapshot.ProxyConfigured && snapshot.ExitChecked && string.IsNullOrEmpty(snapshot.ExitAddress);

        var shortVerdict = snapshot.Paused ? "已暂停" : NoPeriod(snapshot.Headline);
        var stateNote = snapshot.Paused ? "Claude 断着" : level == "ok" ? "在管" : level == "warn" ? "有处要看" : level == "mute" ? "待定" : "要注意";
        _statusItem.Text = $"● {shortVerdict} · {stateNote}";

        _pauseItem.Text = snapshot.Paused ? "恢复" : "暂停";
        _pauseItem.ShortcutKeyDisplayString = snapshot.Paused ? "重新接管" : "立刻断网";
        _loginModeItem.Text = snapshot.LoginModeActive ? "关掉登录模式" : "登录模式";
        _loginModeItem.ShortcutKeyDisplayString = snapshot.LoginModeActive
            ? $"剩 {FormatCountdown(snapshot.LoginModeRemainingSeconds)}"
            : "20 分钟";

        if (notManaging && !_notManagingNotified)
        {
            _notManagingNotified = true;
            Notify("没在管", "拦截驱动或本机中转没起来，Claude 没被拦着。点这里看怎么修。");
        }
        else if (!notManaging)
        {
            _notManagingNotified = false;
        }

        if (notReceiving && !_silentNotified)
        {
            _silentNotified = true;
            Notify("驱动没在收包", "两分钟没收到出站包，驱动可能卡住了。点这里打开查看。");
        }
        else if (!notReceiving)
        {
            _silentNotified = false;
        }

        if (isInconclusive && !_inconclusiveNotified)
        {
            _inconclusiveNotified = true;
            Notify("自检没测出来", "探针没连上外面，暂时没法下结论。稍后点「自检一遍」。");
        }
        else if (!isInconclusive)
        {
            _inconclusiveNotified = false;
        }

        // 气泡：进入「漏了」「代理不通」各弹一次，回到正常后再出错才会再弹。
        if (isLeak && !_leakNotified)
        {
            _leakNotified = true;
            Notify("漏了", "有一条 Claude 连接没走代理。点这里看是哪一条。");
        }
        else if (!isLeak)
        {
            _leakNotified = false;
        }

        if (isProxyDown && !_proxyNotified)
        {
            _proxyNotified = true;
            Notify("代理连不上", "Claude 现在断着，没有退回直连。点这里去代理页看看。");
        }
        else if (!isProxyDown)
        {
            _proxyNotified = false;
        }

        // 兜底规则查不到 / 不在了：主界面是黄字，托盘也得说一句，不能只在悬停里露出半句。
        // 两个标志分开记：先「查不到」后「不在了」也要能补上那句可执行的提醒。
        // 还没查过（FallbackChecked=false）不算「查不到」——启动瞬间那种假警报不再弹。
        var fallbackUnknown = snapshot.FallbackChecked && !snapshot.FallbackKnown;
        var fallbackGone = snapshot.FallbackChecked && snapshot.FallbackKnown && !snapshot.FallbackEnabled;
        if (fallbackUnknown && !_fallbackUnknownNotified)
        {
            _fallbackUnknownNotified = true;
            Notify("兜底规则查不到", "系统没返回规则状态。点这里打开再查一次。");
        }
        else if (!fallbackUnknown)
        {
            _fallbackUnknownNotified = false;
        }

        if (fallbackGone && !_fallbackGoneNotified)
        {
            _fallbackGoneNotified = true;
            Notify("兜底规则不在了", "旧规则有残留或缺失，重装一次切回看门狗接管。点这里看详情。");
        }
        else if (!fallbackGone)
        {
            _fallbackGoneNotified = false;
        }

        var localProxyBlocked = !snapshot.Paused && snapshot.LocalProxyBlockedCount > 0;
        if (localProxyBlocked && !_localProxyBlockedNotified)
        {
            _localProxyBlockedNotified = true;
            var where = string.IsNullOrWhiteSpace(snapshot.LocalProxyBlockedDetail)
                ? "本机代理端口"
                : snapshot.LocalProxyBlockedDetail;
            Notify("拦下了本机代理", $"Claude 试图走 {where}，已掐断没漏出。点这里查看。");
        }
        else if (!localProxyBlocked)
        {
            _localProxyBlockedNotified = false;
        }

        // 时区提醒气泡不得压过更高优先级的红灯故障或本机代理拦截气泡。
        var timezoneMismatch = !snapshot.Paused && snapshot.TimezoneMismatch
            && !notManaging && !isLeak && !isProxyDown && !localProxyBlocked;
        if (timezoneMismatch && !_timezoneMismatchNotified)
        {
            _timezoneMismatchNotified = true;
            Notify("时区对不上", "出口时区与本机不一致，流量没漏。点这里看详情。");
        }
        else if (!timezoneMismatch)
        {
            _timezoneMismatchNotified = false;
        }
    }

    public void NotifyInfo(string title, string text)
    {
        try
        {
            _icon.ShowBalloonTip(5000, title, text, ToolTipIcon.Info);
        }
        catch
        {
        }
    }

    public void NotifyWarning(string title, string text) => Notify(title, text);

    private static string FormatCountdown(int seconds)
    {
        var s = Math.Max(0, seconds);
        var min = s / 60;
        var sec = s % 60;
        return min > 0 ? $"{min}分{sec:D2}秒" : $"{sec}秒";
    }

    private void Notify(string title, string text)
    {
        try
        {
            _icon.ShowBalloonTip(6000, title, text, ToolTipIcon.Warning);
        }
        catch
        {
            // 系统关了通知就弹不出来，不能因为这个崩。
        }
    }

    private static string NoPeriod(string text) => text.EndsWith('。') ? text[..^1] : text;

    private static string Trim(string text) => text.Length <= 63 ? text : text[..63];

    private static Icon LoadIcon(string fileName)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Assets", fileName);
        return File.Exists(path) ? new Icon(path) : SystemIcons.Application;
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.ContextMenuStrip = null;
        _icon.Dispose();
        _menu.Dispose();
        _onIcon.Dispose();
        _pausedIcon.Dispose();
        _warnIcon.Dispose();
        _badIcon.Dispose();
        _statusFont.Dispose();
    }
}
