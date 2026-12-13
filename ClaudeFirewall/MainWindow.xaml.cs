using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Net;
using Microsoft.Web.WebView2.Core;
using Microsoft.Win32;

namespace ClaudeFirewall;

public partial class MainWindow : Window
{
    private const string VirtualHost = "app.local";
    private const string StartPage = "index.html";

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private readonly FirewallRuntime _runtime = new();
    private DispatcherTimer? _pushTimer;
    private TrayService? _tray;
    private bool _exiting;
    private bool _shownHideTip;
    private int _destructiveOpBusy;

    public MainWindow()
    {
        InitializeComponent();
        ApplyWindowThemeBackground(IsWindowsDarkTheme());
        SystemEvents.UserPreferenceChanged += OnSystemPreferenceChanged;

        Loaded += async (_, _) =>
        {
            await InitializeBrowserAsync();
            StartRuntime();
            StartTray();

            // 看门狗拉起来的：只在托盘里出现，别把窗口弹到用户脸上。
            if (App.StartHidden) Hide();
        };

        // 点窗口右上角 × 只是收起来：关了窗口 Claude 还在被管（R-007）。
        // 真正退出只有托盘菜单那一条，而且退出后 Claude 仍然没网（看门狗接管）。
        Closing += (_, e) =>
        {
            if (_exiting) return;
            e.Cancel = true;
            Hide();
            if (!_shownHideTip)
            {
                _shownHideTip = true;
                _tray?.NotifyInfo("还在托盘里管着", "关掉窗口不会停止保护。右键托盘图标可以退出。");
            }
        };

        Closed += (_, _) =>
        {
            SystemEvents.UserPreferenceChanged -= OnSystemPreferenceChanged;
            _pushTimer?.Stop();
            _tray?.Dispose();
            _runtime.Dispose();
        };
    }

    private void OnSystemPreferenceChanged(object? sender, UserPreferenceChangedEventArgs e)
    {
        if (e.Category is not (UserPreferenceCategory.General or UserPreferenceCategory.Color or UserPreferenceCategory.VisualStyle))
        {
            return;
        }

        var dark = IsWindowsDarkTheme();
        Dispatcher.BeginInvoke(async () =>
        {
            if (_exiting) return;
            try
            {
                ApplyWindowThemeBackground(dark);
                await PushThemeAsync(dark);
            }
            catch
            {
            }
        });
    }

    private void ApplyWindowThemeBackground(bool dark)
    {
        var color = dark
            ? System.Windows.Media.Color.FromRgb(0x18, 0x17, 0x15)
            : System.Windows.Media.Color.FromRgb(0xFA, 0xF9, 0xF5);
        Background = new SolidColorBrush(color);
    }

    private static bool IsWindowsDarkTheme()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            var val = key?.GetValue("AppsUseLightTheme");
            return val is int i && i == 0;
        }
        catch
        {
            return false;
        }
    }

    private async Task PushThemeAsync(bool dark)
    {
        var webview = Browser.CoreWebView2;
        if (webview is null) return;
        try
        {
            await webview.ExecuteScriptAsync($"window.setTheme && window.setTheme('{(dark ? "dark" : "light")}')");
        }
        catch
        {
        }
    }

    private void StartTray()
    {
        _tray = new TrayService();
        _tray.OpenRequested += ShowFromTray;
        _tray.OpenCleanBrowserRequested += async () =>
        {
            try
            {
                var res = await Task.Run(() => _runtime.CleanBrowser.OpenCleanBrowser());
                if (!res.Ok) _tray?.NotifyWarning("打不开干净浏览器", res.Message);
                await PushStatusAsync();
            }
            catch (Exception ex)
            {
                _tray?.NotifyWarning("打不开干净浏览器", ex.Message);
            }
        };
        _tray.LoginModeToggleRequested += async () =>
        {
            try
            {
                var res = await Task.Run(() => _runtime.CleanBrowser.ToggleLoginMode("托盘菜单关闭"));
                if (!res.Ok) _tray?.NotifyWarning("登录模式未切换", res.Message);
                else if (!_runtime.CleanBrowser.Snapshot().LoginModeActive) _tray?.NotifyInfo("已恢复原默认浏览器", res.Message);
                await PushStatusAsync();
            }
            catch (Exception ex)
            {
                _tray?.NotifyWarning("登录模式未切换", ex.Message);
            }
        };
        _tray.PauseToggleRequested += () =>
        {
            if (_runtime.TryTogglePause("托盘")) _ = PushStatusAsync();
        };
        _tray.ExitRequested += ExitForReal;

        _runtime.LoginModeAutoRestored += msg =>
        {
            Dispatcher.BeginInvoke(() =>
            {
                _tray?.NotifyInfo("登录模式已自动恢复", msg);
                _ = PushStatusAsync();
            });
        };

        // 记一笔：万一托盘图标被 Windows 收进「隐藏的图标」，排查时能看到它确实挂上了。
        _runtime.AddNote("[托盘] 图标已挂上；关窗口只是收起来，退出要走托盘菜单");

        _ = PushStatusAsync();
    }

    private void ShowFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
    }

    private void ExitForReal()
    {
        _exiting = true;

        // 告诉看门狗「这是我主动退的，别再拉」——不然两秒后它又把主程序拉起来，这个菜单项就骗人。
        // 接管照旧：退出之后 Claude 仍然没网（R-003），想通就用开始菜单的「紧急解除」。
        AppPaths.HoldOffWatchdog();

        _pushTimer?.Stop();
        _tray?.Dispose();
        _tray = null;
        _runtime.Dispose();
        Close();
        Application.Current.Shutdown();
    }

    private void StartRuntime()
    {
        // 先起防火墙，再让界面开始读状态；起不来也要让界面看得见（这是产品的硬要求：不许假装在管）。
        // 中-6：Start() 自己会把起不来的原因写进状态和日志，这里再兜一层——
        // 真出意外也不许把整个程序带崩（那样用户双击图标什么都没发生）。
        try
        {
            _runtime.Start();
        }
        catch (Exception ex)
        {
            FirewallRuntime.WriteLogLine("[失败] 启动时出了意外：" + ex.Message + "——现在没有在管");
        }

        _pushTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _pushTimer.Tick += async (_, _) => await PushStatusAsync();
        _pushTimer.Start();
        _ = PushStatusAsync();

        // 起来之后先经代理查一次对外 IP（界面上的「对外 IP」不靠猜）。
        _ = RefreshExitAsync();

        // 自检也顺手跑一次：打开就该看见结论，不该让人先点一下才知道有没有漏。
        _ = RunInitialSelfCheckAsync();
    }

    private async Task RunInitialSelfCheckAsync()
    {
        try
        {
            await _runtime.RunSelfCheckAsync();
        }
        catch
        {
            // 自检没做成：界面会写「没过」，不会装作通过。
        }

        await PushStatusAsync();
    }

    /// <summary>网页那边的按钮（自检 / 刷新 / 测代理）会发消息过来，在这里接着。</summary>
    private async void OnWebMessage(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        // 纯命令是字符串；带参数的是 JSON 对象。
        string? command = null;
        try
        {
            command = e.TryGetWebMessageAsString();
        }
        catch
        {
            command = null;
        }

        if (!string.IsNullOrEmpty(command))
        {
            try
            {
                switch (command)
                {
                    case "selfcheck":
                        await _runtime.RunSelfCheckAsync();
                        await RefreshExitAsync();
                        break;
                    case "refresh":
                        await RefreshExitAsync();
                        break;
                    case "togglePause":
                        if (_runtime.TryTogglePause("界面按钮")) await PushStatusAsync();
                        break;
                    case "openCleanBrowser":
                        await Task.Run(() => _runtime.CleanBrowser.OpenCleanBrowser());
                        break;
                    case "toggleLoginMode":
                        await Task.Run(() => _runtime.CleanBrowser.ToggleLoginMode("界面按钮关闭"));
                        break;
                    case "extendLoginMode":
                        await Task.Run(() => _runtime.CleanBrowser.ExtendLoginMode());
                        break;
                    case "disableLoginMode":
                        await Task.Run(() => _runtime.CleanBrowser.DisableLoginMode("界面提示条恢复"));
                        break;
                    case "autostartOn":
                        _runtime.SetAutoStart(true);
                        break;
                    case "autostartOff":
                        _runtime.SetAutoStart(false);
                        break;
                    case "openProxy":
                        if (Browser.CoreWebView2 is { } viewProxy)
                        {
                            await viewProxy.ExecuteScriptAsync("window.switchView && window.switchView('proxy')");
                        }
                        return;
                    case "openSettings":
                        if (Browser.CoreWebView2 is { } viewSettings)
                        {
                            await viewSettings.ExecuteScriptAsync("window.switchView && window.switchView('settings')");
                        }
                        return;
                    case "openConfigDir":
                        Directory.CreateDirectory(AppPaths.DataRoot);
                        using (Process.Start(new ProcessStartInfo(AppPaths.DataRoot) { UseShellExecute = true })) { }
                        return;
                    case "emergencyRelease":
                        await RunEmergencyReleaseAsync();
                        return;
                    case "uninstall":
                        await RunUninstallAsync();
                        return;
                    case "cliRescan":
                        {
                            var scan = _runtime.RescanCli();
                            if (Browser.CoreWebView2 is { } view)
                            {
                                await view.ExecuteScriptAsync("window.cliResult(" + JsonSerializer.Serialize(new
                                {
                                    ok = true,
                                    count = scan.Installs.Count,
                                    savedPath = _runtime.Config.CliPath,
                                    scannedAt = scan.Time,
                                    message = scan.Error,
                                }, Json) + ")");
                            }

                            break;
                        }
                }

                await PushStatusAsync();
            }
            catch
            {
                // 任何界面命令异常都不能把 WPF 主进程弄崩。
            }

            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;
            if (!root.TryGetProperty("cmd", out var cmdElement)) return;
            var cmd = cmdElement.GetString();

            if (cmd is "cliSave")
            {
                var path = root.TryGetProperty("path", out var pathElement) ? pathElement.GetString() : null;
                var webviewCli = Browser.CoreWebView2;
                if (webviewCli is null) return;

                string? error = null;
                if (!string.IsNullOrWhiteSpace(path) && !File.Exists(path))
                {
                    error = "这个路径下没有文件。";
                }

                var scan = error is null
                    ? _runtime.SaveCliPath(string.IsNullOrWhiteSpace(path) ? null : path)
                    : _runtime.RescanCli();

                await webviewCli.ExecuteScriptAsync("window.cliResult(" + JsonSerializer.Serialize(new
                {
                    ok = error is null,
                    count = scan.Installs.Count,
                    savedPath = _runtime.Config.CliPath,
                    scannedAt = scan.Time,
                    message = error ?? scan.Error,
                }, Json) + ")");
                await PushStatusAsync();
                return;
            }

            if (cmd is not ("proxyTest" or "proxySave" or "proxyTestAndSave")) return;

            var keepPassword = root.TryGetProperty("keepPassword", out var kp) && kp.ValueKind == JsonValueKind.True;
            var endpoint = ReadEndpoint(root, keepPassword);
            if (endpoint is null) return;

            var webview = Browser.CoreWebView2;
            if (webview is null) return;

            if (cmd == "proxyTest")
            {
                var result = await _runtime.TestProxyAsync(endpoint);
                await webview.ExecuteScriptAsync("window.proxyResult(" + JsonSerializer.Serialize(new
                {
                    kind = "test",
                    ok = result.Ok,
                    latencyMs = result.LatencyMs,
                    exitAddress = result.ExitAddress,
                    country = result.Country,
                    city = result.City,
                    message = result.Message,
                }, Json) + ")");
            }
            else if (cmd == "proxyTestAndSave")
            {
                var result = await _runtime.TestProxyAsync(endpoint);
                if (!result.Ok)
                {
                    await webview.ExecuteScriptAsync("window.proxyResult(" + JsonSerializer.Serialize(new
                    {
                        kind = "testAndSave",
                        ok = false,
                        saved = false,
                        latencyMs = result.LatencyMs,
                        exitAddress = result.ExitAddress,
                        country = result.Country,
                        city = result.City,
                        message = result.Message,
                    }, Json) + ")");
                }
                else
                {
                    var saved = await _runtime.SaveProxyAsync(endpoint, keepExistingPassword: keepPassword);
                    await webview.ExecuteScriptAsync("window.proxyResult(" + JsonSerializer.Serialize(new
                    {
                        kind = "testAndSave",
                        ok = saved.Ok,
                        testOk = true,
                        saved = saved.Ok,
                        latencyMs = result.LatencyMs,
                        exitAddress = result.ExitAddress,
                        country = result.Country,
                        city = result.City,
                        message = saved.Ok ? result.Message : saved.Message,
                    }, Json) + ")");
                    await PushStatusAsync();
                }
            }
            else
            {
                // 低-3：存盘失败要如实回话，不能一律说「已生效」。
                var saved = await _runtime.SaveProxyAsync(endpoint, keepExistingPassword: keepPassword);
                await webview.ExecuteScriptAsync("window.proxyResult(" + JsonSerializer.Serialize(new
                {
                    kind = "save",
                    ok = saved.Ok,
                    message = saved.Message,
                }, Json) + ")");
                await PushStatusAsync();
            }
        }
        catch (JsonException)
        {
            // 网页发来的东西不是我们认识的格式，忽略。
        }
        catch
        {
            // 任何意外都不该把界面弄崩。
        }
    }

    private ProxyEndpoint? ReadEndpoint(JsonElement root, bool keepExistingPassword)
    {
        string? Get(string name) => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

        var host = Get("host");
        var port = root.TryGetProperty("port", out var p) && p.ValueKind == JsonValueKind.Number ? p.GetInt32() : 0;
        if (string.IsNullOrWhiteSpace(host) || port <= 0 || port > 65535) return null;

        var protocol = string.Equals(Get("protocol"), "http", StringComparison.OrdinalIgnoreCase)
            ? ProxyProtocol.HttpConnect
            : ProxyProtocol.Socks5;

        return _runtime.Config.ResolveProxyEndpoint(protocol, host.Trim(), port, Get("username"), Get("password"), keepExistingPassword);
    }

    private async Task RunEmergencyReleaseAsync()
    {
        if (Interlocked.CompareExchange(ref _destructiveOpBusy, 1, 0) != 0) return;
        var webview = Browser.CoreWebView2;
        try
        {
            // 先让看门狗停手并恢复登录模式，再撤规则并退出防护。
            AppPaths.HoldOffWatchdog();
            var restore = await Task.Run(() => _runtime.CleanBrowser.DisableLoginMode("紧急解除"));
            var res = await Task.Run(Installer.EmergencyRelease);
            var failed = res.Enabled || !res.Known;
            if (failed)
            {
                AppPaths.ResumeWatchdog();
                if (webview is not null)
                {
                    await webview.ExecuteScriptAsync("window.actionResult && window.actionResult(" + JsonSerializer.Serialize(new
                    {
                        kind = "release",
                        ok = false,
                        message = "没撤干净：" + res.Detail,
                    }, Json) + ")");
                }
                await PushStatusAsync();
                return;
            }

            if (!restore.Ok)
            {
                MessageBox.Show(
                    this,
                    "防火墙规则已撤掉，但默认浏览器未能自动还原：" + restore.Message + "\n\n请在 Windows「默认应用」里手动选回你常用的浏览器。",
                    "紧急解除 Claude 断网",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
            else if (webview is not null)
            {
                await webview.ExecuteScriptAsync("window.actionResult && window.actionResult(" + JsonSerializer.Serialize(new
                {
                    kind = "release",
                    ok = true,
                    message = "规则已撤掉，工具即将退出，Claude 恢复用你本来的网络。",
                }, Json) + ")");
                await Task.Delay(900);
            }

            ExitForReal();
        }
        catch (Exception ex)
        {
            AppPaths.ResumeWatchdog();
            if (webview is not null)
            {
                await webview.ExecuteScriptAsync("window.actionResult && window.actionResult(" + JsonSerializer.Serialize(new
                {
                    kind = "release",
                    ok = false,
                    message = "紧急解除出错：" + ex.Message,
                }, Json) + ")");
            }
        }
        finally
        {
            Volatile.Write(ref _destructiveOpBusy, 0);
        }
    }

    private async Task RunUninstallAsync()
    {
        if (Interlocked.CompareExchange(ref _destructiveOpBusy, 1, 0) != 0) return;
        var webview = Browser.CoreWebView2;
        var runtimeDisposed = false;
        try
        {
            AppPaths.HoldOffWatchdog();
            var result = await Task.Run(() => Installer.Uninstall(
                skipCurrentPid: true,
                beforeStopDriver: () => Dispatcher.Invoke(() =>
                {
                    runtimeDisposed = true;
                    _pushTimer?.Stop();
                    _tray?.Dispose();
                    _tray = null;
                    _runtime.Dispose();
                }),
                deferSelfDelete: true));

            if (!result.Ok && !runtimeDisposed)
            {
                AppPaths.ResumeWatchdog();
                if (webview is not null)
                {
                    await webview.ExecuteScriptAsync("window.actionResult && window.actionResult(" + JsonSerializer.Serialize(new
                    {
                        kind = "uninstall",
                        ok = false,
                        message = result.Summary,
                    }, Json) + ")");
                }
                return;
            }

            // 一旦 runtimeDisposed 为 true，托盘与驱动已释放：先弹窗告知结果，
            // 等用户点「确定」后再触发延迟自删并立即退出，避免弹窗期间批处理过早跑完删不干净。
            MessageBox.Show(
                this,
                result.Summary,
                "卸载 Claude 防火墙",
                MessageBoxButton.OK,
                result.Ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
            Installer.ScheduleInstallDirDelete();
            _exiting = true;
            Close();
            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            if (runtimeDisposed)
            {
                MessageBox.Show(
                    this,
                    "卸载收尾时出错：" + ex.Message + "\n\n程序即将退出。",
                    "卸载 Claude 防火墙",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                Installer.ScheduleInstallDirDelete();
                _exiting = true;
                Close();
                Application.Current.Shutdown();
                return;
            }

            AppPaths.ResumeWatchdog();
            if (webview is not null)
            {
                await webview.ExecuteScriptAsync("window.actionResult && window.actionResult(" + JsonSerializer.Serialize(new
                {
                    kind = "uninstall",
                    ok = false,
                    message = "卸载出错：" + ex.Message,
                }, Json) + ")");
            }
        }
        finally
        {
            Volatile.Write(ref _destructiveOpBusy, 0);
        }
    }

    private async Task RefreshExitAsync()
    {
        try
        {
            await _runtime.RefreshExitAsync();
        }
        catch
        {
            // 查不到就在界面上写「查不到」，不往外抛。
        }
    }

    private async Task PushStatusAsync()
    {
        var webview = Browser.CoreWebView2;
        if (webview is null) return;

        try
        {
            var snapshot = _runtime.Snapshot();
            var json = JsonSerializer.Serialize(snapshot, Json);
            await webview.ExecuteScriptAsync($"window.renderState({json})");
            _tray?.Update(snapshot);
        }
        catch
        {
            // 界面还没准备好就算了，下一秒再来。
        }
    }

    private async Task InitializeBrowserAsync()
    {
        try
        {
            Directory.CreateDirectory(AppPaths.WebView2DataDir);

            var environment = await CoreWebView2Environment.CreateAsync(
                browserExecutableFolder: null,
                userDataFolder: AppPaths.WebView2DataDir);

            await Browser.EnsureCoreWebView2Async(environment);

            // 把 wwwroot 映射成一个虚拟域名，页面按 https 加载，
            // 后面接真实界面时 fetch、模块脚本、WebSocket 都不会被 file:// 限制。
            Browser.CoreWebView2.SetVirtualHostNameToFolderMapping(
                VirtualHost, AppPaths.WebRoot, CoreWebView2HostResourceAccessKind.Allow);

            Browser.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
            Browser.CoreWebView2.Settings.IsStatusBarEnabled = false;
            Browser.CoreWebView2.WebMessageReceived += OnWebMessage;

            Browser.CoreWebView2.NavigationCompleted += async (_, e) =>
            {
                if (_exiting) return;
                if (!e.IsSuccess)
                {
                    MessageBox.Show(this,
                        $"界面加载失败：{e.WebErrorStatus}。检查程序目录下的 wwwroot 是否完整。",
                        "Claude 防火墙", MessageBoxButton.OK, MessageBoxImage.Error);
                    return;
                }

                try
                {
                    await PushThemeAsync(IsWindowsDarkTheme());
                    await PushStatusAsync();
                }
                catch
                {
                }
            };

            Browser.Source = new Uri(PageUrl(StartPage));
        }
        catch (Exception ex)
        {
            MessageBox.Show(this,
                "界面组件（WebView2）没起来，程序没法显示。\n\n" + ex.Message,
                "Claude 防火墙", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    /// <summary>
    /// 页面地址带版本号：WebView2 会把 https://app.local 的页面缓存下来，
    /// 升级装了新界面、它却还显示旧脚本。
    /// 版本一变地址就变，缓存自然失效。
    /// </summary>
    private static string PageUrl(string page)
    {
        var version = typeof(App).Assembly.GetName().Version?.ToString() ?? "0";
        return $"https://{VirtualHost}/{page}?v={version}";
    }
}
