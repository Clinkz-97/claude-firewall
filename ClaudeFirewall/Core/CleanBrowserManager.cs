using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ClaudeFirewall.Core;

/// <summary>干净浏览器与登录模式的前置条件快照（由 FirewallRuntime 提供）。</summary>
public sealed record CleanBrowserPrecondition(
    bool Paused,
    bool ProxyConfigured,
    bool ExitChecked,
    bool ExitOk,
    bool BridgeReady,
    int BridgePort);

/// <summary>界面与托盘需要的干净浏览器与登录模式状态。</summary>
public sealed record CleanBrowserSnapshot(
    bool ChromeFound,
    string? ChromePath,
    bool BridgeReady,
    int BridgePort,
    bool LoginModeActive,
    int LoginModeRemainingSeconds,
    string? LastNotice,
    string? LastError);

/// <summary>操作返回结果。</summary>
public sealed record CleanBrowserActionResult(bool Ok, string Message);

/// <summary>
/// 内置干净浏览器与 20 分钟登录模式管理器（R-011）：
///   - 只认 Google Chrome，不回退 Edge；
///   - 直接复用防火墙内置本地代理转发口（CleanBrowserProxy），不再维护第二份代理配置；
///   - 独立资料目录位于 %LOCALAPPDATA%\ClaudeFirewall\CleanBrowser，与日常浏览器完全隔离；
///   - 登录模式临时接管系统默认浏览器，开启瞬间用系统默认浏览器打开 ipok.io 供确认；
///   - 20 分钟到期、主动关闭、防火墙暂停/退出、卸载或异常崩溃后下次启动，均自动恢复原默认浏览器。
/// </summary>
public sealed class CleanBrowserManager
{
    public static readonly TimeSpan LoginModeDuration = TimeSpan.FromMinutes(20);
    internal static readonly TimeSpan FailedRestoreRetryBackoff = TimeSpan.FromSeconds(60);
    public const string DefaultCleanPageUrl = "https://claude.ai/";
    public const string LoginVerifyUrl = "https://ipok.io/t/claude-ip";

    private readonly object _sync = new();
    private readonly Func<CleanBrowserPrecondition> _getPrecondition;
    private readonly Action<string> _log;
    private readonly string _profileDir;
    private readonly string _backupFile;
    private readonly string _scriptFile;
    private readonly string _portFile;
    private readonly IDefaultBrowserRegistry _registry;
    private readonly Func<string?> _findChrome;
    private readonly Func<DateTime> _utcNow;
    private readonly Action<string, string> _launchExe;
    private readonly Action<string> _openDefaultBrowserUrl;

    private bool _loginModeActive;
    private DateTime? _loginModeExpiresAtUtc;
    private DateTime? _nextRetryRestoreUtc;
    private string? _lastNotice;
    private string? _lastError;

    public CleanBrowserManager(
        Func<CleanBrowserPrecondition> getPrecondition,
        Action<string> log,
        string? profileDir = null,
        string? backupFile = null,
        string? scriptFile = null,
        string? portFile = null,
        IDefaultBrowserRegistry? registry = null,
        Func<string?>? findChrome = null,
        Func<DateTime>? utcNow = null,
        Action<string, string>? launchExe = null,
        Action<string>? openDefaultBrowserUrl = null)
    {
        _getPrecondition = getPrecondition;
        _log = log;
        _profileDir = TrimTrailingBackslashes(profileDir ?? AppPaths.CleanBrowserDataDir);
        _backupFile = backupFile ?? AppPaths.DefaultBrowserBackupFile;
        _scriptFile = scriptFile ?? AppPaths.OpenCleanUrlScriptFile;
        _portFile = portFile ?? AppPaths.CleanBrowserPortFile;
        _registry = registry ?? new WindowsDefaultBrowserRegistry();
        _findChrome = findChrome ?? DefaultFindChrome;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
        _launchExe = launchExe ?? ((exe, args) => LaunchMediumOrFallback(exe, args, _log));
        _openDefaultBrowserUrl = openDefaultBrowserUrl ?? (url => OpenUrlViaDefaultBrowser(url, _log));
    }

    /// <summary>20 分钟到期自动恢复默认浏览器时触发（供托盘弹气泡）。</summary>
    public event Action<string>? LoginModeAutoRestored;

    /// <summary>只认 Google Chrome，不回退 Edge。</summary>
    public static string? DefaultFindChrome()
    {
        var candidates = new[]
        {
            @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Google\Chrome\Application\chrome.exe"),
        };

        foreach (var path in candidates)
        {
            if (!string.IsNullOrWhiteSpace(path) && File.Exists(path)) return path;
        }

        return null;
    }

    public CleanBrowserSnapshot Snapshot()
    {
        var pre = _getPrecondition();
        var chrome = _findChrome();

        lock (_sync)
        {
            var remaining = 0;
            if (_loginModeActive && _loginModeExpiresAtUtc is { } exp)
            {
                remaining = Math.Max(0, (int)Math.Ceiling((exp - _utcNow()).TotalSeconds));
            }

            return new CleanBrowserSnapshot(
                ChromeFound: !string.IsNullOrWhiteSpace(chrome),
                ChromePath: chrome,
                BridgeReady: pre.BridgeReady,
                BridgePort: pre.BridgePort,
                LoginModeActive: _loginModeActive,
                LoginModeRemainingSeconds: remaining,
                LastNotice: _lastNotice,
                LastError: _lastError);
        }
    }

    /// <summary>清除过期的临时报错提示（例如用户取消暂停或重配代理后）。</summary>
    public void ClearTransientError()
    {
        lock (_sync)
        {
            if (!_loginModeActive) _lastError = null;
        }
    }

    /// <summary>
    /// 启动自愈：如果上次程序异常崩溃或断电，登录模式还没来得及恢复默认浏览器，
    /// 启动第一时间自动还原回原默认浏览器；若还原失败则保留登录模式激活态让用户能点「立刻恢复」。
    /// </summary>
    public void RecoverStaleLoginModeOnStartup()
    {
        lock (_sync)
        {
            var restored = DefaultBrowserSwitch.RestoreIfActive(_backupFile, _registry);
            if (!restored.WasActive)
            {
                _loginModeActive = false;
                _loginModeExpiresAtUtc = null;
                _nextRetryRestoreUtc = null;
                return;
            }

            if (restored.Ok)
            {
                _loginModeActive = false;
                _loginModeExpiresAtUtc = null;
                _nextRetryRestoreUtc = null;
                _lastNotice = "检测到上次异常退出时未关闭登录模式，启动时已自动恢复原默认浏览器。";
                _lastError = null;
                _log("[登录模式] 发现上次未恢复的登录模式，启动时" + restored.Message);
            }
            else
            {
                // 还原失败绝不能藏掉恢复入口：保持激活态，但清空到期时间并按 60 秒退避，防止维护循环每 200ms 狂刷注册表与日志。
                _loginModeActive = true;
                _loginModeExpiresAtUtc = null;
                _nextRetryRestoreUtc = _utcNow().Add(FailedRestoreRetryBackoff);
                _lastError = "上次未恢复的登录模式自动还原失败：" + restored.Message + "（请点「立刻恢复」重试）";
                _log("[失败] " + _lastError);
            }
        }
    }

    /// <summary>普通使用：直接拉起干净 Chrome（不改系统默认浏览器）。</summary>
    public CleanBrowserActionResult OpenCleanBrowser(string? url = null)
    {
        string? chrome;
        CleanBrowserPrecondition pre;

        lock (_sync)
        {
            var check = ValidateCanOpen(out chrome, out pre);
            if (!check.Ok)
            {
                _lastError = check.Message;
                return check;
            }
        }

        try
        {
            Directory.CreateDirectory(_profileDir);

            // 启动前复查一次前置条件，防止并发点击暂停。
            lock (_sync)
            {
                var recheck = ValidateCanOpen(out chrome, out pre);
                if (!recheck.Ok)
                {
                    _lastError = recheck.Message;
                    return recheck;
                }
            }

            var targetUrl = SanitizeWebUrl(url, DefaultCleanPageUrl);
            var args = BuildChromeArguments(pre.BridgePort, _profileDir, targetUrl);
            _launchExe(chrome!, args);

            var msg = "已打开干净浏览器（走防火墙已填代理，未改系统默认浏览器）。";
            RecordNotice(msg);
            _log($"[干净浏览器] 已打开：{targetUrl}（经本地转发口 127.0.0.1:{pre.BridgePort}）");
            return new CleanBrowserActionResult(true, msg);
        }
        catch (Exception ex)
        {
            var err = "打开干净浏览器失败：" + ex.Message;
            RecordError(err);
            _log("[失败] " + err);
            return new CleanBrowserActionResult(false, err);
        }
    }

    /// <summary>原子切换登录模式。</summary>
    public CleanBrowserActionResult ToggleLoginMode(string source)
    {
        bool currentlyActive;
        lock (_sync)
        {
            currentlyActive = _loginModeActive;
        }

        return currentlyActive
            ? DisableLoginMode(source)
            : EnableLoginMode();
    }

    /// <summary>开启 20 分钟登录模式：切默认浏览器并立刻用默认浏览器打开一次 IP 检测页供亲眼确认。</summary>
    public CleanBrowserActionResult EnableLoginMode()
    {
        bool shouldOpenVerify;
        lock (_sync)
        {
            var check = ValidateCanOpen(out var chrome, out var pre);
            if (!check.Ok)
            {
                _lastError = check.Message;
                return check;
            }

            try
            {
                Directory.CreateDirectory(_profileDir);
                WriteOpenCleanUrlScript(chrome!, _profileDir, _portFile, _scriptFile);

                var expires = _utcNow().Add(LoginModeDuration);
                var result = DefaultBrowserSwitch.Activate(_scriptFile, _backupFile, expires, _registry);
                if (!result.Ok)
                {
                    _lastError = result.Message;
                    _log("[失败] 开启登录模式失败：" + result.Message);
                    return new CleanBrowserActionResult(false, result.Message);
                }

                shouldOpenVerify = !_loginModeActive;
                _loginModeActive = true;
                _loginModeExpiresAtUtc = expires;
                _nextRetryRestoreUtc = null;
                _lastError = null;
                _lastNotice = "登录模式已开启（20 分钟后自动恢复原默认浏览器），已按默认浏览器打开 IP 检测页供确认。";
                _log($"[登录模式] 已开启（20 分钟，转发口 127.0.0.1:{pre.BridgePort}）：{result.Message}");
            }
            catch (Exception ex)
            {
                var err = "开启登录模式失败：" + ex.Message;
                _lastError = err;
                _log("[失败] " + err);
                return new CleanBrowserActionResult(false, err);
            }
        }

        if (shouldOpenVerify)
        {
            try
            {
                _openDefaultBrowserUrl(LoginVerifyUrl);
            }
            catch (Exception ex)
            {
                _log("[提示] 登录模式已切换，但自动打开检测页失败：" + ex.Message);
            }
        }

        return new CleanBrowserActionResult(true, "登录模式已开启（20 分钟后自动恢复），已自动打开 IP 检测页请确认。");
    }

    /// <summary>在登录模式已开启的情况下续期 20 分钟（不重弹检测页）；未开启时在锁外委派开启。</summary>
    public CleanBrowserActionResult ExtendLoginMode()
    {
        var needEnable = false;
        lock (_sync)
        {
            if (!_loginModeActive)
            {
                needEnable = true;
            }
            else
            {
                var expires = _utcNow().Add(LoginModeDuration);
                var backup = DefaultBrowserSwitch.LoadBackup(_backupFile);
                if (backup is not null && backup.Active)
                {
                    backup.ExpiresAtUtc = expires.ToString("O");
                    try { DefaultBrowserSwitch.SaveBackup(_backupFile, backup); } catch { }
                }

                _loginModeExpiresAtUtc = expires;
                _nextRetryRestoreUtc = null;
                _lastError = null;
                _lastNotice = "登录模式已续期 20 分钟。";
                _log("[登录模式] 已续期 20 分钟");
                return new CleanBrowserActionResult(true, _lastNotice);
            }
        }

        return needEnable ? EnableLoginMode() : new CleanBrowserActionResult(false, "未处于登录模式。");
    }

    /// <summary>关闭登录模式，立刻还原回原默认浏览器。</summary>
    public CleanBrowserActionResult DisableLoginMode(string reason = "手动关闭", bool expiredAuto = false) =>
        DisableLoginModeCore(reason, expiredAuto, onlyIfExpired: false);

    /// <summary>维护线程定期调用：原子判断 20 分钟是否到期并自动恢复原默认浏览器（无 Extend/Expiry 竞态）。</summary>
    public bool CheckExpiry()
    {
        var res = DisableLoginModeCore("20 分钟到期自动恢复", expiredAuto: true, onlyIfExpired: true);
        return res.Ok && res.Message.Contains("自动恢复", StringComparison.Ordinal);
    }

    private CleanBrowserActionResult DisableLoginModeCore(string reason, bool expiredAuto, bool onlyIfExpired)
    {
        string? notifyMessage = null;
        CleanBrowserActionResult actionResult;

        lock (_sync)
        {
            if (onlyIfExpired)
            {
                if (!_loginModeActive)
                {
                    return new CleanBrowserActionResult(false, "尚未到期");
                }

                var now = _utcNow();
                if (_loginModeExpiresAtUtc is { } exp)
                {
                    if (now < exp) return new CleanBrowserActionResult(false, "尚未到期");
                }
                else if (_nextRetryRestoreUtc is not { } retryAt || now < retryAt)
                {
                    return new CleanBrowserActionResult(false, "退避等待重试");
                }
            }

            var wasActive = _loginModeActive;
            var restored = DefaultBrowserSwitch.RestoreIfActive(_backupFile, _registry);

            if (!restored.Ok)
            {
                // 还原失败绝不能清掉 _loginModeActive：保持界面横条与「立刻恢复」按钮可见；
                // 自动到期重试失败则进入 60 秒退避并去重日志，避免 200ms 维护循环形成 5Hz 写风暴。
                if (restored.WasActive) _loginModeActive = true;
                if (onlyIfExpired)
                {
                    _loginModeExpiresAtUtc = null;
                    _nextRetryRestoreUtc = _utcNow().Add(FailedRestoreRetryBackoff);
                }

                var errText = restored.Message + "（默认浏览器可能尚未还原，请再点「立刻恢复」）";
                var shouldLog = !onlyIfExpired || !string.Equals(_lastError, errText, StringComparison.Ordinal);
                _lastError = errText;
                if (shouldLog) _log("[失败] " + _lastError);
                return new CleanBrowserActionResult(false, _lastError);
            }

            _loginModeActive = false;
            _loginModeExpiresAtUtc = null;
            _nextRetryRestoreUtc = null;

            if (wasActive || restored.WasActive)
            {
                var msg = expiredAuto
                    ? "登录模式 20 分钟已到，已自动恢复原默认浏览器。"
                    : $"{restored.Message}（{reason}）。";
                _lastError = null;
                _lastNotice = msg;
                _log("[登录模式] " + msg);
                if (expiredAuto) notifyMessage = msg;
                actionResult = new CleanBrowserActionResult(true, msg);
            }
            else
            {
                actionResult = new CleanBrowserActionResult(true, "当前未开启登录模式。");
            }
        }

        if (notifyMessage is not null)
        {
            try { LoginModeAutoRestored?.Invoke(notifyMessage); } catch { }
        }

        return actionResult;
    }

    private CleanBrowserActionResult ValidateCanOpen(out string? chromePath, out CleanBrowserPrecondition pre)
    {
        chromePath = _findChrome();
        pre = _getPrecondition();

        if (pre.Paused)
        {
            return new CleanBrowserActionResult(false, "防火墙现在已暂停，干净浏览器不能用。先点「恢复」。");
        }

        if (!pre.ProxyConfigured)
        {
            return new CleanBrowserActionResult(false, "还没填干净代理，先去「代理」页填好并保存。");
        }

        if (pre.ExitChecked && !pre.ExitOk)
        {
            return new CleanBrowserActionResult(false, "代理现在不通，干净浏览器不能用（不会退回本机直连）。先把代理弄通。");
        }

        if (!pre.BridgeReady || pre.BridgePort <= 0)
        {
            return new CleanBrowserActionResult(false, "内置干净浏览器转发口还没起来，稍等一秒再点。");
        }

        if (string.IsNullOrWhiteSpace(chromePath))
        {
            return new CleanBrowserActionResult(false, "没找到 Google Chrome。本功能只认 Chrome（不用 Edge），请先安装 Chrome。");
        }

        return new CleanBrowserActionResult(true, "可以启动");
    }

    internal static string SanitizeWebUrl(string? url, string fallback)
    {
        if (string.IsNullOrWhiteSpace(url)) return fallback;
        var trimmed = url.Trim().Trim('"');
        foreach (var ch in trimmed)
        {
            if (ch <= 0x20 || ch == 0x7F) return fallback;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)) return fallback;
        if (!uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
            !uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            return fallback;
        }

        return trimmed.Replace("\"", "%22");
    }

    private static string TrimTrailingBackslashes(string path)
    {
        if (string.IsNullOrEmpty(path)) return path;
        var trimmed = path.TrimEnd('\\', '/');
        // 保留盘符根目录（如 "C:" → "C:\"）以外的所有路径去尾斜杠，避免转义 CommandLineToArgvW 引号。
        return trimmed.Length == 2 && trimmed[1] == ':' ? trimmed + "\\" : trimmed;
    }

    /// <summary>生成严格带引号的 Chrome 防泄漏启动参数（保留本机 localhost 回调用于 Claude CLI OAuth）。</summary>
    internal static string BuildChromeArguments(int bridgePort, string profileDir, string url)
    {
        var safeUrl = SanitizeWebUrl(url, DefaultCleanPageUrl);
        var safeProfile = TrimTrailingBackslashes(profileDir.Replace("\"", string.Empty));
        return string.Join(' ',
            $"--proxy-server=\"http://127.0.0.1:{bridgePort}\"",
            "--proxy-bypass-list=\"localhost;127.0.0.1;[::1]\"",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-quic",
            "--disable-features=DnsOverHttps",
            "--dns-prefetch-disable",
            "--host-resolver-rules=\"MAP localhost 127.0.0.1 , MAP * ~NOTFOUND , EXCLUDE 127.0.0.1\"",
            $"--user-data-dir=\"{safeProfile}\"",
            "--no-first-run",
            "--no-default-browser-check",
            "--lang=en-US",
            $"\"{safeUrl}\"");
    }

    /// <summary>
    /// 写入普通用户权限拉起脚本（UTF-8 with BOM 兼容 Windows PowerShell 5.1）。
    /// 不弹 UAC、不触碰 PowerShell 自动变量 $PROFILE；若防火墙停机/暂停（端口文件缺失），指向 127.0.0.1:1 黑洞（Fail-Closed）。
    /// </summary>
    internal static void WriteOpenCleanUrlScript(string chromePath, string profileDir, string portFile, string scriptFile)
    {
        var dir = Path.GetDirectoryName(scriptFile);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var psChrome = EscapePsSingle(chromePath);
        var psProfile = EscapePsSingle(TrimTrailingBackslashes(profileDir));
        var psPortFile = EscapePsSingle(portFile);

        var script = $$"""
param(
    [Parameter(Position = 0)]
    [string]$Url
)

$ErrorActionPreference = "Stop"
$fallbackUrl = "https://ipok.io/t/claude-ip"
if ([string]::IsNullOrWhiteSpace($Url)) {
    $Url = $fallbackUrl
} else {
    $Url = $Url.Trim().Trim('"')
    $parsedUri = $null
    if ($Url -match '[\x00-\x20\x7F]' -or -not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$parsedUri) -or ($parsedUri.Scheme -ne 'http' -and $parsedUri.Scheme -ne 'https')) {
        $Url = $fallbackUrl
    }
}

$chromeExe = '{{psChrome}}'
if (-not (Test-Path $chromeExe)) {
    exit 1
}

$profileDir = '{{psProfile}}'
$portFile = '{{psPortFile}}'
$port = 1
if (Test-Path $portFile) {
    $rawPort = (Get-Content $portFile -Raw -ErrorAction SilentlyContinue)
    $parsed = 0
    if ($rawPort -and [int]::TryParse($rawPort.Trim(), [ref]$parsed) -and $parsed -gt 0 -and $parsed -le 65535) {
        $port = $parsed
    }
}

$safeUrl = $Url.Replace('"', '%22')
$argLine = @(
    "--proxy-server=`"http://127.0.0.1:$port`"",
    '--proxy-bypass-list="localhost;127.0.0.1;[::1]"',
    '--webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--disable-quic',
    '--disable-features=DnsOverHttps',
    '--dns-prefetch-disable',
    '--host-resolver-rules="MAP localhost 127.0.0.1 , MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"',
    "--user-data-dir=`"$profileDir`"",
    '--no-first-run',
    '--no-default-browser-check',
    '--lang=en-US',
    "`"$safeUrl`""
) -join ' '

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $chromeExe
$psi.Arguments = $argLine
$psi.UseShellExecute = $false
$proc = [System.Diagnostics.Process]::Start($psi)
if ($proc) { $proc.Dispose() }
""";

        var tmp = scriptFile + ".tmp";
        File.WriteAllText(tmp, script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        File.Move(tmp, scriptFile, overwrite: true);
    }

    private static string EscapePsSingle(string value) => value.Replace("'", "''");

    private void RecordNotice(string msg)
    {
        lock (_sync)
        {
            _lastNotice = msg;
            _lastError = null;
        }
    }

    private void RecordError(string err)
    {
        lock (_sync)
        {
            _lastError = err;
        }
    }

    // ── 普通用户权限（Medium Integrity）拉起，避免管理员 Chrome 与普通权限 CLI 之间的 UIPI 冲突 ──

    private static void OpenUrlViaDefaultBrowser(string url, Action<string> log)
    {
        var safeUrl = SanitizeWebUrl(url, LoginVerifyUrl);
        var explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        if (File.Exists(explorer))
        {
            if (TryLaunchAsDesktopUser(explorer, $"\"{explorer}\" \"{safeUrl}\"", out var err))
            {
                return;
            }

            log($"[提示] 以普通用户权限经 explorer 打开检测页失败（Win32={err}），改用默认 ShellExecute 打开");
        }

        using var p = Process.Start(new ProcessStartInfo(safeUrl) { UseShellExecute = true });
    }

    private static void LaunchMediumOrFallback(string exePath, string arguments, Action<string> log)
    {
        if (TryLaunchAsDesktopUser(exePath, $"\"{exePath}\" {arguments}", out var err))
        {
            return;
        }

        log($"[提示] 以普通用户权限拉起 {Path.GetFileName(exePath)} 失败（Win32={err}），退回常规方式启动");
        using var p = Process.Start(new ProcessStartInfo
        {
            FileName = exePath,
            Arguments = arguments,
            UseShellExecute = false,
        });
    }

    private static bool TryLaunchAsDesktopUser(string applicationName, string commandLine, out int win32Error)
    {
        win32Error = 0;
        IntPtr selfToken = IntPtr.Zero;
        IntPtr shellProc = IntPtr.Zero;
        IntPtr shellToken = IntPtr.Zero;
        IntPtr primaryToken = IntPtr.Zero;

        try
        {
            // 先在当前提权进程令牌里开启 SeIncreaseQuotaPrivilege。
            if (OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out selfToken))
            {
                if (LookupPrivilegeValue(null, "SeIncreaseQuotaPrivilege", out var luid))
                {
                    var tp = new TOKEN_PRIVILEGES
                    {
                        PrivilegeCount = 1,
                        Luid = luid,
                        Attributes = SePrivilegeEnabled,
                    };
                    AdjustTokenPrivileges(selfToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                }
            }

            var shellWnd = GetShellWindow();
            if (shellWnd == IntPtr.Zero) { win32Error = -1; return false; }
            GetWindowThreadProcessId(shellWnd, out var shellPid);
            if (shellPid == 0) { win32Error = -2; return false; }

            shellProc = OpenProcess(ProcessQueryLimitedInformation, false, shellPid);
            if (shellProc == IntPtr.Zero) { win32Error = Marshal.GetLastWin32Error(); return false; }

            if (!OpenProcessToken(shellProc, TokenDuplicate, out shellToken))
            {
                win32Error = Marshal.GetLastWin32Error();
                return false;
            }

            const uint desiredAccess = TokenAssignPrimary | TokenDuplicate | TokenQuery | TokenAdjustDefault | TokenAdjustSessionId;
            if (!DuplicateTokenEx(shellToken, desiredAccess, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primaryToken))
            {
                win32Error = Marshal.GetLastWin32Error();
                return false;
            }

            var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>() };
            var cmdBuilder = new StringBuilder(commandLine);
            if (!CreateProcessWithTokenW(
                    primaryToken,
                    0,
                    applicationName,
                    cmdBuilder,
                    0,
                    IntPtr.Zero,
                    null,
                    ref si,
                    out var pi))
            {
                win32Error = Marshal.GetLastWin32Error();
                return false;
            }

            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            return true;
        }
        catch
        {
            win32Error = Marshal.GetLastWin32Error();
            return false;
        }
        finally
        {
            if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
            if (shellToken != IntPtr.Zero) CloseHandle(shellToken);
            if (shellProc != IntPtr.Zero) CloseHandle(shellProc);
            if (selfToken != IntPtr.Zero) CloseHandle(selfToken);
        }
    }

    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;
    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenAdjustDefault = 0x0080;
    private const uint TokenAdjustSessionId = 0x0100;
    private const uint SePrivilegeEnabled = 0x00000002;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetShellWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string? lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr tokenHandle,
        bool disableAllPrivileges,
        ref TOKEN_PRIVILEGES newState,
        uint bufferLength,
        IntPtr previousState,
        IntPtr returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        int impersonationLevel,
        int tokenType,
        out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessWithTokenW(
        IntPtr hToken,
        uint dwLogonFlags,
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
