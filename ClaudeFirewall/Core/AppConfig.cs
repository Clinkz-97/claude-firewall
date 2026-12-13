using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ClaudeFirewall.Core.Net;

namespace ClaudeFirewall.Core;

/// <summary>落盘的配置。密码字段存的是 DPAPI 加密后的 Base64，明文不落盘。</summary>
public sealed class AppConfig
{
    public bool Enabled { get; set; } = true;

    public string? Protocol { get; set; }

    public string? Host { get; set; }

    public int Port { get; set; }

    public string? Username { get; set; }

    public string? PasswordProtected { get; set; }

    /// <summary>用户手动指定的 Claude CLI 位置（自动检测失败时的兜底，R-002）。</summary>
    public string? CliPath { get; set; }

    /// <summary>开机自启，默认开（R-004）。不为「关掉之后会怎样」设目标（N-012）。看门狗负责程序意外退出时拉起。</summary>
    public bool AutoStart { get; set; } = true;

    [JsonIgnore]
    public string? Password { get; set; }

    [JsonIgnore]
    public bool HasProxy => !string.IsNullOrWhiteSpace(Host) && Port > 0;

    [JsonIgnore]
    public bool HasPassword => !string.IsNullOrEmpty(Password) || !string.IsNullOrEmpty(PasswordProtected);

    public string? GetEffectivePassword() => Password ?? Unprotect(PasswordProtected);

    public ProxyEndpoint? ToEndpoint()
    {
        if (!HasProxy) return null;
        var protocol = string.Equals(Protocol, "http", StringComparison.OrdinalIgnoreCase)
            ? ProxyProtocol.HttpConnect
            : ProxyProtocol.Socks5;
        return new ProxyEndpoint(protocol, Host!.Trim(), Port, Username, GetEffectivePassword());
    }

    /// <summary>
    /// 把界面填的代理信息解析成可测试/可保存的 ProxyEndpoint。
    /// D4 修复：当 keepExistingPassword 为 true、密码留空，且服务器地址（不区分大小写）与用户名均未变化时，
    /// 自动沿用已保存的原密码（只改端口或协议时不会清空密码，也不会把旧密码发给新服务器）。
    /// </summary>
    public ProxyEndpoint ResolveProxyEndpoint(
        ProxyProtocol protocol,
        string host,
        int port,
        string? username,
        string? password,
        bool keepExistingPassword)
    {
        var normalizedHost = (host ?? string.Empty).Trim();
        var currentHost = (Host ?? string.Empty).Trim();
        var normalizedUser = string.IsNullOrWhiteSpace(username) ? null : username.Trim();
        var currentUser = string.IsNullOrWhiteSpace(Username) ? null : Username.Trim();
        var effectivePassword = password;

        if (keepExistingPassword
            && string.IsNullOrEmpty(password)
            && string.Equals(normalizedHost, currentHost, StringComparison.OrdinalIgnoreCase)
            && string.Equals(normalizedUser ?? string.Empty, currentUser ?? string.Empty, StringComparison.Ordinal))
        {
            effectivePassword = GetEffectivePassword();
        }

        return new ProxyEndpoint(protocol, normalizedHost, port, normalizedUser, effectivePassword);
    }

    public void SetProxy(
        ProxyProtocol protocol,
        string host,
        int port,
        string? username,
        string? password,
        bool keepExistingPassword = false)
    {
        var resolved = ResolveProxyEndpoint(protocol, host ?? string.Empty, port, username, password, keepExistingPassword);
        Protocol = resolved.Protocol == ProxyProtocol.HttpConnect ? "http" : "socks5";
        Host = resolved.Host;
        Port = resolved.Port;
        Username = resolved.Username;
        Password = resolved.Password;
        PasswordProtected = Protect(resolved.Password);
    }

    private static string? Protect(string? plain)
    {
        if (string.IsNullOrEmpty(plain)) return null;
        var bytes = ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), null, DataProtectionScope.CurrentUser);
        return Convert.ToBase64String(bytes);
    }

    private static string? Unprotect(string? protectedValue)
    {
        if (string.IsNullOrEmpty(protectedValue)) return null;
        try
        {
            var raw = Convert.FromBase64String(protectedValue);
            var bytes = ProtectedData.Unprotect(raw, null, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(bytes);
        }
        catch
        {
            return null;
        }
    }
}

/// <summary>配置的读写。放在 %LOCALAPPDATA%\ClaudeFirewall\config.json。</summary>
public static class ConfigStore
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>上一次读配置出的错。没出错就是 null（界面可以据此提示，而不是默默用默认值）。</summary>
    public static string? LastLoadError { get; private set; }

    public static AppConfig Load() => Load(AppPaths.ConfigFile);

    public static AppConfig Load(string path)
    {
        LastLoadError = null;
        try
        {
            if (!File.Exists(path)) return new AppConfig();
            var json = File.ReadAllText(path);
            return JsonSerializer.Deserialize<AppConfig>(json, Options) ?? new AppConfig();
        }
        catch (Exception ex)
        {
            // 配置坏了不能把程序带崩：按「没配代理」处理，Claude 自然断网。
            // 但也不能装作没事：把坏文件留一份、把原因记下来。
            LastLoadError = "读配置失败：" + ex.Message;
            try
            {
                var backup = path + ".bad";
                File.Copy(path, backup, overwrite: true);
                LastLoadError += "（坏掉的那份留在 " + backup + "）";
            }
            catch
            {
                // 连备份都做不了就算了，原因已经记下。
            }

            FirewallRuntime.WriteLogLine("[失败] " + LastLoadError + "——先按「没配代理」处理，Claude 会断网，重新填一次代理就好");
            return new AppConfig();
        }
    }

    public static void Save(AppConfig config) => Save(config, AppPaths.ConfigFile);

    /// <summary>
    /// 存配置：先写临时文件再整体替换。
    /// 直接覆盖原文件的话，写到一半断电/崩溃就会留下一个半截的 JSON，
    /// 下次启动读不出来 → 代理配置全丢 → Claude 直接断网。
    /// </summary>
    public static void Save(AppConfig config, string path)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var json = JsonSerializer.Serialize(config, Options);
        var temp = path + ".tmp";
        File.WriteAllText(temp, json);
        if (File.Exists(path))
        {
            File.Replace(temp, path, destinationBackupFileName: null);
        }
        else
        {
            File.Move(temp, path);
        }
    }
}
