using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace ClaudeFirewall.Core;

/// <summary>登录模式临时切换默认浏览器的持久化备份（支持多 ProgId、DelegateExecute、崩溃重启与卸载自动恢复，R-011）。</summary>
public sealed class DefaultBrowserBackup
{
    public bool Active { get; set; }
    public string[] ProgIds { get; set; } = [];
    public string OriginalCommand { get; set; } = string.Empty;
    public Dictionary<string, string> OriginalCommands { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, bool> ExistedInHkcu { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string?> OriginalDelegateExecute { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, bool> DelegateExistedInHkcu { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string SavedAtUtc { get; set; } = string.Empty;
    public string? ExpiresAtUtc { get; set; }
}

/// <summary>默认浏览器注册表读写抽象（测试用内存实现，生产走真实 HKCU/HKCR）。</summary>
public interface IDefaultBrowserRegistry
{
    string? GetUserChoiceProgId(string protocol);
    string? GetHkcuCommand(string progId);
    string? GetEffectiveCommand(string progId);
    void SetHkcuCommand(string progId, string command);
    void DeleteHkcuCommand(string progId);
    string? GetHkcuDelegateExecute(string progId) => null;
    string? GetEffectiveDelegateExecute(string progId) => null;
    void SetHkcuDelegateExecute(string progId, string value) { }
    void DeleteHkcuDelegateExecute(string progId) { }
    void NotifyAssociationsChanged() { }
}

public sealed class WindowsDefaultBrowserRegistry : IDefaultBrowserRegistry
{
    public string? GetUserChoiceProgId(string protocol)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                $@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{protocol}\UserChoice");
            return key?.GetValue("ProgId") as string;
        }
        catch
        {
            return null;
        }
    }

    public string? GetHkcuCommand(string progId)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey($@"Software\Classes\{progId}\shell\open\command");
            return key?.GetValue(null) as string;
        }
        catch
        {
            return null;
        }
    }

    public string? GetEffectiveCommand(string progId)
    {
        var hkcu = GetHkcuCommand(progId);
        if (!string.IsNullOrWhiteSpace(hkcu)) return hkcu;

        try
        {
            using var key = Registry.ClassesRoot.OpenSubKey($@"{progId}\shell\open\command");
            return key?.GetValue(null) as string;
        }
        catch
        {
            return null;
        }
    }

    public void SetHkcuCommand(string progId, string command)
    {
        using var key = Registry.CurrentUser.CreateSubKey($@"Software\Classes\{progId}\shell\open\command", writable: true)
            ?? throw new IOException($"无法打开或创建注册表键 HKCU\\Software\\Classes\\{progId}\\shell\\open\\command");
        key.SetValue(null, command, RegistryValueKind.String);
    }

    public void DeleteHkcuCommand(string progId)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey($@"Software\Classes\{progId}\shell\open\command", writable: true);
            key?.DeleteValue(string.Empty, throwOnMissingValue: false);
        }
        catch
        {
        }
    }

    public string? GetHkcuDelegateExecute(string progId)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey($@"Software\Classes\{progId}\shell\open\command");
            return key?.GetValue("DelegateExecute") as string;
        }
        catch
        {
            return null;
        }
    }

    public string? GetEffectiveDelegateExecute(string progId)
    {
        var hkcu = GetHkcuDelegateExecute(progId);
        if (hkcu is not null) return hkcu;

        try
        {
            using var key = Registry.ClassesRoot.OpenSubKey($@"{progId}\shell\open\command");
            return key?.GetValue("DelegateExecute") as string;
        }
        catch
        {
            return null;
        }
    }

    public void SetHkcuDelegateExecute(string progId, string value)
    {
        using var key = Registry.CurrentUser.CreateSubKey($@"Software\Classes\{progId}\shell\open\command", writable: true)
            ?? throw new IOException($"无法打开注册表键 HKCU\\Software\\Classes\\{progId}\\shell\\open\\command");
        key.SetValue("DelegateExecute", value, RegistryValueKind.String);
    }

    public void DeleteHkcuDelegateExecute(string progId)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey($@"Software\Classes\{progId}\shell\open\command", writable: true);
            key?.DeleteValue("DelegateExecute", throwOnMissingValue: false);
        }
        catch
        {
        }
    }

    public void NotifyAssociationsChanged()
    {
        try
        {
            SHChangeNotify(0x08000000, 0x0000, IntPtr.Zero, IntPtr.Zero);
        }
        catch
        {
        }
    }

    [DllImport("shell32.dll")]
    private static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);
}

/// <summary>
/// 系统默认浏览器切换与恢复（R-011，零 UI 依赖，同时供主程序和安装器卸载/升级路径共用）。
/// 原理：按每个 UserChoice 对应的 ProgId 分别备份原 command（与可选 DelegateExecute）并在 HKCU 覆写，
/// 绕开 Windows UserChoice 哈希限制、不破坏原系统设置；写入后立刻读回校验，失败即时回滚。
/// </summary>
public static class DefaultBrowserSwitch
{
    internal const string CleanScriptMarker = "open-clean-url.ps1";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static bool IsCleanBrowserCommand(string? command) =>
        !string.IsNullOrWhiteSpace(command)
        && command.Contains(CleanScriptMarker, StringComparison.OrdinalIgnoreCase);

    public static string BuildCleanCommand(string openScriptPath) =>
        $"\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{openScriptPath}\" \"%1\"";

    public static DefaultBrowserBackup? LoadBackup(string backupFilePath)
    {
        try
        {
            if (!File.Exists(backupFilePath)) return null;
            var json = File.ReadAllText(backupFilePath, Encoding.UTF8);
            return JsonSerializer.Deserialize<DefaultBrowserBackup>(json, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    public static void SaveBackup(string backupFilePath, DefaultBrowserBackup backup)
    {
        var dir = Path.GetDirectoryName(backupFilePath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = backupFilePath + ".tmp";
        var json = JsonSerializer.Serialize(backup, JsonOptions);
        File.WriteAllText(tmp, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tmp, backupFilePath, overwrite: true);
    }

    /// <summary>把当前系统默认浏览器切换为干净 Chrome 拉起脚本，并读回核验。</summary>
    public static (bool Ok, string Message, DefaultBrowserBackup? Backup) Activate(
        string openScriptPath,
        string backupFilePath,
        DateTime expiresAtUtc,
        IDefaultBrowserRegistry? registry = null)
    {
        var reg = registry ?? new WindowsDefaultBrowserRegistry();
        var httpsProgId = reg.GetUserChoiceProgId("https");
        var httpProgId = reg.GetUserChoiceProgId("http");
        var progIds = new[] { httpsProgId, httpProgId }
            .Where(static p => !string.IsNullOrWhiteSpace(p))
            .Select(static p => p!.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (progIds.Length == 0)
        {
            return (false, "未能读到当前系统默认浏览器配置（UserChoice 为空），未做任何改动。", null);
        }

        var cleanCmd = BuildCleanCommand(openScriptPath);
        var existing = LoadBackup(backupFilePath);

        var originalCommands = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var existedInHkcu = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var originalDelegates = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var delegateExistedInHkcu = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        // 按每个 ProgId 各自读取并备份原命令。
        foreach (var progId in progIds)
        {
            var currentEffective = reg.GetEffectiveCommand(progId);
            if (!IsCleanBrowserCommand(currentEffective) && !string.IsNullOrWhiteSpace(currentEffective))
            {
                originalCommands[progId] = currentEffective;
                var hkcuVal = reg.GetHkcuCommand(progId);
                existedInHkcu[progId] = !string.IsNullOrWhiteSpace(hkcuVal) && !IsCleanBrowserCommand(hkcuVal);

                var hkcuDel = reg.GetHkcuDelegateExecute(progId);
                var effDel = reg.GetEffectiveDelegateExecute(progId);
                if (!string.IsNullOrEmpty(effDel))
                {
                    originalDelegates[progId] = effDel;
                    delegateExistedInHkcu[progId] = !string.IsNullOrEmpty(hkcuDel);
                }
            }
            else if (TryGetSavedOriginalCommand(existing, progId, out var savedCmd))
            {
                originalCommands[progId] = savedCmd;
                existedInHkcu[progId] = existing!.ExistedInHkcu.TryGetValue(progId, out var had) && had;
                if (existing.OriginalDelegateExecute.TryGetValue(progId, out var savedDel) && !string.IsNullOrEmpty(savedDel))
                {
                    originalDelegates[progId] = savedDel;
                    delegateExistedInHkcu[progId] = existing.DelegateExistedInHkcu.TryGetValue(progId, out var hadDel) && hadDel;
                }
            }
            else
            {
                return (false, $"默认浏览器 {progId} 当前已指向干净浏览器脚本（或原命令为空），且找不到它的原始备份，为避免覆盖已中止。", null);
            }
        }

        var backup = new DefaultBrowserBackup
        {
            Active = true,
            ProgIds = progIds,
            OriginalCommand = originalCommands[progIds[0]],
            OriginalCommands = originalCommands,
            ExistedInHkcu = existedInHkcu,
            OriginalDelegateExecute = originalDelegates,
            DelegateExistedInHkcu = delegateExistedInHkcu,
            SavedAtUtc = existing is not null && !string.IsNullOrWhiteSpace(existing.SavedAtUtc) && existing.Active
                ? existing.SavedAtUtc
                : DateTime.UtcNow.ToString("O"),
            ExpiresAtUtc = expiresAtUtc.ToString("O"),
        };

        try
        {
            SaveBackup(backupFilePath, backup);
        }
        catch (Exception ex)
        {
            return (false, "备份原默认浏览器配置失败：" + ex.Message + "（系统设置未改动）", null);
        }

        var touched = new List<string>();
        try
        {
            foreach (var progId in progIds)
            {
                // 先登记 touched 再写和校验，确保即使本次读回失败也能回滚刚刚写坏的这个 ProgId。
                touched.Add(progId);
                reg.SetHkcuCommand(progId, cleanCmd);
                if (originalDelegates.ContainsKey(progId))
                {
                    reg.SetHkcuDelegateExecute(progId, string.Empty);
                }

                var readBack = reg.GetHkcuCommand(progId);
                if (!string.Equals(readBack, cleanCmd, StringComparison.Ordinal))
                {
                    throw new IOException($"写入 {progId} 后读回不一致");
                }
            }

            reg.NotifyAssociationsChanged();
        }
        catch (Exception ex)
        {
            var rollbackErrors = new List<string>();
            foreach (var progId in touched)
            {
                var err = TryRestoreOne(reg, progId, backup);
                if (err is not null) rollbackErrors.Add(err);
            }

            reg.NotifyAssociationsChanged();
            if (rollbackErrors.Count == 0)
            {
                backup.Active = false;
                backup.ExpiresAtUtc = null;
                try { SaveBackup(backupFilePath, backup); } catch { }
                return (false, "切换默认浏览器失败并已回滚：" + ex.Message, null);
            }

            // 回滚未完全成功时保留 backup.Active=true，让下次启动/重试/卸载还能继续兜底恢复。
            return (false, $"切换默认浏览器失败，且回滚未完全成功（{string.Join("；", rollbackErrors)}）：{ex.Message}", null);
        }

        return (true, $"已将默认浏览器（{string.Join("、", progIds)}）临时切换为干净 Chrome", backup);
    }

    /// <summary>如果备份记录处于激活态，则立刻还原回原默认浏览器并读回核验。</summary>
    public static (bool Ok, bool WasActive, string Message) RestoreIfActive(
        string backupFilePath,
        IDefaultBrowserRegistry? registry = null)
    {
        var backup = LoadBackup(backupFilePath);
        if (backup is null || !backup.Active)
        {
            return (true, false, "当前未处于登录模式，无需恢复默认浏览器");
        }

        return Restore(backupFilePath, backup, registry);
    }

    public static (bool Ok, bool WasActive, string Message) Restore(
        string backupFilePath,
        DefaultBrowserBackup backup,
        IDefaultBrowserRegistry? registry = null)
    {
        var reg = registry ?? new WindowsDefaultBrowserRegistry();
        if (backup.ProgIds is null || backup.ProgIds.Length == 0)
        {
            return (false, backup.Active, "备份里缺少需要恢复的默认浏览器标识，无法自动恢复");
        }

        var errors = new List<string>();
        var restoredCount = 0;
        foreach (var progId in backup.ProgIds)
        {
            if (string.IsNullOrWhiteSpace(progId)) continue;
            var err = TryRestoreOne(reg, progId.Trim(), backup);
            if (err is not null) errors.Add(err);
            else restoredCount++;
        }

        // 至少有 1 个 ProgId 真正写回/清理成功时才广播关联变更，避免失败重试时触发桌面图标无意义闪烁。
        if (restoredCount > 0)
        {
            reg.NotifyAssociationsChanged();
        }

        if (errors.Count > 0)
        {
            return (false, true, "恢复默认浏览器未完全成功：" + string.Join("；", errors));
        }

        backup.Active = false;
        backup.ExpiresAtUtc = null;
        try { SaveBackup(backupFilePath, backup); } catch { }

        return (true, true, $"已恢复原默认浏览器（{string.Join("、", backup.ProgIds)}）");
    }

    private static bool TryGetSavedOriginalCommand(DefaultBrowserBackup? backup, string progId, out string command)
    {
        command = string.Empty;
        if (backup is null) return false;

        if (backup.OriginalCommands is not null &&
            backup.OriginalCommands.TryGetValue(progId, out var perProgId) &&
            !string.IsNullOrWhiteSpace(perProgId) &&
            !IsCleanBrowserCommand(perProgId))
        {
            command = perProgId;
            return true;
        }

        // 兼容旧格式单字段备份（仅当 ProgIds 里只有一个条目或与首项匹配时才使用，防止串写第二个 ProgId）。
        if (!string.IsNullOrWhiteSpace(backup.OriginalCommand) &&
            !IsCleanBrowserCommand(backup.OriginalCommand) &&
            backup.ProgIds is { Length: > 0 } &&
            string.Equals(backup.ProgIds[0], progId, StringComparison.OrdinalIgnoreCase))
        {
            command = backup.OriginalCommand;
            return true;
        }

        return false;
    }

    private static string? TryRestoreOne(IDefaultBrowserRegistry reg, string progId, DefaultBrowserBackup backup)
    {
        if (!TryGetSavedOriginalCommand(backup, progId, out var originalCommand))
        {
            return $"备份里没有 {progId} 对应的有效原命令";
        }

        try
        {
            // 先恢复可能被屏蔽的 DelegateExecute。
            if (backup.OriginalDelegateExecute is not null &&
                backup.OriginalDelegateExecute.TryGetValue(progId, out var origDel) &&
                !string.IsNullOrEmpty(origDel))
            {
                var delHadHkcu = backup.DelegateExistedInHkcu is not null &&
                                 backup.DelegateExistedInHkcu.TryGetValue(progId, out var dh) && dh;
                if (delHadHkcu)
                {
                    reg.SetHkcuDelegateExecute(progId, origDel);
                }
                else
                {
                    reg.DeleteHkcuDelegateExecute(progId);
                }
            }

            var existed = backup.ExistedInHkcu is not null &&
                          backup.ExistedInHkcu.TryGetValue(progId, out var hadHkcu) && hadHkcu;
            if (!existed)
            {
                reg.DeleteHkcuCommand(progId);
                var afterDel = reg.GetEffectiveCommand(progId);
                if (string.Equals(afterDel, originalCommand, StringComparison.Ordinal))
                {
                    return null;
                }
            }

            reg.SetHkcuCommand(progId, originalCommand);
            var readBack = reg.GetHkcuCommand(progId);
            return string.Equals(readBack, originalCommand, StringComparison.Ordinal)
                ? null
                : $"还原 {progId} 后读回不一致";
        }
        catch (Exception ex)
        {
            return $"还原 {progId} 失败：{ex.Message}";
        }
    }
}
