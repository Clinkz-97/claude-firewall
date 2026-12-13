using System.Globalization;

namespace ClaudeFirewall.Core;

/// <summary>出口时区与本机 Windows 时区的比对结果（R-010：只读提醒，不修改系统时区）。</summary>
public sealed record TimezoneCheckResult(
    bool Checked,
    bool Matched,
    string? ExitTimezone,
    string LocalTimezoneId,
    string? LocalIanaTimezone,
    double? OffsetDiffHours,
    string Detail);

/// <summary>
/// 比对代理出口的 IANA 时区与本机 Windows 系统时区：
/// 1. 偏移量不同必然判「对不上」；
/// 2. 即使同为 UTC+8，若出口是 Asia/Singapore 而本机是 China Standard Time（Asia/Shanghai），也判「对不上」；
/// 3. 若兜底探测源未返回时区字段，按「未查到时区」处理，不误报黄灯。
/// </summary>
public static class TimezoneChecker
{
    public static TimezoneCheckResult Evaluate(string? exitIanaTimezone) =>
        Evaluate(exitIanaTimezone, TimeZoneInfo.Local, DateTime.UtcNow);

    internal static TimezoneCheckResult Evaluate(string? exitIanaTimezone, TimeZoneInfo localTimeZone, DateTime utcNow)
    {
        var localId = localTimeZone.Id;
        string? localIana = null;
        try
        {
            if (TimeZoneInfo.TryConvertWindowsIdToIanaId(localId, out var mappedIana))
            {
                localIana = mappedIana;
            }
        }
        catch
        {
            localIana = null;
        }

        if (string.IsNullOrWhiteSpace(exitIanaTimezone))
        {
            return new TimezoneCheckResult(
                Checked: false,
                Matched: true,
                ExitTimezone: null,
                LocalTimezoneId: localId,
                LocalIanaTimezone: localIana,
                OffsetDiffHours: null,
                Detail: "这次探测源没返回出口时区，暂不做时区比对");
        }

        var exitIana = exitIanaTimezone.Trim();
        string? expectedWinId = null;
        try
        {
            if (TimeZoneInfo.TryConvertIanaIdToWindowsId(exitIana, out var mappedWin))
            {
                expectedWinId = mappedWin;
            }
        }
        catch
        {
            expectedWinId = null;
        }

        var exitTz = TryResolveExitTimeZone(exitIana, expectedWinId);
        if (exitTz is null)
        {
            return new TimezoneCheckResult(
                Checked: false,
                Matched: true,
                ExitTimezone: exitIana,
                LocalTimezoneId: localId,
                LocalIanaTimezone: localIana,
                OffsetDiffHours: null,
                Detail: $"出口时区 {exitIana} 本机无法识别，暂不做比对");
        }

        var localOffset = localTimeZone.GetUtcOffset(utcNow);
        var exitOffset = exitTz.GetUtcOffset(utcNow);
        var diffHours = (localOffset - exitOffset).TotalHours;

        if (Math.Abs(diffHours) >= 0.01)
        {
            var absDiff = FormatHours(Math.Abs(diffHours));
            return new TimezoneCheckResult(
                Checked: true,
                Matched: false,
                ExitTimezone: exitIana,
                LocalTimezoneId: localId,
                LocalIanaTimezone: localIana,
                OffsetDiffHours: diffHours,
                Detail: $"出口在 {exitIana}（{FormatOffset(exitOffset)}），本机是 {FormatLocal(localId, localIana)}（{FormatOffset(localOffset)}），差 {absDiff} 小时");
        }

        // 同 UTC 偏移下按用户选 A 进一步比对地区时区（例如抓住 Asia/Singapore vs China Standard Time / Asia/Shanghai）。
        var sameIana = !string.IsNullOrWhiteSpace(localIana)
            && string.Equals(localIana, exitIana, StringComparison.OrdinalIgnoreCase);
        var sameWinCluster = !string.IsNullOrWhiteSpace(expectedWinId)
            && string.Equals(expectedWinId, localId, StringComparison.OrdinalIgnoreCase);

        if (!sameIana && !string.IsNullOrWhiteSpace(expectedWinId) && !sameWinCluster)
        {
            return new TimezoneCheckResult(
                Checked: true,
                Matched: false,
                ExitTimezone: exitIana,
                LocalTimezoneId: localId,
                LocalIanaTimezone: localIana,
                OffsetDiffHours: 0,
                Detail: $"出口在 {exitIana}，本机是 {FormatLocal(localId, localIana)}——虽然同为 {FormatOffset(localOffset)}，但地区时区不一致");
        }

        return new TimezoneCheckResult(
            Checked: true,
            Matched: true,
            ExitTimezone: exitIana,
            LocalTimezoneId: localId,
            LocalIanaTimezone: localIana,
            OffsetDiffHours: 0,
            Detail: $"时区一致（{exitIana} / {FormatOffset(exitOffset)}）");
    }

    private static TimeZoneInfo? TryResolveExitTimeZone(string exitIana, string? expectedWinId)
    {
        try
        {
            return TimeZoneInfo.FindSystemTimeZoneById(exitIana);
        }
        catch
        {
            // 部分系统上 IANA 名称未直接注册，改用转换出的 Windows ID 查。
        }

        if (!string.IsNullOrWhiteSpace(expectedWinId))
        {
            try
            {
                return TimeZoneInfo.FindSystemTimeZoneById(expectedWinId);
            }
            catch
            {
                // 查不到就返回 null，走「无法识别，不误报」。
            }
        }

        return null;
    }

    internal static string FormatLocal(string localId, string? localIana) =>
        string.IsNullOrWhiteSpace(localIana) ? localId : $"{localIana}（{localId}）";

    internal static string FormatOffset(TimeSpan offset)
    {
        var sign = offset < TimeSpan.Zero ? "-" : "+";
        var abs = offset.Duration();
        return abs.Minutes == 0
            ? $"UTC{sign}{abs.Hours}"
            : $"UTC{sign}{abs.Hours}:{abs.Minutes:D2}";
    }

    private static string FormatHours(double hours)
    {
        var rounded = Math.Round(hours, 1);
        return Math.Abs(rounded - Math.Round(rounded)) < 0.01
            ? ((int)Math.Round(rounded)).ToString(CultureInfo.InvariantCulture)
            : rounded.ToString("0.0", CultureInfo.InvariantCulture);
    }
}
