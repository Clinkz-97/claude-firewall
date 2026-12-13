using System.Runtime.InteropServices;

namespace ClaudeFirewall.Core.Net;

/// <summary>
/// 读进程的命令行。只有 Node 进程才需要——Claude CLI 跑在 node 里，
/// 光看进程名和路径分不出它和别的 Node 程序，得看命令行上挂的是哪个脚本。
///
/// 从 WMI（SELECT CommandLine FROM Win32_Process，实测 309–759 ms）
/// 改为 Windows 8.1/10/11 原生内核接口 NtQueryInformationProcess(ProcessCommandLineInformation = 60)，
/// 实测耗时约 0.04 ms（快近万倍）。避免新起普通 node 进程时把单线程改道循环卡超 Windows 300 ms
/// 本机回环握手时限（导致 node↔node / Playwright 连 Electron 报 ETIMEDOUT）。
/// </summary>
public static class CommandLineReader
{
    private const int MaxCache = 512;
    public const long CacheTtlMs = 10_000;

    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int ProcessCommandLineInformation = 60;
    private const int StatusSuccess = 0;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    private const int StatusBufferTooSmall = unchecked((int)0xC0000023);
    private const int StatusBufferOverflow = unchecked((int)0x80000005);
    private const uint InitialBufferBytes = 4096;
    private const uint MaxBufferBytes = 1024 * 1024;

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        IntPtr processInformation,
        uint processInformationLength,
        out uint returnLength);

    // 缓存键除了进程号（pid），还必须核对进程出生时间（StartTicks），
    // 和 ProcessTable 的中-4 保持同一条规矩：PA 工具频繁起停短命子进程时，PID 复用不会拿旧命令行认错人。
    private static readonly Dictionary<int, (long StartTicks, string? Value, long Stamp)> Cache = new();
    private static readonly Lock Gate = new();

    /// <summary>进程名是不是值得去问命令行的（Node 系）。</summary>
    public static bool IsNodeProcess(string? processName)
    {
        if (string.IsNullOrEmpty(processName)) return false;
        return processName.StartsWith("node", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>缓存里这条命令行记录还能不能信：出生时间非零且一致，并且没过期。</summary>
    internal static bool IsCacheHit(long cachedStartTicks, long currentStartTicks, long cachedStamp, long nowTicks) =>
        cachedStartTicks != 0
        && cachedStartTicks == currentStartTicks
        && nowTicks - cachedStamp < CacheTtlMs;

    public static string? TryRead(int pid, string? processName) => TryRead(pid, processName, startTicks: 0);

    public static string? TryRead(int pid, string? processName, long startTicks)
    {
        if (!IsNodeProcess(processName)) return null;

        if (TryGetCached(pid, startTicks, out var cached)) return cached;

        var value = ReadCommandLineNativeByPid(pid);
        StoreIfValid(pid, startTicks, value);
        return value;
    }

    /// <summary>复用调用方已打开的 PROCESS_QUERY_LIMITED_INFORMATION 句柄读取 Node 命令行，省掉第二次 OpenProcess。</summary>
    internal static string? TryReadFromHandle(IntPtr processHandle, int pid, string? processName, long startTicks)
    {
        if (!IsNodeProcess(processName)) return null;

        if (TryGetCached(pid, startTicks, out var cached)) return cached;

        var value = processHandle != IntPtr.Zero
            ? ReadCommandLineNative(processHandle)
            : ReadCommandLineNativeByPid(pid);
        StoreIfValid(pid, startTicks, value);
        return value;
    }

    private static bool TryGetCached(int pid, long startTicks, out string? value)
    {
        if (startTicks != 0)
        {
            var now = Environment.TickCount64;
            lock (Gate)
            {
                if (Cache.TryGetValue(pid, out var hit) && IsCacheHit(hit.StartTicks, startTicks, hit.Stamp, now))
                {
                    value = hit.Value;
                    return true;
                }
            }
        }

        value = null;
        return false;
    }

    private static void StoreIfValid(int pid, long startTicks, string? value)
    {
        // 只有真正读出非空命令行才缓存；异常或读不到（null）绝不缓存 10 秒。
        if (startTicks != 0 && !string.IsNullOrWhiteSpace(value))
        {
            lock (Gate)
            {
                if (Cache.Count > MaxCache) Cache.Clear();
                Cache[pid] = (startTicks, value, Environment.TickCount64);
            }
        }
    }

    internal static string? ReadCommandLineNativeByPid(int pid)
    {
        if (pid <= 0) return null;
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            return ReadCommandLineNative(handle);
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    /// <summary>
    /// 直接通过 NtQueryInformationProcess(ProcessCommandLineInformation = 60) 读取任意进程命令行。
    /// 首次分配 4096 字节覆盖绝大多数命令行（单次系统调用即完成），不足时按内核回传长度扩容重试。
    /// </summary>
    internal static string? ReadCommandLineNative(IntPtr processHandle)
    {
        if (processHandle == IntPtr.Zero) return null;

        var currentSize = InitialBufferBytes;
        var headerSize = Marshal.SizeOf<UnicodeString>();

        for (var attempt = 0; attempt < 3; attempt++)
        {
            var buffer = Marshal.AllocHGlobal((int)currentSize);
            try
            {
                var status = NtQueryInformationProcess(
                    processHandle,
                    ProcessCommandLineInformation,
                    buffer,
                    currentSize,
                    out var returnLength);

                if (status == StatusSuccess)
                {
                    var us = Marshal.PtrToStructure<UnicodeString>(buffer);
                    if (us.Length < 2 || (us.Length & 1) != 0 || us.Buffer == IntPtr.Zero) return null;

                    var bufStart = buffer.ToInt64();
                    var strStart = us.Buffer.ToInt64();
                    var offset = strStart - bufStart;
                    if (offset < headerSize || offset > currentSize || us.Length > currentSize - offset)
                    {
                        return null;
                    }

                    return Marshal.PtrToStringUni(us.Buffer, us.Length / 2);
                }

                if (status is StatusInfoLengthMismatch or StatusBufferTooSmall or StatusBufferOverflow)
                {
                    var nextSize = returnLength > currentSize ? returnLength : currentSize * 2;
                    if (nextSize <= currentSize || nextSize > MaxBufferBytes) return null;
                    currentSize = nextSize;
                    continue;
                }

                return null;
            }
            catch
            {
                return null;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        return null;
    }
}
