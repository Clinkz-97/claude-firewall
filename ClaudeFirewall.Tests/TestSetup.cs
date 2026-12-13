using System.Runtime.CompilerServices;
using ClaudeFirewall.Core;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 测试启动时做一件事：把日志写盘关掉。
/// 不关的话，跑一次测试就会把「[暂停] 已暂停」「[失败] 自检：没拦住」写进用户真实日志
/// `%LOCALAPPDATA%\ClaudeFirewall\firewall.log`，下次排查问题时全是假线索。
/// </summary>
internal static class TestSetup
{
    [ModuleInitializer]
    internal static void Init()
    {
        FirewallRuntime.FileLogEnabled = false;
    }
}
