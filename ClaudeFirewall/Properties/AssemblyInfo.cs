using System.Runtime.CompilerServices;

// 测试要能摸到 BuildVerdict 这类纯函数：结论文案本身就是需求（「不许把不确定说成在管」），
// 不测它就等于没证据。
[assembly: InternalsVisibleTo("ClaudeFirewall.Tests")]
