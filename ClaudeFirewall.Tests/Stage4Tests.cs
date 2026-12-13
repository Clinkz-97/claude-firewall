using System.IO;
using ClaudeFirewall.Core;
using ClaudeFirewall.Core.Cli;
using ClaudeFirewall.Core.Net;
using Xunit;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 第 4 阶段：认 Claude CLI。CLI 跑在 node.exe 里，跟别的 Node 程序从外面看不出区别，
/// 所以这里测的全是「命令行里挂着哪个脚本」的判断——认错了就是误伤别人的流量。
/// </summary>
public sealed class Stage4Tests
{
    private static ProcessInfo Node(string? commandLine, string? path = @"C:\Program Files\nodejs\node.exe") =>
        new(4242, "node.exe", path, commandLine);

    private static CliScan Scan(params CliInstall[] installs) => new(installs, null, DateTime.Now);

    private static CliInstall NpmCli() => new(
        "npm",
        @"C:\Users\me\AppData\Roaming\npm\claude.cmd",
        @"C:\Users\me\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js",
        "npm 全局目录",
        "1.0.0");

    [Fact]
    public void Given_命令行挂着自动找到的cli脚本_When_判断是不是Claude_Then_是()
    {
        var scan = Scan(NpmCli());
        var info = Node(@"node C:\Users\me\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js --help");

        Assert.True(ClaudeDetector.IsClaude(info, scan, null));
    }

    [Fact]
    public void Given_命令行里出现npm包名但还没扫到脚本_When_判断_Then_也认()
    {
        // 刚 npm i -g 装完、扫描还没跑到的时候，也不能漏掉。
        var info = Node(@"node C:\Elsewhere\node_modules\@anthropic-ai\claude-code\cli.js");

        Assert.True(ClaudeDetector.IsClaude(info, CliScan.Empty, null));
    }

    [Fact]
    public void Given_别的Node程序_When_判断是不是Claude_Then_不是()
    {
        var scan = Scan(NpmCli());
        var info = Node(@"node C:\work\my-server\server.js");

        Assert.False(ClaudeDetector.IsClaude(info, scan, null));
    }

    [Fact]
    public void Given_读不到命令行的node_When_判断_Then_不是_交给身份不明那条提醒()
    {
        var info = Node(null);

        Assert.False(ClaudeDetector.IsClaude(info, Scan(NpmCli()), null));
        Assert.True(ClaudeDetector.IsNode(info));
    }

    [Fact]
    public void Given_官方claude点exe_When_判断_Then_是()
    {
        var info = new ProcessInfo(1, "claude.exe", @"C:\Program Files\Anthropic\claude.exe", null);

        Assert.True(ClaudeDetector.IsClaude(info, CliScan.Empty, null));
    }

    [Fact]
    public void Given_Desktop的进程_When_判断_Then_是()
    {
        var info = new ProcessInfo(1, "Claude.exe", @"C:\Users\me\AppData\Local\AnthropicClaude\Claude.exe", null);

        Assert.True(ClaudeDetector.IsClaude(info, CliScan.Empty, null));
    }

    [Fact]
    public void Given_自动检测没找到但用户手动指定了位置_When_命令行对得上_Then_认()
    {
        const string manual = @"D:\tools\claude-code\cli.js";
        var info = Node(@"node " + manual + " --version");

        Assert.True(ClaudeDetector.IsClaude(info, CliScan.Empty, manual));
    }

    [Theory]
    [InlineData("node.exe", true)]
    [InlineData("node", true)]
    [InlineData("chrome.exe", false)]
    [InlineData("Claude.exe", false)]
    public void Given_进程名_When_判断是不是Node_Then_按名字判(string name, bool expected)
    {
        var info = new ProcessInfo(1, name, null, null);

        Assert.Equal(expected, ClaudeDetector.IsNode(info));
        Assert.Equal(expected, CommandLineReader.IsNodeProcess(name));
    }

    [Fact]
    public void Given_临时装的一处npm_When_扫描_Then_能认出来并带版本号()
    {
        var root = Path.Combine(Path.GetTempPath(), "cftest-" + Guid.NewGuid().ToString("N"));
        var pkg = Path.Combine(root, "node_modules", "@anthropic-ai", "claude-code");
        Directory.CreateDirectory(pkg);
        try
        {
            File.WriteAllText(Path.Combine(pkg, "cli.js"), "// fake cli\n");
            File.WriteAllText(Path.Combine(pkg, "package.json"), "{\"name\":\"@anthropic-ai/claude-code\",\"version\":\"9.9.9\"}");

            var version = CliLocator.ReadVersionFrom(pkg);

            Assert.Equal("9.9.9", version);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Given_指定的路径不存在_When_扫描_Then_不假装认到()
    {
        var scan = CliLocator.Scan(@"C:\nope\really\not\here\cli.js");

        Assert.DoesNotContain(scan.Installs, i => i.Kind == "manual");
    }

    [Theory]
    // 官方 exe 版的进程名也叫 claude.exe，跟 CLI 的壳撞名：必须按安装目录先认出来。
    [InlineData("claude.exe", @"C:\Users\x\AppData\Local\AnthropicClaude\app-4.29.0\claude.exe", "Claude Desktop")]
    [InlineData("claude.exe", @"C:\Users\x\AppData\Local\AnthropicClaude\claude.exe", "Claude Desktop")]
    [InlineData("claude.exe", @"C:\Users\x\AppData\Roaming\npm\claude.exe", "Claude CLI")]
    [InlineData("node.exe", @"C:\Program Files\nodejs\node.exe", "node.exe")]
    public void Given_同名不同出处_When_取名字_Then_分得清桌面版和命令行版(string name, string path, string expected)
    {
        var info = new ProcessInfo(1, name, path);

        Assert.Equal(expected, ClaudeDetector.Describe(info));
    }
}
