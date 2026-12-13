using System.IO;
using ClaudeFirewall;

namespace ClaudeFirewall.Tests;

/// <summary>
/// 第 0 阶段的骨架用例：证明界面的静态文件确实随程序走、端口常量没被随手改掉。
/// 测试名字直接写成验收条件，看名字就知道它对应哪儿。
/// </summary>
public class SkeletonTests
{
    /// <summary>
    /// 从测试程序所在目录往上找，直到看见 ClaudeFirewall.slnx，那个目录就是仓库根。
    /// </summary>
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "ClaudeFirewall.slnx")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("没找到仓库根目录（ClaudeFirewall.slnx 不在任何上级目录里）");
    }

    [Fact(DisplayName = "启动界面所需文件都在：wwwroot/index.html 与 tokens.css 同时存在")]
    public void 启动界面所需文件都在()
    {
        var webRoot = Path.Combine(RepoRoot(), "ClaudeFirewall", "wwwroot");

        Assert.True(File.Exists(Path.Combine(webRoot, "index.html")), "缺 index.html");
        Assert.True(File.Exists(Path.Combine(webRoot, "tokens.css")), "缺 tokens.css");
    }

    [Fact(DisplayName = "起始页引用了设计变量文件，没有把颜色写死在页面里")]
    public void 起始页引用设计变量()
    {
        var html = File.ReadAllText(Path.Combine(RepoRoot(), "ClaudeFirewall", "wwwroot", "index.html"));

        Assert.Contains("tokens.css", html, StringComparison.Ordinal);
        Assert.Contains("Claude 防火墙", html, StringComparison.Ordinal);
    }

    [Fact(DisplayName = "关口端口固定为 127.0.0.1:43871，不开放给用户改")]
    public void 关口端口固定()
    {
        Assert.Equal(43871, AppPaths.GatewayPort);
    }

    [Fact(DisplayName = "数据目录落在 %LOCALAPPDATA%\\ClaudeFirewall 下，不写进安装目录")]
    public void 数据目录落在本地应用数据目录()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        Assert.StartsWith(local, AppPaths.DataRoot, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(Path.Combine(AppPaths.DataRoot, "config.json"), AppPaths.ConfigFile);
    }
}
