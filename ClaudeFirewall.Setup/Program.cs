using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using ClaudeFirewall.Core;

namespace ClaudeFirewall.Setup;

/// <summary>
/// 安装器。做成一个小窗口而不是命令行，是因为用这个产品的人不想看黑框。
/// 真正的动作全在 <see cref="Installer"/> 里，这里只负责显示「每一步成没成」
/// 和那句必须讲清楚的话：现在 Claude 到底能不能联网。
/// </summary>
internal static class Program
{
    private const string Version = "0.10.1";

    [STAThread]
    private static void Main(string[] args)
    {
        // --silent：给自动化验装/卸用（也方便以后做无人值守安装）。结果写进日志，退出码 0/1。
        if (args.Contains("--silent", StringComparer.OrdinalIgnoreCase))
        {
            var uninstall = args.Contains("--uninstall", StringComparer.OrdinalIgnoreCase);
            var result = uninstall ? Installer.Uninstall() : Installer.Install(PayloadDir(), Version);

            var log = Path.Combine(Path.GetTempPath(), "claude-firewall-install.log");
            File.WriteAllText(log, string.Join(Environment.NewLine, result.Steps.Select(s => (s.Ok ? "OK   " : "FAIL ") + s.Name + " | " + s.Detail))
                + Environment.NewLine + "SUMMARY " + result.Summary
                + Environment.NewLine + "CLAUDE_CAN_REACH_INTERNET " + result.ClaudeCanReachInternet
                + Environment.NewLine + "BLOCKED_BY_RUNNING_CLAUDE " + result.BlockedByRunningClaude);

            Environment.Exit(result.Ok ? 0 : 1);
        }

        var app = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
        app.Run(BuildWindow(args.Contains("--uninstall", StringComparer.OrdinalIgnoreCase)));
    }

    private static Window BuildWindow(bool uninstallMode)
    {
        var steps = new StackPanel { Margin = new Thickness(0, 12, 0, 0) };
        var headline = new TextBlock
        {
            Text = uninstallMode ? "卸载" : "安装 Claude 防火墙",
            FontSize = 22,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 0, 0, 8),
        };

        var lede = new TextBlock
        {
            Text = uninstallMode
                ? "第一步撤掉写进系统的兜底规则，然后删程序文件。撤完之后 Claude 用你本来的网络。"
                : "这个工具要改系统的网络组件，所以需要管理员权限。安装前会先检查有没有正在运行的 Claude，避免升级空窗泄露；装完 Claude 默认断网，填好代理才通。",
            TextWrapping = TextWrapping.Wrap,
            Foreground = Brushes.DimGray,
        };

        var verdict = new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 14, 0, 0),
            FontSize = 13,
        };

        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Margin = new Thickness(0, 16, 0, 0),
        };

        var primary = new Button
        {
            Content = uninstallMode ? "卸载" : "开始安装",
            Padding = new Thickness(18, 6, 18, 6),
            Margin = new Thickness(0, 0, 8, 0),
            HorizontalAlignment = HorizontalAlignment.Left,
        };

        var close = new Button
        {
            Content = "关闭",
            Padding = new Thickness(18, 6, 18, 6),
            HorizontalAlignment = HorizontalAlignment.Left,
            Visibility = Visibility.Collapsed,
        };

        actions.Children.Add(primary);
        actions.Children.Add(close);

        primary.Click += async (_, _) =>
        {
            primary.IsEnabled = false;
            close.IsEnabled = false;
            steps.Children.Clear();
            verdict.Foreground = Brushes.DimGray;
            verdict.Text = uninstallMode ? "正在卸载，请稍候…" : "正在检查运行中的 Claude 并准备安装，请稍候…";

            InstallResult result;
            try
            {
                result = await Task.Run(() =>
                    uninstallMode ? Installer.Uninstall() : Installer.Install(PayloadDir(), Version));
            }
            catch (Exception ex)
            {
                verdict.Foreground = Brushes.Firebrick;
                verdict.Text = (uninstallMode ? "卸载时出错：" : "安装时出错：") + ex.Message;
                primary.IsEnabled = true;
                close.IsEnabled = true;
                close.Visibility = Visibility.Visible;
                return;
            }

            steps.Children.Clear();
            foreach (var step in result.Steps)
            {
                var line = new TextBlock
                {
                    Text = (step.Ok ? "✓  " : "✗  ") + step.Name + "　" + step.Detail,
                    TextWrapping = TextWrapping.Wrap,
                    FontSize = 12,
                    Margin = new Thickness(0, 0, 0, 6),
                    Foreground = step.Ok ? Brushes.DimGray : Brushes.Firebrick,
                };
                steps.Children.Add(line);
            }

            verdict.Text = result.Summary;
            verdict.Foreground = result.Ok ? Brushes.DarkGreen : Brushes.Firebrick;
            close.IsEnabled = true;

            if (!uninstallMode && !result.Ok && result.BlockedByRunningClaude)
            {
                // 被正在运行的 Claude 拦住：留着按钮让用户关完 Claude 直接重试，不用重新双击安装包。
                primary.Content = "我已关掉 Claude，重试安装";
                primary.IsEnabled = true;
                primary.Visibility = Visibility.Visible;
                close.Visibility = Visibility.Visible;
                return;
            }

            primary.Visibility = Visibility.Collapsed;
            close.Visibility = Visibility.Visible;
        };

        close.Click += (_, _) => Application.Current.Shutdown();

        var panel = new StackPanel { Margin = new Thickness(24) };
        panel.Children.Add(headline);
        panel.Children.Add(lede);
        panel.Children.Add(steps);
        panel.Children.Add(verdict);
        panel.Children.Add(actions);

        return new Window
        {
            Title = uninstallMode ? "Claude 防火墙 · 卸载" : "Claude 防火墙 · 安装",
            Width = 496,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterScreen,
            Background = new SolidColorBrush(Color.FromRgb(243, 243, 245)),
            Content = new ScrollViewer { Content = panel, MaxHeight = 620 },
        };
    }

    /// <summary>要安装的程序文件就在安装器旁边的 app 目录。</summary>
    private static string PayloadDir() => Path.Combine(AppContext.BaseDirectory, "app");


}
