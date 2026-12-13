<#
  打一个能直接双击安装的包：
    dist/<版本>/ClaudeFirewall.Setup.exe   ← 双击它
    dist/<版本>/app/...                    ← 要装进去的程序（自包含，目标机不用装 .NET）
    dist/<版本>/README.txt

  用法：pwsh tools/build-installer.ps1
#>
param(
    [string]$Version = "0.7.0",
    [switch]$FrameworkDependent   # 目标机已经有 .NET 10 时可以用，包小很多
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root "dist\$Version"

Write-Host "清理 $dist"
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory -Force -Path $dist | Out-Null

Write-Host "发布主程序"
$publishArgs = @(
    "publish", (Join-Path $root "ClaudeFirewall\ClaudeFirewall.csproj"),
    "-c", "Release",
    "-r", "win-x64",
    "-o", (Join-Path $dist "app"),
    "--nologo",
    "-v", "q"
)
if (-not $FrameworkDependent) { $publishArgs += @("--self-contained", "true") } else { $publishArgs += @("--self-contained", "false") }
& dotnet @publishArgs
if ($LASTEXITCODE -ne 0) { throw "发布失败" }

Write-Host "发布安装器（自包含，目标机不用装 .NET）"
& dotnet publish (Join-Path $root "ClaudeFirewall.Setup\ClaudeFirewall.Setup.csproj") -c Release -r win-x64 --self-contained true -o (Join-Path $dist "_setup") --nologo -v q
if ($LASTEXITCODE -ne 0) { throw "安装器发布失败" }

Move-Item (Join-Path $dist "_setup\*") $dist -Force
Remove-Item (Join-Path $dist "_setup") -Recurse -Force

@"
Claude 防火墙 $Version

双击 ClaudeFirewall.Setup.exe 安装（会要管理员权限）。
装完 Claude 默认是断网的，打开程序填好代理才通。

卸载：同一个安装包，带 --uninstall 参数运行：
  ClaudeFirewall.Setup.exe --uninstall

装坏了、卸载也跑不动时：开始菜单 → Claude 防火墙 → 紧急解除 Claude 断网。
"@ | Set-Content -Path (Join-Path $dist "README.txt") -Encoding UTF8

Write-Host ""
Write-Host "好了：$dist"
Get-ChildItem $dist | Select-Object Name, Length | Format-Table -AutoSize
