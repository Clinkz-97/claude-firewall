$ErrorActionPreference = 'Stop'
$log = Join-Path $env:LOCALAPPDATA 'ClaudeFirewall\firewall.log'
$pidFile = Join-Path $env:LOCALAPPDATA 'ClaudeFirewall\main.pid'

function Read-New([long]$from) {
    $len = (Get-Item $log).Length
    if ($len -le $from) { return '' }
    $fs = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite')
    try {
        $fs.Position = $from
        $count = [int]([Math]::Min(65536, $fs.Length - $from))
        $buf = New-Object byte[] $count
        $read = $fs.Read($buf, 0, $count)
        return [Text.Encoding]::UTF8.GetString($buf, 0, $read)
    } finally { $fs.Dispose() }
}

function Wait-Text([long]$from, [string]$needle, [int]$timeoutMs) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        $text = Read-New $from
        if ($text -and $text.Contains($needle)) { return $sw.Elapsed.TotalMilliseconds }
        Start-Sleep -Milliseconds 2
    }
    return -1
}

function Get-MainPid {
    for ($i = 0; $i -lt 200; $i++) {
        if (Test-Path $pidFile) {
            $text = (Get-Content $pidFile -Raw).Trim()
            $cand = 0
            if ([int]::TryParse($text, [ref]$cand) -and $cand -gt 0 -and (Get-Process -Id $cand -ErrorAction SilentlyContinue)) {
                return $cand
            }
        }
        Start-Sleep -Milliseconds 100
    }
    return 0
}

$detect = @()
$blocker = @()
for ($i = 1; $i -le 10; $i++) {
    $main = Get-MainPid
    if ($main -eq 0) { "第 $i 次：等不到主程序"; break }
    $from = (Get-Item $log).Length
    Stop-Process -Id $main -Force
    $t1 = Wait-Text $from '立刻接管' 5000
    $t2 = Wait-Text $from '[接管] 主程序不在' 5000
    if ($t1 -lt 0 -or $t2 -lt 0) { "第 $i 次：没等到（$t1 / $t2）"; break }
    $detect += $t1
    $blocker += $t2
    "第 {0} 次：发现 {1:0} 毫秒，接管到位 {2:0} 毫秒（中间开驱动 {3:0} 毫秒）" -f $i, $t1, $t2, ($t2 - $t1)
    Start-Sleep -Milliseconds 2500
}

if ($detect.Count -gt 0) {
    $d = $detect | Sort-Object
    $b = $blocker | Sort-Object
    ""
    "发现（杀→看门狗醒）：最小 {0:0} / 中位 {1:0} / 最大 {2:0} 毫秒" -f $d[0], $d[[int]($d.Count / 2)], $d[-1]
    "接管（杀→真开始丢包）：最小 {0:0} / 中位 {1:0} / 最大 {2:0} 毫秒" -f $b[0], $b[[int]($b.Count / 2)], $b[-1]
}
