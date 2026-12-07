# find_pipe.ps1 — 输出 verge-mihomo 命名管道全路径（无引号嵌套地狱）
$proc = Get-CimInstance Win32_Process -Filter "Name='verge-mihomo.exe'" | Select-Object -First 1
if (-not $proc) {
  Write-Output "NO_PROCESS"
  exit 0
}
$cl = $proc.CommandLine
if ($cl -match '-ext-ctl-pipe\s+(\S+)') {
  Write-Output $Matches[1]
} else {
  Write-Output "NO_PIPE_FLAG"
}
