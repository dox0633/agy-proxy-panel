# firewall_guard.ps1 — Antigravity 出站物理封锁（可选高隔离工具）
#
# ⚠️ 重要提示（2026-11-28 修订）：
#   Windows 防火墙规则按程序路径(.exe)生效，无法区分「面板启动」还是「单独启动」。
#   若启用本规则，**单独直接启动 Antigravity App 也会被阻断联网**；
#   日常「仅在面板启动时走代理、单独启动不受影响」模式下请保持移除状态（-Remove），
#   面板已通过 --host-resolver-rules 与 --webrtc-ip-handling-policy 在进程级阻断逃逸。
#
# 用法（需管理员）：
#   powershell -NoProfile -ExecutionPolicy Bypass -File firewall_guard.ps1 -Status
#   powershell -NoProfile -ExecutionPolicy Bypass -File firewall_guard.ps1 -Apply
#   powershell -NoProfile -ExecutionPolicy Bypass -File firewall_guard.ps1 -Remove

param(
    [switch]$Apply,
    [switch]$Remove,
    [switch]$Status
)

$ErrorActionPreference = "Stop"

$RulePrefix = "AGS-App-"
$BlockName = $RulePrefix + "Block-Internet"

function Get-TargetPaths {
    $paths = @()
    foreach ($n in @("Antigravity*", "language_server*")) {
        $procs = Get-Process -Name $n -ErrorAction SilentlyContinue
        if ($procs) {
            foreach ($p in $procs) {
                if ($p.Path -and (Test-Path $p.Path)) { $paths += $p.Path }
            }
        }
    }
    $c1 = Join-Path $env:LOCALAPPDATA "Programs\antigravity\Antigravity.exe"
    if (Test-Path $c1) { $paths += $c1 }
    $c2 = Join-Path $env:LOCALAPPDATA "Programs\antigravity\resources\bin\language_server.exe"
    if (Test-Path $c2) { $paths += $c2 }
    return ($paths | Sort-Object -Unique)
}

function Show-Status {
    Write-Host "== 当前 $RulePrefix* 规则 ==" -ForegroundColor Cyan
    $rules = @(Get-NetFirewallRule -DisplayName ($RulePrefix + "*") -ErrorAction SilentlyContinue)
    if ($rules.Count -eq 0) {
        Write-Host "  (无，尚未启用)" -ForegroundColor Yellow
        return
    }
    foreach ($r in $rules) {
        $app = ""
        $addr = ""
        try { $app = ($r | Get-NetFirewallApplicationFilter).Program } catch { }
        try { $addr = (@(($r | Get-NetFirewallAddressFilter).RemoteAddress) -join ",") } catch { }
        Write-Host ("  {0,-26} {1,-6} enabled={2,-6} addr={3}" -f $r.DisplayName, $r.Action, $r.Enabled, $addr)
        Write-Host ("      prog={0}" -f $app) -ForegroundColor DarkGray
    }
}

function Remove-Rules {
    $rules = @(Get-NetFirewallRule -DisplayName ($RulePrefix + "*") -ErrorAction SilentlyContinue)
    if ($rules.Count -gt 0) {
        $rules | Remove-NetFirewallRule
        Write-Host ("已移除 {0} 条规则，网络行为恢复原状。" -f $rules.Count) -ForegroundColor Green
    } else {
        Write-Host "没有需要移除的规则。" -ForegroundColor Yellow
    }
}

function Apply-Rules {
    $targets = @(Get-TargetPaths)
    if ($targets.Count -eq 0) {
        Write-Host "未找到 Antigravity / language_server 路径，无法建立规则。" -ForegroundColor Red
        exit 1
    }
    Write-Host "目标程序：" -ForegroundColor Cyan
    foreach ($t in $targets) { Write-Host ("  " + $t) }

    $old = @(Get-NetFirewallRule -DisplayName ($RulePrefix + "*") -ErrorAction SilentlyContinue)
    if ($old.Count -gt 0) { $old | Remove-NetFirewallRule }

    # 只需要一条：出站默认放行，而 "Internet" 类别本就不含回环（127.0.0.1 / ::1），
    # 所以阻断 Internet 天然保留了对本地 listener 的访问。
    # 显式 Allow 回环规则是多余的，且 ::1 会被 New-NetFirewallRule 拒绝（HRESULT 0x80070057）。
    foreach ($t in $targets) {
        New-NetFirewallRule -DisplayName $BlockName -Direction Outbound -Program $t `
            -RemoteAddress "Internet" -Action Block -Profile Any `
            -Description "AGS: block direct internet egress (must go through panel listener)" | Out-Null
        Write-Host ("  已阻断直连: " + $t) -ForegroundColor Green
    }

    Write-Host ""
    Write-Host "已启用物理兜底（仅阻断 Internet，回环不受影响）。" -ForegroundColor Green
    Write-Host "验证：在 App 里发消息应仍成功（走 127.0.0.1）；ls_audit 采样公网直连须为 0。" -ForegroundColor Gray
    Write-Host "回滚：-Remove" -ForegroundColor Gray
}

if ($Remove) { Remove-Rules; exit 0 }
if ($Apply) { Apply-Rules; exit 0 }
Show-Status
exit 0