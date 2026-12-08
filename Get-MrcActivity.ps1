<#
.SYNOPSIS
    Read-only: shows what a running Mrc-Guided.ps1 (or any other Mrc-*.ps1) is doing while its window does not respond.
.DESCRIPTION
    Run it in a SEPARATE PowerShell window, started "as Administrator", on the computer where the wizard runs. It
    changes nothing. It finds the wizard by its command line (Mrc-*.ps1) or by its window title ('Milestone ...').
    A wizard started by typing .\Mrc-Guided.ps1 into an open PowerShell has neither in its command line; when
    nothing matches, every other PowerShell process on this computer is shown instead (the busy one is the wizard),
    or give the process id with -ProcessId. For each process it prints, every -IntervalSec seconds:
      - the process id, name, window title and the CPU seconds used so far (rising = working, flat = waiting),
      - its network connections grouped by remote port, with up to 5 addresses per port.
    How to read it:
      - port 5985 (WinRM), ONE connection whose address changes between samples: the recording servers are tried
        one by one.
      - port 5985, many connections (up to 64): the recording servers are reached in parallel.
      - only port 80 / 443 to the Management Server: the list of recording servers is read from the VMS.
      - no connections and the CPU does not rise: waiting for name lookups (DNS) or a timeout.
    Send the whole output to whoever supports you; it holds no passwords.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-MrcActivity.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-MrcActivity.ps1 -Samples 10 -IntervalSec 30 -ProcessId 4711
#>
param([int]$Samples = 3, [int]$IntervalSec = 20, [int]$ProcessId = 0)
$ErrorActionPreference = 'Stop'
$skip = @('127.0.0.1', '::1', '0.0.0.0', '::')
$me = @($PID)
try { $me += [int](Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId } catch {}
$all = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe' OR Name='powershell_ise.exe'" |
    Where-Object { $me -notcontains [int]$_.ProcessId })
$title = @{}
foreach ($x in $all) { $p = Get-Process -Id $x.ProcessId -ErrorAction SilentlyContinue; $title[[int]$x.ProcessId] = $(if ($p) { [string]$p.MainWindowTitle } else { '' }) }
if ($ProcessId) { $procs = @($all | Where-Object { [int]$_.ProcessId -eq $ProcessId }) }
else {
    $procs = @($all | Where-Object { [string]$_.CommandLine -match 'Mrc-[^\\/"'']*?\.ps1' -or $title[[int]$_.ProcessId] -match 'Milestone|Mrc' })
    if (-not $procs.Count) {
        if (-not $all.Count) { 'No other PowerShell process runs on this computer: the wizard is not running here.'; exit 1 }
        "No process with Mrc-*.ps1 in its command line or 'Milestone' in its window title - showing every other PowerShell process ($($all.Count)):"
        $procs = $all
    }
}
if (-not $procs.Count) { "No PowerShell process with id $ProcessId."; exit 1 }
for ($i = 1; $i -le $Samples; $i++) {
    "--- $(Get-Date -Format HH:mm:ss)"
    foreach ($x in $procs) {
        $p = Get-Process -Id $x.ProcessId -ErrorAction SilentlyContinue
        if (-not $p) { "pid $($x.ProcessId): has ended"; continue }
        $file = ([regex]::Match([string]$x.CommandLine, 'Mrc-[^\\/"'']*?\.ps1')).Value
        $t = $title[[int]$x.ProcessId]
        "pid $($x.ProcessId) $($x.Name)$(if ($file) { " $file" })$(if ($t) { " '$t'" }) - started $(([datetime]$p.StartTime).ToString('HH:mm')), cpu $([int]$p.CPU) s, responding: $($p.Responding)"
        $c = @(Get-NetTCPConnection -OwningProcess $x.ProcessId -ErrorAction SilentlyContinue | Where-Object { $skip -notcontains [string]$_.RemoteAddress })
        if (-not $c.Count) { '  no network connections' }
        foreach ($g in @($c | Group-Object RemotePort | Sort-Object Count -Descending)) {
            $addr = @($g.Group | ForEach-Object { [string]$_.RemoteAddress } | Select-Object -Unique)
            "  port $($g.Name): $($g.Count) connection(s) to $($addr.Count) address(es): $((@($addr | Select-Object -First 5)) -join ', ')$(if ($addr.Count -gt 5) { ', ...' })"
        }
    }
    if ($i -lt $Samples) { Start-Sleep -Seconds $IntervalSec }
}
