<#
.SYNOPSIS
    Read-only: shows what a running Mrc-Guided.ps1 (or any other Mrc-*.ps1) is doing while its window does not respond.
.DESCRIPTION
    Run it in a SEPARATE PowerShell window, started "as Administrator", on the computer where the wizard runs. It
    changes nothing. For every powershell.exe / pwsh.exe that runs an Mrc-*.ps1 file it prints, every -IntervalSec
    seconds:
      - the process id, the script file and the CPU seconds used so far (rising = working, flat = waiting),
      - its network connections grouped by remote port, with up to 5 addresses per port.
    How to read it:
      - port 5985 (WinRM), ONE connection whose address changes between samples: the recording servers are tried
        one by one.
      - port 5985, many connections (up to 32): the recording servers are read in parallel.
      - only port 80 / 443 to the Management Server: the list of recording servers is read from the VMS.
      - no connections and the CPU does not rise: waiting for name lookups (DNS) or a timeout.
    Send the whole output to whoever supports you; it holds no passwords.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-MrcActivity.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Get-MrcActivity.ps1 -Samples 10 -IntervalSec 30
#>
param([int]$Samples = 3, [int]$IntervalSec = 20)
$ErrorActionPreference = 'Stop'
$skip = @('127.0.0.1', '::1', '0.0.0.0', '::')
$procs = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" |
    Where-Object { $_.ProcessId -ne $PID -and [string]$_.CommandLine -match 'Mrc-[^\\/"'' ]*\.ps1' })
if (-not $procs.Count) { 'No running Mrc-*.ps1 found (every powershell.exe / pwsh.exe command line was looked at).'; exit 1 }
for ($i = 1; $i -le $Samples; $i++) {
    "--- $(Get-Date -Format HH:mm:ss)"
    foreach ($x in $procs) {
        $p = Get-Process -Id $x.ProcessId -ErrorAction SilentlyContinue
        if (-not $p) { "pid $($x.ProcessId): has ended"; continue }
        $file = ([regex]::Match([string]$x.CommandLine, 'Mrc-[^\\/"'' ]*\.ps1')).Value
        "pid $($x.ProcessId) $file - cpu $([int]$p.CPU) s, responding: $($p.Responding)"
        $c = @(Get-NetTCPConnection -OwningProcess $x.ProcessId -ErrorAction SilentlyContinue | Where-Object { $skip -notcontains [string]$_.RemoteAddress })
        if (-not $c.Count) { '  no network connections' }
        foreach ($g in @($c | Group-Object RemotePort | Sort-Object Count -Descending)) {
            $addr = @($g.Group | ForEach-Object { [string]$_.RemoteAddress } | Select-Object -Unique)
            "  port $($g.Name): $($g.Count) connection(s) to $($addr.Count) address(es): $((@($addr | Select-Object -First 5)) -join ', ')$(if ($addr.Count -gt 5) { ', ...' })"
        }
    }
    if ($i -lt $Samples) { Start-Sleep -Seconds $IntervalSec }
}
