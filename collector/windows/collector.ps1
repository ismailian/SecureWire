# SecureWire collector for Windows hosts, protocol v1 (design/collector-protocol.md §18).
#
# Windows PowerShell 5.1, run by the bootstrap in crates/ssh/src/collector.rs: it reads this
# script from stdin up to the line "#SW-END", then calls it with the same stdin reader, so
# every line the client writes after that marker arrives here as a control command.
# Rules for this file:
#   * payloads use the Linux formats the client already parses (/proc/stat lines, df -P,
#     who -u, ps, systemctl show, ss, ufw-like firewall block): one parser per section
#   * nothing is written to disk: no Add-Type (it compiles to a temp file), no temp files
#   * the fast tier (cpu, mem, net, dio) uses .NET only: no process start, no CIM
#   * text from the system (names, titles) goes through Clean: no control characters
param($In, [int]$TierFast = 2, [int]$TierMedium = 10, [int]$TierSlow = 60, [string]$Priv = 'none')

$ErrorActionPreference = 'SilentlyContinue'
$RS = [string][char]0x1e
$NL = "`n"
$Out = [Console]::OpenStandardOutput()
$Utf8 = New-Object Text.UTF8Encoding $false
$Clock = [Diagnostics.Stopwatch]::StartNew()
$script:Seq = 0
$script:Prev = @{}
$script:Force = $false
$script:Svc = @()
$Sections = 'cpu', 'mem', 'net', 'dio', 'df', 'who', 'ps', 'svc', 'ports', 'conns', 'fw', 'f2b', 'auth', 'timers', 'cron'
$Known = @{ static = 1 }
$On = @{}
$Due = @{}
$Tier = @{}
# Tier intervals in seconds (TIER changes them).
$Iv = @{ fast = $TierFast; medium = $TierMedium; slow = $TierSlow }
$Every = @{}
foreach ($s in $Sections) { $Known[$s] = 1; $On[$s] = $true; $Due[$s] = 0 }
foreach ($s in 'cpu', 'mem', 'net', 'dio') { $Tier[$s] = 'fast' }
foreach ($s in 'who', 'ps', 'svc') { $Tier[$s] = 'medium' }
foreach ($s in 'df', 'ports', 'conns', 'fw', 'f2b', 'timers', 'cron') { $Tier[$s] = 'slow' }
$Tier['auth'] = 'slow'
$Every['auth'] = 300
$Every['who'] = 30
$On['cron'] = $false

function Send([string]$s) {
    $b = $Utf8.GetBytes($s)
    $Out.Write($b, 0, $b.Length)
    $Out.Flush()
}

# Frame <section> <payload> <dedupe>
function Frame([string]$sec, [string]$p, [bool]$dedupe) {
    $script:Seq++
    if ($dedupe -and $script:Prev.ContainsKey($sec) -and $script:Prev[$sec] -ceq $p) {
        Send "${RS}SAME $sec $($script:Seq)$NL"
        return
    }
    $script:Prev[$sec] = $p
    Send "${RS}SW1 $sec $($script:Seq)$NL$p$NL${RS}END $sec $($script:Seq)$NL"
}

function Missing([string]$sec, [string]$code = 'missing') {
    $script:Seq++
    Send "${RS}ERR $sec $($script:Seq) $code$NL"
    $On[$sec] = $false
}

# Control characters (and the frame separator) never reach a payload.
function Clean($s) { return ([string]$s -replace '[\x00-\x1f\x7f]', ' ').Trim() }

function Uptime { return [Diagnostics.Stopwatch]::GetTimestamp() / [Diagnostics.Stopwatch]::Frequency }

function Epoch { return [long]([DateTime]::UtcNow - [DateTime]'1970-01-01').TotalSeconds }

$Admin = $Priv -eq 'root'

# ---------- fast tier ----------

$CpuCat = New-Object Diagnostics.PerformanceCounterCategory 'Processor'
$DiskCat = New-Object Diagnostics.PerformanceCounterCategory 'PhysicalDisk'
$ProcCat = New-Object Diagnostics.PerformanceCounterCategory 'Process'
$script:LoadAvg = @(0.0, 0.0, 0.0)
$script:LoadAt = 0.0
$script:PrevBusy = $null

# Windows has no load average: an exponentially damped count of busy CPUs over 1, 5 and 15
# minutes, the same damping Linux uses (shown as "load" in the UI, protocol §18).
function Update-Load($busy, $elapsed) {
    if ($elapsed -le 0) { return }
    $i = 0
    foreach ($w in 60, 300, 900) {
        $e = [Math]::Exp(-$elapsed / $w)
        $script:LoadAvg[$i] = $script:LoadAvg[$i] * $e + $busy * (1 - $e)
        $i++
    }
}

# Counters in 100 ns units → "jiffies" of 10 ms, as /proc/stat lines: user nice system idle.
function S-cpu {
    $d = $CpuCat.ReadCategory()
    if (-not $d) { Missing cpu unreadable; return }
    $user = $d['% user time']
    $sys = $d['% privileged time']
    $idle = $d['% idle time']
    $up = Uptime
    $o = "uptime $([Math]::Round($up, 2)) 0"
    $line = {
        param($name, $inst)
        $u = [long]($user[$inst].RawValue / 100000)
        $k = [long]($sys[$inst].RawValue / 100000)
        $i = [long]($idle[$inst].RawValue / 100000)
        "$name $u 0 $k $i 0 0 0 0 0 0"
    }
    $o += $NL + (& $line 'cpu' '_Total')
    $cores = @($idle.Keys | Where-Object { $_ -ne '_total' } | Sort-Object { [int]$_ })
    foreach ($c in $cores) { $o += $NL + (& $line "cpu$c" $c) }
    # Busy CPUs since the last sample (for the load figure).
    $t = $idle['_Total']
    $n = [Math]::Max(1, $cores.Count)
    if ($script:PrevBusy) {
        $dt = ($up - $script:PrevBusy[0])
        # _Total is the average over the CPUs.
        $di = ($t.RawValue - $script:PrevBusy[1]) / 1e7
        if ($dt -gt 0) {
            $busy = [Math]::Min($n, [Math]::Max(0, $n * (1 - $di / $dt)))
            Update-Load $busy $dt
        }
    }
    $script:PrevBusy = @($up, $t.RawValue)
    $procs = [Diagnostics.Process]::GetProcesses().Count
    $o += $NL + ('loadavg {0:0.00} {1:0.00} {2:0.00} 0/{3} 0' -f $script:LoadAvg[0], $script:LoadAvg[1], $script:LoadAvg[2], $procs)
    Frame cpu ($o -replace ',', '.') $false
}

Add-Type -AssemblyName Microsoft.VisualBasic
$MemInfo = New-Object Microsoft.VisualBasic.Devices.ComputerInfo
$script:Swap = $null
$script:SwapAt = -1000

function S-mem {
    $total = [long]($MemInfo.TotalPhysicalMemory / 1024)
    $avail = [long]($MemInfo.AvailablePhysicalMemory / 1024)
    if ($total -le 0) { Missing mem unreadable; return }
    # The page file changes rarely and CIM is slow: once a minute.
    if ((Uptime) - $script:SwapAt -ge 60) {
        $script:SwapAt = Uptime
        $st = 0; $su = 0
        foreach ($p in (Get-CimInstance Win32_PageFileUsage)) { $st += $p.AllocatedBaseSize; $su += $p.CurrentUsage }
        $script:Swap = @(($st * 1024), (($st - $su) * 1024))
    }
    $o = "MemTotal: $total kB${NL}MemAvailable: $avail kB${NL}SwapTotal: $($script:Swap[0]) kB${NL}SwapFree: $($script:Swap[1]) kB"
    Frame mem $o $false
}

$script:Nics = $null
$script:NicsAt = -1000

# /proc/net/dev rows: "name: rx_bytes 7×0 tx_bytes 7×0". The adapter list is cached (listing
# adapters costs ~80 ms; reading one adapter's counters ~1 ms) and refreshed every minute.
function S-net {
    if ((Uptime) - $script:NicsAt -ge 60) {
        $script:NicsAt = Uptime
        $script:Nics = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
                $_.NetworkInterfaceType -ne 'Loopback' -and $_.NetworkInterfaceType -ne 'Tunnel' -and $_.OperationalStatus -eq 'Up'
            })
    }
    $o = 'Inter-|   Receive' + $NL + ' face |bytes'
    foreach ($n in $script:Nics) {
        $st = $n.GetIPStatistics()
        if (-not $st) { continue }
        $name = (Clean $n.Name) -replace '[:\s]+', '_'
        $o += "$NL${name}: $($st.BytesReceived) 0 0 0 0 0 0 0 $($st.BytesSent) 0 0 0 0 0 0 0"
    }
    Frame net $o $false
}

# /proc/diskstats rows (sectors of 512 bytes in fields 6 and 10). Disks are named after their
# drive letters ("C:", "D:+E:", "#1:" without one): a name ending in ":" is a whole disk.
function S-dio {
    $d = $DiskCat.ReadCategory()
    if (-not $d) { Missing dio; return }
    $rd = $d['disk read bytes/sec']
    $wr = $d['disk write bytes/sec']
    $o = @()
    foreach ($k in $rd.Keys) {
        if ($k -eq '_total') { continue }
        $parts = $k -split ' '
        $letters = @($parts | Select-Object -Skip 1 | Where-Object { $_ -match '^[a-z]:$' } | ForEach-Object { $_.ToUpper() })
        $name = if ($letters.Count) { ($letters -join '+') -replace ':(?=.)', '' } else { "#$($parts[0]):" }
        $o += "0 0 $name 0 0 $([long]($rd[$k].RawValue / 512)) 0 0 0 $([long]($wr[$k].RawValue / 512)) 0 0 0 0"
    }
    Frame dio ($o -join $NL) $false
}

# ---------- medium tier ----------

# df -P -B1 rows: fs size used avail use% mount.
function S-df {
    $o = 'Filesystem 1-blocks Used Available Capacity Mounted on'
    foreach ($d in [IO.DriveInfo]::GetDrives()) {
        if ($d.DriveType -ne 'Fixed' -or -not $d.IsReady) { continue }
        $size = $d.TotalSize
        $avail = $d.TotalFreeSpace
        $used = $size - $avail
        $pct = if ($size -gt 0) { [int][Math]::Ceiling(100 * $used / $size) } else { 0 }
        $o += "$NL$($d.Name.TrimEnd('\')) $size $used $avail $pct% $($d.Name)"
    }
    Frame df $o $true
}

# SSH port as the server sees this connection (SSH_CONNECTION: client cport server sport).
$SshPort = 22
$sc = "$env:SSH_CONNECTION" -split ' '
if ($sc.Count -eq 4 -and $sc[3] -match '^\d+$') { $SshPort = [int]$sc[3] }
$Quser = (Get-Command quser.exe -ErrorAction SilentlyContinue) -ne $null

# who -u rows: user tty date time idle pid (from). Interactive sessions from quser (absent on
# Home editions), then one row per established SSH connection, user unknown ("ssh").
function S-who {
    $o = @()
    if ($Quser) {
        foreach ($l in @(quser.exe 2>$null | Select-Object -Skip 1)) {
            $f = @(($l.TrimStart('>', ' ') -split '\s+') | Where-Object { $_ })
            # user [session] id state idle date time [AM|PM]
            if ($f.Count -lt 5) { continue }
            $idIdx = if ($f[1] -match '^\d+$') { 1 } else { 2 }
            $tty = if ($idIdx -eq 2) { $f[1] } else { 'disc' }
            $idle = if ($f.Count -gt $idIdx + 2) { $f[$idIdx + 2] } else { '.' }
            if ($idle -eq 'none') { $idle = '.' }
            $o += "$(Clean $f[0]) $(Clean $tty) - - $(Clean $idle) 0"
        }
    }
    $n = 0
    foreach ($c in [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections()) {
        if ($c.State -ne 'Established' -or $c.LocalEndPoint.Port -ne $SshPort) { continue }
        $o += "ssh ssh/$n - - . 0 ($($c.RemoteEndPoint.Address))"
        $n++
    }
    Frame who ($o -join $NL) $true
}

$script:PrevProc = @{}
$script:PrevProcAt = 0.0

# ps rows: pid user %cpu rss_kib elapsed_s command, top 25 by CPU. %CPU is over the last
# interval (100 % = one core). User names need a handle per process: left out ("-").
function S-ps {
    $d = $ProcCat.ReadCategory()
    if (-not $d) { Missing ps; return }
    $ids = $d['id process']
    $cpu = $d['% processor time']
    $ws = $d['working set - private']
    $el = $d['elapsed time']
    $up = Uptime
    $dt = $up - $script:PrevProcAt
    $now = @{}
    $ft = [DateTime]::Now.ToFileTime()
    # Counter instance names are lower-cased: the process list has the real ones.
    $names = @{}
    foreach ($p in [Diagnostics.Process]::GetProcesses()) { $names[$p.Id] = $p.ProcessName }
    $rows = foreach ($k in $ids.Keys) {
        if ($k -eq '_total' -or $k -eq 'idle') { continue }
        $procId = [int]$ids[$k].RawValue
        if ($procId -le 0) { continue }
        $raw = $cpu[$k].RawValue
        $now[$procId] = $raw
        $pct = 0.0
        if ($dt -gt 0 -and $script:PrevProc.ContainsKey($procId)) {
            $pct = [Math]::Max(0, ($raw - $script:PrevProc[$procId]) / 1e7 / $dt * 100)
        }
        # "Elapsed Time" holds the start time as a FILETIME.
        $age = [long](($ft - $el[$k].RawValue) / 1e7)
        $name = $names[$procId]
        if (-not $name) { $name = $k -replace '#\d+$', '' }
        [pscustomobject]@{ Id = $procId; Cpu = $pct; Rss = [long]($ws[$k].RawValue / 1024); Age = [Math]::Max(0, $age); Name = $name }
    }
    $script:PrevProc = $now
    $script:PrevProcAt = $up
    $o = foreach ($r in ($rows | Sort-Object Cpu, Rss -Descending | Select-Object -First 25)) {
        ('{0} - {1:0.0} {2} {3} {4}' -f $r.Id, $r.Cpu, $r.Rss, $r.Age, (Clean $r.Name)) -replace '(?<=\d),(?=\d)', '.'
    }
    Frame ps ($o -join $NL) $true
}

# systemctl show blocks for the watched services: state from WMI (one query for all of them),
# memory and CPU from the service's process.
function S-svc {
    if (-not $script:Svc.Count) { return }
    $q = ($script:Svc | ForEach-Object { "Name='$_'" }) -join ' OR '
    $found = @{}
    foreach ($w in ([wmisearcher]"SELECT Name,State,ProcessId,StartMode,ExitCode FROM Win32_Service WHERE $q").Get()) { $found[$w.Name.ToLower()] = $w }
    $boot = [DateTime]::Now.AddSeconds( - (Uptime))
    $o = foreach ($name in $script:Svc) {
        $w = $found[$name.ToLower()]
        if (-not $w) {
            "Id=$name${NL}LoadState=not-found${NL}ActiveState=inactive${NL}SubState=dead$NL"
            continue
        }
        $active, $sub = switch ($w.State) {
            'Running' { 'active', 'running' }
            'Start Pending' { 'activating', 'start-pending' }
            'Stop Pending' { 'deactivating', 'stop-pending' }
            'Continue Pending' { 'activating', 'continue-pending' }
            'Pause Pending' { 'deactivating', 'pause-pending' }
            'Paused' { 'inactive', 'paused' }
            default { 'inactive', 'dead' }
        }
        # Stopped with an error code while set to start automatically: failed. 1077 = never started.
        $result = 'success'
        if ($active -eq 'inactive' -and $w.ExitCode -ne 0 -and $w.ExitCode -ne 1077) {
            $result = 'exit-code'
            if ($w.StartMode -eq 'Auto') { $active = 'failed'; $sub = 'failed' }
        }
        $b = "Id=$($w.Name)${NL}LoadState=loaded${NL}ActiveState=$active${NL}SubState=$sub${NL}Result=$result${NL}MainPID=$($w.ProcessId)"
        if ($w.ProcessId -gt 0) {
            $p = [Diagnostics.Process]::GetProcessById([int]$w.ProcessId)
            if ($p) {
                $b += "${NL}MemoryCurrent=$($p.WorkingSet64)${NL}TasksCurrent=$($p.Threads.Count)"
                if ($p.TotalProcessorTime) { $b += "${NL}CPUUsageNSec=$($p.TotalProcessorTime.Ticks * 100)" }
                if ($p.StartTime) { $b += "${NL}ActiveEnterTimestampMonotonic=$([long](($p.StartTime - $boot).TotalMilliseconds * 1000))" }
            }
        }
        "$b$NL"
    }
    Frame svc ($o -join $NL) $true
}

# ---------- slow tier ----------

$script:Net = $null
$script:NetAt = -1000

# One netstat per slow tick serves ports and conns (Get-NetTCPConnection costs ~300 ms).
# Rows: proto local foreign [state] pid; the state word is translated, so it's not used.
function Netstat {
    if ($script:Net -and ((Uptime) - $script:NetAt) -lt 5) { return $script:Net }
    $names = @{}
    foreach ($p in [Diagnostics.Process]::GetProcesses()) { $names[$p.Id] = Clean $p.ProcessName }
    $rows = foreach ($l in @(netstat.exe -ano 2>$null)) {
        $f = @(($l.Trim() -split '\s+'))
        if ($f.Count -lt 4 -or ($f[0] -ne 'TCP' -and $f[0] -ne 'UDP')) { continue }
        $procId = [int]$f[$f.Count - 1]
        [pscustomobject]@{ Proto = $f[0].ToLower(); Local = $f[1]; Peer = $f[2]; Pid = $procId; Name = $names[$procId] }
    }
    $script:Net = @($rows)
    $script:NetAt = Uptime
    return $script:Net
}

function Users($r) {
    if ($r.Pid -gt 0 -and $r.Name) { return "users:((`"$($r.Name)`",pid=$($r.Pid),fd=0))" }
    return ''
}

# ss -Htlnup rows: proto state recvq sendq local peer users:(("name",pid=N,fd=0)).
function S-ports {
    $o = foreach ($r in (Netstat)) {
        $listening = ($r.Proto -eq 'udp') -or ($r.Peer -match ':0$')
        if (-not $listening) { continue }
        $peer = if ($r.Proto -eq 'udp') { '*:*' } else { $r.Peer -replace ':0$', ':*' }
        "$($r.Proto) LISTEN 0 0 $($r.Local) $peer $(Users $r)"
    }
    Frame ports ($o -join $NL) $true
}

# ss -Htnp state established rows: recvq sendq local peer users:(…).
function S-conns {
    $est = @{}
    foreach ($c in [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections()) {
        if ($c.State -eq 'Established') { $est["$($c.LocalEndPoint.Port) $($c.RemoteEndPoint.Port)"] = 1 }
    }
    $o = @()
    foreach ($r in (Netstat)) {
        if ($r.Proto -ne 'tcp' -or $r.Peer -match ':0$') { continue }
        $lp = ($r.Local -split ':')[-1]
        $pp = ($r.Peer -split ':')[-1]
        if (-not $est.ContainsKey("$lp $pp")) { continue }
        $o += "0 0 $($r.Local) $($r.Peer) $(Users $r)"
        if ($o.Count -ge 300) { break }
    }
    Frame conns ($o -join $NL) $true
}

# Windows Firewall through its COM object (~150 ms, no CIM): the profiles, then every enabled
# inbound rule as a tab-separated row (protocol §18):
#   rule <id> <allow|block> <proto> <local ports> <remote addresses> <program> <name>
function S-fw {
    if (-not $Admin) { Missing fw needs-sudo; return }
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    if (-not $fw) { Missing fw unavailable; return }
    $cur = $fw.CurrentProfileTypes
    $on = $true
    $in = 'deny'
    $outp = 'allow'
    foreach ($bit in 1, 2, 4) {
        if (($cur -band $bit) -eq 0) { continue }
        if (-not $fw.FirewallEnabled($bit)) { $on = $false }
        # NET_FW_ACTION_BLOCK = 0, ALLOW = 1. Any active profile letting traffic in decides.
        if ($fw.DefaultInboundAction($bit) -eq 1) { $in = 'allow' }
        if ($fw.DefaultOutboundAction($bit) -eq 0) { $outp = 'deny' }
    }
    $st = if ($on) { 'active' } else { 'inactive' }
    $o = "backend windows${NL}Status: $st${NL}Default: $in (incoming), $outp (outgoing), disabled (routed)$NL@@rules"
    $rows = foreach ($r in $fw.Rules) {
        # Direction 1 = inbound; Profiles: any active profile (or all = 0x7fffffff).
        if ($r.Direction -ne 1 -or -not $r.Enabled -or (($r.Profiles -band $cur) -eq 0)) { continue }
        $act = if ($r.Action -eq 1) { 'allow' } else { 'block' }
        $proto = switch ($r.Protocol) { 6 { 'tcp' } 17 { 'udp' } 256 { 'any' } default { "$($r.Protocol)" } }
        $ports = if ($r.LocalPorts) { Clean $r.LocalPorts } else { '*' }
        $addrs = if ($r.RemoteAddresses) { Clean $r.RemoteAddresses } else { '*' }
        $prog = if ($r.ApplicationName -or $r.ServiceName) { 'program' } else { '-' }
        $id = (Clean $r.Name) -replace "`t", ' '
        "rule`t$(Clean $r.Grouping)`t$act`t$proto`t$ports`t$addrs`t$prog`t$id"
    }
    # Block rules win over allow rules in Windows Firewall: listed first, a first-match
    # reading gives the same answer (core::firewall's lockout check reads it that way).
    $rows = @($rows | Sort-Object { if ($_ -match "^rule`t[^`t]*`tblock") { 0 } else { 1 } }, { $_ })
    if ($rows.Count) { $o += $NL + ($rows -join $NL) }
    Frame fw $o $true
}

function S-f2b { Missing f2b }

# Failed logons (event 4625) in the last 24 h: 48 half-hour buckets, then the top addresses.
function S-auth {
    if (-not $Admin) { Missing auth needs-sudo; return }
    $now = [DateTime]::UtcNow
    $b = New-Object int[] 48
    $top = @{}
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $now.AddHours(-24).ToLocalTime() } -MaxEvents 5000
    foreach ($e in $ev) {
        $i = [int][Math]::Floor(($now - $e.TimeCreated.ToUniversalTime()).TotalSeconds / 1800)
        if ($i -ge 0 -and $i -lt 48) { $b[47 - $i]++ }
        # IpAddress is property 19 of event 4625.
        $ip = Clean $e.Properties[19].Value
        if ($ip -and $ip -ne '-') { $top[$ip] = 1 + [int]$top[$ip] }
    }
    $o = $b -join ' '
    foreach ($k in ($top.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10)) { $o += "$NL$($k.Value) $($k.Key)" }
    Frame auth $o $true
}

# Scheduled tasks (outside \Microsoft\) as systemctl list-timers JSON: unit, activates,
# next and last run in microseconds since the epoch.
function S-timers {
    $svc = New-Object -ComObject Schedule.Service
    if (-not $svc) { Missing timers; return }
    $svc.Connect()
    $us = { param($t) if ($t -and $t.Year -gt 1999) { [long](($t.ToUniversalTime() - [DateTime]'1970-01-01').TotalMilliseconds * 1000) } else { 0 } }
    $list = New-Object Collections.ArrayList
    $folders = New-Object Collections.Queue
    $folders.Enqueue($svc.GetFolder('\'))
    while ($folders.Count) {
        $f = $folders.Dequeue()
        foreach ($sub in $f.GetFolders(0)) { if ($sub.Path -ne '\Microsoft') { $folders.Enqueue($sub) } }
        foreach ($t in $f.GetTasks(1)) {
            if (-not $t.Enabled) { continue }
            $act = ''
            foreach ($a in $t.Definition.Actions) { if ($a.Path) { $act = Clean $a.Path; break } }
            [void]$list.Add(@{ unit = Clean $t.Path; activates = $act; next = (& $us $t.NextRunTime); last = (& $us $t.LastRunTime) })
        }
    }
    $json = ConvertTo-Json -Compress -InputObject @($list)
    Frame timers "now $(Epoch)$NL$json" $true
}

function S-cron { Missing cron }

# ---------- once ----------

function S-static {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $virt = 'none'
    if ($cs.HypervisorPresent -or $cs.Model -match 'Virtual|VMware|KVM|QEMU|Xen|HVM') { $virt = Clean $cs.Model }
    $mem = [long]($MemInfo.TotalPhysicalMemory / 1024)
    $o = "hostname=$(Clean $env:COMPUTERNAME)${NL}os=$(Clean $os.Caption)${NL}kernel=$(Clean $os.Version)${NL}arch=$(Clean $env:PROCESSOR_ARCHITECTURE)${NL}cpus=$([Environment]::ProcessorCount)${NL}virt=$virt${NL}mem_total_kib=$mem"
    Frame static $o $false
}

# ---------- control ----------

function Handle([string]$line) {
    $w = @($line.Trim() -split '\s+')
    $a = if ($w.Count -gt 1) { $w[1] } else { '' }
    $b = if ($w.Count -gt 2) { $w[2] } else { '' }
    switch -CaseSensitive ($w[0]) {
        'TIER' {
            if ($b -notmatch '^\d+$') { return }
            if ($Iv.ContainsKey($a)) { $Iv[$a] = [int]$b }
        }
        'ON' { if ($Known.ContainsKey($a)) { $On[$a] = $true; $Due[$a] = 0 } }
        'OFF' { if ($Known.ContainsKey($a)) { $On[$a] = $false } }
        'NOW' { if ($Known.ContainsKey($a)) { $script:Force = $true; & "S-$a"; $script:Force = $false } }
        'EVERY' {
            if (-not $Known.ContainsKey($a) -or $b -notmatch '^\d+$') { return }
            if ([int]$b -gt 0) { $Every[$a] = [int]$b } else { $Every.Remove($a) }
            $Due[$a] = 0
        }
        'SVC' {
            # Service names: no spaces, quotes or slashes (they go into a WMI query).
            $script:Svc = @($w | Select-Object -Skip 1 | Where-Object { $_ -match '^[A-Za-z0-9@._:$-]+$' -and $_ -notmatch '^-' })
            $script:Prev.Remove('svc')
            S-svc
        }
        'PING' { if ($a -match '^\d+$') { Send "${RS}PONG $a$NL" } }
        'QUIT' { exit 0 }
    }
}

function Interval([string]$s) {
    if ($Every.ContainsKey($s)) { return $Every[$s] }
    if ($Iv.ContainsKey([string]$Tier[$s])) { return $Iv[$Tier[$s]] }
    return 0
}

Send "${RS}HELLO 1 powershell-$($PSVersionTable.PSVersion)$NL"
S-static
$pending = $null
while ($true) {
    $now = $Clock.Elapsed.TotalSeconds
    $next = $now + 3600
    foreach ($s in $Sections) {
        if (-not $On[$s]) { continue }
        $ivl = Interval $s
        if ($ivl -le 0) { continue }
        if ($Due[$s] -le $now) {
            & "S-$s"
            $Due[$s] = $now + $ivl
        }
        if ($Due[$s] -lt $next) { $next = $Due[$s] }
    }
    $wait = [Math]::Max(1000, [int](($next - $Clock.Elapsed.TotalSeconds) * 1000))
    # A read stays pending across ticks: one line at a time, never two reads at once.
    if (-not $pending) { $pending = $In.ReadLineAsync() }
    if ($pending.Wait($wait)) {
        $line = $pending.Result
        $pending = $null
        # End of input: the client is gone.
        if ($null -eq $line) { exit 0 }
        Handle $line
    }
}
