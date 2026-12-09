# SecureWire log reader for Windows hosts (design/collector-protocol.md §18).
#
# Started like the collector (stdin bootstrap, then the reader as $In). The client then writes
# the sources, one per line, and "GO":
#   E <event log name>      e.g. "E System", "E Microsoft-Windows-OpenSSH/Operational"
#   F <file path>           e.g. "F C:/ProgramData/ssh/logs/sshd.log"
# Event log records come out as journalctl -o json lines (the client's journal parser):
# MESSAGE, PRIORITY, _SYSTEMD_UNIT = the log name, __REALTIME_TIMESTAMP (µs). Files come out
# like tail -F: a "==> path <==" header whenever the file changes, then its new lines.
# Polls every 2 s; nothing is written to disk.
param($In, [int]$Backlog = 200)

$ErrorActionPreference = 'SilentlyContinue'
$Out = [Console]::OpenStandardOutput()
$Utf8 = New-Object Text.UTF8Encoding $false

function Send([string]$s) {
    $b = $Utf8.GetBytes($s)
    $Out.Write($b, 0, $b.Length)
    $Out.Flush()
}

$Logs = @()
$Files = @()
while ($true) {
    $l = $In.ReadLine()
    if ($null -eq $l -or $l -eq 'GO') { break }
    if ($l.StartsWith('E ')) { $Logs += $l.Substring(2) }
    elseif ($l.StartsWith('F ')) { $Files += $l.Substring(2) }
}

# EventLevel → syslog priority: critical 2, error 3, warning 4, information 6, verbose 7.
function Priority($lvl) {
    switch ([int]$lvl) { 1 { return 2 } 2 { return 3 } 3 { return 4 } 5 { return 7 } default { return 6 } }
}

$Last = @{}
function Read-Log([string]$name, [bool]$first) {
    $xpath = '*'
    if ($Last.ContainsKey($name)) { $xpath = "*[System[EventRecordID>$($Last[$name])]]" }
    $q = New-Object Diagnostics.Eventing.Reader.EventLogQuery($name, [Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
    if ($first) { $q.ReverseDirection = $true }
    $r = New-Object Diagnostics.Eventing.Reader.EventLogReader($q)
    # A log that doesn't exist (or can't be read without admin) yields nothing.
    if (-not $r) { return }
    $evs = New-Object Collections.ArrayList
    while ($true) {
        $e = $r.ReadEvent()
        if (-not $e) { break }
        [void]$evs.Add($e)
        if ($first -and $evs.Count -ge $Backlog) { break }
    }
    if ($first) { $evs.Reverse() }
    if (-not $Last.ContainsKey($name)) { $Last[$name] = 0 }
    $o = New-Object Text.StringBuilder
    foreach ($e in $evs) {
        if ($e.RecordId -gt $Last[$name]) { $Last[$name] = $e.RecordId }
        $msg = $e.FormatDescription()
        if (-not $msg) { $msg = "Event $($e.Id) from $($e.ProviderName)" }
        $msg = ($msg -replace '\s*[\r\n]+\s*', ' ').Trim()
        $ts = [long](($e.TimeCreated.ToUniversalTime() - [DateTime]'1970-01-01').TotalMilliseconds * 1000)
        $j = ConvertTo-Json -Compress -InputObject ([ordered]@{
                MESSAGE = $msg; PRIORITY = "$(Priority $e.Level)"; _SYSTEMD_UNIT = $name
                SYSLOG_IDENTIFIER = "$($e.ProviderName)"; __REALTIME_TIMESTAMP = "$ts"; __CURSOR = "$name#$($e.RecordId)"
            })
        [void]$o.Append($j).Append("`n")
        $e.Dispose()
    }
    if ($o.Length) { Send $o.ToString() }
}

# Files: remember the length read so far; a shorter file was rotated or truncated → start over.
$Pos = @{}
$script:Current = $null
function Read-File([string]$path, [bool]$first) {
    $fi = New-Object IO.FileInfo($path)
    if (-not $fi.Exists) { return }
    $len = $fi.Length
    $from = 0
    if ($Pos.ContainsKey($path)) {
        $from = $Pos[$path]
        if ($len -lt $from) { $from = 0 }
        if ($len -eq $from) { return }
    }
    $fs = New-Object IO.FileStream($path, 'Open', 'Read', 'ReadWrite, Delete')
    if (-not $fs) { return }
    $text = ''
    if ($first) {
        # The last $Backlog lines: read the tail end only (at most 1 MiB).
        $from = [Math]::Max(0, $len - 1MB)
    }
    [void]$fs.Seek($from, 'Begin')
    $sr = New-Object IO.StreamReader($fs, $Utf8, $true)
    $text = $sr.ReadToEnd()
    $sr.Dispose()
    # Only whole lines; a partial last line waits for the next poll.
    $cut = $text.LastIndexOf("`n")
    if ($cut -lt 0) { if (-not $first) { return } else { $Pos[$path] = $len; return } }
    $Pos[$path] = $from + $Utf8.GetByteCount($text.Substring(0, $cut + 1))
    $lines = @($text.Substring(0, $cut).Split("`n") | ForEach-Object { $_.TrimEnd("`r") })
    if ($first) {
        if ($from -gt 0) { $lines = @($lines | Select-Object -Skip 1) }
        $lines = @($lines | Select-Object -Last $Backlog)
    }
    if (-not $lines.Count) { return }
    $o = ''
    if ($Files.Count -gt 1 -and $script:Current -ne $path) { $o = "==> $path <==`n"; $script:Current = $path }
    Send ($o + (($lines | ForEach-Object { $_ -replace '[\x00-\x08\x0b-\x1f\x7f]', ' ' }) -join "`n") + "`n")
}

$first = $true
$pending = $null
while ($true) {
    foreach ($n in $Logs) { Read-Log $n $first }
    foreach ($p in $Files) { Read-File $p $first }
    $first = $false
    # Wait 2 s, or end when the client closes stdin.
    if (-not $pending) { $pending = $In.ReadLineAsync() }
    if ($pending.Wait(2000)) {
        if ($null -eq $pending.Result) { exit 0 }
        $pending = $null
    }
}
