# SecureWire lists for Windows hosts (design/collector-protocol.md §18), one-shot.
#   units: every service, for the "Watched services" picker
#          svc<TAB>name<TAB>state<TAB>start mode<TAB>display name
#   logs:  log sources for the log sources dialog
#          eventlog<TAB>name<TAB>records          (event logs that have records)
#          file<TAB>C:/path/x.log<TAB>r            (*.log in the usual server log folders)
param($In, [string]$Mode = 'units')
$ErrorActionPreference = 'SilentlyContinue'
function Clean($s) { return ([string]$s -replace '[\x00-\x1f\x7f]', ' ').Trim() }
$o = New-Object Collections.ArrayList
if ($Mode -eq 'units') {
    foreach ($s in ([wmisearcher]'SELECT Name,DisplayName,State,StartMode FROM Win32_Service').Get()) {
        [void]$o.Add("svc`t$(Clean $s.Name)`t$(Clean $s.State)`t$(Clean $s.StartMode)`t$(Clean $s.DisplayName)")
    }
} else {
    foreach ($l in [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames()) {
        $i = [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogInformation($l, 'LogName')
        if ($i.RecordCount -gt 0) { [void]$o.Add("eventlog`t$(Clean $l)`t$($i.RecordCount)") }
    }
    $roots = @("$env:ProgramData\ssh\logs", "$env:SystemDrive\inetpub\logs\LogFiles", "$env:SystemRoot\System32\LogFiles\Firewall")
    foreach ($r in $roots) {
        foreach ($f in (Get-ChildItem -LiteralPath $r -Recurse -Depth 2 -File -Filter '*.log')) {
            if ($f.Length -le 0) { continue }
            $acc = 'sudo'
            try { $fs = $f.Open('Open', 'Read', 'ReadWrite'); $fs.Dispose(); $acc = 'r' } catch { }
            [void]$o.Add("file`t$((Clean $f.FullName) -replace '\\', '/')`t$acc")
        }
    }
}
$b = (New-Object Text.UTF8Encoding $false).GetBytes(($o -join "`n") + "`n")
$st = [Console]::OpenStandardOutput()
$st.Write($b, 0, $b.Length)
$st.Flush()
