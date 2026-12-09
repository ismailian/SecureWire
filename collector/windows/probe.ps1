# SecureWire probe for Windows hosts (design/collector-protocol.md §18). Runs only after the
# POSIX probe (probe.sh) failed. Prints key=value lines like probe.sh; "os_family=windows"
# only when this really is Windows, so a Linux host with PowerShell (pwsh) is never taken
# for one.
param($In)
$ErrorActionPreference = 'SilentlyContinue'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { return }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$v = [Environment]::OSVersion.Version
$o = @(
    'os_family=windows'
    # An elevated administrator plays the part of root (no sudo on Windows).
    "uid=$(if ($admin) { 0 } else { 1000 })"
    "user=$($env:USERNAME -replace '[\x00-\x1f]', '')"
    'bash='
    'sudo=0'
    'sudo_n=0'
    'systemd=0'
    'journal_read=0'
    "os=windows:$($v.Major).$($v.Minor).$($v.Build)"
    "ssh=$($env:SSH_CONNECTION -replace '[\x00-\x1f]', '')"
    'probe=done'
)
$b = (New-Object Text.UTF8Encoding $false).GetBytes(($o -join "`n") + "`n")
$s = [Console]::OpenStandardOutput()
$s.Write($b, 0, $b.Length)
$s.Flush()
