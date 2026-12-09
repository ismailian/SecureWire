# SecureWire directory listing for Windows hosts (design/collector-protocol.md §18), the
# counterpart of ls.sh with the same NUL-terminated output. Paths use the client's form
# "/C:/Users/x" ("/" lists the drives, "" is the user's home). Read-only.
param($In, [string]$Dir = '')
$ErrorActionPreference = 'SilentlyContinue'
$o = New-Object Collections.ArrayList
$z = [string][char]0
function Add([string]$s) { [void]$o.Add($s + $z) }
function Epoch($t) { return [long]($t.ToUniversalTime() - [DateTime]'1970-01-01').TotalSeconds }

if ($Dir -eq '/') {
    Add 'P'; Add '/'
    foreach ($d in [IO.DriveInfo]::GetDrives()) {
        if (-not $d.IsReady) { continue }
        foreach ($f in 'dd', '0', '0', '755', '-', '-', $d.Name.TrimEnd('\'), '') { Add $f }
    }
} else {
    $p = if ($Dir) { $Dir.TrimStart('/') } else { $env:USERPROFILE }
    if ($p -match '^[A-Za-z]:$') { $p += '/' }
    $di = New-Object IO.DirectoryInfo($p)
    if (-not $di.Exists) {
        Add 'E'
        if ((New-Object IO.FileInfo($p)).Exists) { Add 'notdir' } else { Add 'noent' }
    } else {
        $items = $null
        try { $items = $di.GetFileSystemInfos() } catch { }
        if ($null -eq $items) {
            Add 'E'; Add 'perm'
        } else {
            Add 'P'; Add ('/' + ($di.FullName.TrimEnd('\') -replace '\\', '/'))
            foreach ($i in $items) {
                $isDir = ($i.Attributes -band [IO.FileAttributes]::Directory) -ne 0
                $link = ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
                $y = if ($isDir) { 'd' } else { 'f' }
                $t = if ($link) { 'l' } else { $y }
                $size = if ($isDir) { 0 } else { $i.Length }
                $mode = if ($isDir) { '755' } elseif ($i.IsReadOnly) { '444' } else { '644' }
                foreach ($f in "$t$y", "$size", "$(Epoch $i.LastWriteTime)", $mode, '-', '-', $i.Name, '') { Add $f }
            }
        }
    }
}
$b = (New-Object Text.UTF8Encoding $false).GetBytes(-join $o)
$s = [Console]::OpenStandardOutput()
$s.Write($b, 0, $b.Length)
$s.Flush()
