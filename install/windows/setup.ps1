# What ceessh's .msi does beside copying files; it runs this as the system. By hand, as an administrator:
#
#   setup.ps1 install [-User <SID>] [-Replace]    the service ceesshd, a host key and configuration if there are none, a
#                                                 firewall rule, for that user the right to start and stop the service,
#                                                 and rsync.exe at the end of the PATH
#   setup.ps1 remove                              takes these away again, except the keys and the configuration, and
#                                                 closes the tray icon
#
# An SSH server that has port 22 keeps it, unless -Replace says otherwise; `remove` gives OpenSSH's its place back.
param([Parameter(Mandatory)][ValidateSet('install', 'remove')][string]$Action, [string]$User = '', [string]$Replace = '')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$name = 'ceesshd'
$program = Join-Path $PSScriptRoot 'ceesshd.exe'
$data = Join-Path $env:ProgramData 'ssh'
$record = 'HKLM:\SOFTWARE\ceessh'
$rule = 'ceesshd-In-TCP'
$log = Join-Path $env:windir 'Temp\ceessh-setup.log'

function Say($text) { "$((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) $text" | Add-Content $log; Write-Host $text }
function Service($which) { Get-Service $which -ErrorAction SilentlyContinue }
function Owner {
    $ids = Get-NetTCPConnection -State Listen -LocalPort 22 -ErrorAction SilentlyContinue | ForEach-Object OwningProcess | Sort-Object -Unique
    ($ids | ForEach-Object { (Get-Process -Id $_ -ErrorAction SilentlyContinue).Name } | Sort-Object -Unique) -join ','
}
# Runs a program; its output goes to the log. `$ErrorActionPreference` would make its standard error an error.
function Run($file, $arguments) {
    $ErrorActionPreference = 'Continue'
    $out = & $file @arguments 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Say "$(Split-Path -Leaf $file) $($arguments -join ' '): $LASTEXITCODE $($out.Trim())" }
    return $LASTEXITCODE
}
function StopAndWait($which) {
    if ((Service $which).Status -eq 'Stopped') { return }
    Stop-Service $which -Force
    (Service $which).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
}

# Puts the folder of rsync.exe at the end of the system's PATH, where another rsync comes first; or takes it out.
function Path($add) {
    $folder = Join-Path $PSScriptRoot 'bin'
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
    # As it is written, with its %SystemRoot%.
    $was = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $parts = @($was -split ';' | Where-Object { $_.TrimEnd('\') -ne $folder })
    if ($add) { $parts = @($parts | Where-Object { $_ }) + $folder }
    $now = $parts -join ';'
    if ($now -ne $was -and $was) {
        $key.SetValue('Path', $now, $key.GetValueKind('Path'))
        # This tells the programs that run, though it changes nothing itself.
        [Environment]::SetEnvironmentVariable('ceessh-setup', $null, 'Machine')
    }
    $key.Close()
}

function GiveBack {
    $was = (Get-ItemProperty $record -ErrorAction SilentlyContinue).ReplacedStartType
    if (-not $was) { return }
    if (Service 'sshd') {
        Set-Service sshd -StartupType $was
        if ($was -eq 'Automatic') { Start-Service sshd }
        Say "OpenSSH's server has its place back: $was"
    }
    Remove-ItemProperty $record ReplacedStartType
}

function Install {
    $script:new = -not (Service $name)
    # Also makes ProgramData\ssh, or stops where others than administrators can change it.
    if ($new -and (Run $program @('-I')) -ne 0) { throw 'the service cannot be added' }
    if (-not $new) {
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        $code = (Invoke-CimMethod $service -MethodName Change -Arguments @{ PathName = "`"$program`" -W" }).ReturnValue
        if ($code -ne 0) { throw "the service cannot be changed: $code" }
    }
    $null = Run 'sc.exe' @('description', $name, 'Serves SSH and SFTP (https://github.com/CeeSafe/ceessh).')
    $null = Run 'sc.exe' @('failure', $name, 'reset=', '86400', 'actions=', 'restart/5000/restart/5000/restart/60000')
    if ($User -match '^S-1-5-21-[0-9-]+$') {
        # Query the state, start, stop, and read these rights.
        $rights = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;LCRPWPRC;;;$User)"
        $null = Run 'sc.exe' @('sdset', $name, $rights)
    }
    $config = Join-Path $data 'sshd_config'
    if (-not (Test-Path $config)) { Copy-Item (Join-Path $PSScriptRoot 'sshd_config') $config; Say "made $config" }
    if (-not (Test-Path (Join-Path $data 'ssh_host_*_key'))) {
        $key = Join-Path $data 'ssh_host_ed25519_key'
        if ((Run $program @('-K', $key)) -ne 0) { throw 'the host key cannot be made' }
        # The system and administrators alone.
        $null = Run 'icacls.exe' @($key, '/inheritance:r', '/grant', '*S-1-5-18:F', '/grant', '*S-1-5-32-544:F')
        Say "made the host key $key"
    }
    if (-not (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue)) {
        $null = New-NetFirewallRule -Name $rule -DisplayName 'ceessh SSH server' -Direction Inbound -Protocol TCP -LocalPort 22 `
            -Program $program -Profile Domain, Private -Action Allow
    }
    if ((Run $program @('-T')) -ne 0) { throw "ceessh cannot serve ${config}: see $log" }

    try { Path $true } catch { Say "rsync is not in the PATH: $_" }

    $microsoft = Service 'sshd'
    if ($Replace -eq '1' -and $microsoft -and $microsoft.StartType -ne 'Disabled') {
        $was = "$($microsoft.StartType)"
        if (-not (Test-Path $record)) { $null = New-Item $record -Force }
        Set-ItemProperty $record ReplacedStartType $was
        StopAndWait 'sshd'
        Set-Service sshd -StartupType Disabled
        Say "OpenSSH's server is stopped and disabled; it was $was"
    }
    $has = Owner
    if ($has -and $has -ne $name) {
        if ($new) { Set-Service $name -StartupType Manual }
        Say "port 22 belongs to '$has': ceessh is installed, and not started"
        return
    }
    try {
        if ($new -or $Replace -eq '1') { Set-Service $name -StartupType Automatic }
        if ((Service $name).StartType -eq 'Automatic') {
            Start-Service $name
            foreach ($i in 1..20) { if ((Owner) -eq $name) { break }; Start-Sleep -Milliseconds 500 }
            if ((Owner) -ne $name) { throw "ceessh does not listen on port 22: see $data\logs\ceesshd.log" }
            Say 'ceessh serves port 22'
        }
    } catch {
        Say "$_"
        if ((Get-ItemProperty $record -ErrorAction SilentlyContinue).ReplacedStartType) {
            Stop-Service $name -Force -ErrorAction SilentlyContinue
            Set-Service $name -StartupType Manual
            GiveBack
        }
        throw
    }
}

# Ends the tray icon of this folder in everybody's session: it would stay without its program, and hold the folder.
function CloseTray {
    $tray = Join-Path $PSScriptRoot 'ceessh-tray.exe'
    foreach ($process in Get-Process 'ceessh-tray' -ErrorAction SilentlyContinue | Where-Object Path -eq $tray) {
        Stop-Process -InputObject $process -Force
        $null = $process.WaitForExit(5000)
    }
}

function Remove {
    try { CloseTray } catch { Say "the tray icon stays: $_" }
    if (Service $name) {
        try { StopAndWait $name } catch { Say "$_" }
        $null = Run $program @('-U')
    }
    Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    GiveBack
    try { Path $false } catch { Say "$_" }
    Remove-Item $record -ErrorAction SilentlyContinue
}

try {
    Say "$Action"
    if ($Action -eq 'install') { Install } else { Remove }
    exit 0
} catch {
    Say "FAILED: $_"
    # Windows Installer takes the files away again: no service may be left without them.
    if ($Action -eq 'install' -and $new) { try { Remove } catch { Say "$_" } }
    exit 1
}
