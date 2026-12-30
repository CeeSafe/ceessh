# Installs ceessh on Windows, or updates it, from a GitHub release (https://github.com/CeeSafe/ceessh). In PowerShell:
#
#   irm https://raw.githubusercontent.com/CeeSafe/ceessh/main/install/web/install.ps1 | iex
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/CeeSafe/ceessh/main/install/web/install.ps1))) OPTIONS
#
#   -Replace       puts ceessh in the place of Windows' own OpenSSH server on port 22
#   -Remove        removes ceessh, and gives OpenSSH's server its place back
#   -From FOLDER   takes the release's files from FOLDER instead of downloading them
#
# $env:CEESSH_VERSION = '0.1.10' installs that release instead of the newest. It is the release's own .msi that is
# installed, after a check against the release's SHA256SUMS; Windows asks for an administrator. Without -Replace an SSH
# server that has port 22 keeps it.
param([switch]$Replace, [switch]$Remove, [string]$From = '')

# In a function, so that nothing here changes the PowerShell that runs it, which `exit` would close.
function Install-Ceessh([bool]$Replace, [bool]$Remove, [string]$From) {
    $ErrorActionPreference = 'Stop'
    # The progress bar of Windows PowerShell makes a download many times slower.
    $ProgressPreference = 'SilentlyContinue'
    $repo = 'CeeSafe/ceessh'
    if ($Replace -and $Remove) { throw 'ceessh install: -Remove and -Replace do not go together' }
    if ($env:OS -ne 'Windows_NT') { throw 'ceessh install: this is for Windows; on macOS and Linux use install.sh' }
    if ([Environment]::OSVersion.Version.Build -lt 17763) { throw 'ceessh install: needs Windows 10 1809 or later' }
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    $elevated = $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    # An administrator's msiexec needs no window. Another's has one, and asks for an administrator itself: started as one,
    # it would give the rights to start and stop the server to that account, not to this user's.
    function Msi([string[]]$arguments) {
        $show = if ($elevated) { '/qn' } else { '/passive' }
        $code = (Start-Process msiexec.exe -ArgumentList ($arguments + $show + '/norestart') -PassThru -Wait).ExitCode
        if ($code -eq 1602) { throw 'ceessh install: cancelled' }
        if ($code -notin 0, 3010) { throw "ceessh install: Windows Installer ended with $code; see $env:windir\Temp\ceessh-setup.log" }
    }

    if ($Remove) {
        $installed = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
            Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'ceessh' })
        if (-not $installed) { throw 'ceessh install: ceessh is not installed' }
        foreach ($product in $installed) { Msi @('/x', $product.PSChildName) }
        Write-Host 'ceessh install: removed; the keys and the configuration stay in C:\ProgramData\ssh'
        return
    }

    # An x64 PowerShell on ARM64 is told that the processor is an x64 one; the system's own variable is right.
    $machine = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
    $arch = switch ($machine) { 'AMD64' { 'x64' } 'ARM64' { 'arm64' } default { throw "ceessh install: there is no ceessh for $machine" } }

    # Windows PowerShell on an older system does not offer TLS 1.2 by itself.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $work = Join-Path ([IO.Path]::GetTempPath()) "ceessh-install-$([Guid]::NewGuid().ToString('N'))"
    $null = New-Item -ItemType Directory $work
    try {
        if ($From) {
            $sums = Get-Content (Join-Path $From 'SHA256SUMS')
            $version = ($sums | Select-String '  ceessh-([0-9.]+)-x64\.msi$').Matches[0].Groups[1].Value
        } elseif ($env:CEESSH_VERSION) {
            $version = $env:CEESSH_VERSION -replace '^v'
        } else {
            # GitHub's "latest" leaves out pre-releases, which all of ceessh's are so far.
            try { $newest = @(Invoke-RestMethod "https://api.github.com/repos/$repo/releases?per_page=1")[0] } catch {
                throw "ceessh install: cannot ask GitHub for the newest release; `$env:CEESSH_VERSION = '0.1.10' names one without asking"
            }
            $version = $newest.tag_name -replace '^v'
        }
        if ($version -notmatch '^[0-9.]+$') { throw "ceessh install: '$version' is not a version" }
        $name = "ceessh-$version-$arch.msi"
        $msi = Join-Path $work $name
        if ($From) {
            Copy-Item (Join-Path $From $name) $msi
        } else {
            Write-Host "ceessh install: downloading $name"
            $base = "https://github.com/$repo/releases/download/v$version"
            foreach ($file in $name, 'SHA256SUMS') {
                # The error's own text can be a whole web page.
                try { Invoke-WebRequest "$base/$file" -OutFile (Join-Path $work $file) -UseBasicParsing } catch {
                    throw "ceessh install: cannot download $file of version $version"
                }
            }
            $sums = Get-Content (Join-Path $work 'SHA256SUMS')
        }
        $line = @($sums | Where-Object { $_.EndsWith("  $name") })
        if ($line.Count -ne 1) { throw "ceessh install: SHA256SUMS has no line for $name" }
        if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne $line[0].Split(' ')[0]) {
            throw "ceessh install: $name does not match SHA256SUMS; nothing was installed"
        }
        $arguments = @('/i', "`"$msi`"")
        if ($Replace) { $arguments += 'REPLACE_OPENSSH=1' }
        Msi $arguments
    } finally {
        Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    $server = Get-Service ceesshd -ErrorAction SilentlyContinue
    Write-Host "ceessh install: ceessh $version is installed. rsync works in windows that you open from now on"
    if ($server -and $server.Status -ne 'Running') {
        Write-Host 'ceessh install: another SSH server has port 22 and keeps it; -Replace puts ceessh in the place of OpenSSH''s'
    }
}

Install-Ceessh $Replace.IsPresent $Remove.IsPresent $From
