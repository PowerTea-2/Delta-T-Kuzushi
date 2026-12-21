<#
.SYNOPSIS
    Delta-T installer for Windows 10 and 11.

.DESCRIPTION
    Everything needed is installed automatically:
      1. MSYS2 (the build environment), with winget, or else the official
         package from GitHub - skipped when it is already there;
      2. its compiler and the libraries Delta-T uses (libsodium, zstd, GTK 3);
      3. Delta-T is built from this folder and installed, self-contained, into
         %LOCALAPPDATA%\Programs\Delta-T, with Start menu and desktop shortcuts
         and an entry under Settings > Apps for uninstalling.

    No administrator rights are needed, except for -Firewall.
    Settings, contacts and keys live in %USERPROFILE%\.config\mpcp and are kept
    across reinstalls and uninstalls.

.EXAMPLE
    install.bat
.EXAMPLE
    install.bat -Firewall
.EXAMPLE
    install.bat -Uninstall
#>
[CmdletBinding()]
param(
    # Where Delta-T goes.
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\Delta-T'),
    # An existing MSYS2 to use (found automatically in the usual places).
    [string]$Msys2Root = '',
    # No shortcut on the desktop (the Start menu entry is always made).
    [switch]$NoDesktopShortcut,
    # Do not add the terminal program "delta-t" to your PATH.
    [switch]$NoPath,
    # Also allow Delta-T through Windows Firewall now (asks for admin rights).
    # Without it, Windows asks the first time Delta-T receives.
    [switch]$Firewall,
    # Remove Delta-T (MSYS2 and your settings are left alone).
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Source = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$AppName = 'Delta-T'
$UninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Delta-T'
$StartMenu = [Environment]::GetFolderPath('Programs')
$Desktop = [Environment]::GetFolderPath('Desktop')
$Links = @(
    (Join-Path $StartMenu 'Delta-T.lnk'),
    (Join-Path $StartMenu 'Delta-T (terminal).lnk'),
    (Join-Path $Desktop 'Delta-T.lnk')
)
$CliDir = Join-Path $InstallDir 'cli'
$GuiExe = Join-Path $InstallDir 'bin\delta-t-gui.exe'
$CliExe = Join-Path $CliDir 'delta-t.exe'

function Say([string]$m) { Write-Host ''; Write-Host "==> $m" -ForegroundColor Green }
function Note([string]$m) { Write-Host "    $m" }

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
function Stop-IfRunning {
    $p = Get-Process -Name 'delta-t-gui', 'delta-t' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($InstallDir, [StringComparison]::OrdinalIgnoreCase) }
    if ($p) { throw 'Delta-T is running. Close it, then run this again.' }
}

function Set-UserPath([bool]$add) {
    $cur = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @()
    if ($cur) { $parts = $cur.Split(';') | Where-Object { $_ -and ($_.TrimEnd('\') -ne $CliDir.TrimEnd('\')) } }
    if ($add) { $parts += $CliDir }
    $new = ($parts -join ';')
    if ($new -ne $cur) { [Environment]::SetEnvironmentVariable('Path', $new, 'User') }
}

function New-Link([string]$path, [string]$target, [string]$desc) {
    $ws = New-Object -ComObject WScript.Shell
    $s = $ws.CreateShortcut($path)
    $s.TargetPath = $target
    $s.WorkingDirectory = $env:USERPROFILE
    $s.Description = $desc
    $s.IconLocation = (Join-Path $InstallDir 'delta-t.ico') + ',0'
    $s.Save()
}

function Invoke-Elevated([string]$command) {
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -WindowStyle Hidden `
        -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc
    return $p.ExitCode
}

function Remove-FirewallRules {
    if (Get-NetFirewallRule -DisplayName 'Delta-T*' -ErrorAction SilentlyContinue) {
        Say 'Removing the Windows Firewall rules (needs admin rights)'
        try { [void](Invoke-Elevated "Remove-NetFirewallRule -DisplayName 'Delta-T*'") }
        catch { Note 'Skipped (not allowed). Remove "Delta-T" in Windows Defender Firewall yourself.' }
    }
}

# --------------------------------------------------------------------------
# Uninstall
# --------------------------------------------------------------------------
if ($Uninstall) {
    Stop-IfRunning
    Say "Removing $AppName"
    foreach ($l in $Links) { Remove-Item -LiteralPath $l -Force -ErrorAction SilentlyContinue }
    Set-UserPath $false
    Remove-Item -LiteralPath $UninstallKey -Recurse -Force -ErrorAction SilentlyContinue
    Remove-FirewallRules
    if (Test-Path -LiteralPath $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force }
    Say 'Removed.'
    Note "Your settings, contacts and keys are still in $env:USERPROFILE\.config\mpcp."
    Note 'MSYS2 was left installed; remove it under Settings > Apps if nothing else uses it.'
    exit 0
}

# --------------------------------------------------------------------------
# 1. MSYS2
# --------------------------------------------------------------------------
function Find-Msys2 {
    $c = New-Object System.Collections.Generic.List[string]
    if ($Msys2Root) { $c.Add($Msys2Root) }
    if ($env:MSYS2_ROOT) { $c.Add($env:MSYS2_ROOT) }
    $c.Add('C:\msys64')
    $c.Add((Join-Path $env:SystemDrive 'msys64'))
    $c.Add((Join-Path $env:LOCALAPPDATA 'msys64'))
    foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
                   'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*') {
        Get-ItemProperty $k -ErrorAction SilentlyContinue |
            Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like 'MSYS2*' -and
                           $_.PSObject.Properties['InstallLocation'] -and $_.InstallLocation } |
            ForEach-Object { $c.Add($_.InstallLocation) }
    }
    foreach ($d in $c) {
        if ($d -and (Test-Path -LiteralPath (Join-Path $d 'usr\bin\bash.exe'))) { return (Resolve-Path -LiteralPath $d).Path }
    }
    return $null
}

function Install-Msys2 {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Say 'Installing MSYS2 with winget'
        & winget install --id MSYS2.MSYS2 --exact --silent --accept-source-agreements --accept-package-agreements | Out-Host
        $r = Find-Msys2
        if ($r) { return $r }
        Note 'winget did not finish the job; downloading MSYS2 directly instead.'
    }
    Say 'Downloading MSYS2 from GitHub (github.com/msys2/msys2-installer)'
    $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/msys2/msys2-installer/releases/latest' `
        -Headers @{ 'User-Agent' = 'delta-t-installer' }
    $asset = $rel.assets | Where-Object { $_.name -match '^msys2-base-x86_64-\d+\.sfx\.exe$' } | Select-Object -First 1
    if (-not $asset) { throw 'Could not find the MSYS2 package on GitHub. Install MSYS2 from https://www.msys2.org and run this again.' }
    $sfx = Join-Path $env:TEMP $asset.name
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $sfx -UseBasicParsing
    # A self-extracting archive: unpacks to <parent>\msys64, no admin rights.
    # MSYS2 cannot live in a path with spaces.
    $parent = $null
    foreach ($p in @(($env:SystemDrive + '\'), $env:LOCALAPPDATA)) {
        if ($p -match ' ') { continue }
        $probe = Join-Path $p '.delta-t-probe'
        try { [IO.File]::WriteAllText($probe, ''); Remove-Item -LiteralPath $probe; $parent = $p; break } catch { }
    }
    if (-not $parent) { throw 'No folder without spaces to put MSYS2 in. Install MSYS2 from https://www.msys2.org and run this again.' }
    Say "Unpacking MSYS2 into $(Join-Path $parent 'msys64')"
    & $sfx -y "-o$parent" | Out-Null
    Remove-Item -LiteralPath $sfx -Force -ErrorAction SilentlyContinue
    $r = Join-Path $parent 'msys64'
    if (-not (Test-Path -LiteralPath (Join-Path $r 'usr\bin\bash.exe'))) { throw 'MSYS2 did not unpack.' }
    return $r
}

$Msys = Find-Msys2
if ($Msys) { Say "Using MSYS2 in $Msys" } else { $Msys = Install-Msys2 }
$Bash = Join-Path $Msys 'usr\bin\bash.exe'

# Run a command in an MSYS2 UCRT64 login shell, in the source folder.  The
# command goes through a script file: Windows PowerShell mangles double
# quotes inside arguments to programs.
function Invoke-Msys([string]$cmd, [switch]$MayFail) {
    $env:MSYSTEM = 'UCRT64'
    $env:CHERE_INVOKING = '1'
    $env:MSYS2_PATH_TYPE = 'minimal'
    $script = Join-Path $env:TEMP ('delta-t-' + [guid]::NewGuid().ToString('N') + '.sh')
    [IO.File]::WriteAllText($script, $cmd + "`n")
    Push-Location -LiteralPath $Source
    try { & $Bash -l ($script -replace '\\', '/') | Out-Host; $rc = $LASTEXITCODE }
    finally { Pop-Location; Remove-Item -LiteralPath $script -Force -ErrorAction SilentlyContinue }
    if ($rc -ne 0 -and -not $MayFail) { throw "MSYS2 command failed (exit $rc): $cmd" }
}

# --------------------------------------------------------------------------
# 2. Compiler and libraries
# --------------------------------------------------------------------------
Say 'Updating MSYS2 (the first run can take a few minutes)'
Invoke-Msys 'true' -MayFail                                # first start sets MSYS2 up
Invoke-Msys 'pacman -Syuu --noconfirm --noprogressbar' -MayFail   # may restart its own core
Invoke-Msys 'pacman -Syuu --noconfirm --noprogressbar' -MayFail
Invoke-Msys 'pacman -Syuu --noconfirm --noprogressbar'

$pkgs = 'make', 'gcc', 'pkgconf', 'libsodium', 'zstd', 'gtk3', 'librsvg', 'adwaita-icon-theme' |
    ForEach-Object { if ($_ -eq 'make') { 'make' } else { "mingw-w64-ucrt-x86_64-$_" } }
Say 'Installing the compiler and libraries'
Invoke-Msys ('pacman -S --needed --noconfirm --noprogressbar ' + ($pkgs -join ' '))

# --------------------------------------------------------------------------
# 3. Build and install
# --------------------------------------------------------------------------
Stop-IfRunning
Say 'Building Delta-T'
Invoke-Msys 'make clean >/dev/null && make -j"$(nproc)" all'

Say "Installing into $InstallDir"
if (Test-Path -LiteralPath $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force }
$env:DT_DEST = $InstallDir
Invoke-Msys 'packaging/windows/bundle.sh "$(cygpath -u "$DT_DEST")"'
Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $InstallDir 'install.ps1') -Force

New-Link $Links[0] $GuiExe 'Send files and folders straight to another device, end-to-end encrypted'
New-Link $Links[1] $CliExe 'Delta-T in a terminal window'
if (-not $NoDesktopShortcut) { New-Link $Links[2] $GuiExe 'Delta-T encrypted file transfer' }
if (-not $NoPath) { Set-UserPath $true }

# Settings > Apps entry, for uninstalling.
New-Item -Path $UninstallKey -Force | Out-Null
$un = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $InstallDir 'install.ps1')`" -Uninstall -InstallDir `"$InstallDir`""
$props = @{
    DisplayName     = $AppName
    DisplayVersion  = '4.0'
    Publisher       = 'PowerTea-2'
    DisplayIcon     = (Join-Path $InstallDir 'delta-t.ico')
    InstallLocation = $InstallDir
    UninstallString = $un
}
foreach ($k in $props.Keys) { Set-ItemProperty -Path $UninstallKey -Name $k -Value $props[$k] }
Set-ItemProperty -Path $UninstallKey -Name 'NoModify' -Value 1 -Type DWord
Set-ItemProperty -Path $UninstallKey -Name 'NoRepair' -Value 1 -Type DWord
$kb = [int]((Get-ChildItem -LiteralPath $InstallDir -Recurse -File | Measure-Object -Property Length -Sum).Sum / 1KB)
Set-ItemProperty -Path $UninstallKey -Name 'EstimatedSize' -Value $kb -Type DWord

if ($Firewall) {
    Say 'Allowing Delta-T through Windows Firewall (needs admin rights)'
    $cmd = "Remove-NetFirewallRule -DisplayName 'Delta-T*' -ErrorAction SilentlyContinue; " +
           "New-NetFirewallRule -DisplayName 'Delta-T' -Direction Inbound -Protocol UDP -Action Allow -Program '$GuiExe' | Out-Null; " +
           "New-NetFirewallRule -DisplayName 'Delta-T (terminal)' -Direction Inbound -Protocol UDP -Action Allow -Program '$CliExe' | Out-Null"
    try {
        if ((Invoke-Elevated $cmd) -ne 0) { throw 'failed' }
        Note 'Done: incoming UDP is allowed for Delta-T only.'
    } catch {
        Note 'Skipped. Windows will ask the first time Delta-T receives: choose Allow.'
    }
}

Say 'Done.'
Note 'Delta-T is in the Start menu.'
if (-not $NoPath) { Note 'In a new terminal window, "delta-t" runs the terminal program.' }
if (-not $Firewall) { Note 'The first time you receive, Windows asks to allow Delta-T through the firewall: choose Allow.' }
