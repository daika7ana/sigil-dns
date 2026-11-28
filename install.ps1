# install.ps1 - installer / uninstaller for Sigil DNS.
#
# One file, two ways to start it:
#
# The URL below is a release asset (uploaded by the release workflow), so it
# always serves the latest published release and needs no per-release bump.
#
#   irm https://github.com/daika7ana/sigil-dns/releases/latest/download/install.ps1 | iex
#     downloads and verifies the latest release, then shows this menu
#
#   .\install.ps1        (in an extracted release, next to sigildns.exe)
#     installs those local files and shows the same menu
#
# Switches (skip the menu):
#   .\install.ps1 -Install [-DesktopShortcut] [-AddToPath] [-OpenGui] [-Source <sigildns.exe>] [-GuiSource <sigildns-gui.exe>]
#   .\install.ps1 -Uninstall [-RemoveData]
#   .\install.ps1 -Quiet -Install [-AddToPath] [-OpenGui]
#     unattended: no menu, no prompts; defaults to install when neither -Install
#     nor -Uninstall is given.  PATH and GUI are opt-in, never implied.
#
# Inspect before piping anything into iex:
#   irm https://github.com/daika7ana/sigil-dns/releases/latest/download/install.ps1 -OutFile install.ps1; notepad install.ps1
#
# Only the install/uninstall step needs admin rights; the download and checksum
# do not.  Started without elevation the script re-runs itself through UAC.

[CmdletBinding()]
param(
    [switch] $Install,
    [switch] $Uninstall,

    # Uninstall: delete the data directory (config + state) as well.
    [switch] $RemoveData,

    # Install: also create a Desktop shortcut (a Start Menu shortcut is always
    # created).
    [switch] $DesktopShortcut,

    # Unattended: skip the menu and the post-install prompts.  Defaults to
    # install when neither -Install nor -Uninstall is given.
    [switch] $Quiet,

    # Install: add the install directory to the system PATH without asking.
    [switch] $AddToPath,

    # Install: open the GUI when done without asking.
    [switch] $OpenGui,

    # Install: defaults to the sibling copy in the extracted release.
    [string] $Source,
    [string] $GuiSource,

    [string] $InstallDir = [IO.Path]::Combine([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles), 'SigilDNS'),
    [string] $DataDir = [IO.Path]::Combine([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData), 'SigilDNS')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
# The 5.1 progress bar makes a 35 MB download several times slower.
$ProgressPreference = 'SilentlyContinue'

# Resolve via the KnownFolder API, not the env vars: 32-bit PowerShell would
# otherwise pick the x86 Program Files tree.
if (-not [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles) -or -not [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) {
    throw 'Cannot resolve the system Program Files or ProgramData directory.'
}

# Known-folder copies of what the shortcuts and relaunches need, so an inherited
# environment variable cannot point them somewhere else.  GetFolderPath is also
# what keeps a 32-bit PowerShell out of the x86 Program Files tree.
$ProgramData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$PublicDesktop = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonDesktopDirectory)
# Absolute System32 path (not PATH, not the host shell's $PSHOME): an elevated
# relaunch must not resolve through an inherited environment.
$PowerShellExe = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) 'System32\WindowsPowerShell\v1.0\powershell.exe'

$repo = 'daika7ana/sigil-dns'
$serviceName = 'sigildns'

if ($Install -and $Uninstall) {
    throw 'Pass either -Install or -Uninstall, not both.'
}
if ($RemoveData -and -not $Uninstall) {
    throw '-RemoveData only applies with -Uninstall.'
}
if ($DesktopShortcut -and $Uninstall) {
    throw '-DesktopShortcut only applies when installing.'
}
if (($AddToPath -or $OpenGui) -and $Uninstall) {
    throw '-AddToPath and -OpenGui only apply when installing.'
}

function Remove-Temp {
    param([string] $Path)
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Assert-NotReparsePoint {
    param([string] $Path, [string] $Purpose)
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to use a reparse point as the $Purpose directory."
    }
}

function Test-Interactive {
    try { return -not [Console]::IsInputRedirected }
    catch { return $false }
}

function Confirm-Option {
    param(
        [Parameter(Mandatory)] [string] $Question,
        [bool] $Default = $true
    )

    # No console (service, CI, redirected input): answer No, never hang.
    if (-not (Test-Interactive)) { return $false }

    $hint = if ($Default) { '[Y/n]' } else { '[y/N]' }
    try { $answer = Read-Host "$Question $hint" }
    catch { return $false }
    if (-not $answer) { return $Default }
    return $answer.Trim() -match '^[Yy]'
}

function Update-SystemPath {
    param(
        [Parameter(Mandatory)] [string] $Entry,
        [switch] $Remove
    )

    # Edit the registry value directly: [Environment]::SetEnvironmentVariable
    # rewrites REG_EXPAND_SZ as REG_SZ and expands %SystemRoot% entries.
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
    if ($null -eq $key) { throw 'Cannot open the system environment registry key.' }

    try {
        $raw = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $entries = @($raw -split ';' | Where-Object { $_ })
        $present = $entries -contains $Entry

        if ($Remove) {
            if (-not $present) { return $false }
            $entries = @($entries | Where-Object { $_ -ne $Entry })
        }
        else {
            if ($present) { return $false }
            $entries += $Entry
        }

        $key.SetValue('Path', ($entries -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
        return $true
    }
    finally {
        $key.Close()
    }
}

function Send-EnvironmentChange {
    # Tell Explorer the environment changed, so new terminals inherit it without
    # a sign-out.  Best-effort: the value is already written.
    try {
        if (-not ('SigilDns.NativeMethods' -as [type])) {
            Add-Type -Namespace SigilDns -Name NativeMethods -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
        }
        $result = [UIntPtr]::Zero
        [void][SigilDns.NativeMethods]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
    }
    catch {
        # Ignore; Explorer picks the value up at the next sign-in.
    }
}

function Get-LatestRelease {
    # The one-line form has no local binaries: fetch, verify, extract.
    Write-Host 'Looking up the latest Sigil DNS release...'
    try {
        $release = Invoke-RestMethod -UseBasicParsing -Headers @{ 'User-Agent' = 'sigildns-install' } `
            -Uri "https://api.github.com/repos/$repo/releases/latest"
    }
    catch {
        throw "Could not reach the GitHub release API: $($_.Exception.Message)"
    }

    $zipAsset = $release.assets | Where-Object { $_.name -match '^sigildns_.+_windows_amd64\.zip$' } | Select-Object -First 1
    $sumsAsset = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1
    if ($null -eq $zipAsset -or $null -eq $sumsAsset) {
        throw "Release $($release.tag_name) is missing the Windows zip or SHA256SUMS.txt."
    }

    $temp = Join-Path ([IO.Path]::GetTempPath()) ('sigildns-install-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temp | Out-Null

    try {
        $zip = Join-Path $temp $zipAsset.name
        $sums = Join-Path $temp 'SHA256SUMS.txt'
        Write-Host "Downloading $($zipAsset.name)..."
        Invoke-WebRequest -UseBasicParsing -Uri $zipAsset.browser_download_url -OutFile $zip
        Invoke-WebRequest -UseBasicParsing -Uri $sumsAsset.browser_download_url -OutFile $sums

        # Verify before extracting: a truncated or swapped download must never run.
        $expected = $null
        foreach ($line in Get-Content -LiteralPath $sums) {
            $parts = $line.Trim() -split '\s+'
            if ($parts.Count -ge 2 -and $parts[-1].TrimStart('*') -eq $zipAsset.name) {
                $expected = $parts[0]
                break
            }
        }
        if (-not $expected) {
            throw "SHA256SUMS.txt has no entry for $($zipAsset.name)."
        }
        $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        if ($actual -ne $expected) {
            throw "Checksum mismatch for $($zipAsset.name): expected $expected, got $actual."
        }
        Write-Host "SHA-256 verified: $actual"

        $root = Join-Path $temp 'release'
        Expand-Archive -LiteralPath $zip -DestinationPath $root
        $installer = Join-Path $root 'install.ps1'
        if (-not (Test-Path -LiteralPath $installer)) {
            throw "install.ps1 is missing from $($zipAsset.name)."
        }

        return [pscustomobject]@{
            Temp      = $temp
            Exe       = Join-Path $root 'sigildns.exe'
            GuiExe    = Join-Path $root 'sigildns-gui.exe'
            Installer = $installer
        }
    }
    catch {
        Remove-Temp $temp
        throw
    }
}

function Invoke-Cli {
    param(
        [Parameter(Mandatory)] [string]   $Exe,
        [Parameter(Mandatory)] [string[]] $CliArgs
    )

    & $Exe @CliArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Sigil DNS $($CliArgs -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Invoke-WithRetry {
    param(
        [Parameter(Mandatory)] [scriptblock] $Action,
        [int] $TimeoutSeconds = 10
    )

    # Windows can keep an exe mapped for a short time after its process
    # exits (and an antivirus scan can hold it too), so replacing/removing it
    # immediately after Stop-Process can still fail with "being used by
    # another process".  Retry instead of relying on a fixed sleep.
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $reported = $false
    while ($true) {
        try {
            & $Action
            return
        }
        catch {
            if ((Get-Date) -ge $deadline) { throw }
            if (-not $reported) {
                Write-Host 'Waiting for the file to be released...'
                $reported = $true
            }
            Start-Sleep -Milliseconds 200
        }
    }
}

function Copy-InstallerForUninstall {
    # The Add/Remove Programs entry points at a copy of this script: the
    # downloaded temp directory is removed when the launcher exits, so the
    # uninstaller must live in the install directory.  A piped install has no
    # $PSCommandPath, so the caller passes the extracted release copy instead.
    param([string] $Source = $PSCommandPath)

    $destination = Join-Path $InstallDir 'install.ps1'
    if (-not $Source -or -not (Test-Path -LiteralPath $Source)) { return $false }
    if ([string]::Equals([IO.Path]::GetFullPath($Source), [IO.Path]::GetFullPath($destination), [StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    try {
        Invoke-WithRetry { Copy-Item -LiteralPath $Source -Destination $destination -Force -ErrorAction Stop }
        return $true
    }
    catch {
        Write-Warning "Could not copy the installer to '$destination': $($_.Exception.Message)"
        return $false
    }
}

function Stop-InstalledGui {
    param([Parameter(Mandatory)] [string] $GuiExe)

    # A tray host can run in another user's session; Get-Process only sees our
    # own processes, so enumerate Win32_Process machine-wide and match the path.
    $processIds = @()
    try {
        $processIds = @(Get-CimInstance Win32_Process -Filter "Name='sigildns-gui.exe'" -ErrorAction SilentlyContinue |
            Where-Object {
                $_.ExecutablePath -and
                [string]::Equals($_.ExecutablePath, $GuiExe, [StringComparison]::OrdinalIgnoreCase)
            } |
            ForEach-Object { $_.ProcessId })
    }
    catch {
        Write-Warning "Could not enumerate sigildns-gui.exe processes: $($_.Exception.Message)"
        return
    }
    if ($processIds.Count -eq 0) { return }

    foreach ($processId in $processIds) {
        Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue
    }

    # Wait (bounded) for the image locks to go away before the caller copies
    # over or removes the exe.
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline) {
        if (@(Get-Process -Id $processIds -ErrorAction SilentlyContinue).Count -eq 0) { return }
        Start-Sleep -Milliseconds 200
    }
}

function New-GuiShortcut {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Target
    )

    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($Path)
    $lnk.TargetPath = $Target
    $lnk.WorkingDirectory = $InstallDir
    $lnk.IconLocation = "$Target,0"
    $lnk.Description = 'Sigil DNS status window'
    $lnk.Save()
}

function Install-SigilDns {
    $exe = $exePath
    if (-not $exe) { $exe = Join-Path $PSScriptRoot 'sigildns.exe' }
    if (-not (Test-Path -LiteralPath $exe)) {
        throw "sigildns.exe not found at '$exe'. Pass -Source <path-to-exe>."
    }

    $exeDir = Split-Path -Parent $exe
    if (-not $exeDir) { $exeDir = (Get-Location).Path }
    $gui = $guiPath
    if (-not $gui) { $gui = Join-Path $exeDir 'sigildns-gui.exe' }

    $targetExe = Join-Path $InstallDir 'sigildns.exe'
    $guiExe = Join-Path $InstallDir 'sigildns-gui.exe'
    $existingService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue

    # Upgrade path: stop and remove any existing service (stop restores NRPT via
    # the service's own shutdown), then replace the binary.
    if ($null -ne $existingService) {
        Write-Host "Existing '$serviceName' service found; removing before upgrade..."

        if (Test-Path -LiteralPath $targetExe) {
            # Best-effort stop; a stopped/absent service returns non-zero, which
            # is fine because we remove it next.  Native stderr becomes a
            # terminating error under $ErrorActionPreference='Stop', so silence
            # it for this call only.
            $pref = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                & $targetExe service stop 2>$null | Out-Null
            }
            finally {
                $ErrorActionPreference = $pref
            }

            & $targetExe service uninstall
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to remove the existing '$serviceName' service (exit $LASTEXITCODE)."
            }
        }
        else {
            throw "'$serviceName' is registered but '$targetExe' is missing; remove it with 'sc.exe delete $serviceName' and re-run."
        }
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    Assert-NotReparsePoint -Path $InstallDir -Purpose 'install'
    Assert-NotReparsePoint -Path $DataDir -Purpose 'data'

    Write-Host "Installing $exe -> $targetExe"
    Invoke-WithRetry { Copy-Item -LiteralPath $exe -Destination $targetExe -Force -ErrorAction Stop }

    $guiInstalled = Test-Path -LiteralPath $gui
    if ($guiInstalled) {
        # A running GUI or windowless tray host (possibly in another user's
        # session) locks the installed exe.  Wait for it to release the image
        # before copying over it.
        Stop-InstalledGui -GuiExe $guiExe

        Write-Host "Installing $gui -> $guiExe"
        Invoke-WithRetry { Copy-Item -LiteralPath $gui -Destination $guiExe -Force -ErrorAction Stop }
    }
    else {
        Write-Warning "sigildns-gui.exe not found at '$gui'; installing the service + CLI only."
    }

    # Seed a default config if none exists (config init ACLs the file + dir).  An
    # existing config is left untouched.
    $configPath = Join-Path $DataDir 'config.yaml'
    if (-not (Test-Path -LiteralPath $configPath)) {
        Invoke-Cli -Exe $targetExe -CliArgs @('config', 'init')
    }

    # Belt-and-suspenders: the data dir holds config + state, which may contain
    # resolver ids.  Restrict it to SYSTEM + Administrators (inheritable).  Use
    # the locale-independent SID form (*S-1-5-18 = SYSTEM, *S-1-5-32-544 =
    # Administrators) so the grant does not depend on the OS display language.
    icacls $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' /grant:r '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to set ACLs on $DataDir (exit $LASTEXITCODE)."
    }

    Invoke-Cli -Exe $targetExe -CliArgs @('service', 'install')
    Invoke-Cli -Exe $targetExe -CliArgs @('service', 'start')

    if ($guiInstalled) {
        $shortcut = Join-Path (Join-Path $ProgramData 'Microsoft\Windows\Start Menu\Programs') 'Sigil DNS.lnk'
        New-GuiShortcut -Path $shortcut -Target $guiExe
        Write-Host "Created Start Menu shortcut: $shortcut"

        if ($DesktopShortcut) {
            $desktop = Join-Path $PublicDesktop 'Sigil DNS.lnk'
            New-GuiShortcut -Path $desktop -Target $guiExe
            Write-Host "Created Desktop shortcut: $desktop"
        }
    }

    # Add/Remove Programs entry.  Register it only once the uninstaller copy
    # exists; a broken UninstallString is worse than no entry at all.
    if (Copy-InstallerForUninstall -Source $installerSource) {
        try {
            $uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SigilDNS'
            $icon = if ($guiInstalled) { $guiExe } else { $targetExe }
            $uninstallString = '"' + $PowerShellExe + '" -NoProfile -ExecutionPolicy Bypass -File "' +
                (Join-Path $InstallDir 'install.ps1') + '" -Uninstall -Quiet'
            New-Item -Path $uninstallKey -Force | Out-Null
            Set-ItemProperty -Path $uninstallKey -Name DisplayName -Value 'Sigil DNS'
            Set-ItemProperty -Path $uninstallKey -Name Publisher -Value 'Sigil DNS'
            Set-ItemProperty -Path $uninstallKey -Name DisplayIcon -Value "$icon,0"
            Set-ItemProperty -Path $uninstallKey -Name InstallLocation -Value $InstallDir
            Set-ItemProperty -Path $uninstallKey -Name UninstallString -Value $uninstallString
            New-ItemProperty -Path $uninstallKey -Name NoModify -Value 1 -PropertyType DWord -Force | Out-Null
            New-ItemProperty -Path $uninstallKey -Name NoRepair -Value 1 -PropertyType DWord -Force | Out-Null
        }
        catch {
            Write-Warning "Could not register the Add/Remove Programs entry: $($_.Exception.Message)"
        }
    }
    else {
        Write-Warning 'Skipping the Add/Remove Programs entry: the installer is not available to copy for uninstall.'
    }

    Write-Host ''
    Write-Host 'Sigil DNS installed.'
    Write-Host "  Binary: $targetExe"
    if ($guiInstalled) {
        Write-Host "  GUI:    $guiExe (Start Menu > Sigil DNS)"
    }
    Write-Host "  Data:   $DataDir"
    Write-Host ''

    $addToPath = $AddToPath.IsPresent
    if (-not $Quiet -and -not $addToPath) {
        $addToPath = Confirm-Option -Question "Add '$InstallDir' to the system PATH (all users)?"
    }
    if ($addToPath) {
        try {
            if (Update-SystemPath -Entry $InstallDir) {
                Send-EnvironmentChange
                Write-Host "Added to PATH; open a new terminal to run 'sigildns'."
            }
            else {
                Write-Host "'$InstallDir' is already on PATH."
            }
        }
        catch {
            Write-Warning "Could not update PATH: $($_.Exception.Message)"
        }
    }

    if ($guiInstalled) {
        $openGui = $OpenGui.IsPresent
        if (-not $Quiet -and -not $openGui) {
            $openGui = Confirm-Option -Question 'Open Sigil DNS now?'
        }
        if ($openGui) {
            Start-Process -FilePath $guiExe
            Write-Host 'Opened Sigil DNS.'
        }
    }

    Write-Host ''
    Write-Host 'Next steps:'
    Write-Host "  1. Edit $configPath (pick a provider) or use the GUI"
    Write-Host "  2. $targetExe service stop; $targetExe service start   # apply"
    Write-Host ''
    Write-Host 'See config.example.yaml in the release zip for sample profiles.'
}

function Uninstall-SigilDns {
    $targetExe = Join-Path $InstallDir 'sigildns.exe'
    $existingService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue

    if (Test-Path -LiteralPath $targetExe) {
        # Stop first: the service's shutdown restores interception and releases
        # the single-instance lock.  Silence native stderr for this best-effort
        # call so it cannot become a terminating error under ErrorActionPreference.
        $pref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $targetExe service stop 2>$null | Out-Null
            $stopExit = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $pref
        }
        if ($stopExit -ne 0) {
            Write-Warning "'$serviceName' service stop returned exit $stopExit; restoring interception directly."
        }

        # Clear any dirty/leftover interception from a crashed run, now that the
        # lock is free.  This is the authoritative cleanup and is idempotent even
        # with no state file, so a failure here must abort before anything is
        # deleted.
        $pref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $targetExe restore 2>$null | Out-Null
            $restoreExit = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $pref
        }
        if ($restoreExit -ne 0) {
            throw "'$serviceName' restore failed with exit $restoreExit; interception could not be proven removed, so the install was left in place."
        }

        if ($null -ne $existingService) {
            & $targetExe service uninstall
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to remove the '$serviceName' service (exit $LASTEXITCODE)."
            }
        }
    }
    elseif ($null -ne $existingService) {
        throw "'$serviceName' is registered but '$targetExe' is missing; remove it with 'sc.exe delete $serviceName' and re-run."
    }
    else {
        Write-Host 'No installed Sigil DNS service or binary found.'
    }

    # Remove the GUI shortcuts (Start Menu + Desktop).
    foreach ($shortcut in @(
        (Join-Path (Join-Path $ProgramData 'Microsoft\Windows\Start Menu\Programs') 'Sigil DNS.lnk'),
        (Join-Path $PublicDesktop 'Sigil DNS.lnk')
    )) {
        if (Test-Path -LiteralPath $shortcut) {
            Remove-Item -Force -LiteralPath $shortcut
            Write-Host "Removed $shortcut"
        }
    }

    # Remove the logon task the tray autostart registers (ignore if absent).
    # The task name is machine-wide (root folder); the cmdlet also reaches a task
    # owned by another user when this runs elevated.
    try {
        Get-ScheduledTask -TaskName 'SigilDNS' -ErrorAction SilentlyContinue |
            Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    }
    catch {
        Write-Warning "Could not remove the 'SigilDNS' logon task: $($_.Exception.Message)"
    }

    # Remove the Add/Remove Programs entry (absent when the installer copy was
    # skipped at install time).
    Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SigilDNS' -Recurse -Force -ErrorAction SilentlyContinue

    # Remove the install dir from the system PATH if it was added.
    try {
        if (Update-SystemPath -Entry $InstallDir -Remove) {
            Send-EnvironmentChange
            Write-Host "Removed $InstallDir from PATH"
        }
    }
    catch {
        Write-Warning "Could not update PATH: $($_.Exception.Message)"
    }

    # Stop the tray host (a windowless sigildns-gui.exe process, possibly in
    # another user's session): it locks the exe, so the install directory cannot
    # be removed while it runs.  Wait for it to release the image first.
    Stop-InstalledGui -GuiExe (Join-Path $InstallDir 'sigildns-gui.exe')

    if (Test-Path -LiteralPath $InstallDir) {
        Invoke-WithRetry { Remove-Item -Recurse -Force -LiteralPath $InstallDir -ErrorAction Stop }
        Write-Host "Removed $InstallDir"
    }

    if ($RemoveData) {
        if (Test-Path -LiteralPath $DataDir) {
            Invoke-WithRetry { Remove-Item -Recurse -Force -LiteralPath $DataDir -ErrorAction Stop }
            Write-Host "Removed data directory $DataDir"
        }
    }
    else {
        Write-Host "Kept data directory $DataDir (pass -RemoveData to delete config and state)."
    }

    Write-Host 'Sigil DNS uninstalled.'
}

# A copy next to the binaries installs those; the piped one-liner (or a script
# saved by itself) has no local payload and fetches the latest release.
$here = $null
if ($PSCommandPath) { $here = Split-Path -Parent $PSCommandPath }
$exePath = $Source
$guiPath = $GuiSource
if (-not $exePath -and $here) {
    $sibling = Join-Path $here 'sigildns.exe'
    if (Test-Path -LiteralPath $sibling) {
        $exePath = $sibling
        if (-not $guiPath) { $guiPath = Join-Path $here 'sigildns-gui.exe' }
    }
}
$hasLocalPayload = [bool]$exePath

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    if ($hasLocalPayload) {
        if (-not $PSCommandPath) {
            throw 'Run install.ps1 as a file (not through iex) when using -Source.'
        }

        # Relaunch through UAC, forwarding the caller's parameters verbatim, so
        # the menu appears in an elevated window.
        $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass')
        if (-not $Quiet) { $relaunch += '-NoExit' }
        $relaunch += @('-File', "`"$PSCommandPath`"")
        foreach ($name in @('Install', 'Uninstall', 'RemoveData', 'DesktopShortcut', 'Quiet', 'AddToPath', 'OpenGui', 'Source', 'GuiSource', 'InstallDir', 'DataDir')) {
            if (-not $PSBoundParameters.ContainsKey($name)) { continue }
            $value = $PSBoundParameters[$name]
            if ($value -is [switch]) {
                if ($value.IsPresent) { $relaunch += "-$name" }
            }
            else {
                $relaunch += "-$name"
                $relaunch += "`"$value`""
            }
        }
        $proc = $null
        try {
            if ($Quiet) {
                # Unattended: wait so the caller sees the real exit code.
                $proc = Start-Process $PowerShellExe -Verb RunAs -PassThru -Wait -ArgumentList $relaunch
            }
            else {
                Start-Process $PowerShellExe -Verb RunAs -ArgumentList $relaunch
            }
        }
        catch {
            if ($Quiet) { throw }
            Write-Host "Elevation was cancelled or refused: $($_.Exception.Message)" -ForegroundColor Red
            return
        }
        if ($Quiet -and $null -ne $proc -and $null -ne $proc.ExitCode -and $proc.ExitCode -ne 0) {
            throw "Installer failed with exit code $($proc.ExitCode)."
        }
        return
    }

    # Remote: download and verify first, then run the extracted copy elevated.
    # -Wait keeps the download alive until the installer finishes.
    $release = Get-LatestRelease
    try {
        # Forward only what the caller chose: with no switch the elevated copy
        # shows the Install / Uninstall menu.
        $flags = @()
        if ($Install) { $flags += '-Install' }
        if ($Uninstall) { $flags += '-Uninstall' }
        if ($RemoveData) { $flags += '-RemoveData' }
        if ($DesktopShortcut) { $flags += '-DesktopShortcut' }

        if ($Quiet) { $flags += '-Quiet' }
        if ($AddToPath) { $flags += '-AddToPath' }
        if ($OpenGui) { $flags += '-OpenGui' }

        foreach ($name in @('InstallDir', 'DataDir')) {
            if ($PSBoundParameters.ContainsKey($name)) {
                $flags += "-$name"
                $flags += "'" + $PSBoundParameters[$name].Replace("'", "''") + "'"
            }
        }

        # The launcher keeps the window open only on failure so the error is
        # readable; -Quiet must not wait for a keypress.
        $launcher = Join-Path $release.Temp 'run-installer.ps1'
        $escapedInstaller = $release.Installer.Replace("'", "''")
        $pause = if (-not $Quiet) { "    Read-Host 'Press Enter to close'" }
        @"
try {
    & '$escapedInstaller' $($flags -join ' ')
}
catch {
    Write-Host `$_.Exception.Message -ForegroundColor Red
$pause
    exit 1
}
"@ | Set-Content -LiteralPath $launcher -Encoding utf8

        Write-Host 'Requesting administrator rights (UAC)...'
        try {
            $proc = Start-Process -FilePath $PowerShellExe -Verb RunAs -PassThru -Wait `
                -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$launcher`"")
        }
        catch {
            throw "Elevation was cancelled or refused: $($_.Exception.Message)"
        }
        if ($null -ne $proc -and $null -ne $proc.ExitCode -and $proc.ExitCode -ne 0) {
            throw "Installer failed with exit code $($proc.ExitCode)."
        }
    }
    finally {
        Remove-Temp $release.Temp
    }
    return
}

$doInstall = $Install.IsPresent
$doUninstall = $Uninstall.IsPresent

if (-not $doInstall -and -not $doUninstall) {
    if ($Quiet -or -not (Test-Interactive)) {
        # Unattended (quiet, CI, service): install.
        $doInstall = $true
    }
    else {
        Write-Host @'
 ____ ___ ____ ___ _       ____  _   _ ____
/ ___|_ _/ ___|_ _| |     |  _ \| \ | / ___|
\___ \| | |  _ | || |     | | | |  \| \___ \
 ___) | | |_| || || |___  | |_| | |\  |___) |
|____/___\____|___|_____| |____/|_| \_|____/
'@
        Write-Host ''
        Write-Host 'Sigil DNS setup'
        Write-Host 'System-wide encrypted DNS for Windows 11.'
        Write-Host ''
        Write-Host '  1. Install or upgrade'
        Write-Host '  2. Uninstall'
        Write-Host '  3. Exit'
        switch ((Read-Host 'Choose 1, 2 or 3').Trim()) {
            '1' { $doInstall = $true }
            '2' { $doUninstall = $true }
            default {
                Write-Host 'Nothing changed.'
                return
            }
        }
        Write-Host ''
    }
}

$temp = $null
# Where the uninstaller copy comes from: this file, or the extracted release
# copy when the script arrived through iex.
$installerSource = $PSCommandPath
try {
    if ($doInstall -and -not $hasLocalPayload) {
        $release = Get-LatestRelease
        $temp = $release.Temp
        $exePath = $release.Exe
        $guiPath = $release.GuiExe
        # The release always ships the unified installer, which handles
        # -Uninstall/-Quiet, so it can be the registered UninstallString.
        $installerSource = $release.Installer
    }

    if ($doInstall) {
        Install-SigilDns
    }
    else {
        Uninstall-SigilDns
    }
}
finally {
    if ($temp) { Remove-Temp $temp }
}
