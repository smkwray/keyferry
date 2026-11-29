param(
    [Parameter(Mandatory = $true)]
    [string]$ControllerExecutable,
    [Parameter(Mandatory = $true)]
    [string]$DaemonExecutable,
    [Parameter(Mandatory = $true)]
    [string]$PairingExecutable,
    [Parameter(Mandatory = $true)]
    [string]$CliExecutable,
    # Omit to install the programs only; the app then authorizes this computer.
    [string]$InstallationDirectory,
    [ValidatePattern('^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$')]
    [string]$RevokeDevice,
    [string]$RetirementDirectory,
    [string[]]$LanInterface = @(),
    # On by default; off makes the controller Wi-Fi/Tailscale-only.
    [ValidateSet('off', 'auto')]
    [string]$Bluetooth = 'auto',
    [ValidateSet('Plan', 'Apply', 'Verify')]
    [string]$Mode = 'Plan'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$taskName = 'Keyferry Desktop'
$legacyTaskName = 'Keyferry Gateway'
$programRoot = Join-Path $env:LOCALAPPDATA 'Programs\Keyferry'
$stateRoot = Join-Path $env:LOCALAPPDATA 'keyferry'
$installedController = Join-Path $programRoot 'keyferry.exe'
$installedDaemon = Join-Path $programRoot 'keyferryd.exe'
$installedPairing = Join-Path $programRoot 'keyferry-pairing.exe'
$installedCli = Join-Path $programRoot 'keyctl.exe'
$installedInstallation = Join-Path $stateRoot 'installation'
$shortcutPath = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Keyferry.lnk'
$currentAccount = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
# A program-only refresh preserves the installed transport selection unless explicitly changed.
$preserveTransport = [string]::IsNullOrWhiteSpace($InstallationDirectory) -or $RevokeDevice
if ($preserveTransport -or -not $PSBoundParameters.ContainsKey('RetirementDirectory')) {
    $existingTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($null -ne $existingTask) {
        $existingActions = @($existingTask.Actions)
        if ($existingActions.Count -ne 1 -or $existingActions[0].Execute -ine $installedDaemon) {
            throw 'Cannot preserve settings from an unrecognized installed controller task.'
        }
        $installedArguments = $existingActions[0].Arguments
        if ($preserveTransport -and -not $PSBoundParameters.ContainsKey('LanInterface')) {
            $LanInterface = @([regex]::Matches($installedArguments, '--lan-interface "([^"\r\n]+)"') |
                ForEach-Object { $_.Groups[1].Value })
            if ($LanInterface.Count -eq 0) { throw 'Installed LAN settings are missing.' }
        }
        if ($preserveTransport -and -not $PSBoundParameters.ContainsKey('Bluetooth')) {
            $Bluetooth = [regex]::Match($installedArguments, '--bluetooth (auto|off)').Groups[1].Value
            if (-not $Bluetooth) { throw 'Installed Bluetooth settings are missing.' }
        }
        if (-not $PSBoundParameters.ContainsKey('RetirementDirectory')) {
            $RetirementDirectory = [regex]::Match($installedArguments, '--retirement-directory "([^"\r\n]+)"').Groups[1].Value
        }
    }
}
$selectedLanInterfaces = [Collections.Generic.List[string]]::new()
$seenLanInterfaces = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($name in @($LanInterface)) {
    if ([string]::IsNullOrWhiteSpace($name) -or
        $name -notmatch '^[\p{L}\p{N}][\p{L}\p{N} ._()-]{0,127}$' -or
        -not $seenLanInterfaces.Add($name)) {
        throw 'Each LAN interface name must be nonempty, unique, and contain only letters, numbers, spaces, dots, underscores, parentheses, or hyphens.'
    }
    $selectedLanInterfaces.Add($name)
}
# Default: listen for sticks on every active private home/office network the computer joins.
if ($selectedLanInterfaces.Count -eq 0) {
    $selectedLanInterfaces.Add('auto')
} elseif ($selectedLanInterfaces.Count -gt 1 -and $selectedLanInterfaces.Contains('auto')) {
    throw 'LAN interface auto cannot be combined with named interfaces.'
}
$lanArguments = @($selectedLanInterfaces | ForEach-Object { "--lan-interface `"$_`"" }) -join ' '
$expectedArguments = "--installation `"$installedInstallation`""
if ($lanArguments.Length -gt 0) {
    $expectedArguments += " $lanArguments"
}
$expectedArguments += " --bluetooth $Bluetooth"
function Format-RetirementDirectoryArgument {
    param([string]$Path)
    $Path = [IO.Path]::TrimEndingDirectorySeparator($Path)
    # A final backslash would escape the closing quote in Windows argv parsing.
    if ($Path.EndsWith('\')) { return "${Path}." }
    return $Path
}

if ($RetirementDirectory) {
    if ($RetirementDirectory -match '["\r\n]' -or -not [IO.Path]::IsPathFullyQualified($RetirementDirectory) -or
        -not (Test-Path -LiteralPath $RetirementDirectory -PathType Container)) {
        throw 'RetirementDirectory must be an existing absolute directory.'
    }
    $RetirementDirectory = (Get-Item -LiteralPath $RetirementDirectory).FullName
    $retirementArgument = Format-RetirementDirectoryArgument $RetirementDirectory
    $expectedArguments += " --retirement-directory `"$retirementArgument`""
}

function Get-AccountSid {
    param([string]$Account)

    try {
        $identity = [Security.Principal.NTAccount]::new($Account)
        return $identity.Translate([Security.Principal.SecurityIdentifier]).Value
    } catch {
        return $null
    }
}

function Test-PrivateIPv4 {
    param([Net.IPAddress]$Address)

    $bytes = $Address.GetAddressBytes()
    return $bytes.Length -eq 4 -and (
        $bytes[0] -eq 10 -or
        ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
        ($bytes[0] -eq 192 -and $bytes[1] -eq 168)
    )
}

function Get-RequiredFile {
    param([string]$Path, [string]$Label)

    $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        throw "$Label is missing."
    }
    return $resolved
}

function Get-TreeHash {
    param([string]$Root)

    $resolved = (Resolve-Path -LiteralPath $Root -ErrorAction Stop).Path.TrimEnd('\')
    if (-not (Test-Path -LiteralPath $resolved -PathType Container)) {
        throw 'Installation credentials are missing.'
    }
    $entries = @(Get-ChildItem -LiteralPath $resolved -Force | Where-Object {
        $_.Name -cne '.retirement-floor' -and $_.Name -cnotlike '.local-retirement-*'
    } | ForEach-Object {
        $_
        if ($_.PSIsContainer) { Get-ChildItem -LiteralPath $_.FullName -Recurse -Force }
    })
    $files = @($entries | Where-Object { -not $_.PSIsContainer } | Sort-Object FullName)
    if ($files.Count -eq 0 -or $files.Count -gt 64) {
        throw 'Installation credential file count is invalid.'
    }
    if ($entries | Where-Object {
        ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
    }) {
        throw 'Installation credentials must not contain links or reparse points.'
    }
    $total = ($files | Measure-Object -Property Length -Sum).Sum
    if ($total -gt 262144) {
        throw 'Installation credentials exceed their bounded size.'
    }
    $records = $files | ForEach-Object {
        $relative = $_.FullName.Substring($resolved.Length).TrimStart('\')
        "$relative`t$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash)"
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($records -join "`n"))
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '')
    } finally {
        $sha.Dispose()
    }
}

function Test-ProgramRollbackAllowed {
    param([bool]$MayHaveServed, [string]$Installation)
    if ($MayHaveServed) { return $false }
    $journal = Join-Path (Split-Path -Parent $Installation) 'device-retirements'
    return -not ((Get-ChildItem -LiteralPath $journal -Filter '*.retirement.json' -File -Force -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath (Join-Path $Installation '.retirement-floor')) -or
        (Get-ChildItem -LiteralPath $Installation -Filter '.local-retirement-*' -Force -ErrorAction SilentlyContinue))
}

function Stop-InstalledProcess {
    param([string]$Name, [string]$ExactPath)

    $processes = @(Get-Process $Name -ErrorAction SilentlyContinue | Where-Object {
        try { $_.Path -eq $ExactPath } catch { $false }
    })
    if ($processes.Count -eq 0) { return }
    $processes | Stop-Process -Force
    $processes | Wait-Process -Timeout 10 -ErrorAction Stop
}

function Test-InstalledDaemonProcess {
    param([object]$process)

    if ($null -eq $process -or
        $process.ExecutablePath -ine $installedDaemon -or
        [string]::IsNullOrWhiteSpace($process.CommandLine)) {
        return $false
    }
    return $process.CommandLine.Contains($expectedArguments)
}

function Get-InstalledDaemonProcessId {
    $listeners = @(Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 `
        -LocalPort 8042 -ErrorAction SilentlyContinue)
    foreach ($listener in $listeners) {
        $process = Get-CimInstance Win32_Process `
            -Filter "ProcessId=$($listener.OwningProcess)" -ErrorAction SilentlyContinue
        if (Test-InstalledDaemonProcess $process) {
            return [int]$listener.OwningProcess
        }
    }
    return $null
}

# An unauthorized daemon waits for credentials without listeners, so only its command identifies it.
function Get-InstalledDaemonCommandProcessId {
    $processes = @(Get-CimInstance Win32_Process -Filter "Name='keyferryd.exe'" `
        -ErrorAction SilentlyContinue)
    foreach ($process in $processes) {
        if (Test-InstalledDaemonProcess $process) {
            return [int]$process.ProcessId
        }
    }
    return $null
}

function Test-KnownLegacyTask {
    param([object]$Task)

    $actions = @($Task.Actions)
    if ($actions.Count -ne 1 -or
        $actions[0].Execute -ine $installedDaemon -or
        $actions[0].WorkingDirectory -ine $programRoot -or
        (Get-AccountSid $Task.Principal.UserId) -ne $currentSid -or
        $Task.Principal.LogonType -ne 'Interactive' -or
        $Task.Principal.RunLevel -ne 'Limited') {
        return $false
    }
    $legacyConfig = Join-Path $stateRoot 'gateway\runtime.json'
    $pattern = '^--config "' + [Regex]::Escape($legacyConfig) +
        '" --ble --tailnet-address 100\.(?:[0-9]{1,3}\.){2}[0-9]{1,3} --tailnet-port 18043$'
    return $actions[0].Arguments -match $pattern
}

function Restore-InstalledFile {
    param(
        [string]$Backup,
        [string]$Destination,
        [bool]$Existed
    )

    if ($Existed) {
        Copy-Item -LiteralPath $Backup -Destination $Destination -Force
    } elseif (Test-Path -LiteralPath $Destination) {
        Remove-Item -LiteralPath $Destination -Force
    }
}

function Protect-OwnerOnly {
    param([string]$Path)

    # Replace the whole DACL with one protected entry for the current user (icacls /grant:r would
    # keep other principals' explicit entries), then make every descendant inherit only that.
    # A link or junction would take its target outside both the reset and the check, so none
    # is accepted anywhere in the tree.
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $items = @(Get-Item -LiteralPath $Path -Force) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)
    $linked = @($items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })
    if ($linked.Count -gt 0) {
        throw "Refusing to protect ${Path}: $($linked[0].FullName) is a link or junction."
    }
    # Limit: this repairs the tree in place by path. An account that can already write under the
    # user's profile while it runs can replace a directory or ancestor mid-walk, evade the checks
    # below and keep that ability afterwards; such an account could equally replace the
    # installed programs. Against every other account, the result is owner-only.
    Set-AccessRules $Path "D:PAI(A;OICI;FA;;;$sid)"
    Get-ChildItem -LiteralPath $Path -Recurse -Force | ForEach-Object {
        # /L acts on a link itself, never its target, if one appears during the walk.
        & icacls.exe $_.FullName /reset /L /q | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Could not protect $($_.FullName) for the current user."
        }
    }
    # Final check: every entry reached by this walk must be owner-only and not a link or
    # junction. (It cannot see a replacement made and undone mid-walk by an account outside the
    # limit above.)
    foreach ($item in @(Get-Item -LiteralPath $Path -Force) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to protect ${Path}: $($item.FullName) is a link or junction."
        }
        $others = (Get-Acl -LiteralPath $item.FullName).Access | Where-Object {
            $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $sid
        }
        if ($others) {
            throw "Could not protect $($item.FullName) for the current user."
        }
    }
}

function Set-AccessRules {
    param(
        [string]$Path,
        [string]$AccessSddl
    )

    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetSecurityDescriptorSddlForm(
        $AccessSddl,
        [Security.AccessControl.AccessControlSections]::Access
    )
    $directory = [IO.DirectoryInfo]::new($Path)
    [IO.FileSystemAclExtensions]::SetAccessControl($directory, $security)
}

function Install-FileWithRollback {
    param([string]$Staged, [string]$Destination)

    $previous = "$Destination.previous"
    # A running program (e.g. an agent's `keyctl mcp`) keeps its old image locked: Windows allows
    # renaming it but not deleting it. Set it aside and clean up stale copies when they unlock.
    Get-ChildItem -LiteralPath (Split-Path -Parent $Destination) -Filter "$(Split-Path -Leaf $Destination).stale-*" -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $previous) {
        try {
            Remove-Item -LiteralPath $previous -Force -ErrorAction Stop
        } catch {
            Move-Item -LiteralPath $previous -Destination "$Destination.stale-$([DateTime]::UtcNow.Ticks)"
        }
    }
    if (Test-Path -LiteralPath $Destination) {
        Move-Item -LiteralPath $Destination -Destination $previous
    }
    try {
        Move-Item -LiteralPath $Staged -Destination $Destination
    } catch {
        if ((-not (Test-Path -LiteralPath $Destination)) -and
            (Test-Path -LiteralPath $previous)) {
            Move-Item -LiteralPath $previous -Destination $Destination
        }
        throw
    }
}

function Get-InstallationGeneration {
    param([string]$Root)
    $generation = & $sourcePairing installation-generation --input $Root
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the selected credential generation.' }
    return $generation
}

$sourceController = Get-RequiredFile $ControllerExecutable 'Controller executable'
$sourceDaemon = Get-RequiredFile $DaemonExecutable 'Daemon executable'
$sourcePairing = Get-RequiredFile $PairingExecutable 'Pairing helper'
$sourceCli = Get-RequiredFile $CliExecutable 'Agent CLI'
$programOnly = [string]::IsNullOrWhiteSpace($InstallationDirectory)
$sourceInstallation = $null
$sourceInstallationHash = if (Test-Path -LiteralPath $installedInstallation -PathType Container) {
    'existing credentials unchanged'
} else {
    'authorize this computer in the Keyferry app'
}
if (-not $programOnly) {
    $sourceInstallation = (Resolve-Path -LiteralPath $InstallationDirectory -ErrorAction Stop).Path.TrimEnd('\')
    if ($Mode -ne 'Apply') {
        $sourceInstallationHash = Get-TreeHash (Get-InstallationGeneration $sourceInstallation)
        & $sourcePairing validate-installation --input $sourceInstallation | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Installation credential validation failed.' }
    }
}
if ($RevokeDevice -and $Mode -eq 'Plan') {
    if ($programOnly) {
        & $sourcePairing plan-installation-revocation --input $installedInstallation --device $RevokeDevice | Out-Null
    } else {
        & $sourcePairing validate-installation-revocation --existing $installedInstallation `
            --candidate $sourceInstallation --device $RevokeDevice | Out-Null
    }
    if ($LASTEXITCODE -ne 0) { throw 'Device revocation validation failed.' }
}

$controllerHash = (Get-FileHash -LiteralPath $sourceController -Algorithm SHA256).Hash
$daemonHash = (Get-FileHash -LiteralPath $sourceDaemon -Algorithm SHA256).Hash
$pairingHash = (Get-FileHash -LiteralPath $sourcePairing -Algorithm SHA256).Hash
$cliHash = (Get-FileHash -LiteralPath $sourceCli -Algorithm SHA256).Hash
$detectedLegacyTask = Get-ScheduledTask -TaskName $legacyTaskName -ErrorAction SilentlyContinue
if ($null -ne $detectedLegacyTask -and -not (Test-KnownLegacyTask $detectedLegacyTask)) {
    throw "A task named '$legacyTaskName' exists but is not the recognized legacy Keyferry gateway."
}

if ($Mode -eq 'Plan') {
    [pscustomobject]@{
        Role = 'desktop-and-nearby-gateway'
        Account = $currentAccount
        Controller = $installedController
        ControllerSHA256 = $controllerHash
        Daemon = $installedDaemon
        DaemonSHA256 = $daemonHash
        PairingHelper = $installedPairing
        PairingHelperSHA256 = $pairingHash
        AgentCLI = $installedCli
        AgentCLISHA256 = $cliHash
        Installation = $installedInstallation
        InstallationTreeSHA256 = $sourceInstallationHash
        DaemonArguments = $expectedArguments
        DaemonRuns = 'at user login, independently of the desktop app'
        LanInterfaces = @($selectedLanInterfaces)
        LegacyGatewayRetirement = if ($null -ne $detectedLegacyTask) {
            'after successful Apply'
        } else {
            'not present'
        }
    }
    exit 0
}

$legacyTask = $detectedLegacyTask
$restoreLegacyTask = $false
$applyStarted = $false
$applySucceeded = $false
$rollbackRoot = $null
$desktopTaskBefore = $null
$desktopTaskXml = $null
$desktopTaskWasRunning = $false
$hadController = $false
$hadDaemon = $false
$hadPairing = $false
$hadCli = $false
$generationBefore = $null
$credentialCommitAttempted = $false
$newServiceMayHaveRun = $false
$hadShortcut = $false
$installMutex = $null
$ownsInstallMutex = $false
try {
if ($Mode -eq 'Apply') {
    $installMutex = [Threading.Mutex]::new($false, "Global\KeyferryControllerInstall-$currentSid")
    try {
        $ownsInstallMutex = $installMutex.WaitOne(0)
    } catch [Threading.AbandonedMutexException] {
        $ownsInstallMutex = $true
    }
    if (-not $ownsInstallMutex) { throw 'Another Keyferry installation is already in progress.' }

    if (Test-Path -LiteralPath $installedInstallation) {
        $generationBefore = Get-InstallationGeneration $installedInstallation
    } elseif (Test-Path -LiteralPath "$installedInstallation.previous") {
        throw 'A previous installer left an incomplete credential update. Keep this controller offline and recover its credentials before retrying.'
    }

    $desktopTaskBefore = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($null -ne $desktopTaskBefore) {
        $desktopTaskXml = Export-ScheduledTask -TaskName $taskName
        $desktopTaskWasRunning = $desktopTaskBefore.State -eq 'Running'
    }
    $hadController = Test-Path -LiteralPath $installedController -PathType Leaf
    $hadDaemon = Test-Path -LiteralPath $installedDaemon -PathType Leaf
    $hadPairing = Test-Path -LiteralPath $installedPairing -PathType Leaf
    $hadCli = Test-Path -LiteralPath $installedCli -PathType Leaf
    $hadShortcut = Test-Path -LiteralPath $shortcutPath -PathType Leaf
    $rollbackRoot = Join-Path ([IO.Path]::GetTempPath()) `
        ('.keyferry-desktop-rollback-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $rollbackRoot | Out-Null
    if ($hadController) { Copy-Item -LiteralPath $installedController -Destination (Join-Path $rollbackRoot 'keyferry.exe') }
    if ($hadDaemon) { Copy-Item -LiteralPath $installedDaemon -Destination (Join-Path $rollbackRoot 'keyferryd.exe') }
    if ($hadPairing) { Copy-Item -LiteralPath $installedPairing -Destination (Join-Path $rollbackRoot 'keyferry-pairing.exe') }
    if ($hadCli) { Copy-Item -LiteralPath $installedCli -Destination (Join-Path $rollbackRoot 'keyctl.exe') }
    if ($hadShortcut) { Copy-Item -LiteralPath $shortcutPath -Destination (Join-Path $rollbackRoot 'Keyferry.lnk') }
    $applyStarted = $true

    if ($null -ne $legacyTask) {
        $restoreLegacyTask = $legacyTask.State -eq 'Running'
        Stop-ScheduledTask -TaskName $legacyTaskName -ErrorAction SilentlyContinue
    }

    if ($null -ne $desktopTaskBefore) {
        # Prevent the desktop app or CLI from starting a reader of the old grants
        # while the service is being replaced.
        Disable-ScheduledTask -TaskName $taskName | Out-Null
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    }
    Stop-InstalledProcess -Name 'keyferry' -ExactPath $installedController
    Stop-InstalledProcess -Name 'keyferryd' -ExactPath $installedDaemon

    New-Item -ItemType Directory -Force -Path $programRoot, $stateRoot | Out-Null
    $stageRoot = Join-Path $programRoot ('.desktop-install-' + [Guid]::NewGuid().ToString('N'))
    if ((Split-Path -Parent $stageRoot) -cne $programRoot) {
        throw 'Desktop staging path escaped the program directory.'
    }
    New-Item -ItemType Directory -Path $stageRoot | Out-Null
    try {
        $stagedController = Join-Path $stageRoot 'keyferry.exe'
        $stagedDaemon = Join-Path $stageRoot 'keyferryd.exe'
        $stagedPairing = Join-Path $stageRoot 'keyferry-pairing.exe'
        $stagedCli = Join-Path $stageRoot 'keyctl.exe'
        Copy-Item -LiteralPath $sourceController -Destination $stagedController
        Copy-Item -LiteralPath $sourceDaemon -Destination $stagedDaemon
        Copy-Item -LiteralPath $sourcePairing -Destination $stagedPairing
        Copy-Item -LiteralPath $sourceCli -Destination $stagedCli
        if ((Get-FileHash -LiteralPath $stagedController -Algorithm SHA256).Hash -cne $controllerHash -or
            (Get-FileHash -LiteralPath $stagedDaemon -Algorithm SHA256).Hash -cne $daemonHash -or
            (Get-FileHash -LiteralPath $stagedPairing -Algorithm SHA256).Hash -cne $pairingHash -or
            (Get-FileHash -LiteralPath $stagedCli -Algorithm SHA256).Hash -cne $cliHash) {
            throw 'Staged desktop files do not match their source hashes.'
        }
        Install-FileWithRollback $stagedController $installedController
        Install-FileWithRollback $stagedDaemon $installedDaemon
        Install-FileWithRollback $stagedPairing $installedPairing
        Install-FileWithRollback $stagedCli $installedCli
    } finally {
        if (Test-Path -LiteralPath $stageRoot) {
            if ((Split-Path -Parent (Resolve-Path -LiteralPath $stageRoot).Path) -cne $programRoot) {
                throw 'Refusing to remove an unexpected staging directory.'
            }
            Remove-Item -LiteralPath $stageRoot -Recurse -Force
        }
    }

    Protect-OwnerOnly $programRoot
    Protect-OwnerOnly $stateRoot

    if (-not $programOnly -or $RevokeDevice) {
        $credentialArgs = @('apply-installation-update', '--existing', $installedInstallation)
        if (-not $programOnly) { $credentialArgs += @('--candidate', $sourceInstallation) }
        if ($RevokeDevice) { $credentialArgs += @('--device', $RevokeDevice) }
        $credentialCommitAttempted = $true
        & $installedPairing @credentialArgs | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'The credential update could not be applied.' }
    }

    # The GUI-subsystem daemon runs directly, without a console or shell wrapper.
    # Interactive logon retains Bluetooth access; IgnoreNew prevents duplicate task runs.
    $action = New-ScheduledTaskAction -Execute $installedDaemon -Argument $expectedArguments -WorkingDirectory $programRoot
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentAccount
    $principal = New-ScheduledTaskPrincipal -UserId $currentAccount -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Hidden `
        -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    # An enabled login task can run even before the installer starts it explicitly.
    $newServiceMayHaveRun = $true
    Register-ScheduledTask -TaskName $taskName -Action $action `
        -Principal $principal -Settings $settings -Trigger $trigger `
        -Description 'Keyferry always-on user-login controller: local control, nearby gateway, and authenticated tailnet route' `
        -Force | Out-Null

    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $installedController
    $shortcut.WorkingDirectory = $programRoot
    $shortcut.IconLocation = "$installedController,0"
    $shortcut.Save()


}

$task = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
$action = @($task.Actions)
if ($action.Count -ne 1 -or $action[0].Execute -cne $installedDaemon -or
    $action[0].Arguments -cne $expectedArguments -or
    $action[0].WorkingDirectory -cne $programRoot) {
    throw 'Scheduled daemon action does not match the desktop installation.'
}
if ((Get-AccountSid $task.Principal.UserId) -ne $currentSid -or
    $task.Principal.LogonType -ne 'Interactive' -or
    $task.Principal.RunLevel -ne 'Limited') {
    throw 'Scheduled daemon ownership does not match the desktop installation.'
}
$triggers = @($task.Triggers | Where-Object { $null -ne $_ })
if ($triggers.Count -ne 1 -or $triggers[0].CimClass.CimClassName -ne 'MSFT_TaskLogonTrigger' -or
    (Get-AccountSid $triggers[0].UserId) -ne $currentSid -or
    -not $triggers[0].Enabled -or -not $task.Settings.Hidden -or
    $task.Settings.RestartCount -ne 999 -or $task.Settings.RestartInterval -ne 'PT1M' -or
    $task.Settings.ExecutionTimeLimit -ne 'PT0S' -or
    $task.Settings.MultipleInstances -ne 'IgnoreNew') {
    throw 'The scheduled daemon must start at this user login, run hidden, and restart on failure.'
}
if ((Get-FileHash -LiteralPath $installedController -Algorithm SHA256).Hash -cne $controllerHash -or
    (Get-FileHash -LiteralPath $installedDaemon -Algorithm SHA256).Hash -cne $daemonHash -or
    (Get-FileHash -LiteralPath $installedPairing -Algorithm SHA256).Hash -cne $pairingHash -or
    (Get-FileHash -LiteralPath $installedCli -Algorithm SHA256).Hash -cne $cliHash) {
    throw 'Installed desktop binaries do not match the requested release.'
}
if ($Mode -eq 'Verify' -and -not $programOnly -and
    (Get-TreeHash (Get-InstallationGeneration $installedInstallation)) -cne $sourceInstallationHash) {
    throw 'Installed identity does not match the requested installation credentials.'
}
$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcutPath)
if ($shortcut.TargetPath -cne $installedController -or $shortcut.WorkingDirectory -cne $programRoot) {
    throw 'The Keyferry shortcut does not match the desktop installation.'
}
# Apply starts the controller immediately; Verify also starts a stopped service and leaves it running.
# Before authorization the daemon waits without listeners, identified by its exact command.
if ($RevokeDevice) {
    & $installedPairing verify-installation-revoked --input $installedInstallation --device $RevokeDevice
    if ($LASTEXITCODE -ne 0) { throw 'The installed device grant has not been retired.' }
}
$authorized = $false
$hasInstallation = $false
if (Test-Path -LiteralPath $installedInstallation) {
    $installationStatus = & $installedPairing installation-status --input $installedInstallation
    if ($LASTEXITCODE -ne 0) { throw 'Could not verify the installed credentials.' }
    $authorized = $installationStatus -ceq 'ready'
    $hasInstallation = $true
}
if ($task.State -ne 'Running') {
    Start-ScheduledTask -TaskName $taskName
}
$deadline = [DateTime]::UtcNow.AddSeconds(10)
do {
    $daemonProcessId = if ($hasInstallation) {
        Get-InstalledDaemonProcessId
    } else {
        Get-InstalledDaemonCommandProcessId
    }
    if ($null -ne $daemonProcessId -and
        (Get-ScheduledTask -TaskName $taskName).State -eq 'Running') { break }
    $daemonProcessId = $null
    Start-Sleep -Milliseconds 250
} while ([DateTime]::UtcNow -lt $deadline)
if ($null -eq $daemonProcessId) {
    if ($hasInstallation) {
        throw 'The installed daemon did not open its loopback control listener.'
    }
    throw 'The scheduled task did not run the installed daemon with its expected arguments.'
}
if ($RevokeDevice) {
    & $installedCli verify-retirement $RevokeDevice
    if ($LASTEXITCODE -ne 0) { throw 'The running service did not report this retirement.' }
}
if ($hasInstallation -and -not $authorized) {
    if (Get-NetTCPConnection -State Listen -OwningProcess $daemonProcessId -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -ne '127.0.0.1' -or $_.LocalPort -ne 8042 }) {
        throw 'An installation without device grants still has a device or remote listener.'
    }
}
if ($authorized) {
    if ($selectedLanInterfaces.Contains('auto')) {
        $autoListener = Get-NetTCPConnection -State Listen -LocalPort 7443 `
            -ErrorAction SilentlyContinue | Where-Object {
                $_.OwningProcess -eq $daemonProcessId -and
                (Test-PrivateIPv4 ([Net.IPAddress]$_.LocalAddress))
            }
        if ($null -eq $autoListener) {
            throw 'Automatic LAN selection opened no private-network device listener.'
        }
    }
    foreach ($name in @($selectedLanInterfaces | Where-Object { $_ -ne 'auto' })) {
        $interfaceAddresses = @(Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 `
            -AddressState Preferred -ErrorAction SilentlyContinue | Where-Object {
                $_.PrefixLength -ge 1 -and $_.PrefixLength -le 30 -and
                (Test-PrivateIPv4 ([Net.IPAddress]$_.IPAddress))
            })
        if ($interfaceAddresses.Count -eq 0) {
            throw "Selected LAN interface has no active private IPv4 broadcast subnet: $name"
        }
        foreach ($interfaceAddress in $interfaceAddresses) {
            $listener = Get-NetTCPConnection -State Listen -LocalAddress $interfaceAddress.IPAddress `
                -LocalPort 7443 -ErrorAction SilentlyContinue | Where-Object {
                    $_.OwningProcess -eq $daemonProcessId
                }
            if ($null -eq $listener) {
                throw "Selected LAN interface did not open its exact device listener: $name"
            }
        }
    }

    $tailscale = Get-Command tailscale.exe -ErrorAction SilentlyContinue
    if ($null -ne $tailscale) {
        $tailnetStatusJson = & $tailscale.Source status --json 2>$null
        if ($LASTEXITCODE -ne 0) {
            throw 'Tailscale status could not be verified.'
        }
        $tailnetStatus = $tailnetStatusJson | ConvertFrom-Json
        if ($tailnetStatus.BackendState -eq 'Running') {
                $tailnetAddresses = @($tailnetStatus.Self.TailscaleIPs | Where-Object { $_ -match '^100\.' })
                if ($tailnetAddresses.Count -ne 1) {
                    throw 'Tailscale is running without one unambiguous local IPv4 address.'
                }
                $tailnetAddress = $tailnetAddresses[0]
                $tailnetDeadline = [DateTime]::UtcNow.AddSeconds(10)
                do {
                    $tailnetListeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object {
                        $_.OwningProcess -eq $daemonProcessId -and
                        $_.LocalAddress -eq $tailnetAddress -and
                        ($_.LocalPort -eq 18043 -or $_.LocalPort -eq 18044)
                    })
                    if ($tailnetListeners.Count -eq 2) { break }
                    Start-Sleep -Milliseconds 250
                } while ([DateTime]::UtcNow -lt $tailnetDeadline)
                if ($tailnetListeners.Count -ne 2) {
                    throw 'The installed daemon did not open both owner-authenticated tailnet listeners.'
                }
        }
    }
}

if ($Mode -eq 'Apply' -and $null -ne $legacyTask) {
    Unregister-ScheduledTask -TaskName $legacyTaskName -Confirm:$false
    $restoreLegacyTask = $false
}
if ($Mode -eq 'Apply') {
    $startupShortcut = Join-Path ([Environment]::GetFolderPath('Startup')) 'Keyferry.lnk'
    if (Test-Path -LiteralPath $startupShortcut) {
        $startup = (New-Object -ComObject WScript.Shell).CreateShortcut($startupShortcut)
        if ($startup.TargetPath -ieq $installedController) {
            Remove-Item -LiteralPath $startupShortcut
        }
    }
}
$applySucceeded = $Mode -eq 'Apply'

Write-Output "Verification OK: Keyferry is installed for $currentAccount as a controller and nearby gateway; its hidden service is running independently of the desktop app and starts at user login."
} finally {
    try {
        $allowProgramRollback = $true
        if ($credentialCommitAttempted -and (Test-Path -LiteralPath $installedInstallation)) {
            # Once a new generation could be active, keep the installed programs that understand it.
            $allowProgramRollback = $false
            try { $allowProgramRollback = (Get-InstallationGeneration $installedInstallation) -ceq $generationBefore }
            catch { Write-Warning 'Could not determine which credentials were activated. Leaving the new programs in place.' }
        }
        if ($applyStarted -and -not $applySucceeded -and
            -not (Test-ProgramRollbackAllowed $newServiceMayHaveRun $installedInstallation)) {
            $allowProgramRollback = $false
            Write-Warning 'The rollback cannot preserve the retirement floor. Leaving the new programs in place.'
        }
        if ($applyStarted -and -not $applySucceeded -and $allowProgramRollback) {
            Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
            if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
                Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
            }
            Stop-InstalledProcess -Name 'keyferryd' -ExactPath $installedDaemon
            Stop-InstalledProcess -Name 'keyferry' -ExactPath $installedController
            Restore-InstalledFile (Join-Path $rollbackRoot 'keyferry.exe') $installedController $hadController
            Restore-InstalledFile (Join-Path $rollbackRoot 'keyferryd.exe') $installedDaemon $hadDaemon
            Restore-InstalledFile (Join-Path $rollbackRoot 'keyferry-pairing.exe') $installedPairing $hadPairing
            Restore-InstalledFile (Join-Path $rollbackRoot 'keyctl.exe') $installedCli $hadCli
            Restore-InstalledFile (Join-Path $rollbackRoot 'Keyferry.lnk') $shortcutPath $hadShortcut
            if ($null -ne $desktopTaskBefore) {
                Register-ScheduledTask -TaskName $taskName -Xml $desktopTaskXml -Force | Out-Null
                if ($desktopTaskWasRunning) {
                    Start-ScheduledTask -TaskName $taskName
                }
            }
            if ($restoreLegacyTask) {
                Start-ScheduledTask -TaskName $legacyTaskName -ErrorAction SilentlyContinue
            }
            # Owner-only protection stays in place: it only removes access, and restoring a
            # wider root ACL would let protected files inherit it.
        }
        if ($null -ne $rollbackRoot -and (Test-Path -LiteralPath $rollbackRoot)) {
            $resolvedRollback = (Resolve-Path -LiteralPath $rollbackRoot).Path
            if ((Split-Path -Parent $resolvedRollback) -ine ([IO.Path]::GetTempPath()).TrimEnd('\')) {
                throw 'Refusing to remove an unexpected installer rollback directory.'
            }
            Remove-Item -LiteralPath $resolvedRollback -Recurse -Force
        }
    } finally {
        if ($ownsInstallMutex) { $installMutex.ReleaseMutex() }
        if ($null -ne $installMutex) { $installMutex.Dispose() }
    }
}
