param(
    [ValidatePattern('^build/[A-Za-z0-9._-]+$')]
    [string]$BuildDir = '',

    [ValidatePattern('^[a-z0-9][a-z0-9_]*$')]
    [string]$BoardProfile = 'waveshare_geek_v1_1_reference',

    [ValidateSet('off', 'security', 'hid')]
    [string]$BleHidSpike = 'off',

    [string]$PrivateHeader = '',

    [switch]$ResourceOnly,

    [switch]$Generic,

    [string]$ToolchainRoot = '',

    [switch]$MscSizeProbe,

    [switch]$MscMemoryProbe,

    [switch]$FileHandoff,

    [switch]$PointerExtended,

    [switch]$PointerAbsoluteOnly,

    [string]$BaselineDir = '',

    [ValidateRange(0, 256)]
    [int]$Jobs = 0,

    [switch]$NoCcache
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($Jobs -gt 0) {
    $env:CARGO_BUILD_JOBS = [string]$(if ($env:CARGO_BUILD_JOBS) {
        [Math]::Min([int]$env:CARGO_BUILD_JOBS, $Jobs)
    } else { $Jobs })
}
python (Join-Path $PSScriptRoot 'build_governor.py') --probe
if ($LASTEXITCODE -ne 0) {
    $parameters = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $PSBoundParameters -Compress)))
    python (Join-Path $PSScriptRoot 'build_governor.py') -- pwsh -NoProfile -File (Join-Path $PSScriptRoot 'build_governor.ps1') -Script $PSCommandPath -Parameters $parameters
    exit $LASTEXITCODE
}

$projectRoot = Split-Path -Parent $PSScriptRoot
if (-not $BuildDir) { $BuildDir = "build/first-hil-$BoardProfile" }
if ([string]::IsNullOrWhiteSpace($ToolchainRoot)) { $ToolchainRoot = $projectRoot }

Push-Location $projectRoot
try {
    $cpuPercent, $buildJobCeiling = [int[]]((python (Join-Path $PSScriptRoot 'build_governor.py') --budget) -split ' ')
    if ($LASTEXITCODE -ne 0) { throw 'Build CPU budget is unavailable.' }
    if ($Jobs -gt $buildJobCeiling) {
        throw "Requested build concurrency $Jobs exceeds the cpu_percent $cpuPercent ceiling of $buildJobCeiling jobs."
    }
    $buildJobs = [Math]::Min([int]$env:CARGO_BUILD_JOBS, $(if ($Jobs -eq 0) { $buildJobCeiling } else { $Jobs }))
    if ($MscMemoryProbe -and
        ($BaselineDir -notmatch '^build/[A-Za-z0-9._-]+$' -or
         -not (Test-Path -LiteralPath (Join-Path $projectRoot $BaselineDir) -PathType Container))) {
        throw 'MscMemoryProbe requires -BaselineDir build/<name> from a completed matching baseline build.'
    }
    Write-Output "Build concurrency: $buildJobs jobs (cpu_percent $cpuPercent ceiling: $buildJobCeiling)"
    # A caller-supplied epoch wins, so a Git-less synced checkout on a remote builder can build.
    if (-not $env:SOURCE_DATE_EPOCH) { $env:SOURCE_DATE_EPOCH = "$(git log -1 --format=%ct)".Trim() }
    if ($env:SOURCE_DATE_EPOCH -notmatch '^[0-9]+$') {
        throw 'SOURCE_DATE_EPOCH is invalid or could not be derived from Git.'
    }
    $env:IDF_PY_BUILD_JOBS = $buildJobs
    $env:CMAKE_BUILD_PARALLEL_LEVEL = $buildJobs
    $privateHeaderArgument = @()
    if ($ResourceOnly -or $Generic) {
        if ($ResourceOnly -and $Generic) { throw 'Choose ResourceOnly or Generic, not both.' }
        if (-not [string]::IsNullOrWhiteSpace($PrivateHeader)) {
            throw 'ResourceOnly and Generic cannot use private credentials.'
        }
    } elseif ([string]::IsNullOrWhiteSpace($PrivateHeader)) {
        $privateConfig = Join-Path $projectRoot "$BuildDir/private-config"
        python scripts/materialize_private_config.py --root $projectRoot --output $privateConfig
        if ($LASTEXITCODE -ne 0) { throw 'Private pairing materialization failed.' }
        $privateHeaderArgument = @("-DKEYFERRY_PRIVATE_HEADER=$privateConfig/keyferry_hil_private.h")
    } else {
        $resolvedPrivateHeader = (Resolve-Path -LiteralPath $PrivateHeader -ErrorAction Stop).Path
        if (-not (Test-Path -LiteralPath $resolvedPrivateHeader -PathType Leaf) -or
            (Split-Path -Leaf $resolvedPrivateHeader) -ne 'keyferry_hil_private.h') {
            throw 'PrivateHeader must name a generated keyferry_hil_private.h file.'
        }
        $privateHeaderSize = (Get-Item -LiteralPath $resolvedPrivateHeader).Length
        if ($privateHeaderSize -lt 1 -or $privateHeaderSize -gt 16384) {
            throw 'PrivateHeader must contain 1 through 16384 bytes.'
        }
        $privateHeaderArgument = @("-DKEYFERRY_PRIVATE_HEADER=$resolvedPrivateHeader")
    }
    . (Join-Path $PSScriptRoot 'idf_env.ps1') -ToolchainRoot $ToolchainRoot -NoCcache:$NoCcache
    $mscProbeArg = if ($MscSizeProbe -or $MscMemoryProbe) { 'ON' } else { 'OFF' }
    $mscMemoryArg = if ($MscMemoryProbe) { 'ON' } else { 'OFF' }
    $fileHandoffArg = if ($FileHandoff) { 'ON' } else { 'OFF' }
    $resourceOnlyArg = if ($ResourceOnly) { 'ON' } else { 'OFF' }
    $genericArg = if ($Generic) { 'ON' } else { 'OFF' }
    $pointerExtendedArg = if ($PointerExtended -or $PointerAbsoluteOnly -or $BoardProfile -eq 'm5stack_atoms3_lite') { 'ON' } else { 'OFF' }
    $pointerAbsoluteOnlyArg = if ($PointerAbsoluteOnly) { 'ON' } else { 'OFF' }
    $cacheArgument = if ($NoCcache) { '--no-ccache' } else { '--ccache' }
    idf.py $cacheArgument -C firmware/esp32s3/hil_endpoint -B $BuildDir `
        "-DKEYFERRY_BOARD=$BoardProfile" `
        "-DKEYFERRY_RESOURCE_ONLY=$resourceOnlyArg" `
        "-DKEYFERRY_GENERIC=$genericArg" `
        "-DCMAKE_NINJA_FORCE_RESPONSE_FILE=ON" `
        "-DKEYFERRY_BLE_HID_SPIKE=$BleHidSpike" `
        "-DKEYFERRY_MSC_SIZE_PROBE=$mscProbeArg" `
        "-DKEYFERRY_MSC_MEMORY_PROBE=$mscMemoryArg" `
        "-DKEYFERRY_FILE_HANDOFF=$fileHandoffArg" `
        "-DKEYFERRY_POINTER_EXTENDED=$pointerExtendedArg" `
        "-DKEYFERRY_POINTER_ABSOLUTE_ONLY=$pointerAbsoluteOnlyArg" `
        @privateHeaderArgument build
    if ($LASTEXITCODE -ne 0) { throw 'First-HIL firmware build failed.' }
    if ($FileHandoff) {
        python scripts/check_msc_size_probe.py --build-dir $BuildDir --file-handoff
        if ($LASTEXITCODE -ne 0) { throw 'USB file firmware build inspection failed.' }
    } elseif ($MscMemoryProbe) {
        python scripts/check_msc_size_probe.py --build-dir $BuildDir --baseline-dir $BaselineDir
        if ($LASTEXITCODE -ne 0) { throw 'MSC memory probe inspection failed.' }
    } elseif ($MscSizeProbe) {
        python scripts/check_msc_size_probe.py --build-dir $BuildDir
        if ($LASTEXITCODE -ne 0) { throw 'MSC size probe inspection failed.' }
    } elseif ($BleHidSpike -eq 'off') {
        python scripts/check_esp_transport.py --build-dir $BuildDir
        if ($LASTEXITCODE -ne 0) { throw 'First-HIL firmware inspection failed.' }
        python scripts/check_ble_hid_spike.py --build-dir $BuildDir --level hid
        if ($LASTEXITCODE -ne 0) { throw 'BLE HID production inspection failed.' }
    } else {
        python scripts/check_ble_hid_spike.py --build-dir $BuildDir --level $BleHidSpike
        if ($LASTEXITCODE -ne 0) { throw 'BLE HID spike inspection failed.' }
    }
    if ($pointerExtendedArg -eq 'ON') {
        python scripts/check_hil_pointer.py --build-dir $BuildDir
        if ($LASTEXITCODE -ne 0) { throw 'Extended pointer inspection failed.' }
    }
} finally {
    Pop-Location
}
