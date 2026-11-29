param(
    [string]$ToolchainRoot = (Split-Path -Parent $PSScriptRoot),
    [switch]$ProvisioningDryRun,
    [string]$ReaderElf,
    [ValidateSet('app', 'loader')][string]$Stage,
    [string]$Scratch
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PSNativeCommandUseErrorActionPreference = $true
$repo = Split-Path -Parent $PSScriptRoot
Push-Location $repo
try {
    if ($Stage) {
        $version = if ($Stage -eq 'app') { '6.0.3' } else { '5.5.5' }
        $expectedIdf = if ($Stage -eq 'app') {
            (Get-Content -Raw -LiteralPath 'firmware/esp32s3/IDF_VERSION' | ConvertFrom-StringData).commit
        } else {
            'b774170ff46c393eeb5e495ea37936038d3f4f4f'
        }
        . (Join-Path $PSScriptRoot 'idf_env.ps1') -ToolchainRoot $ToolchainRoot -IdfVersion $version -NoCcache
        if ((idf.py --version | Select-Object -Last 1) -notmatch "^ESP-IDF v$([regex]::Escape($version))(?:-dirty)?$") {
            throw "Unexpected ESP-IDF version for $Stage."
        }
        $checker = Join-Path $PSScriptRoot 'check_x4c_artifacts.py'
        $sdkSource = python $checker --idf-source $env:IDF_PATH
        $toolchain = $sdkSource | ConvertFrom-Json -AsHashtable
        if ($toolchain.idf_commit -ne $expectedIdf) { throw "ESP-IDF revision does not match the $Stage pin." }
        $compiler = (xtensa-esp32s3-elf-gcc --version | Select-Object -First 1)
        $toolchain.esp_idf = $version
        $toolchain.compiler = $compiler
        $toolchain.python = Join-Path $env:IDF_PYTHON_ENV_PATH 'Scripts/python.exe'
        $toolchain.nm = (Get-Command xtensa-esp32s3-elf-nm).Source
        $stageDir = Join-Path $Scratch $Stage
        $options = @('--no-ccache', '-B', $stageDir, '-DCMAKE_NINJA_FORCE_RESPONSE_FILE=ON')
        if ($Stage -eq 'app') {
            if ($ProvisioningDryRun) { $options += '-DKEYFERRY_X4_STORAGE_PROVISIONING=ON' }
            idf.py @options -C firmware/esp32s3/hil_endpoint '-DIDF_TARGET=esp32s3' `
                "-DSDKCONFIG=$stageDir/sdkconfig" '-DKEYFERRY_BOARD=x4_classic' app partition-table
        } else {
            $app = Join-Path $Scratch 'app/keyferry_hil_endpoint.bin'
            idf.py @options -C firmware/x4-classic/loader "-DKF_X4C_APP_IMAGE=$app" bootloader partition-table
        }
        if ((python $checker --idf-source $env:IDF_PATH) -cne $sdkSource) {
            throw "ESP-IDF source changed during the $Stage build."
        }
        $toolchain | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Scratch "$Stage-tools.json")
        exit 0
    }

    $ToolchainRoot = (Resolve-Path -LiteralPath $ToolchainRoot).Path
    if (-not $ReaderElf -or -not (Test-Path -LiteralPath $ReaderElf -PathType Leaf)) {
        throw 'Pass -ReaderElf with the reference reader ELF for linked RTC verification.'
    }
    $ReaderElf = (Resolve-Path -LiteralPath $ReaderElf).Path
    $commit = (git rev-parse HEAD).Trim()
    if (git status --porcelain --untracked-files=normal) {
        throw 'Build from a clean checkout so the manifest identifies its source.'
    }
    $env:SOURCE_DATE_EPOCH = (git show -s --format=%ct HEAD).Trim()
    $env:PYTHONDONTWRITEBYTECODE = '1'
    python (Join-Path $PSScriptRoot 'build_governor.py') --probe
    if ($LASTEXITCODE -ne 0) {
        throw 'Run this command through scripts/build_governor.py.'
    }
    $env:IDF_PY_BUILD_JOBS = $env:CARGO_BUILD_JOBS
    $env:CMAKE_BUILD_PARALLEL_LEVEL = $env:CARGO_BUILD_JOBS
    $build = Join-Path $repo 'build'
    $scratchDir = Join-Path $build ('x4c-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $scratchDir | Out-Null
    try {
        foreach ($part in 'app', 'loader') {
            $stageArgs = @('-ToolchainRoot', $ToolchainRoot, '-Stage', $part, '-Scratch', $scratchDir)
            if ($ProvisioningDryRun) { $stageArgs += '-ProvisioningDryRun' }
            pwsh -NoProfile -File $PSCommandPath @stageArgs
        }
        $publish = Join-Path $scratchDir 'package'
        New-Item -ItemType Directory -Path $publish | Out-Null
        python -m scripts.x4c_package $scratchDir $publish $commit --reader-elf $ReaderElf
        if ((git rev-parse HEAD).Trim() -ne $commit -or (git status --porcelain --untracked-files=normal)) {
            throw 'Checkout changed during the build.'
        }
        $kind = if ($ProvisioningDryRun) { 'x4c-provisioning-package' } else { 'x4c-package' }
        $parent = Join-Path $build $kind
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
        $output = Join-Path $parent $commit
        try {
            [IO.Directory]::Move($publish, $output)
        } catch [IO.IOException] {
            if (-not (Test-Path -LiteralPath $output -PathType Container)) { throw }
            python -m scripts.x4c_package --compare $publish $output
        }
        Write-Output "X4 Classic package: $output"
    } finally {
        $resolvedBuild = (Resolve-Path -LiteralPath $build).Path
        $resolvedScratch = (Resolve-Path -LiteralPath $scratchDir).Path
        if ((Split-Path -Parent $resolvedScratch) -ne $resolvedBuild) { throw 'Invalid scratch path.' }
        Remove-Item -LiteralPath $resolvedScratch -Recurse -Force
    }
} finally {
    Pop-Location
}
