# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
<#
.SYNOPSIS
  Vendor the splunklib.ai agentic stack into bin/lib so the .spl is self-contained.

.DESCRIPTION
  The agentic engine (splunklib.ai Agent + langchain + mcp) needs platform-specific
  wheels for the TARGET Splunk runtime — Linux + CPython 3.13. This script runs on
  ANY build box (incl. Windows) and cross-downloads those Linux/cp313 wheels (incl.
  splunk-sdk 3.x, which ships splunklib.ai on PyPI) into bin/lib.

  Without this, the app still runs but falls back to the requests-based LLM client
  (no autonomous schema probing / SPL self-verification).

  Result is reproducible: a requirements-agentic.lock and a bin/lib/AGENTIC_VENDOR.txt
  marker record exactly what was vendored.

.PARAMETER PythonVersion
  Target Splunk Python (default 3.13 — Splunk 10.2+). ABI is derived as cp<major><minor>.

.PARAMETER Platform
  One or more manylinux platform tags to accept (default covers x86_64 glibc 2.17+).

.PARAMETER Clean
  Remove previously vendored packages first (keeps the committed license SDK files).

.EXAMPLE
  pwsh scripts/vendor_agentic.ps1 -Clean
#>
param(
    [string]$PythonVersion = "3.13",
    [string[]]$Platform = @("manylinux2014_x86_64", "manylinux_2_17_x86_64", "manylinux_2_28_x86_64"),
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$lib      = Join-Path $repoRoot "bin\lib"
# Hash-locked (compiled from bin\requirements-agentic.txt; re-lock per its header).
$reqFile  = Join-Path $PSScriptRoot "requirements-agentic-lock.txt"
$lockFile = Join-Path $repoRoot "bin\requirements-agentic.lock"
$marker   = Join-Path $lib "AGENTIC_VENDOR.txt"

$abi = "cp" + ($PythonVersion -replace '\.', '')   # 3.13 -> cp313

# Files that legitimately live in bin/lib and are committed — never delete these.
# Keep this in sync with `git ls-files bin/lib`; a missing entry here gets wiped
# by -Clean.
$keep = @(".gitkeep")

function Get-Python {
    foreach ($cmd in @("python", "python3", "py")) {
        $p = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($p) { return $p.Source }
    }
    throw "No python found on PATH (needed to download wheels)."
}
$py = Get-Python
Write-Host "Using build-box Python: $py"
Write-Host "Target runtime: CPython $PythonVersion ($abi), platforms: $($Platform -join ', ')"

if (-not (Test-Path $lib)) { New-Item -ItemType Directory -Path $lib -Force | Out-Null }

if ($Clean) {
    Write-Host "Cleaning previously vendored packages (keeping license SDK)..."
    Get-ChildItem $lib -Force | Where-Object { $keep -notcontains $_.Name } | ForEach-Object {
        Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("rst_vendor_" + [System.Guid]::NewGuid().ToString("N"))
$wheelhouse = Join-Path $tmp "wheelhouse"
New-Item -ItemType Directory -Path $wheelhouse -Force | Out-Null

try {
    # --- 1) Cross-download the langchain/mcp stack as Linux cp313 wheels ----------
    Write-Host "`n=== [1/2] Downloading agentic wheels (linux/$abi) ==="
    $platArgs = @()
    foreach ($p in $Platform) { $platArgs += @("--platform", $p) }
    & $py -m pip download `
        --only-binary=:all: `
        --python-version $PythonVersion `
        --implementation cp `
        --abi $abi `
        @platArgs `
        --require-hashes --no-deps `
        -r $reqFile `
        -d $wheelhouse
    if ($LASTEXITCODE -ne 0) {
        throw "pip download failed. A dependency may lack a $abi/linux wheel; pin it or add a compatible --platform."
    }

    # --- 2) Install the wheels into bin/lib for the TARGET platform ----------------
    # pip must be told the target tags explicitly (--platform/--abi/--python-version/
    # --implementation + --only-binary=:all:); otherwise it validates the downloaded
    # Linux/cp313 wheels against THIS build box and rejects them ("not a supported
    # wheel on this platform") — which is exactly what happens on a Windows build box.
    # Resolve the full dependency tree offline from the wheelhouse downloaded above.
    Write-Host "`n=== [2/2] Installing wheels into bin/lib ==="
    $wheels = Get-ChildItem $wheelhouse -Filter *.whl
    if (-not $wheels) { throw "no wheels were downloaded" }
    & $py -m pip install --target $lib --upgrade `
        --no-index --find-links $wheelhouse `
        --only-binary=:all: `
        --python-version $PythonVersion `
        --implementation cp `
        --abi $abi `
        @platArgs `
        --require-hashes --no-deps `
        -r $reqFile
    if ($LASTEXITCODE -ne 0) { throw "pip install --target failed" }

    # --- validate + record ---------------------------------------------------------
    if (-not (Test-Path (Join-Path $lib "splunklib\ai"))) {
        throw "splunklib.ai not present after vendoring — agentic path would still be unavailable."
    }

    # Lock: record exact wheel filenames (name==version) for reproducible rebuilds.
    $lockLines = @("# Auto-generated by vendor_agentic.ps1 — exact vendored artifacts.",
                   "# python=$PythonVersion abi=$abi platforms=$($Platform -join ',')")
    Get-ChildItem $wheelhouse -Filter *.whl | Sort-Object Name | ForEach-Object {
        $lockLines += $_.Name
    }
    Set-Content -Path $lockFile -Value $lockLines -Encoding UTF8

    $stamp = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ss")
    Set-Content -Path $marker -Encoding UTF8 -Value @(
        "vendored_at=$stamp",
        "python=$PythonVersion",
        "abi=$abi",
        "platforms=$($Platform -join ',')",
        "wheels=$((Get-ChildItem $wheelhouse -Filter *.whl).Count)"
    )

    $size = "{0:N1} MB" -f ((Get-ChildItem $lib -Recurse -File | Measure-Object Length -Sum).Sum / 1MB)
    Write-Host "`nVendored agentic stack into $lib ($size)" -ForegroundColor Green
    Write-Host "Lock: $lockFile"
    Write-Host "NOTE: these wheels are for Linux/$abi and will NOT import on this build box —" -ForegroundColor Yellow
    Write-Host "      they run on the target Splunk host. Build the .spl, deploy, then verify there." -ForegroundColor Yellow
}
finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
