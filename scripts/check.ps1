$ErrorActionPreference = 'Stop'
$engineRoot = Split-Path $PSScriptRoot -Parent
$previousWorker = $env:ACPFLOW_VERIFY_ACTIVE_WORKER
Push-Location $engineRoot
try {
    python -m unittest discover -s scripts -p 'test_*.py'
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo fmt --check
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo build --locked --all-features --bins
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if (-not $env:ACPFLOW_VERIFY_ACTIVE_WORKER) {
        $buildRoot = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $engineRoot 'target' }
        $buildRoot = [IO.Path]::GetFullPath($buildRoot)
        $workerName = if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) { 'acpflow-code-worker.exe' } else { 'acpflow-code-worker' }
        $env:ACPFLOW_VERIFY_ACTIVE_WORKER = Join-Path (Join-Path $buildRoot 'debug') $workerName
    }
    cargo test --locked -- --test-threads=1
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo test --locked --all-features -- --test-threads=1
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo clippy --locked --all-targets --all-features -- -D warnings
    exit $LASTEXITCODE
} finally {
    $env:ACPFLOW_VERIFY_ACTIVE_WORKER = $previousWorker
    Pop-Location
}
