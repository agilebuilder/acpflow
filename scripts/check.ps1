$ErrorActionPreference = 'Stop'
$engineRoot = Split-Path $PSScriptRoot -Parent
Push-Location $engineRoot
try {
    python -m unittest discover -s scripts -p 'test_*.py'
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo fmt --check
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo build --locked --all-features --bins
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo test --locked
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo test --locked --all-features
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo clippy --locked --all-targets --all-features -- -D warnings
    exit $LASTEXITCODE
} finally { Pop-Location }
