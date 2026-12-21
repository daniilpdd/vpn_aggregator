# Local Windows amd64 packaging. No installation or elevation required.
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $engine = 'target/vpn-engine.exe'
    $source = 'target/engine-src/sing-box-1.14.10'
    if (!(Test-Path -LiteralPath $engine) -or !(Test-Path -LiteralPath "$source/wg-local/LICENSE") -or
        (Get-Item -LiteralPath 'engine/vpn_stats.go').LastWriteTimeUtc -gt (Get-Item -LiteralPath $engine).LastWriteTimeUtc -or
        (Get-Item -LiteralPath 'engine/build.ps1').LastWriteTimeUtc -gt (Get-Item -LiteralPath $engine).LastWriteTimeUtc) {
        & .\engine\build.ps1
    }
    if ((Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash -ne 'edda5b361af73fbf62b0b70a9730dcfa01c9452f89591f964732552e8c9d23d8') {
        throw 'Invalid vpn-engine SHA-256. Rebuild with engine/build.ps1 and verify the source version.'
    }
    cargo build --locked --release
    if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed' }
    Copy-Item -LiteralPath $engine -Destination target/release/vpn-engine.exe
    New-Item -ItemType Directory -Force -Path dist | Out-Null
    Copy-Item -LiteralPath $engine,target/release/vpn_aggregator.exe,README.md -Destination dist
    Copy-Item -LiteralPath "$source/LICENSE" -Destination dist/LICENSE-sing-box
    # The Go module cache marks its files read-only, including copied licenses.
    Copy-Item -LiteralPath "$source/wg-local/LICENSE" -Destination dist/LICENSE-wireguard-go -Force
    Write-Output 'Ready: dist/vpn_aggregator.exe'
} finally {
    Pop-Location
}
