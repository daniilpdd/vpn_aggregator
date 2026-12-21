# Build a local Windows x64 folder. No service installation or elevation.
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    cargo build --locked --release
    if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed' }
    $version = '1.14.10'
    $folder = "sing-box-$version-windows-amd64"
    $archive = "target/sing-box-$version.zip"
    if (-not (Test-Path -LiteralPath $archive)) {
        Invoke-WebRequest "https://github.com/SagerNet/sing-box/releases/download/v$version/$folder.zip" -OutFile $archive
    }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne 'd7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77') {
        throw 'Invalid sing-box archive SHA-256'
    }
    Expand-Archive -LiteralPath $archive -DestinationPath target/engine -Force
    $engine = "target/engine/$folder/sing-box.exe"
    if ((Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash -ne '60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663') {
        throw 'Invalid sing-box SHA-256'
    }
    Copy-Item -LiteralPath $engine -Destination target/release/sing-box.exe
    New-Item -ItemType Directory -Force -Path dist | Out-Null
    Copy-Item -LiteralPath target/release/vpn_aggregator.exe,$engine,README.md -Destination dist
    Copy-Item -LiteralPath "target/engine/$folder/LICENSE" -Destination dist/LICENSE-sing-box
    Write-Output 'Ready: dist/vpn_aggregator.exe'
} finally {
    Pop-Location
}
