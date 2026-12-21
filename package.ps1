$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$cache = Join-Path $PSScriptRoot 'target\native'
$release = Join-Path $PSScriptRoot 'target\release'
$dist = Join-Path $PSScriptRoot 'dist'
$root = 'https://raw.githubusercontent.com/ProtonVPN/win-app/52b9967ae9b196117adce7a52774dc148672b72c'
New-Item -ItemType Directory -Force -Path $cache | Out-Null

function Assert-FileDigest($File, $Digest) {
    if ((Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -ne $Digest) {
        throw "SHA-256 mismatch: $File"
    }
}

function Get-PinnedFile($Name, $Url, $Digest) {
    $file = Join-Path $cache $Name
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) {
        New-Item -ItemType Directory -Force -Path (Split-Path $file) | Out-Null
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $file
    }
    Assert-FileDigest $file $Digest
}

Get-PinnedFile 'wg.zip' 'https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip' 'DCEB30A9BC4BE48CCE0F74160FC88A585A2C2627366E8F846FC6658F9038DACE'
Expand-Archive -LiteralPath (Join-Path $cache 'wg.zip') -DestinationPath $cache -Force
$dll = Join-Path $cache 'wireguard-nt\bin\amd64\wireguard.dll'
Assert-FileDigest $dll 'B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3'
$files = @{
    'ProtonVPN.CalloutDriver.inf' = '96D0C5AC0114BB2EFA31EC435F1EAA62438B45E9B0CCC9E39F3426DAF30066D5'
    'ProtonVPN.CalloutDriver.sys' = 'BA788FFDC1BD95DD4AA0ECCB1B43A5E512EAE09FB2D8D623E7266BDE65D79E00'
    'protonvpn.calloutdriver.cat' = 'D241CCF64212232D9FAD0B775B63F93298B3621ABA097A0551945C73782EB9E8'
}
foreach ($name in $files.Keys) {
    Get-PinnedFile $name "$root/Setup/Native/x64/$name" $files[$name]
}
Get-PinnedFile 'LICENSE-Proton' "$root/LICENSE" '8B1BA204BB69A0ADE2BFCF65EF294A920F6BB361B317DBA43C7EF29D96332B9B'
# Link the runtime into the distributed executable for clean Windows installations.
$target = 'x86_64-pc-windows-msvc'
$previousFlags = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS
try {
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = "$previousFlags -C target-feature=+crt-static"
    cargo build --locked --release --target $target
    if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed' }
} finally {
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $previousFlags
}

foreach ($dir in @($release, $dist)) {
    $wfp = Join-Path $dir 'wfp'
    New-Item -ItemType Directory -Force -Path $wfp | Out-Null
    Copy-Item -LiteralPath $dll -Destination $dir -Force
    foreach ($name in $files.Keys) {
        Copy-Item -LiteralPath (Join-Path $cache $name) -Destination $wfp -Force
    }
}
Copy-Item -LiteralPath (Join-Path $cache 'wireguard-nt\LICENSE.txt') -Destination (Join-Path $dist 'LICENSE-WireGuardNT.txt') -Force
Copy-Item -LiteralPath (Join-Path $cache 'LICENSE-Proton') -Destination (Join-Path $dist 'LICENSE-Proton.txt') -Force
# Include only the pinned sources from the same upstream revision as the driver.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.File]::Create((Join-Path $dist 'ProtonVPN.CalloutDriver-source.zip'))
try {
    $zip = [IO.Compression.ZipArchive]::new($archive, [IO.Compression.ZipArchiveMode]::Create)
    foreach ($line in Get-Content -LiteralPath 'installer/driver-source.sha256') {
        $digest, $name = $line -split '  ', 2
        Get-PinnedFile "driver-source/$name" "$root/src/ProtonVPN.CalloutDriver/$name" $digest
        $file = Join-Path $cache "driver-source/$name"
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $file, $name) | Out-Null
    }
} finally {
    if ($zip) { $zip.Dispose() }
    $archive.Dispose()
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "target\$target\release\vpn_aggregator.exe") -Destination $dist -Force
Copy-Item -LiteralPath 'README.md' -Destination $dist -Force
Write-Host "Built $dist\vpn_aggregator.exe"
