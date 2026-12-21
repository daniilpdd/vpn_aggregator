param(
    [string]$Iscc = "$PSScriptRoot\target\innosetup\ISCC.exe",
    [switch]$SmokeTest
)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if (!(Test-Path -LiteralPath $Iscc -PathType Leaf)) {
    throw 'Install Inno Setup 7 and specify -Iscc with the full path to ISCC.exe'
}
$manifest = cargo metadata --format-version 1 --no-deps --locked | ConvertFrom-Json
$version = $manifest.packages[0].version
if ($LASTEXITCODE -or $version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid release version' }
$dist = Join-Path $PSScriptRoot 'dist'
$bundle = Join-Path $dist "VPN-Aggregator-$version-x64"
& "$PSScriptRoot\package.ps1" -OutputDir $bundle
$base = "VPN-Aggregator-$version-x64-Setup"
foreach ($path in 'wireguard.dll','wfp\ProtonVPN.CalloutDriver.sys','wfp\protonvpn.calloutdriver.cat') {
    $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $bundle $path)
    if ($signature.Status -ne 'Valid') { throw "Invalid signature: $path" }
}

function Build-Setup($Directory, $Name, [string[]]$Options) {
    & $Iscc --quiet --messages-jsonl "--define=AppVersion=$version" "--define=Bundle=$bundle" "--output-dir=$Directory" "--output-filename=$Name" @Options 'installer\vpn-aggregator.iss'
    if ($LASTEXITCODE -ne 0) { throw 'Inno Setup compilation failed' }
}

if ($SmokeTest) {
    $work = Join-Path $PSScriptRoot "target\setup-test-$([guid]::NewGuid())"
    New-Item -ItemType Directory -Path $work | Out-Null
    $app = Join-Path $work 'VPN Aggregator'
    Build-Setup $work 'test' @('--define=SmokeTest')
    $silent = '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-'
    $p = Start-Process -FilePath "$work\test.exe" -WindowStyle Hidden -Wait -PassThru -ArgumentList ($silent + ('/DIR="' + $app + '"'))
    if ($p.ExitCode -ne 0) { throw "Test install failed: $($p.ExitCode)" }
    $expected = @(
        'vpn_aggregator.exe','wireguard.dll','wfp\ProtonVPN.CalloutDriver.sys',
        'wfp\ProtonVPN.CalloutDriver.inf','wfp\protonvpn.calloutdriver.cat',
        'LICENSE-Proton.txt','LICENSE-WireGuardNT.txt','ProtonVPN.CalloutDriver-source.zip','README.md','app.ico'
    )
    foreach ($name in $expected) {
        $origin = if ($name -eq 'app.ico') { 'installer' } else { $bundle }
        if ((Get-FileHash -LiteralPath "$origin\$name").Hash -ne (Get-FileHash -LiteralPath "$app\$name").Hash) {
            throw "Unexpected installed file: $name"
        }
    }
    $actual = Get-ChildItem -LiteralPath $app -File -Recurse -Force | ForEach-Object { $_.FullName.Substring($app.Length+1) }
    if (Compare-Object ($expected + @('unins000.dat','unins000.exe')) $actual) { throw 'Unexpected installer contents' }
    $p = Start-Process -FilePath "$app\unins000.exe" -WindowStyle Hidden -Wait -PassThru -ArgumentList $silent
    if ($p.ExitCode -ne 0 -or (Test-Path -LiteralPath $app)) { throw "Test uninstall failed: $($p.ExitCode)" }
    Write-Host 'Isolated setup, file hashes and uninstall verified.'
}

Build-Setup $dist $base @()
$setup = Join-Path $dist "$base.exe"
$hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
"$hash  $base.exe" | Set-Content -LiteralPath "$setup.sha256" -Encoding ascii
Write-Host "$setup  SHA256 $hash"
