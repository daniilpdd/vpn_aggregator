# Local pinned Windows amd64 build. No changes to the installed WireGuard client.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$target = Join-Path $root 'target'
New-Item -ItemType Directory -Force -Path $target | Out-Null
function Get-VerifiedArchive($url, $name, $sha) {
    $file = Join-Path $target $name
    if (-not (Test-Path -LiteralPath $file)) {
        Invoke-WebRequest -Uri $url -OutFile $file
    }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $sha) {
        throw "Invalid checksum for $name"
    }
    return $file
}

$goZip = Get-VerifiedArchive 'https://dl.google.com/go/go1.26.12.windows-amd64.zip' 'go.zip' '9c7ccefaccc9865cc5493fb02f6eddc053d45acbc6e86f30ab6c400613d7fcf4'
$boxZip = Get-VerifiedArchive 'https://codeload.github.com/SagerNet/sing-box/zip/refs/tags/v1.14.10' 'box-source.zip' '6baf35d468ed3c1ef01b9d82d3f1bb2957f770b7c876cf1b7dd8ea44c7512e02'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$go = Join-Path $target 'sdk/go/bin/go.exe'
if (-not (Test-Path -LiteralPath $go)) {
    [System.IO.Compression.ZipFile]::ExtractToDirectory($goZip, (Join-Path $target 'sdk'))
}
if ((Get-FileHash -LiteralPath $go).Hash -ne 'a8fad7a4f4d426b19d6b2e6def4f2b244f1829aabfc68c80ea315e59f6210665') { throw 'Unexpected Go compiler' }

$work = Join-Path $target 'engine-src'
Expand-Archive -LiteralPath $boxZip -DestinationPath $work -Force
$box = Join-Path $work 'sing-box-1.14.10'
$envVars = @{
    GOPATH = (Join-Path $target 'go-work')
    GOCACHE = (Join-Path $target 'go-cache')
    CGO_ENABLED = '0'
    GOENV = 'off'
    GOTOOLCHAIN = 'local'
    GOWORK = 'off'
    GOAMD64 = 'v1'
}
$old = @{}
Push-Location $box
try {
    foreach ($key in $envVars.Keys) {
        $old[$key] = [Environment]::GetEnvironmentVariable($key)
        [Environment]::SetEnvironmentVariable($key, $envVars[$key])
    }
    $module = 'github.com/sagernet/wireguard-go'
    $info = & $go mod download -json $module | ConvertFrom-Json
    if ($LASTEXITCODE -or !$info.Dir) { throw 'Cannot load wireguard-go' }
    # Keep module cache immutable. Patch one new-peer hook in a private copy.
    $local = Join-Path $box 'wg-local'
    New-Item -ItemType Directory -Path $local -Force | Out-Null
    Copy-Item -Path (Join-Path $info.Dir '*') -Recurse -Destination $local -Force
    $peer = Join-Path $local 'device/peer.go'
    $source = [IO.File]::ReadAllText($peer)
    $anchor = 'device.peers.keyMap[pk] = peer'
    if ($source.Split([string[]]@($anchor), [StringSplitOptions]::None).Length -ne 2) { throw 'NewPeer hook missing' }
    (Get-Item -LiteralPath $peer).IsReadOnly = $false
    [IO.File]::WriteAllText($peer, $source.Replace($anchor, "$anchor`n`tgo peer.reportVPNStats()"))
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vpn_stats.go') -Destination (Join-Path $local 'device/vpn_stats.go') -Force
    & $go mod edit "-replace=$module=./wg-local"
    if ($LASTEXITCODE) { throw 'Cannot configure local module' }
    $exe = Join-Path $target 'vpn-engine.exe'
    & $go build -mod=readonly -trimpath -buildvcs=false -tags with_wireguard,with_gvisor -ldflags '-s -w -checklinkname=0 -buildid= -X github.com/sagernet/sing-box/constant.Version=1.14.10-vpn' -o $exe ./cmd/sing-box
    if ($LASTEXITCODE) { throw 'Cannot build vpn-engine.exe' }
    Get-FileHash -LiteralPath $exe | Format-List
} finally {
    foreach ($key in $old.Keys) { [Environment]::SetEnvironmentVariable($key, $old[$key]) }
    Pop-Location
}
