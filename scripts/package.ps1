# Dong goi Moc thanh MSIX de nop len Microsoft Store.
#
#   powershell -ExecutionPolicy Bypass -File scripts/package.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/package.ps1 -NoBuild
#
# Ket qua: target\msix\Moc_<phien ban>_x64.msix (chua ky - Store tu ky khi duyet).
# Truoc khi nop: dien danh tinh goi tu Partner Center vao packaging\AppxManifest.xml.
# Moi lan nop phai tang version trong Cargo.toml ([workspace.package]).
#
# Chi chua ASCII (PowerShell 5.1 doc UTF-8 khong BOM sai).
param(
    [switch]$NoBuild,
    # Thu muc build rieng: CRT tinh lam doi RUSTFLAGS, tranh build lai target\ thuong.
    [string]$TargetDir = 'target\msix-build'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# --- phien ban: X.Y.Z tu Cargo.toml -> X.Y.Z.0 (Store bat buoc so cuoi = 0)
$cargo = Get-Content -Raw 'Cargo.toml'
if ($cargo -notmatch '(?ms)\[workspace\.package\].*?^version\s*=\s*"(\d+)\.(\d+)\.(\d+)"') {
    throw 'Khong doc duoc version trong Cargo.toml'
}
$version = "$($Matches[1]).$($Matches[2]).$($Matches[3]).0"
Write-Host "Phien ban goi: $version"

# --- build: CRT tinh de khong phu thuoc VC++ Redistributable tren may nguoi dung
if (-not $NoBuild) {
    $env:RUSTFLAGS = '-C target-feature=+crt-static'
    cargo build --release -p moc-app --target-dir $TargetDir
    if ($LASTEXITCODE -ne 0) { throw 'cargo build that bai' }
    Remove-Item Env:\RUSTFLAGS
}
$exe = Join-Path $TargetDir 'release\moc.exe'
if (-not (Test-Path $exe)) { throw "Khong thay $exe - chay lai khong co -NoBuild" }

# --- logo
if (-not (Test-Path 'packaging\Assets\Square150x150Logo.png')) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'make-logos.ps1')
}

# --- thu muc goi
$out = 'target\msix'
$layout = Join-Path $out 'layout'
if (Test-Path $layout) { Remove-Item -Recurse -Force $layout }
New-Item -ItemType Directory -Force (Join-Path $layout 'Assets') | Out-Null
Copy-Item $exe $layout
Copy-Item 'packaging\Assets\Square44x44Logo.png', 'packaging\Assets\Square150x150Logo.png', `
    'packaging\Assets\Wide310x150Logo.png', 'packaging\Assets\StoreLogo.png' (Join-Path $layout 'Assets')
Copy-Item 'LICENSE' $layout

$utf8 = New-Object System.Text.UTF8Encoding($false)
$manifest = [IO.File]::ReadAllText((Join-Path $root 'packaging\AppxManifest.xml'), $utf8)
$manifest = $manifest.Replace('$VERSION$', $version)
[IO.File]::WriteAllText((Join-Path (Resolve-Path $layout) 'AppxManifest.xml'), $manifest, $utf8)

# --- makeappx tu Windows SDK moi nhat
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$makeappx = Get-ChildItem $kits -Directory | Sort-Object { [version]$_.Name } -Descending -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName 'x64\makeappx.exe' } | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $makeappx) { throw 'Khong thay makeappx.exe - cai Windows SDK' }

$msix = Join-Path $out "Moc_${version}_x64.msix"
& $makeappx pack /o /d $layout /p $msix
if ($LASTEXITCODE -ne 0) { throw 'makeappx that bai' }
Write-Host ''
Write-Host "Xong: $msix"
Write-Host 'Nop len Partner Center -> app -> Submission -> Packages.'
