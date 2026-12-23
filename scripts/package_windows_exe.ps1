$ErrorActionPreference = "Stop"
dune build @install
$OutDir = "dist\TorrentML-win64"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item "_build\default\daemon\torrentd.exe" "$OutDir\torrentd.exe" -Force
Copy-Item "_build\default\ui-raylib\main.exe" "$OutDir\torrent-hud.exe" -Force
$MingwBin = (Get-Command gcc.exe -ErrorAction SilentlyContinue).Source | Split-Path -Parent
if ($MingwBin) {
  foreach ($dll in @("raylib.dll", "libwinpthread-1.dll", "libgcc_s_seh-1.dll")) {
    $src = Join-Path $MingwBin $dll
    if (Test-Path $src) { Copy-Item $src $OutDir -Force }
  }
}
Write-Host "Packaged standalone Windows distribution in $OutDir"
