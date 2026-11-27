# SwarmersDPI derleme betigi -> dist\SwarmersDPI\ klasoru ve dist\SwarmersDPI.zip
# Gereksinim: python -m pip install pyinstaller pystray pillow
# Not: PyInstaller logunu stderr'e yazar; PowerShell 5.1'de "Stop" bunu hata sanar.
$ErrorActionPreference = "Continue"
$kok = $PSScriptRoot
$dist = Join-Path $kok "dist"
$hedef = Join-Path $dist "SwarmersDPI"
$build = Join-Path $env:TEMP "swarmers_build"

Remove-Item -Recurse -Force $dist, $build -ErrorAction SilentlyContinue

python -m PyInstaller --noconfirm --onefile --windowed --uac-admin `
    --name SwarmersDPI --icon (Join-Path $kok "src\ikon.ico") `
    --paths (Join-Path $kok "src") --hidden-import pystray._win32 `
    --exclude-module numpy --exclude-module tkinter --exclude-module PIL.ImageQt `
    --distpath $dist --workpath $build --specpath $build `
    (Join-Path $kok "src\swarmers_tray.py")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller basarisiz" }

New-Item -ItemType Directory -Force $hedef | Out-Null
Move-Item (Join-Path $dist "SwarmersDPI.exe") $hedef
Copy-Item -Recurse (Join-Path $kok "bin") $hedef
Copy-Item -Recurse (Join-Path $kok "listeler") $hedef
Copy-Item -Recurse (Join-Path $kok "araclar") $hedef
Copy-Item (Join-Path $kok "OKUBENI.txt") $hedef

Compress-Archive -Path $hedef -DestinationPath (Join-Path $dist "SwarmersDPI.zip") -Force
Get-ChildItem -Recurse $hedef | Select-Object FullName, Length
Write-Host "Hazir: $dist\SwarmersDPI.zip"
