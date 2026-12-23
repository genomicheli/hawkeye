$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $Root

$Version = python -c "from backend.version import APP_VERSION; print(APP_VERSION)"
$Version = $Version.Trim()
Write-Host "==> Compilando Hawkeye Desktop v$Version para Windows (x86_64)..."

if (Test-Path "build") { Remove-Item -Recurse -Force "build" }
if (Test-Path "dist\HawkeyeCore") { Remove-Item -Recurse -Force "dist\HawkeyeCore" }
if (Test-Path "dist\HawkeyeLauncher") { Remove-Item -Recurse -Force "dist\HawkeyeLauncher" }
if (Test-Path "dist\win-stage") { Remove-Item -Recurse -Force "dist\win-stage" }
New-Item -ItemType Directory -Force -Path "dist\packages" | Out-Null

# 1. Build HawkeyeCore.exe (FastAPI + pywebview native WebView2 window)
pyinstaller --noconfirm --clean packaging\pyinstaller\hawkeye_core.spec

# 2. Build Hawkeye.exe (Blocking pre-launch Tkinter updater)
pyinstaller --noconfirm --clean packaging\pyinstaller\hawkeye_launcher.spec

# 3. Headless smoke check of frozen HawkeyeCore.exe before packaging
Write-Host "==> Ejecutando smoke check del binario HawkeyeCore.exe..."
$env:HAWKEYE_DATA_DIR = Join-Path $env:TEMP "hawkeye-win-smoke-data"
& "dist\HawkeyeCore\HawkeyeCore.exe" --headless-smoke 2.0 --port 0
if ($LASTEXITCODE -ne 0) {
    throw "HawkeyeCore.exe fallo el smoke check (exit $LASTEXITCODE)"
}
Remove-Item Env:\HAWKEYE_DATA_DIR -ErrorAction SilentlyContinue

# 4. Create auto-update payload archive: dist\packages\hawkeye-windows-x86_64.zip
$ZipPath = Join-Path $Root "dist\packages\hawkeye-windows-x86_64.zip"
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path "dist\HawkeyeCore\*" -DestinationPath $ZipPath -CompressionLevel Optimal
Write-Host "==> Payload de auto-update generado: $ZipPath"

# 5. Stage layout for Inno Setup installer (Hawkeye-Setup-win64.exe)
New-Item -ItemType Directory -Force -Path "dist\win-stage\launcher" | Out-Null
New-Item -ItemType Directory -Force -Path "dist\win-stage\versions\$Version" | Out-Null
Copy-Item -Recurse -Force "dist\HawkeyeLauncher\*" "dist\win-stage\launcher\"
Copy-Item -Recurse -Force "dist\HawkeyeCore\*" "dist\win-stage\versions\$Version\"

$CurrentJson = @{
    version = $Version
    previous_version = $null
} | ConvertTo-Json
Set-Content -Path "dist\win-stage\current.json" -Value $CurrentJson -Encoding UTF8

$Iscc = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
if (-not $Iscc) {
    $DefaultIscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
    if (Test-Path $DefaultIscc) { $Iscc = $DefaultIscc }
}
if (-not $Iscc) {
    throw "Inno Setup 6 (ISCC.exe) no esta instalado en PATH."
}
& $Iscc "/DMyAppVersion=$Version" "packaging\windows\hawkeye.iss"
if ($LASTEXITCODE -ne 0) {
    throw "Inno Setup fallo con codigo $LASTEXITCODE"
}
Write-Host "==> Instalador Windows generado: dist\packages\Hawkeye-Setup-win64.exe"
