# Ghost Text - One-click PowerShell Launcher
$ErrorActionPreference = "SilentlyContinue"
$pyPath = "C:\Users\$env:USERNAME\AppData\Local\Programs\Python\Python312\python.exe"

Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "       GHOST TEXT // COVERT DEFENSE FRAMEWORK" -ForegroundColor White
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "Starting Streamlit Cybersecurity Dashboard..." -ForegroundColor Green
Write-Host ""

if (Test-Path $pyPath) {
    & $pyPath -m streamlit run (Join-Path $PSScriptRoot "app.py")
} else {
    python -m streamlit run (Join-Path $PSScriptRoot "app.py")
}
