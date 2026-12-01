# Build the portable netcut executable.
#
#   powershell -ExecutionPolicy Bypass -File build_exe.ps1
#
# Output: dist\Netcut.exe (single file, requests administrator rights).
# Requires: pip install -r requirements.txt   (scapy + pyinstaller + pillow)
# Npcap must be installed on any machine that runs the exe.

$ErrorActionPreference = "Stop"
Set-Location -Path (Split-Path -Parent $MyInvocation.MyCommand.Path)

Write-Host "Checking Python modules..."
python -c "import scapy, PyInstaller, PIL" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing build requirements..."
    python -m pip install -r requirements.txt
    python -m pip install pyinstaller pillow
}

Write-Host "Building icon..."
python tools\make_icon.py

Write-Host "Compiling sources..."
python -m py_compile netcut.py netcut_gui.py netcut_resolver.py

Write-Host "Running PyInstaller..."
python -m PyInstaller netcut.spec --noconfirm --clean

if (Test-Path dist\Netcut.exe) {
    $mb = [math]::Round((Get-Item dist\Netcut.exe).Length / 1MB, 1)
    Write-Host "Done: dist\Netcut.exe ($mb MB)"
} else {
    Write-Error "Build failed: dist\Netcut.exe not found"
}
