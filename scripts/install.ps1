$ErrorActionPreference = 'Stop'

$Repo = 'phuchong04/VDrop'
$Asset = 'vdrop-win-x64.exe'
$DownloadUrl = "https://github.com/$Repo/releases/latest/download/$Asset"
$InstallDir = Join-Path $env:LOCALAPPDATA 'VDrop\bin'
$TargetPath = Join-Path $InstallDir 'vdrop.exe'

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Write-Host "Downloading VDrop ($Asset)..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $DownloadUrl -OutFile $TargetPath -UseBasicParsing

$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not ($UserPath -split ';' | Where-Object { $_ -eq $InstallDir })) {
    $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "Added $InstallDir to your User PATH." -ForegroundColor Green
}

Write-Host "`nInstalled VDrop to: $TargetPath" -ForegroundColor Green
Write-Host "Restart your terminal (or run directly now): vdrop --help" -ForegroundColor White
