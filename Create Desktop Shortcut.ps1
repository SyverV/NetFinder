# Creates a "Net Finder" shortcut on the desktop.
# Right-click this file and choose "Run with PowerShell".
# Run it again if you ever move the program folder. Updates do not need it.

$ErrorActionPreference = 'Stop'
$appFolder = Split-Path -Parent $MyInvocation.MyCommand.Path

$pythonw = Get-Command pythonw -ErrorAction SilentlyContinue
if (-not $pythonw) {
    Write-Host 'Python was not found on this PC. Install Python 3.11 or newer from python.org first.'
    Read-Host 'Press Enter to close'
    exit 1
}

$desktop = [Environment]::GetFolderPath('Desktop')
$shortcutPath = Join-Path $desktop 'Net Finder.lnk'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $pythonw.Source
$shortcut.Arguments = '-m net_finder'
$shortcut.WorkingDirectory = $appFolder
$shortcut.Description = 'Net Finder: find device IPs and scan IP ranges'
$icon = Join-Path $appFolder 'icon.ico'
if (Test-Path $icon) { $shortcut.IconLocation = "$icon,0" }
$shortcut.Save()
# The same shortcut in the program folder (the program also keeps this one up to date).
Copy-Item $shortcutPath (Join-Path $appFolder 'Net Finder.lnk') -Force

Write-Host "Shortcut created: $shortcutPath"
Write-Host "It starts the program from: $appFolder"
Read-Host 'Press Enter to close'
