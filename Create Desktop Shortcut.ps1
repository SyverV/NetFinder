# Creates a "NetFinder" shortcut on the desktop.
# Right-click this file and choose "Run with PowerShell".
# Run it again if you ever move the program folder. Updates do not need it.

$ErrorActionPreference = 'Stop'
$appFolder = Split-Path -Parent $MyInvocation.MyCommand.Path

# Finds Python, or offers to install it when it is missing.
$pythonw = & (Join-Path $appFolder 'tools\ensure_python.ps1') | Select-Object -Last 1
if (-not $pythonw) {
    Read-Host 'Press Enter to close'
    exit 1
}

$desktop = [Environment]::GetFolderPath('Desktop')
$shortcutPath = Join-Path $desktop 'NetFinder.lnk'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $pythonw
$shortcut.Arguments = '-m net_finder'
$shortcut.WorkingDirectory = $appFolder
$shortcut.Description = 'NetFinder: find device IPs and scan IP ranges'
$icon = Join-Path $appFolder 'icon.ico'
if (Test-Path $icon) { $shortcut.IconLocation = "$icon,0" }
$shortcut.Save()
# Shortcuts from before the rename ("Net Finder") that start this same folder.
foreach ($old in @((Join-Path $desktop 'Net Finder.lnk'), (Join-Path $appFolder 'Net Finder.lnk'))) {
    if (Test-Path $old) {
        $o = $shell.CreateShortcut($old)
        if ($o.WorkingDirectory -eq $appFolder) { Remove-Item $old -Force }
    }
}
# The same shortcut in the program folder (the program also keeps this one up to date).
Copy-Item $shortcutPath (Join-Path $appFolder 'NetFinder.lnk') -Force

# Windows caches icons by file name, so an older (or broken) icon.ico can keep
# showing. Ask Windows to reload its icons so the shortcut shows the current one.
try {
    Add-Type -Namespace NetFinder -Name Shell -MemberDefinition @'
[DllImport("shell32.dll")] public static extern void SHChangeNotify(int eventId, uint flags, System.IntPtr item1, System.IntPtr item2);
'@
    [NetFinder.Shell]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)  # SHCNE_ASSOCCHANGED
} catch { }
try { & "$env:windir\System32\ie4uinit.exe" -show } catch { }

Write-Host "Shortcut created: $shortcutPath"
Write-Host "It starts the program from: $appFolder"
Read-Host 'Press Enter to close'
