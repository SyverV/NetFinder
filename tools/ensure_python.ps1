# Finds a Python (3.11 or newer, with Tkinter) for Net Finder. If there is none,
# offers to install Python 3.14 with winget (for this user only, no admin prompt).
# Prints the full path of pythonw.exe as the only output (and writes it to
# -OutFile when given, for .bat files); exit code 1 if there is none.
# Used by "Start Net Finder.bat" and "Create Desktop Shortcut.ps1".
param([string]$OutFile)

$ErrorActionPreference = 'SilentlyContinue'

function Write-Result([string]$path) {
    if ($OutFile) { Set-Content -Path $OutFile -Value $path -Encoding ASCII }
    else { Write-Output $path }
}
$PackageId = 'Python.Python.3.14'

function Test-Python([string]$pythonw) {
    if (-not $pythonw -or -not (Test-Path $pythonw)) { return $false }
    $python = Join-Path (Split-Path $pythonw) 'python.exe'
    if (-not (Test-Path $python)) { return $false }
    & $python -c "import sys, tkinter; sys.exit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
    return ($LASTEXITCODE -eq 0)
}

function Find-Python {
    $candidates = @()
    $cmd = Get-Command pythonw -ErrorAction SilentlyContinue
    if ($cmd) { $candidates += $cmd.Source }
    $py = Get-Command py -ErrorAction SilentlyContinue
    if ($py) {
        $exe = & $py.Source -3 -c "import sys; print(sys.executable)" 2>$null
        if ($exe) { $candidates += (Join-Path (Split-Path $exe) 'pythonw.exe') }
    }
    $patterns = @(
        "$env:LOCALAPPDATA\Programs\Python\Python3*\pythonw.exe",
        "$env:LOCALAPPDATA\Python\pythoncore-3*\pythonw.exe",
        "$env:ProgramFiles\Python3*\pythonw.exe"
    )
    foreach ($p in $patterns) {
        $candidates += Get-ChildItem $p -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | ForEach-Object { $_.FullName }
    }
    foreach ($c in $candidates) {
        # The Microsoft Store placeholder in WindowsApps is not a real Python:
        # Test-Python rejects it because it cannot import tkinter.
        if (Test-Python $c) { return $c }
    }
    return $null
}

$found = Find-Python
if ($found) { Write-Result $found; exit 0 }

Write-Host ''
Write-Host 'Net Finder needs Python 3.11 or newer, and it was not found on this PC.'
$winget = Get-Command winget -ErrorAction SilentlyContinue
if (-not $winget) {
    Write-Host 'Install Python from https://www.python.org/downloads/ and start Net Finder again.'
    exit 1
}
Write-Host 'It can be installed now with Windows Package Manager (winget):'
Write-Host '  Python 3.14 from python.org, for this Windows user only (no admin needed).'
Write-Host '  This accepts Python''s license (PSF License).'
$answer = Read-Host 'Install Python now? (Y/N)'
if ($answer -notmatch '^(y|yes|j|ja)$') {
    Write-Host 'Not installed. Install Python from https://www.python.org/downloads/ and start Net Finder again.'
    exit 1
}

Write-Host 'Installing Python, this takes a minute...'
& $winget.Source install --id $PackageId -e --scope user --silent `
    --accept-source-agreements --accept-package-agreements | Out-Host
$found = Find-Python
if (-not $found) {
    # Some winget versions do not offer the per-user installer; try the default one.
    & $winget.Source install --id $PackageId -e --silent `
        --accept-source-agreements --accept-package-agreements | Out-Host
    $found = Find-Python
}
if ($found) {
    Write-Host 'Python is installed.'
    Write-Result $found
    exit 0
}
Write-Host 'Python could not be installed automatically. Install it from https://www.python.org/downloads/'
exit 1
