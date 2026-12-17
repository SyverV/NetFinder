# Builds icon.ico (16-256 px) from icon.png in the program folder:
# the picture's shape drawn in white on a rounded teal tile.
# Run again after changing icon.png:
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_icon.ps1
# Sizes up to 48 px are stored as classic bitmaps (what small icons and old code
# paths expect), 64 px and up as PNG, which Windows (Explorer, shortcuts, taskbar)
# reads fine and which is far smaller.

param([string]$Source)  # the picture; default icon.png in the program folder
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $Source) { $Source = Join-Path $root 'icon.png' }
$src = [System.Drawing.Image]::FromFile($Source)
$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$images = @()

foreach ($s in $sizes) {
    $bmp = New-Object System.Drawing.Bitmap $s, $s, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    # Rounded teal tile (NetFinder's own colour)
    $r = [Math]::Max(2.0, $s * 0.2)
    $d = $r * 2
    $e = $s - 0.5
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddArc(0, 0, $d, $d, 180, 90)
    $path.AddArc($e - $d, 0, $d, $d, 270, 90)
    $path.AddArc($e - $d, $e - $d, $d, $d, 0, 90)
    $path.AddArc(0, $e - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    $teal = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 15, 118, 110))
    $g.FillPath($teal, $path)
    $teal.Dispose(); $path.Dispose()

    # The picture in white (keeps its transparency), with a margin
    $m = [Math]::Round($s * $(if ($s -le 20) { 0.10 } else { 0.15 }))
    $matrix = New-Object System.Drawing.Imaging.ColorMatrix
    $matrix.Matrix00 = 0; $matrix.Matrix11 = 0; $matrix.Matrix22 = 0
    $matrix.Matrix40 = 1; $matrix.Matrix41 = 1; $matrix.Matrix42 = 1
    $attrs = New-Object System.Drawing.Imaging.ImageAttributes
    $attrs.SetColorMatrix($matrix)
    $dest = New-Object System.Drawing.Rectangle $m, $m, ($s - 2 * $m), ($s - 2 * $m)
    $g.DrawImage($src, $dest, 0, 0, $src.Width, $src.Height,
                 [System.Drawing.GraphicsUnit]::Pixel, $attrs)
    $attrs.Dispose()
    $g.Dispose()

    if ($s -ge 64) {
        $ms = New-Object System.IO.MemoryStream
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $data = $ms.ToArray()
    } else {
        # BITMAPINFOHEADER + bottom-up BGRA pixels + 1-bit AND mask
        $rect = New-Object System.Drawing.Rectangle 0, 0, $s, $s
        $lock = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly,
                              [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $pixels = New-Object byte[] ($s * $s * 4)
        [System.Runtime.InteropServices.Marshal]::Copy($lock.Scan0, $pixels, 0, $pixels.Length)
        $bmp.UnlockBits($lock)
        $maskRow = [int]([Math]::Ceiling($s / 32.0) * 4)
        $ms = New-Object System.IO.MemoryStream
        $w = New-Object System.IO.BinaryWriter $ms
        $w.Write([int]40); $w.Write([int]$s); $w.Write([int]($s * 2))
        $w.Write([int16]1); $w.Write([int16]32); $w.Write([int]0)
        $w.Write([int]($s * $s * 4 + $maskRow * $s))
        $w.Write([int]0); $w.Write([int]0); $w.Write([int]0); $w.Write([int]0)
        for ($y = $s - 1; $y -ge 0; $y--) { $w.Write($pixels, $y * $s * 4, $s * 4) }
        $w.Write((New-Object byte[] ($maskRow * $s)))  # alpha channel decides transparency
        $w.Flush()
        $data = $ms.ToArray()
    }
    $bmp.Dispose()
    $images += ,@($s, $data)
}
$src.Dispose()

$out = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter $out
$w.Write([int16]0); $w.Write([int16]1); $w.Write([int16]$images.Count)
$offset = 6 + 16 * $images.Count
foreach ($img in $images) {
    $s = $img[0]; $len = $img[1].Length
    $dim = if ($s -ge 256) { 0 } else { $s }
    $w.Write([byte]$dim); $w.Write([byte]$dim); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([int16]1); $w.Write([int16]32); $w.Write([int]$len); $w.Write([int]$offset)
    $offset += $len
}
foreach ($img in $images) { $w.Write($img[1]) }
$w.Flush()
[System.IO.File]::WriteAllBytes((Join-Path $root 'icon.ico'), $out.ToArray())
Write-Host "icon.ico written: $($images.Count) sizes, $($out.Length) bytes"
