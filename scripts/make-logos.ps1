# Ve logo cho goi MSIX (dau moc do son, chu "Moc" trang) vao packaging/Assets.
# Chay: powershell -ExecutionPolicy Bypass -File scripts/make-logos.ps1
# Chi chua ASCII (PowerShell 5.1); chu tieng Viet dung ma ky tu.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'packaging\Assets'
New-Item -ItemType Directory -Force $out | Out-Null

# "Moc" voi o co dau nang + mu: M, U+1ED9, c
$text = 'M' + [char]0x1ED9 + 'c'
$seal = [System.Drawing.Color]::FromArgb(255, 0xB4, 0x23, 0x18)
$ring = [System.Drawing.Color]::FromArgb(170, 0xFF, 0xFB, 0xF7)

function New-RoundRect([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = 2 * $r
    $p.AddArc($x, $y, $d, $d, 180, 90)
    $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    return $p
}

# Ve dau moc canh $s, dat o ($ox, $oy) tren $g.
function Draw-Seal($g, [float]$ox, [float]$oy, [float]$s) {
    $outer = New-RoundRect $ox $oy $s $s ($s * 0.22)
    $g.FillPath((New-Object System.Drawing.SolidBrush $seal), $outer)
    $inset = [Math]::Max(1.5, $s * 0.09)
    $inner = New-RoundRect ($ox + $inset) ($oy + $inset) ($s - 2 * $inset) ($s - 2 * $inset) ($s * 0.15)
    $pen = New-Object System.Drawing.Pen($ring, [Math]::Max(1.0, $s * 0.03))
    $g.DrawPath($pen, $inner)
    $font = New-Object System.Drawing.Font('Segoe UI', [float]($s * 0.30), [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
    $fmt = New-Object System.Drawing.StringFormat
    $fmt.Alignment = [System.Drawing.StringAlignment]::Center
    $fmt.LineAlignment = [System.Drawing.StringAlignment]::Center
    $rect = New-Object System.Drawing.RectangleF($ox, ($oy + $s * 0.02), $s, $s)
    $g.DrawString($text, $font, [System.Drawing.Brushes]::White, $rect, $fmt)
}

# $w x $h, dau moc chiem $frac chieu cao, nam giua.
function Save-Logo([string]$name, [int]$w, [int]$h, [double]$frac) {
    $bmp = New-Object System.Drawing.Bitmap($w, $h, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $g.Clear([System.Drawing.Color]::Transparent)
    $s = [float]([Math]::Min($w, $h) * $frac)
    Draw-Seal $g (($w - $s) / 2) (($h - $s) / 2) $s
    $g.Dispose()
    $bmp.Save((Join-Path $out $name), [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    Write-Host "  $name ($w x $h)"
}

Write-Host "Logo -> $out"
Save-Logo 'Square44x44Logo.png' 44 44 1.0
Save-Logo 'Square150x150Logo.png' 150 150 0.66
Save-Logo 'Wide310x150Logo.png' 310 150 0.66
Save-Logo 'StoreLogo.png' 50 50 1.0
# Ban to de dang len trang Store (Partner Center -> Store listing)
Save-Logo 'StoreListing300.png' 300 300 1.0
