Add-Type -AssemblyName System.Drawing

function New-PngBytes([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $pad = [float]($size * 0.06)
    $rect = New-Object System.Drawing.RectangleF($pad, $pad, ($size - 2 * $pad), ($size - 2 * $pad))

    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $r = [float]($size * 0.22)
    $d = $r * 2
    $path.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
    $path.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
    $path.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
    $path.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
    $path.CloseFigure()

    $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        $rect,
        [System.Drawing.Color]::FromArgb(255, 13, 17, 23),
        [System.Drawing.Color]::FromArgb(255, 22, 34, 52),
        45.0
    )
    $g.FillPath($bgBrush, $path)

    $borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(220, 56, 189, 248), [float]([Math]::Max(1.5, $size * 0.045)))
    $g.DrawPath($borderPen, $path)

    # Lightning bolt
    $pts = @(
        (New-Object System.Drawing.PointF(([float]($size * 0.56)), ([float]($size * 0.17)))),
        (New-Object System.Drawing.PointF(([float]($size * 0.29)), ([float]($size * 0.53)))),
        (New-Object System.Drawing.PointF(([float]($size * 0.48)), ([float]($size * 0.53)))),
        (New-Object System.Drawing.PointF(([float]($size * 0.42)), ([float]($size * 0.84)))),
        (New-Object System.Drawing.PointF(([float]($size * 0.72)), ([float]($size * 0.46)))),
        (New-Object System.Drawing.PointF(([float]($size * 0.53)), ([float]($size * 0.46))))
    )
    $boltBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.PointF(0, [float]($size * 0.17))),
        (New-Object System.Drawing.PointF(0, [float]($size * 0.84))),
        [System.Drawing.Color]::FromArgb(255, 56, 189, 248),
        [System.Drawing.Color]::FromArgb(255, 16, 185, 129)
    )
    $g.FillPolygon($boltBrush, $pts)

    $boltBrush.Dispose()
    $borderPen.Dispose()
    $bgBrush.Dispose()
    $path.Dispose()
    $g.Dispose()

    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    $bytes = $ms.ToArray()
    $ms.Dispose()
    return ,$bytes
}

$sizes = @(64, 32)
$pngList = @()
foreach ($s in $sizes) {
    $pngList += ,(New-PngBytes $s)
}

$outPath = Join-Path $PSScriptRoot "app.ico"
$fs = [System.IO.File]::Open($outPath, [System.IO.FileMode]::Create)
$bw = New-Object System.IO.BinaryWriter($fs)

# ICONDIR
$bw.Write([uint16]0)
$bw.Write([uint16]1)
$bw.Write([uint16]$sizes.Count)

$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]
    $data = $pngList[$i]
    $bw.Write([byte]$(if ($sz -ge 256) { 0 } else { $sz }))
    $bw.Write([byte]$(if ($sz -ge 256) { 0 } else { $sz }))
    $bw.Write([byte]0)
    $bw.Write([byte]0)
    $bw.Write([uint16]1)
    $bw.Write([uint16]32)
    $bw.Write([uint32]$data.Length)
    $bw.Write([uint32]$offset)
    $offset += $data.Length
}

foreach ($data in $pngList) {
    $bw.Write($data)
}

$bw.Flush()
$bw.Close()
$fs.Close()
Write-Host "Generated $outPath"
