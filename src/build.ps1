# Builds NetScan.cmd, NetScan.exe, and/or dist\NetScan.msix from the modular sources in src\.
#
#   Usage:
#     powershell -ExecutionPolicy Bypass -File src\build.ps1 [-Mode cmd|exe|msix|all] [-Out <path>] [-NoPause]
#
#   Modes:
#     cmd  (default) -> Generates standalone zero-dependency NetScan.cmd (with SHA-256 self-check)
#     exe            -> Compiles pure C# .NET Framework 4.8 WinForms NetScan.exe (no PowerShell, no SDK needed)
#     msix           -> Builds NetScan.exe + packs Microsoft Store dist\NetScan.msix (auto-downloads portable MakeAppx)
#     all            -> Builds NetScan.cmd + NetScan.exe + dist\NetScan.msix
param(
    [ValidateSet('cmd', 'exe', 'msix', 'all')]
    [string]$Mode = 'cmd',
    [string]$Out = '',
    [switch]$NoPause
)
$ErrorActionPreference = 'Stop'
$d = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $d
if (-not $Out) { $Out = Join-Path $root 'NetScan.cmd' }
$distDir = Join-Path $root 'dist'
$toolsDir = Join-Path $root 'tools'

function Wait-IfDoubleClicked {
    if ($NoPause) { return }
    $fromExplorer = $true
    try {
        $me = Get-CimInstance Win32_Process -Filter "ProcessId=$PID"
        $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($me.ParentProcessId)"
        if ($parent -and $parent.Name -ne 'explorer.exe') { $fromExplorer = $false }
    } catch { }
    if ($fromExplorer) {
        Write-Host
        Write-Host 'Press any key to close this window...'
        try { [void][Console]::ReadKey($true) } catch { }
    }
}

function Read-Src([string]$Name) {
    $f = Join-Path $d $Name
    if (-not (Test-Path -LiteralPath $f)) { throw "Missing source file: $f" }
    Write-Host ('  read    {0,-20} {1,9:N0} bytes' -f $Name, (Get-Item -LiteralPath $f).Length)
    return [IO.File]::ReadAllText($f, [Text.Encoding]::UTF8)
}

function Read-LangFile([IO.FileInfo]$File) {
    $map = [ordered]@{}
    $lines = [IO.File]::ReadAllLines($File.FullName, [Text.Encoding]::UTF8)
    $n = 0
    while ($n -lt $lines.Count) {
        $line = $lines[$n]; $n++
        $l = $line.Trim()
        if ($l.Length -eq 0 -or $l.StartsWith(';') -or $l.StartsWith('#')) { continue }
        $i = $l.IndexOf('=')
        if ($i -lt 1) { throw "$($File.Name) line ${n}: expected 'key = value'" }
        $key = $l.Substring(0, $i).Trim()
        $val = $l.Substring($i + 1).Trim()
        if ($key -cnotmatch '^[A-Za-z0-9_]+$') { throw "$($File.Name) line ${n}: bad key '$key' (letters, digits and _ only)" }
        if ($map.Contains($key)) { throw "$($File.Name) line ${n}: key '$key' appears twice" }
        if ($val -eq '<<<') {
            $start = $n; $buf = New-Object Collections.Generic.List[string]
            while ($true) {
                if ($n -ge $lines.Count) { throw "$($File.Name) line ${start}: '$key = <<<' is not closed with a '>>>' line" }
                $ml = $lines[$n]; $n++
                if ($ml.Trim() -eq '>>>') { break }
                $buf.Add($ml.TrimEnd())
            }
            $map[$key] = ($buf -join "`n")
            continue
        }
        if ($val.Length -ge 2 -and $val.StartsWith('"') -and $val.EndsWith('"')) { $val = $val.Substring(1, $val.Length - 2) }
        $map[$key] = $val.Replace('\n', "`n")
    }
    return $map
}

function Get-Holes([string]$s) {
    return @([regex]::Matches($s, '\{(\d+)[^}]*\}') | ForEach-Object { [int]$_.Groups[1].Value } | Sort-Object -Unique)
}

function Read-LangDirectory([string]$DirPath, [string]$Label, [ref]$WarnRef) {
    if (-not (Test-Path -LiteralPath $DirPath)) { throw "Missing language directory: $DirPath" }
    $files = @(Get-ChildItem -LiteralPath $DirPath -Filter '*.ini' -File | Sort-Object Name)
    if (-not ($files | Where-Object { $_.Name -eq 'en.ini' })) { throw "Missing language file: $DirPath\en.ini (English is the base language)" }
    $langs = [ordered]@{}
    foreach ($f in @($files | Where-Object { $_.Name -eq 'en.ini' }) + @($files | Where-Object { $_.Name -ne 'en.ini' })) {
        $code = $f.BaseName.ToLowerInvariant()
        if ($code -cnotmatch '^[a-z]{2,3}(-[a-z0-9]{2,8})?$') { throw "$Label`: bad language file name '$($f.Name)'" }
        $langs[$code] = Read-LangFile $f
    }
    $en = $langs['en']
    foreach ($code in $langs.Keys) {
        $m = $langs[$code]
        if (-not $m.Contains('langName') -or -not $m['langName']) { throw "$Label/$code.ini: 'langName' is missing" }
        $missing = @($en.Keys | Where-Object { -not $m.Contains($_) })
        $unknown = @($m.Keys | Where-Object { -not $en.Contains($_) })
        foreach ($k in $unknown) { throw "$Label/$code.ini: unknown key '$k' (not in en.ini)" }
        foreach ($k in $m.Keys) {
            $a = (Get-Holes $en[$k]) -join ','; $b = (Get-Holes $m[$k]) -join ','
            if ($a -ne $b) { Write-Host "  WARNING $Label/$code.ini: '$k' uses {$b} but en.ini uses {$a}" -ForegroundColor Yellow; $WarnRef.Value++ }
        }
        $note = ''
        if ($missing.Count) {
            $note = "  ($($missing.Count) missing, English fallback)"
            $WarnRef.Value++
        }
        Write-Host ('  {0,-9} {1,-6} {2,-16} {3,4} texts{4}' -f $Label, $code, $m['langName'], $m.Count, $note)
    }
    return $langs
}

function Format-LangBlock([System.Collections.Specialized.OrderedDictionary]$Langs, [string]$VarName) {
    $sb = New-Object Text.StringBuilder
    foreach ($code in $Langs.Keys) {
        [void]$sb.Append('$' + $VarName + "['$code'] = @{`n")
        foreach ($k in $Langs[$code].Keys) {
            $v = ([string]$Langs[$code][$k]).Replace("'", "''")
            [void]$sb.Append("    $k = '$v'`n")
        }
        [void]$sb.Append("}`n")
    }
    return $sb.ToString().TrimEnd("`n")
}

function Draw-NetScanTile([System.Drawing.Graphics]$g, [int]$x, [int]$y, [int]$size) {
    $st = $g.Save()
    $g.SmoothingMode = 'AntiAlias'
    $g.TranslateTransform($x, $y)
    $g.ScaleTransform($size / 28.0, $size / 28.0)
    $gp = New-Object System.Drawing.Drawing2D.GraphicsPath
    $rr = 16
    $gp.AddArc(0, 0, $rr, $rr, 180, 90); $gp.AddArc(28 - $rr, 0, $rr, $rr, 270, 90)
    $gp.AddArc(28 - $rr, 28 - $rr, $rr, $rr, 0, 90); $gp.AddArc(0, 28 - $rr, $rr, $rr, 90, 90)
    $gp.CloseFigure()
    $rect = New-Object System.Drawing.Rectangle 0, 0, 28, 28
    $br = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, ([System.Drawing.Color]::FromArgb(99, 102, 241)), ([System.Drawing.Color]::FromArgb(56, 189, 248)), 45.0
    $g.FillPath($br, $gp)
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(224, 255, 255, 255)), 1.6
    $g.DrawEllipse($pen, 5.0, 5.0, 18.0, 18.0)
    $g.DrawArc($pen, 9.0, 9.0, 10.0, 10.0, -60.0, 240.0)
    $g.DrawLine($pen, 14.0, 14.0, 20.4, 7.6)
    $wb = [System.Drawing.Brushes]::White
    $g.FillEllipse($wb, 12.2, 12.2, 3.6, 3.6)
    $g.FillEllipse($wb, 19.2, 6.4, 2.8, 2.8)
    $pen.Dispose(); $br.Dispose(); $gp.Dispose()
    $g.Restore($st)
}

function New-IconFile([string]$IcoPath) {
    Add-Type -AssemblyName System.Drawing
    $sizes = @(16, 32, 48, 256)
    $pngs = New-Object Collections.Generic.List[byte[]]
    foreach ($sz in $sizes) {
        $bmp = New-Object System.Drawing.Bitmap $sz, $sz
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.Clear([System.Drawing.Color]::Transparent)
        Draw-NetScanTile $g 0 0 $sz
        $g.Dispose()
        $ms = New-Object IO.MemoryStream
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $pngs.Add($ms.ToArray())
        $ms.Dispose(); $bmp.Dispose()
    }
    $outMs = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter $outMs
    $bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]$sizes.Count)
    $offset = 6 + (16 * $sizes.Count)
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $sz = $sizes[$i]; $bVal = if ($sz -ge 256) { [byte]0 } else { [byte]$sz }
        $bw.Write($bVal); $bw.Write($bVal); $bw.Write([byte]0); $bw.Write([byte]0)
        $bw.Write([UInt16]1); $bw.Write([UInt16]32)
        $bw.Write([UInt32]$pngs[$i].Length); $bw.Write([UInt32]$offset)
        $offset += $pngs[$i].Length
    }
    foreach ($p in $pngs) { $bw.Write($p) }
    $bw.Flush()
    [IO.File]::WriteAllBytes($IcoPath, $outMs.ToArray())
    $bw.Dispose(); $outMs.Dispose()
}

function New-MsixAssets([string]$AssetsDir) {
    Add-Type -AssemblyName System.Drawing
    if (!(Test-Path -LiteralPath $AssetsDir)) { New-Item -Path $AssetsDir -ItemType Directory -Force | Out-Null }
    $specs = @(
        @{ Name='StoreLogo.png';         W=50;  H=50;  Pad=4 },
        @{ Name='Square44x44Logo.png';   W=44;  H=44;  Pad=3 },
        @{ Name='Square150x150Logo.png'; W=150; H=150; Pad=24 },
        @{ Name='Wide310x150Logo.png';   W=310; H=150; Pad=24 }
    )
    foreach ($sp in $specs) {
        $bmp = New-Object System.Drawing.Bitmap $sp.W, $sp.H
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.Clear([System.Drawing.Color]::Transparent)
        $tileSz = [math]::Min($sp.W, $sp.H) - ($sp.Pad * 2)
        $x = [int](($sp.W - $tileSz) / 2); $y = [int](($sp.H - $tileSz) / 2)
        Draw-NetScanTile $g $x $y $tileSz
        $g.Dispose()
        $bmp.Save((Join-Path $AssetsDir $sp.Name), [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
    }
}

function Ensure-MakeAppx {
    $portableDir = Join-Path $toolsDir 'makeappx'
    $portableExe = Join-Path $portableDir 'makeappx.exe'
    if (Test-Path -LiteralPath $portableExe) { return $portableExe }

    # Check if already present in Windows Kits before downloading
    $sysHit = Get-ChildItem 'C:\Program Files (x86)\Windows Kits' -Filter 'makeappx.exe' -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match 'x64|App Certification Kit' } | Select-Object -First 1
    if ($sysHit) {
        Write-Host "  found   makeappx.exe -> $($sysHit.FullName)"
        return $sysHit.FullName
    }

    # Zero-install portable download from official Microsoft NuGet package (Microsoft.Windows.SDK.BuildTools)
    Write-Host '  fetch   Downloading portable makeappx.exe (Microsoft.Windows.SDK.BuildTools NuGet)...'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $idx = Invoke-RestMethod 'https://api.nuget.org/v3-flatcontainer/microsoft.windows.sdk.buildtools/index.json' -TimeoutSec 20
    $ver = @($idx.versions | Where-Object { $_ -notmatch '-' }) | Select-Object -Last 1
    if (-not $ver) { $ver = $idx.versions[-1] }
    $pkgUrl = "https://api.nuget.org/v3-flatcontainer/microsoft.windows.sdk.buildtools/$ver/microsoft.windows.sdk.buildtools.$ver.nupkg"
    if (!(Test-Path -LiteralPath $portableDir)) { New-Item -Path $portableDir -ItemType Directory -Force | Out-Null }
    $nupkg = Join-Path $portableDir 'sdk_buildtools.zip'
    Invoke-WebRequest -Uri $pkgUrl -OutFile $nupkg -UseBasicParsing -TimeoutSec 120

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($nupkg)
    try {
        $entryHit = $zip.Entries | Where-Object { $_.FullName -match '(?i)bin/[^/]+/x64/makeappx\.exe$' } | Select-Object -First 1
        if (-not $entryHit) { $entryHit = $zip.Entries | Where-Object { $_.Name -ieq 'makeappx.exe' } | Select-Object -First 1 }
        if (-not $entryHit) { throw 'makeappx.exe not found inside Microsoft.Windows.SDK.BuildTools package' }
        $prefix = $entryHit.FullName.Substring(0, $entryHit.FullName.LastIndexOf('/') + 1)
        foreach ($en in $zip.Entries) {
            if ($en.FullName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -and $en.Name) {
                $rel = $en.FullName.Substring($prefix.Length).Replace('/', '\')
                if ($rel -match '(?i)^(makeappx\.exe|.*\.(dll|manifest|mui|pri|xsd|xml)|en-us\\.*\.(mui|dll))$') {
                    $dest = Join-Path $portableDir $rel
                    $sub = Split-Path -Parent $dest
                    if (!(Test-Path -LiteralPath $sub)) { New-Item -Path $sub -ItemType Directory -Force | Out-Null }
                    [IO.Compression.ZipFileExtensions]::ExtractToFile($en, $dest, $true)
                }
            }
        }
    } finally {
        $zip.Dispose()
        Remove-Item -LiteralPath $nupkg -Force -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path -LiteralPath $portableExe)) { throw 'Failed to extract portable makeappx.exe' }
    Write-Host "  ready   $portableExe (NuGet $ver, zero-install)"
    return $portableExe
}

function Build-CmdTarget([string]$AppVer, $Langs, $WebLangs, [string]$AppText, [string]$UiText, [string]$WebUiText) {
    Write-Host '=== Building NetScan.cmd ===' -ForegroundColor Cyan
    $launcher = Read-Src 'launcher.bat'
    $en = $Langs['en']

    $parts = [ordered]@{
        '@@LANGUAGES@@'     = (Format-LangBlock $Langs 'Lang')
        '@@WEB_LANGUAGES@@' = (Format-LangBlock $WebLangs 'WebLang')
        '@@UI_CS@@'         = $UiText.TrimEnd("`r", "`n")
        '@@WEB_UI_HTML@@'   = $WebUiText.TrimEnd("`r", "`n")
    }
    $outText = $AppText
    foreach ($k in $parts.Keys) {
        $hits = ([regex]::Matches($outText, [regex]::Escape($k))).Count
        if ($hits -ne 1) { throw "app.ps1: placeholder $k found $hits time(s), expected exactly once" }
        $outText = $outText.Replace($k, $parts[$k])
    }

    $imParts = New-Object Collections.Generic.List[string]
    foreach ($code in $Langs.Keys) {
        $raw = if ($Langs[$code].Contains('errIntegrity')) { [string]$Langs[$code]['errIntegrity'] } else { [string]$en['errIntegrity'] }
        $eb = New-Object Text.StringBuilder
        foreach ($ch in $raw.ToCharArray()) {
            $cp = [int]$ch
            if ($ch -eq '\')     { [void]$eb.Append('\\') }
            elseif ($ch -eq "`n") { [void]$eb.Append('\n') }
            elseif ($ch -eq "`r") { }
            elseif ($ch -eq "'") { [void]$eb.Append("''") }
            elseif ($ch -eq '"' -or $ch -eq '%' -or $cp -gt 127) { [void]$eb.Append(('\u{0:x4}' -f $cp)) }
            else { [void]$eb.Append($ch) }
        }
        $imParts.Add("'$code'='$($eb.ToString())'")
    }
    $imLiteral = '@{' + ($imParts -join ';') + '}'

    $bodyNorm = ("`n" + $outText) -replace "`r`n", "`n" -replace "`r", "`n"
    $scriptSha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($bodyNorm))).Replace('-', '').ToLowerInvariant()
    $launcherOut = $launcher.TrimEnd("`r", "`n").Replace('@@SCRIPT_SHA256@@', $scriptSha).Replace('@@INTEGRITY_MSGS@@', $imLiteral)
    $l3Len = ($launcherOut -split "`r?`n")[2].Length
    if ($l3Len -gt 7500) { throw "launcher.bat line 3 is too long ($l3Len chars)" }
    $outText = ($launcherOut + "`n" + $outText) -replace "`r`n", "`n" -replace "`r", "`n" -replace "`n", "`r`n"

    $mi = $outText.IndexOf('#>')
    $vb = $outText.Substring($mi + 2).Replace("`r`n", "`n").Replace("`r", "`n")
    $vh = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($vb))).Replace('-', '').ToLowerInvariant()
    if ($vh -ne $scriptSha) { throw "Self-check SHA-256 mismatch ($vh != $scriptSha)" }

    $tok = $null; $errs = $null
    [void][Management.Automation.Language.Parser]::ParseInput($outText, [ref]$tok, [ref]$errs)
    if ($errs.Count) {
        foreach ($e in ($errs | Select-Object -First 10)) { Write-Host ("  line {0}: {1}" -f $e.Extent.StartLineNumber, $e.Message) -ForegroundColor Red }
        throw "PowerShell syntax error(s) in generated NetScan.cmd"
    }

    [IO.File]::WriteAllText($Out, $outText, (New-Object Text.UTF8Encoding $false))
    Write-Host ('  wrote   {0}  ({1:N0} bytes, v{2})' -f $Out, (Get-Item -LiteralPath $Out).Length, $AppVer) -ForegroundColor Green
    Write-Host ('  sha256  {0}' -f $scriptSha)
    Write-Host
}

function Build-ExeTarget([string]$AppVer) {
    Write-Host '=== Building NetScan.exe (Pure C# .NET 4.8) ===' -ForegroundColor Cyan
    $csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $csc)) { throw "C# compiler not found: $csc" }

    $icoPath = Join-Path ([IO.Path]::GetTempPath()) ("netscan_build_" + [Guid]::NewGuid().ToString('N') + '.ico')
    New-IconFile $icoPath
    $exePath = Join-Path $root 'NetScan.exe'

    $csFiles = @((Join-Path $d 'ui.cs')) + @(Get-ChildItem -LiteralPath (Join-Path $d 'cs') -Filter '*.cs' -File | Sort-Object Name | ForEach-Object { $_.FullName })
    $rsp = New-Object Collections.Generic.List[string]
    $rsp.Add('/nologo')
    $rsp.Add('/target:winexe')
    $rsp.Add('/platform:x64')
    $rsp.Add('/optimize+')
    $rsp.Add('/utf8output')
    $rsp.Add('/nowarn:169,649')
    $rsp.Add("/win32icon:`"$icoPath`"")
    $rsp.Add("/out:`"$exePath`"")
    foreach ($ref in @('System.dll','System.Core.dll','System.Drawing.dll','System.Windows.Forms.dll','System.Web.dll','System.Web.Extensions.dll')) {
        $rsp.Add("/reference:$ref")
    }
    foreach ($lf in (Get-ChildItem -LiteralPath (Join-Path $d 'lang') -Filter '*.ini' -File)) {
        $rsp.Add("/resource:`"$($lf.FullName)`",lang.$($lf.Name)")
    }
    foreach ($wf in (Get-ChildItem -LiteralPath (Join-Path $d 'web_lang') -Filter '*.ini' -File)) {
        $rsp.Add("/resource:`"$($wf.FullName)`",web_lang.$($wf.Name)")
    }
    $rsp.Add("/resource:`"$(Join-Path $d 'web_ui.html')`",web_ui.html")
    foreach ($cf in $csFiles) { $rsp.Add("`"$cf`"") }

    $rspFile = Join-Path ([IO.Path]::GetTempPath()) ("netscan_build_" + [Guid]::NewGuid().ToString('N') + '.rsp')
    [IO.File]::WriteAllLines($rspFile, $rsp, (New-Object Text.UTF8Encoding $false))
    try {
        $cscOut = & $csc "@$rspFile" 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        Remove-Item -LiteralPath $rspFile -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $icoPath -Force -ErrorAction SilentlyContinue
    }
    if ($exitCode -ne 0) {
        foreach ($ln in $cscOut) { Write-Host "  $ln" -ForegroundColor Red }
        throw "C# compilation failed (exit code $exitCode)"
    }
    $exeSha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($exePath))).Replace('-', '').ToLowerInvariant()
    Write-Host ('  wrote   {0}  ({1:N0} bytes, v{2})' -f $exePath, (Get-Item -LiteralPath $exePath).Length, $AppVer) -ForegroundColor Green
    Write-Host ('  sha256  {0}' -f $exeSha)
    Write-Host
    return $exePath
}

function Build-MsixTarget([string]$AppVer, [string]$ExePath) {
    Write-Host '=== Building dist\NetScan.msix (Microsoft Store Package) ===' -ForegroundColor Cyan
    if (!(Test-Path -LiteralPath $distDir)) { New-Item -Path $distDir -ItemType Directory -Force | Out-Null }
    $makeAppx = Ensure-MakeAppx
    $stageDir = Join-Path $distDir 'msix_stage'
    if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
    New-Item -Path $stageDir -ItemType Directory -Force | Out-Null

    Copy-Item -LiteralPath $ExePath -Destination (Join-Path $stageDir 'NetScan.exe') -Force
    New-MsixAssets (Join-Path $stageDir 'Assets')

    $verParts = @($AppVer.Split('.'))
    while ($verParts.Count -lt 4) { $verParts += '0' }
    $msixVer = ($verParts | Select-Object -First 4) -join '.'
    $manifestSrc = Join-Path $d 'msix\AppxManifest.xml'
    $manifestTxt = [IO.File]::ReadAllText($manifestSrc, [Text.Encoding]::UTF8).Replace('@@VERSION@@', $msixVer)
    [IO.File]::WriteAllText((Join-Path $stageDir 'AppxManifest.xml'), $manifestTxt, (New-Object Text.UTF8Encoding $false))

    $msixPath = Join-Path $distDir 'NetScan.msix'
    $maOut = & $makeAppx pack /o /d $stageDir /p $msixPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        foreach ($ln in $maOut) { Write-Host "  $ln" -ForegroundColor Red }
        throw "makeappx pack failed (exit code $LASTEXITCODE)"
    }
    Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    $msixSha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($msixPath))).Replace('-', '').ToLowerInvariant()
    Write-Host ('  wrote   {0}  ({1:N0} bytes, v{2})' -f $msixPath, (Get-Item -LiteralPath $msixPath).Length, $msixVer) -ForegroundColor Green
    Write-Host ('  sha256  {0}' -f $msixSha)
    Write-Host
}

$warnings = 0
try {
    Write-Host "NetScan build  [mode: $Mode]"
    Write-Host '----------------------------'
    Write-Host "Sources : $d"
    Write-Host

    Write-Host '[1/2] Reading & validating shared sources'
    $app   = Read-Src 'app.ps1'
    $ui    = Read-Src 'ui.cs'
    $webUi = Read-Src 'web_ui.html'
    if ($ui -match "(?m)^'@") { throw "ui.cs: a line must not start with '@" }
    if ($webUi -match "(?m)^'@") { throw "web_ui.html: a line must not start with '@" }
    $verMatch = [regex]::Match($app, "(?m)^\`$AppVersion\s*=\s*'([^']+)'")
    if (-not $verMatch.Success) { throw 'app.ps1: $AppVersion not found' }
    $appVer = $verMatch.Groups[1].Value

    Write-Host '[2/2] Validating language files'
    $langs    = Read-LangDirectory (Join-Path $d 'lang')     'lang'     ([ref]$warnings)
    $webLangs = Read-LangDirectory (Join-Path $d 'web_lang') 'web_lang' ([ref]$warnings)
    Write-Host

    if ($Mode -eq 'cmd' -or $Mode -eq 'all') {
        Build-CmdTarget $appVer $langs $webLangs $app $ui $webUi
    }
    if ($Mode -eq 'exe' -or $Mode -eq 'msix' -or $Mode -eq 'all') {
        $exePath = Build-ExeTarget $appVer
        if ($Mode -eq 'msix' -or $Mode -eq 'all') {
            Build-MsixTarget $appVer $exePath
        }
    }

    if ($warnings) { Write-Host "Done with $warnings warning(s)." -ForegroundColor Yellow } else { Write-Host 'Done.' -ForegroundColor Green }
    Wait-IfDoubleClicked
} catch {
    Write-Host
    Write-Host ('BUILD FAILED: ' + $_.Exception.Message) -ForegroundColor Red
    Wait-IfDoubleClicked
    exit 1
}
