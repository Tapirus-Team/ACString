#requires -Version 5.1
<#
    For every secret listed in the manifest, and for every binary passed in -Binary (the
    driver .sys and the console .exe both embed the self-test):
      * the ASCII byte pattern    must appear 0 times
      * the UTF-16LE byte pattern must appear 0 times
      * the ASCII byte pattern    must appear at least once in -Sources (*.cpp), which keeps
        the check honest: a script that can never match would otherwise report a false pass.

    Exit code 0 = clean, 1 = a secret was found (or the positive control failed).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$Binary,
    [Parameter(Mandatory = $true)][string]$Manifest,
    [Parameter(Mandatory = $true)][string]$Sources
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Find-AllOccurrences {
    param([byte[]]$Hay, [byte[]]$Needle)

    $hits = New-Object 'System.Collections.Generic.List[int]'
    if ($Needle.Length -eq 0 -or $Hay.Length -lt $Needle.Length) { return , $hits }

    $first = $Needle[0]
    $last = $Hay.Length - $Needle.Length
    $i = 0
    while ($i -le $last) {
        $i = [System.Array]::IndexOf($Hay, $first, $i)
        if ($i -lt 0 -or $i -gt $last) { break }
        $ok = $true
        for ($j = 1; $j -lt $Needle.Length; $j++) {
            if ($Hay[$i + $j] -ne $Needle[$j]) { $ok = $false; break }
        }
        if ($ok) { [void]$hits.Add($i) }
        $i++
    }
    return , $hits
}

function ConvertTo-Utf16LeBytes {
    param([string]$Text)
    return [System.Text.Encoding]::Unicode.GetBytes($Text)
}

function ConvertTo-AsciiBytes {
    param([string]$Text)
    return [System.Text.Encoding]::ASCII.GetBytes($Text)
}

$manifestPath = (Resolve-Path -LiteralPath $Manifest).Path
$sourcesPath = (Resolve-Path -LiteralPath $Sources).Path

$secrets = @(
    Get-Content -LiteralPath $manifestPath |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -ne '' -and -not $_.StartsWith('#') }
)
if ($secrets.Count -eq 0) {
    Write-Host '[verify-cipher] manifest is empty - nothing to verify.'
    exit 1
}

# Windows paths cannot contain ';' or ',', so a single -Binary argument may also carry a
# separated list ("a.sys;b.exe"), which is what powershell -File hands over verbatim.
$binaryAll = @($Binary | ForEach-Object { $_ -split '[;,]' } | Where-Object { $_ -ne '' })
$binaryPaths = @(foreach ($b in $binaryAll) { (Resolve-Path -LiteralPath $b).Path })
$binaryBytes = @{}
foreach ($b in $binaryPaths) { $binaryBytes[$b] = [System.IO.File]::ReadAllBytes($b) }

$sourceFiles = @(Get-ChildItem -LiteralPath $sourcesPath -Recurse -File -Filter *.cpp)
if ($sourceFiles.Count -eq 0) {
    Write-Host "[verify-cipher] no *.cpp under $sourcesPath"
    exit 1
}
$sourceBytes = @{}
foreach ($f in $sourceFiles) { $sourceBytes[$f.FullName] = [System.IO.File]::ReadAllBytes($f.FullName) }

foreach ($b in $binaryPaths) {
    Write-Host "[verify-cipher] binary  : $b ($($binaryBytes[$b].Length) bytes)"
}
Write-Host "[verify-cipher] manifest: $manifestPath ($($secrets.Count) secrets)"
Write-Host "[verify-cipher] sources : $sourcesPath ($($sourceFiles.Count) files)"

$bad = $false

foreach ($secret in $secrets) {
    $ascii = ConvertTo-AsciiBytes $secret
    $wide = ConvertTo-Utf16LeBytes $secret

    $srcHits = 0
    foreach ($kv in $sourceBytes.GetEnumerator()) {
        $srcHits += (Find-AllOccurrences -Hay $kv.Value -Needle $ascii).Count
    }

    Write-Host ("[verify-cipher] {0}" -f $secret)

    foreach ($b in $binaryPaths) {
        $binAscii = Find-AllOccurrences -Hay $binaryBytes[$b] -Needle $ascii
        $binWide = Find-AllOccurrences -Hay $binaryBytes[$b] -Needle $wide

        Write-Host ("                 {0} ascii   hits = {1}" -f (Split-Path -Leaf $b), $binAscii.Count)
        Write-Host ("                 {0} utf16le hits = {1}" -f (Split-Path -Leaf $b), $binWide.Count)

        if ($binAscii.Count -ne 0) {
            Write-Host ("                 FAIL: plaintext at offset(s) {0}" -f (($binAscii | Select-Object -First 8) -join ', '))
            $bad = $true
        }
        if ($binWide.Count -ne 0) {
            Write-Host ("                 FAIL: plaintext (UTF-16LE) at offset(s) {0}" -f (($binWide | Select-Object -First 8) -join ', '))
            $bad = $true
        }
    }

    Write-Host ("                 source ascii   hits = {0}" -f $srcHits)
    if ($srcHits -lt 1) {
        Write-Host '                 FAIL: secret not present in sources - the check would be vacuous'
        $bad = $true
    }
}

if ($bad) {
    Write-Host '[verify-cipher] FAILED'
    exit 1
}

Write-Host '[verify-cipher] OK: no manifest secret appears in the clear in any binary.'
exit 0
