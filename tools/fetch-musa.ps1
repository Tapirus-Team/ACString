#requires -Version 5.1
<#
    Fetches the Musa NuGet packages and unpacks them into
    ThirdParty/musa/<Package>/build/native/... exactly as the .vcxproj imports expect.

    The dependency chain is Musa.Runtime -> Musa.Core -> Musa.CoreLite -> Musa.Veil (each
    nuspec declares the next); all four are listed explicitly here so the driver project can
    import their props/targets without NuGet.

    Idempotent: a package whose .nuspec is already unpacked is skipped unless -Force.
    The driver project needs this; the console project does not.
#>
[CmdletBinding()]
param(
    [string]$Root,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $Root) {
    $Root = Split-Path -Parent $PSScriptRoot
}

$packages = @(
    [pscustomobject]@{ Name = 'Musa.Runtime';  Id = 'musa.runtime';  Version = '1451.28000.0' },
    [pscustomobject]@{ Name = 'Musa.Core';     Id = 'musa.core';     Version = '0.7.0' },
    [pscustomobject]@{ Name = 'Musa.CoreLite'; Id = 'musa.corelite'; Version = '1.2.2' },
    [pscustomobject]@{ Name = 'Musa.Veil';     Id = 'musa.veil';     Version = '1.10.0' }
)

foreach ($pkg in $packages) {
    $dest = Join-Path $Root ("ThirdParty/musa/" + $pkg.Name)
    $nuspec = Join-Path $dest ($pkg.Id + '.nuspec')

    if ((Test-Path -LiteralPath $nuspec) -and (-not $Force)) {
        Write-Host "[fetch-musa] $($pkg.Name) $($pkg.Version) already present, skipping."
        continue
    }

    $url = "https://api.nuget.org/v3-flatcontainer/$($pkg.Id)/$($pkg.Version)/$($pkg.Id).$($pkg.Version).nupkg"
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("$($pkg.Id).$($pkg.Version)." + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $zip = Join-Path $tmp 'package.zip'

    Write-Host "[fetch-musa] downloading $url"
    try {
        $progress = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
        $ProgressPreference = $progress

        if (Test-Path -LiteralPath $dest) {
            Remove-Item -LiteralPath $dest -Recurse -Force
        }
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        Expand-Archive -LiteralPath $zip -DestinationPath $dest -Force
    }
    finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    if (-not (Test-Path -LiteralPath $nuspec)) {
        throw "[fetch-musa] expected nuspec missing after unpack: $nuspec"
    }
    Write-Host "[fetch-musa] $($pkg.Name) $($pkg.Version) -> $dest"
}

Write-Host '[fetch-musa] done.'
