#requires -Version 5.1
<#
    Guards the promise ACString.h makes about Reveal: "only one Reveal may be active on an
    instance at a time - nesting one on the *same* object is a programming error and asserted
    against (NT_ASSERT in kernel, assert in user mode)".  No build in this repo covers it - the
    self-test never nests two Reveals on one instance on purpose - so it is checked on a
    foreign translation unit, compiled twice from the same source in %TEMP%, with nothing
    written into the repo:

      1. assert armed (NDEBUG not defined) -> the second Reveal must fire it: non-zero exit and
         nothing printed, i.e. the program stops *at the second reveal();
      2. NDEBUG defined -> the guard is compiled out, so the program runs to the end.  This is
         the honest statement of the gate ("only in debug builds"), not a claim that the
         second Reveal is supported: what the object holds afterwards is undefined and is
         deliberately not asserted on.

    Exit code 0 = both directions behaved, 1 = the guard is broken.
#>
[CmdletBinding()]
param(
    [string]$Root
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $Root) {
    $Root = Split-Path -Parent $PSScriptRoot
}

$vcvars = 'C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path -LiteralPath $vcvars)) {
    Write-Host "[verify-reveal-guard] vcvars64.bat not found at $vcvars"
    exit 1
}

$includeDir = Join-Path $Root 'include'
if (-not (Test-Path -LiteralPath (Join-Path $includeDir 'ac/ACString.h'))) {
    Write-Host "[verify-reveal-guard] ac/ACString.h not found under $includeDir"
    exit 1
}

# The nested Reveal is the whole point; b.size() after it is the "did we get past the guard"
# marker.  _set_abort_behavior keeps the failing assert from raising a WER dialog, which would
# otherwise leave the script waiting on a window nobody can see.
$probe = @'
#include "ac/ACString.h"

#include <cstdio>
#include <cstdlib>

int main()
{
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    ac::ACString s = ac::ACString::from_utf8("guard");
    ac::ACString::Reveal a = s.reveal();
    ac::ACString::Reveal b = s.reveal(); // must be caught by assert(!st.revealed)
    std::printf("reached=%zu\n", b.size());
    return 0;
}
'@

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('acreveal.' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
    Set-Content -LiteralPath (Join-Path $work 'probe.cpp') -Value $probe -Encoding utf8

    # /D JM_XORSTR... matches the repo configuration.  The only difference between the two
    # builds is NDEBUG, i.e. whether assert() is compiled in at all.
    $common = '/nologo /std:c++20 /utf-8 /EHsc /W4 /I "' + $includeDir + '" /DJM_XORSTR_DISABLE_AVX_INTRINSICS'
    $script = @"
@echo off
call "$vcvars" >nul
cd /d "$work"
echo === nested reveal, assert armed (must stop at the second reveal) ===
cl $common probe.cpp ntdll.lib /Fe:armed.exe
echo armed_build_rc=%ERRORLEVEL%
armed.exe
echo armed_run_rc=%ERRORLEVEL%
echo === nested reveal, NDEBUG (guard compiled out) ===
cl $common /DNDEBUG probe.cpp ntdll.lib /Fe:unarmed.exe
echo unarmed_build_rc=%ERRORLEVEL%
unarmed.exe
echo unarmed_run_rc=%ERRORLEVEL%
"@
    $cmdPath = Join-Path $work 'run.cmd'
    Set-Content -LiteralPath $cmdPath -Value $script -Encoding ascii

    # The assert-armed run writes "Assertion failed" to stderr by design, which native-command
    # redirection turns into a terminating error under 'Stop'.
    $previousEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $output = & cmd.exe /c $cmdPath 2>&1 | Out-String
    $ErrorActionPreference = $previousEap
    Write-Host $output.TrimEnd()

    $armedBuilt = $output -match 'armed_build_rc=0'
    $unarmedBuilt = $output -match 'unarmed_build_rc=0'
    $armedStopped = $output -match 'armed_run_rc=[1-9]'
    $unarmedRan = $output -match 'unarmed_run_rc=0'
    # The guard has to fire at the second reveal, not somewhere else on the way, so the armed
    # half of the run must not get as far as printing its marker - and the NDEBUG half must.
    $armedReached = ($output -split 'NDEBUG \(guard compiled out\)')[0] -match 'reached='
    $unarmedPrinted = ($output -split 'unarmed_build_rc=0')[-1] -match 'reached='

    if (-not $armedBuilt) {
        Write-Host '[verify-reveal-guard] FAILED: the assert-armed probe did not compile/link.'
    }

    if (-not $unarmedBuilt) {
        Write-Host '[verify-reveal-guard] FAILED: the NDEBUG probe did not compile/link.'
    }

    if (-not $armedStopped) {
        Write-Host '[verify-reveal-guard] FAILED: nesting a second Reveal on the same instance did not abort with assert armed.'
    }

    if ($armedReached) {
        Write-Host '[verify-reveal-guard] FAILED: the assert-armed probe ran past the second reveal() - the guard did not fire where it should.'
    }

    if (-not $unarmedRan) {
        Write-Host '[verify-reveal-guard] FAILED: with NDEBUG the probe did not run to the end, so the abort was not the assert.'
    }

    if (-not $unarmedPrinted) {
        Write-Host '[verify-reveal-guard] FAILED: with NDEBUG the probe did not reach the code after the second reveal().'
    }

    if ($armedBuilt -and $unarmedBuilt -and $armedStopped -and (-not $armedReached) -and $unarmedRan -and $unarmedPrinted) {
        Write-Host '[verify-reveal-guard] OK: a second Reveal on the same instance aborts with NDEBUG off and is not caught with NDEBUG on.'
        exit 0
    }

    exit 1
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
