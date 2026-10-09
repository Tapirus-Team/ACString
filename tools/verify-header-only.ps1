#requires -Version 5.1
<#
    Guards the AC_ENABLE_SELFTEST gate, which no build in this repo covers: both projects
    define the macro, so the macro-off path - the only reason the gate exists - is never
    compiled.  A foreign consumer of include/ac/ACString.h is exactly that configuration.

    Both directions are checked, in %TEMP%, with nothing written into the repo:
      1. a consumer that uses ACString normally and never mentions Peek  -> must compile,
         link and run;
      2. a consumer that reaches for ac::detail::Peek                    -> must fail to compile.

    Four more directions guard the rest of the header's contract, each of them a *type*
    contract that no build here covers because both projects only ever use the class
    correctly:
      3. a bare char* must not implicitly construct an ACString          -> must fail;
      4. Reveal must not be copyable (one plaintext scope, one owner)     -> must fail;
      5. Reveal must not be move-assignable (two scopes, one Edit)        -> must fail;
      6. a Reveal must not decay to const char* and let plaintext escape  -> must fail.

    A negative probe only counts as a compile error when the compiler actually diagnosed it:
    the run must show no `fatal error` (C1083 "cannot open source file" is the probe failing
    for the wrong reason) and at least one `error C`.

    Exit code 0 = every direction behaved, 1 = the gate is broken.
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
    Write-Host "[verify-header-only] vcvars64.bat not found at $vcvars"
    exit 1
}

$includeDir = Join-Path $Root 'include'
if (-not (Test-Path -LiteralPath (Join-Path $includeDir 'ac/ACString.h'))) {
    Write-Host "[verify-header-only] ac/ACString.h not found under $includeDir"
    exit 1
}

# Direction 1: an ordinary consumer.  Exercises a spread of the API so that a definition left
# behind an #if, a broken friend declaration or an incomplete class all show up here.
$consumer = @'
#include "ac/ACString.h"

#include <cstdio>
#include <string>

int main()
{
    ac::ACString s = ac::ACString::from_utf8("Hello, ");
    s.append(ac::ACString::from_utf16(L"\u4E16\u754C"));          // wide ctor + append
    s.insert(0, ac::ACString::from_utf8(">> "));
    s.replace(ac::ACString::from_utf8("Hello"), ac::ACString::from_utf8("Bye"));
    s.to_lower();
    if (!s.ends_with(ac::ACString::from_utf8("\u4E16\u754C")) || s.find(ac::ACString::from_utf8("bye")) != 3) {
        return 1;
    }
    {
        const ac::ACString::Reveal r = s.reveal();
        if (r.size() == 0) {
            return 2;
        }
    }
    const std::wstring wide = s.to_utf16();
    if (wide.empty() || s.substr(0, 2).to_utf8() != ">>") {
        return 3;
    }
    if (s.rfind(ac::ACString::from_utf8("e")) == ac::ACString::npos || !s.contains(ac::ACString::from_utf8("bye"))) {
        return 4;
    }
    const ac::ACString copy(s);
    ac::ACString       moved(std::move(copy));
    if (!moved.equals(s) || moved.compare(s) != 0) {
        return 5;
    }
    if (!s.erase(s.size() - 3, 3) || s.starts_with(ac::ACString::from_utf8(" "))) {
        return 6;
    }
    ac::AnsiString    ansi;
    ac::UnicodeString unicode;
    if (!s.to_unicode(unicode) || unicode.empty()) {
        return 7;
    }
    // to_acp goes through RtlUnicodeStringToAnsiString(CP_ACP).  Measured: that call
    // does not fail on unrepresentable input, it substitutes ("?" - U+1F600 becomes 3F 3F on
    // CP936, U+4E2D becomes 3F on CP1252).  Asserting on ASCII-only text therefore keeps this
    // probe's expected bytes and length code page independent instead of pinning a
    // substitution result.
    const ac::ACString asciiOnly = ac::ACString::from_utf8("plain ascii");
    if (!asciiOnly.to_acp(ansi) || ansi.get().Length != 11 || ansi.empty()) {
        return 9;
    }
    const ac::ACString literal = ACSTR("gate check");
    if (!literal.equals(ac::ACString::from_utf8("gate check"))) {
        return 8;
    }
    std::printf("%s|%zu\n", literal.to_utf8().c_str(), s.size());
    return 0;
}
'@

# Direction 2: Peek must not be reachable without the macro.
$peekUser = @'
#include "ac/ACString.h"

int main()
{
    ac::ACString s = ac::ACString::from_utf8("x");
    return static_cast<int>(ac::detail::Peek::key(s));
}
'@

# Direction 3: the encoding-explicit contract.  A bare char* must NOT implicitly construct an
# ACString - a narrow byte string is UTF-8 or CP_ACP depending on where it came from, and only
# the call site knows which.  If this ever compiles again, the ambiguity is back.
$implicitUser = @'
#include "ac/ACString.h"

int main()
{
    ac::ACString s("x");
    return static_cast<int>(s.size());
}
'@

# Direction 4: Reveal is move-only.  A copy would mean two scopes on one decrypted payload,
# and the second destructor would seal a buffer the first already re-sealed.
$revealCopyUser = @'
#include "ac/ACString.h"

int main()
{
    ac::ACString                s = ac::ACString::from_utf8("x");
    const ac::ACString::Reveal  a = s.reveal();
    ac::ACString::Reveal        b = a;
    return static_cast<int>(b.size());
}
'@

# Direction 5: Reveal's move assignment is deleted as well.  Assigning would have to seal the
# target first, and the two Reveals would then share one Edit.
$revealAssignUser = @'
#include "ac/ACString.h"

#include <utility>

int main()
{
    ac::ACString         s = ac::ACString::from_utf8("x");
    ac::ACString         t = ac::ACString::from_utf8("y");
    ac::ACString::Reveal a = s.reveal();
    ac::ACString::Reveal b = t.reveal();
    a = std::move(b);
    return 0;
}
'@

# Direction 6: no implicit const char* conversion, so a plaintext pointer cannot escape the
# Reveal's scope by accident.
$revealEscapeUser = @'
#include "ac/ACString.h"

int main()
{
    ac::ACString s = ac::ACString::from_utf8("x");
    const char*  p = s.reveal();
    return static_cast<int>(*p);
}
'@

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('acheader.' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
    Set-Content -LiteralPath (Join-Path $work 'consumer.cpp') -Value $consumer -Encoding utf8
    Set-Content -LiteralPath (Join-Path $work 'peekuser.cpp') -Value $peekUser -Encoding utf8
    Set-Content -LiteralPath (Join-Path $work 'implicituser.cpp') -Value $implicitUser -Encoding utf8
    Set-Content -LiteralPath (Join-Path $work 'revealcopy.cpp') -Value $revealCopyUser -Encoding utf8
    Set-Content -LiteralPath (Join-Path $work 'revealassign.cpp') -Value $revealAssignUser -Encoding utf8
    Set-Content -LiteralPath (Join-Path $work 'revealescape.cpp') -Value $revealEscapeUser -Encoding utf8

    # /D JM_XORSTR... matches the repo configuration; AC_ENABLE_SELFTEST is deliberately absent.
    $common = '/nologo /std:c++20 /utf-8 /EHsc /W4 /I "' + $includeDir + '" /DJM_XORSTR_DISABLE_AVX_INTRINSICS'
    $script = @"
@echo off
call "$vcvars" >nul
cd /d "$work"
echo === consumer (must succeed) ===
cl $common consumer.cpp ntdll.lib /Fe:consumer.exe
echo consumer_build_rc=%ERRORLEVEL%
consumer.exe
echo consumer_run_rc=%ERRORLEVEL%
echo === peek user (must fail to compile) ===
cl $common /c peekuser.cpp
echo peek_build_rc=%ERRORLEVEL%
echo === implicit ctor (must fail to compile) ===
cl $common /c implicituser.cpp
echo implicit_build_rc=%ERRORLEVEL%
echo === reveal copy (must fail to compile) ===
cl $common /c revealcopy.cpp
echo revealcopy_build_rc=%ERRORLEVEL%
echo === reveal move assignment (must fail to compile) ===
cl $common /c revealassign.cpp
echo revealassign_build_rc=%ERRORLEVEL%
echo === reveal escape to const char* (must fail to compile) ===
cl $common /c revealescape.cpp
echo revealescape_build_rc=%ERRORLEVEL%
"@
    $cmdPath = Join-Path $work 'run.cmd'
    Set-Content -LiteralPath $cmdPath -Value $script -Encoding ascii

    $output = & cmd.exe /c $cmdPath 2>&1 | Out-String
    Write-Host $output.TrimEnd()

    $buildOk = $output -match 'consumer_build_rc=0'
    $runOk = $output -match 'consumer_run_rc=0'
    $peekRejected = $output -match 'peek_build_rc=[1-9]'
    $implicitRejected = $output -match 'implicit_build_rc=[1-9]'
    $revealCopyRejected = $output -match 'revealcopy_build_rc=[1-9]'
    $revealAssignRejected = $output -match 'revealassign_build_rc=[1-9]'
    $revealEscapeRejected = $output -match 'revealescape_build_rc=[1-9]'
    # A probe that failed because the compiler could not even find a header is not evidence
    # that the contract holds, so the diagnostics are checked too.
    $noFatalError = -not ($output -match 'fatal error')
    $hasCompileError = $output -match 'error C[0-9]'

    if (-not $buildOk) {
        Write-Host '[verify-header-only] FAILED: consumer without AC_ENABLE_SELFTEST did not compile/link.'
    }

    if (-not $runOk) {
        Write-Host '[verify-header-only] FAILED: consumer built without the gate did not run cleanly.'
    }

    if (-not $peekRejected) {
        Write-Host '[verify-header-only] FAILED: ac::detail::Peek is reachable without AC_ENABLE_SELFTEST.'
    }

    if (-not $implicitRejected) {
        Write-Host '[verify-header-only] FAILED: a bare char* still implicitly constructs an ACString - the UTF-8/CP_ACP ambiguity is back.'
    }

    if (-not $revealCopyRejected) {
        Write-Host '[verify-header-only] FAILED: ACString::Reveal is copyable - two scopes can share one decrypted payload.'
    }

    if (-not $revealAssignRejected) {
        Write-Host '[verify-header-only] FAILED: ACString::Reveal is move-assignable - two scopes can share one Edit.'
    }

    if (-not $revealEscapeRejected) {
        Write-Host '[verify-header-only] FAILED: ACString::Reveal converts to const char* - a plaintext pointer can escape its scope.'
    }

    if (-not $noFatalError) {
        Write-Host '[verify-header-only] FAILED: a probe hit a fatal error, so its rejection proves nothing.'
    }

    if (-not $hasCompileError) {
        Write-Host '[verify-header-only] FAILED: no probe reported an error Cxxxx diagnostic.'
    }

    if ($buildOk -and $runOk -and $peekRejected -and $implicitRejected -and $revealCopyRejected -and
        $revealAssignRejected -and $revealEscapeRejected -and $noFatalError -and $hasCompileError) {
        Write-Host '[verify-header-only] OK: macro-off consumer builds and runs; Peek stays gated; conversions stay explicit; Reveal is move-only and cannot leak plaintext.'
        exit 0
    }

    exit 1
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
