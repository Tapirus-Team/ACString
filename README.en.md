# ACString

**English** | [中文](README.md)

A header-only C++20 string type that keeps its payload **encrypted at rest**, usable unchanged from user mode and from
Windows kernel drivers. Plaintext exists only inside a scoped `Reveal`; the object itself never holds it.

```cpp
ac::ACString secret = ACSTR("MUSA_ACSTRING_SECRET_7f3a");   // sealed at compile time
{
    ac::ACString::Reveal r = secret.reveal();                // the only plaintext scope
    compare(r.bytes(), r.size());
}                                                            // re-sealed with a fresh key
```

## Design

- **Ciphertext is the representation.** An instance stores `{buffer, key, length}` and nothing else. Constructor
  bytes are sealed immediately; every read or mutation opens a `detail::Edit` scope that decrypts in place and, on
  destruction, re-encrypts `max(length + 1, span)` under a *new* key. Flipping the key is the erasure — no `memset`,
  no lingering plaintext in freed blocks. Buffers are scrubbed before being returned to the pool.
- **Two key sources.** Compile-time literals go through [`xorstr`](include/ac/compat/xorstr.hpp) via the `ACSTR()`
  macro; runtime values get a per-instance key from an interlocked counter mixed with `__rdtsc` (never zero).
- **Stream cipher, SSE2 only.** `xor_bytes` XORs a 16-byte keystream block built from two fixed domain separators,
  unaligned loads, self-inverse (the same call encrypts and decrypts). Kernel builds must stay SSE2 —
  `JM_XORSTR_DISABLE_AVX_INTRINSICS`.
- **One plaintext escape hatch.** `reveal()` returns a move-only `Reveal`; nesting two live scopes on one instance is
  a programming error and trips an internal assert. Assert-armed builds (`_DEBUG`, no `NDEBUG`) abort; `NDEBUG`
  builds skip the check instead of paying for it.
- **UTF-8 internally.** `from_utf8` / `from_utf16` / `from_acp` / `from_ansi` / `from_unicode` are the only doors in;
  `to_utf8` / `to_utf16` / `to_acp` / `to_unicode` are the only doors out, and exported text belongs to the caller.
  No implicit `const char*` conversion in either direction.
- **No exceptions.** Constructors that cannot represent their input yield an empty string; mutators return `bool` and
  leave the instance untouched on failure.

## Requirements

- Windows x64, MSBuild (Visual Studio 18 Professional), WDK `WindowsKernelModeDriver10.0` targeting `10.0.26100.0`.
- PowerShell 5.1 for the helper and verification scripts.
- C++20 with `/utf-8` in **both** charsets — the library assumes UTF-8 execution charset.
- Musa (UCXXRT) runtime for the driver half: four NuGet packages unpacked into `ThirdParty/musa/` (fetched
  automatically, see below). The console half needs no third-party runtime.

## Layout

| Path | Contents |
| --- | --- |
| `include/ac/ACString.h`, `ACString.inl` | Public API and all definitions (header-only, `inline`) |
| `include/ac/detail/` | `state.h` (Edit/State), `buffer.h` (64-byte inline + pool), `cipher.h` (key + XOR), `nt.h` (UTF/NT conversion), `port.h` (kernel/user split) |
| `include/ac/compat/xorstr.hpp` | Vendored compile-time literal encryption |
| `src/DriverMain.cpp` | Kernel entry point (`DriverMain`, called by Musa's `DriverEntry`) |
| `src/user_main.cpp` | Console entry point |
| `src/ac_selftest.{h,cpp}` | The 193-case self-test, compiled into both halves |
| `tools/` | PowerShell verification gates, Musa fetcher, plaintext-secret manifest |
| `openspec/changes/*/plan.md` | Design decisions and verification expectations |

## Build

```
Build.cmd            :: Debug (default)
Build.cmd Release
```

`Build.cmd` drives `TestACString.sln` through MSBuild and calls `tools/fetch-musa.ps1` when the Musa props are missing.
Artifacts land in the (git-ignored) `x64\<Configuration>\`:

```
TestACString.sys        driver      (with TestACString.cer / .pdb)
TestACStringExe.exe     console self-test host (elevated manifest)
```

Equivalent manual invocation:
`MSBuild.exe TestACString.sln /p:Configuration=Release /p:Platform=x64 /m /v:m`.

## Using the library

Add `include/` to your include path, then `#include "ac/ACString.h"`.

```cpp
// Runtime bytes: encoding is named at the call site, both directions.
ac::ACString s = ac::ACString::from_utf8(buffer, byte_count);

if (s.contains(ac::ACString::from_utf8("needle")))
{
    const bool changed = s.replace(ac::ACString::from_utf8("old"),
                                   ac::ACString::from_utf8("new"));
}

std::string text = s.to_utf8();      // caller owns this plaintext
std::wstring wide = s.to_utf16();

ac::AnsiString     ansi{};           // out-parameters for the NT-shaped exports
ac::UnicodeString  uni{};
const bool ok = s.to_acp(ansi) && s.to_unicode(uni);
```

None of this family pulls in `<vector>`, so it works in the kernel too: splitting / joining / partitioning write into
**caller-owned storage**, case folding and padding mutate in place, and the path components return by value:

```cpp
// Continues the `s` from the block above (runtime UTF-8 bytes).
ac::ACString s = ac::ACString::from_utf8(buffer, byte_count);

const std::size_t count = s.split(ac::ACString::from_utf8(","), nullptr, 0);   // size the array first: total fields

ac::ACString      fields[8];
const std::size_t kept = s.split(ac::ACString::from_utf8(","), fields, 8);     // kept > 8 means truncated
if (count > 8) { /* only the first 8 fields landed in fields */ }

ac::ACString joined;
ac::ACString::join(ac::ACString::from_utf8("-"), fields, kept < 8 ? kept : 8, joined);
```

Kernel consumers compile with `AC_BUILD_KERNEL` defined (see `TestACString.vcxproj`) plus
`JM_XORSTR_DISABLE_AVX_INTRINSICS`; `detail::port.h` then selects `ExAllocatePool2` / `DbgPrintEx` / `NT_ASSERT` and
the DLL CRT alternatives to the user-mode ones.

## Tests

One suite, two hosts — `src/ac_selftest.cpp` is compiled into the driver *and* the console executable.

```
x64\Release\TestACStringExe.exe     :: exit code 0 = every case passed
```

Per case one line `[ACString] PASS id=<n> name=<name>` (`FAIL` / `SKIP` otherwise); a `cipher-evidence` line is
printed mid-run as well (after case 58, not part of the summary), then the summary:

```
[ACString] cipher-evidence id=57=PASS id=58=PASS
[ACString] cases passed=193 skipped=0 failed=0 total=193
[ACString] exit failed=0
```

The kernel half reports the same cases through `DbgPrintEx` and turns the run into a load status: `DriverMain` returns
`STATUS_SUCCESS` only when `failed == 0`. `DbgPrintEx` is filtered by default — enable it per boot with
`ed nt!Kd_IHVDRIVER_Mask 0xFFFFFFFF` (kernel debugger attached), or use `sc start`'s exit status as the verdict.

### Verification gates

```
powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-header-only.ps1
powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-reveal-guard.ps1
powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-cipher.ps1 ^
    -Binary "x64\Release\TestACString.sys,x64\Release\TestACStringExe.exe" ^
    -Manifest tools\secret-literals.txt -Sources src
```

Each exits `0` only when its contract holds: the header stays usable without `AC_ENABLE_SELFTEST`, `Peek` and the
Reveal type contracts stay closed (negative probes must fail to *compile*), a second `Reveal` aborts with `NDEBUG`
off, and no manifest secret appears in the clear in either binary — while the same fixture must still be found in
`-Sources`, so the scan cannot pass vacuously.

### Loading the driver by hand

```
bcdedit /set testsigning on         :: then reboot
sc create TestACString type= kernel binPath= C:\path\to\TestACString.sys
sc start  TestACString              :: NTSTATUS is the self-test verdict
sc stop   TestACString
sc delete TestACString
```

## Constraints and semantics worth knowing

- **IRQL (kernel):** the payload lives in NonPagedPool, so payload-only methods are safe at
  `<= DISPATCH_LEVEL`. `to_utf8` / `to_utf16` and the `std::string` / `std::wstring` overloads of `from_utf8` /
  `from_utf16` allocate through the Musa CRT (PagedPool) and require `<= APC_LEVEL`.
- **Not thread-safe, not reentrant.** One instance, one scope: sharing an `ACString` across threads needs external
  synchronisation.
- **Case folding is ASCII-only**; multi-byte sequences are copied through untouched.
- **`trim` has two paths**: the no-argument `trim` / `trim_left` / `trim_right` recognise exactly the six ASCII
  whitespace bytes (`" \t\r\n\v\f"`), while the `(const ACString& cutset)` overloads trim against a **byte set** —
  a code point is dropped only when *every* one of its bytes appears in the set, so a sequence is never split.
- **NT strings cap at `(chars + 1) * element_size <= 0xFFFE`** — longer inputs are rejected by the conversion
  helpers rather than truncated.
- **`replace` returns `true` when the needle is absent** and leaves the content alone (deliberately unlike
  `std::string::replace`, so callers can chain replacements without speculatively probing).
- **`to_acp` is lossy by design**: characters the target code page cannot represent become `?`, matching the
  `WideCharToMultiByte` behaviour of the platform rather than failing the call.
- Invalid UTF-8 offsets (inside a sequence, out of range) make `insert` / `erase` / `substr` fail or return an empty
  string; they never split a code point.
- **The classification predicates are ASCII-only:** in `is_alpha` / `is_digit` / `is_alnum` / `is_space` / `is_lower` /
  `is_upper` / `is_title` / `is_ascii`, a byte >= 0x80 is neither a letter, nor a digit, nor whitespace; the empty
  string is `false` for all of them except `is_ascii`, and `is_lower` / `is_upper` / `is_title` additionally require
  **at least one ASCII letter** in the string — so `"123".is_lower()`, `" \t".is_upper()` and `"\xE4".is_title()` are
  all `false`.
- **`title` / `center` / `rsplit` deliberately differ from CPython:** `"IT'S".title()` is `"It's"` (a word is a
  whitespace-delimited run, not CPython's `"It'S"`; a non-letter inside a word neither opens nor ends it, so
  `"a1b".title()` is `"A1b"`), `center` puts the odd padding byte on the **right**, and `rsplit`
  with an **empty separator** also drops the string's leading whitespace from the first field, so in that mode `rsplit`
  agrees with `split` when `max_split` is not given — while with a **non-empty separator** the two differ:
  `"aaa".rsplit("aa")` is `a` + `""` whereas `"aaa".split("aa")` is `""` + `a`. Every width is a **byte** count, not a
  character count.
- **Byte-pattern methods do not validate their operands:** the `sep` / `affix` of `split` / `rsplit` / `partition` /
  `remove_prefix` / `remove_suffix` is compared byte for byte, so when the operand is itself not well-formed UTF-8
  the cut can fall off a code point boundary; with a well-formed operand a misaligned cut is impossible.
- **The path helpers only recognise a `<letter>:` drive prefix:** `basename` / `dirname` / `split_ext` split on the two
  separator bytes `/` and `\`, and do not interpret UNC (`\\server\share`) or device (`\\?\C:`) paths.
- **`count` matches exactly like `find`:** raw bytes, no code point boundary check; non-overlapping and left to
  right.
- **`remove_prefix` / `remove_suffix` return `true` when absent, when the affix is empty, or when it is longer than
  the string**, leaving the content untouched (the same convention as `replace`).
- **`partition` / `rpartition` return `true` only when the separator is found**; on a miss, or with an empty `sep`,
  `head` is the original string, `tail` is cleared, and the result is `false`. `head` / `tail` (and `root` / `ext` in
  `split_ext`) must be **distinct objects** — an asserted precondition.

## Repository docs

- `AGENTS.md` — working agreements for AI assistants: architecture map, conventions, invariants, test-case rules.
- `openspec/changes/{acstring-driver,acstring-test-expansion,acstring-robustness,acstring-pystring-methods,acstring-fuzz-hardening}/plan.md` —
  the design decisions, case catalogue and verification steps behind the current code.
