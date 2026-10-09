# Repository Guidelines

## Project Overview

`ACString` is a header-only C++20 "ciphertext at rest" string library (`ac::ACString`) plus the two hosts that exercise it:
a WDM kernel driver `TestACString.sys` and a console twin `TestACStringExe.exe`. The invariant that shapes every
design decision: **an `ACString` instance only ever holds ciphertext**; plaintext exists solely inside an
`ac::ACString::Reveal` / `ac::detail::Edit` RAII scope. Compile-time literals go through xorstr, runtime payloads
through a per-instance rotating key. Windows x64 only.

## Architecture & Data Flow

- **Public surface**: `include/ac/ACString.h` declares the API and a ~95-line semantic contract (UTF-8 internal
  representation, byte offsets, ASCII-only case folding, classification, caller-owned split storage, Reveal
  non-reentrancy, IRQL contract). The last line includes `include/ac/ACString.inl`, which holds *all* out-of-line
  definitions — every one of them `inline` (header-only, multiple TUs).
- **State**: `detail::State { EncBuffer buf; uint64_t key; size_t len; bool revealed; }`
  (`include/ac/detail/state.h`), stored as `mutable State st_` (`ACString.h:227`) so const methods can open an `Edit`.
- **Storage**: `detail::EncBuffer` (`include/ac/detail/buffer.h`) — 64-byte inline array (`kInlineBytes`), pool
  fallback beyond it. `EncBuffer::reserve` is the only reallocation point and may only be called by `Edit::reserve`.
- **Cipher**: `include/ac/detail/cipher.h` — `next_key()` (interlocked counter ^ `__rdtsc()` ^ splitmix, never 0) and
  `xor_bytes()` (SSE2, 16-byte keystream XOR, self-inverse). `include/ac/compat/xorstr.hpp` (vendored) protects
  compile-time literals via the `ACSTR(lit)` macro only.
- **Data flow**: ctor seals input bytes → any read/mutate opens `detail::Edit` (XORs the buffer back to plaintext,
  `revealed = true`) → `Edit`'s dtor takes a *new* key and re-encrypts `max(len + 1, span_)`, which is the erasure
  mechanism (no memset anywhere).
- **Ports**: `include/ac/detail/port.h` is the only kernel/user split (`AC_BUILD_KERNEL`): `AC_LOG`
  (`DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, …)` vs `std::printf`), allocators, `AC_ASSERT`/`ac_assert`.
- **Entry points**: `src/DriverMain.cpp` defines `EXTERN_C NTSTATUS DriverMain(PDRIVER_OBJECT, PUNICODE_STRING)` —
  Musa.Runtime owns `DriverEntry`, so user code **must** be named `DriverMain`; its return value is the load status.
  `src/user_main.cpp` has `main()`. Both call the same `ac::test::run_all()`.

## Key Directories

| Path | Purpose |
| --- | --- |
| `include/ac/` | Public header, `.inl` definitions, `detail/` internals, `compat/xorstr.hpp` |
| `src/` | `DriverMain.cpp`, `user_main.cpp`, and the shared self-test `ac_selftest.{h,cpp}` |
| `tools/` | PowerShell 5.1 gates (`verify-*.ps1`), `fetch-musa.ps1`, `secret-literals.txt` |
| `openspec/changes/*/plan.md` | The real design/verification docs |
| `README.md` / `README.en.md` | User-facing docs: Chinese (default) and English, cross-linked at the top |
| `x64/<Cfg>/` | Build output (gitignored): `.sys` + `.cer` + `TestACStringExe.exe` + `.pdb` |
| `ThirdParty/musa/` | Vendored Musa NuGet payload, gitignored, produced by `tools/fetch-musa.ps1` |

## Development Commands

```
Build.cmd                     # Debug (default) — wraps the VS18 MSBuild on TestACString.sln
Build.cmd Release
x64\Release\TestACStringExe.exe                 # user-mode half; exit code 0 = all cases pass
powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-header-only.ps1
powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-reveal-guard.ps1
powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-cipher.ps1 -Binary "x64\Release\TestACString.sys,x64\Release\TestACStringExe.exe" -Manifest tools/secret-literals.txt -Sources src
powershell -ExecutionPolicy Bypass -NoProfile -File tools\fetch-musa.ps1 [-Force]
```

Equivalent MSBuild invocation: `"C:\Program Files\Microsoft Visual Studio\18\Professional\MSBuild\Current\Bin\amd64\MSBuild.exe" TestACString.sln /p:Configuration=<Cfg> /p:Platform=x64 /m /v:m`.

Kernel half has no INF and no loader script — load it by hand: `bcdedit /set testsigning on` (then reboot) →
`sc create TestACString type= kernel binPath= <absolute path to .sys>` → `sc start` (its NTSTATUS is the verdict) →
`sc stop` + `sc delete`. `AC_LOG` output needs a kernel debugger (`DbgPrintEx` is filtered by default; enable with
`ed nt!Kd_IHVDRIVER_Mask 0xFFFFFFFF` per boot).

## Code Conventions & Common Patterns

- **Formatting**: tab indentation; Allman braces for multi-line bodies, one-line bodies allowed for trivial
  accessors/moves; `=` and initializer columns aligned. There is **no `.clang-format` in the repo** — do not run a
  formatter over the tree, it will rewrite hand-formatted code.
- **Naming**: `ac::` public / `ac::detail::` internal; trailing underscore members (`st_`, `t_`); `k` prefix for
  constants (`kInlineBytes`, `kExpectedCases`); `s_` for file-scope statics; `AC_*` uppercase macros; self-test
  functions numbered by range (`run_cases_001_012`).
- **Errors**: the library never throws and has no exceptions. Failures are `bool` returns plus out-parameters
  (`to_acp(AnsiString&)`), and a failed mutator leaves the instance untouched. Ctor failure yields an empty string.
  `replace()` on a miss returns `true` without acting (deliberately unlike `std::string::replace`).
- **Memory**: every allocation goes through `port.h` (`pool_alloc` / `pool_free` / `pool_free_scrubbed` /
  `pool_realloc`); kernel tag is `'ACSb'`, NonPagedPool. Plaintext-bearing scratch is scrubbed before free.
- **Windows API**: always `::`-qualified (`::ExAllocatePool2`, `::RtlAnsiStringToUnicodeString`). `noexcept` on
  nearly everything that does not allocate.
- **Comments**: English, "why not what", frequently citing measured numbers (e.g. the 23,744-byte frame that
  overflowed the kernel stack). Sections are separated by `// --- name ---` rules; headers open with a contract block.
- **Invariants to respect when editing**:
  - `detail::Edit` is the *only* decrypt/encrypt entry point; never touch `State` directly.
  - The `key` must always be a real `next_key()` value and never 0.
  - A public "read the plaintext" API would break the Reveal-only contract; debug reads go through
    `detail::Peek`, which exists only when `AC_ENABLE_SELFTEST` is defined.
  - Adding/removing a header or TU means updating **both** `.vcxproj` files.
  - `nt_len_ok` caps NT strings at `(chars + 1) * elem_size <= 0xFFFE` (`include/ac/detail/nt.h`).

## Important Files

- `include/ac/ACString.h` — API + semantic contract; `include/ac/ACString.inl` — all definitions.
- `include/ac/detail/{state,buffer,cipher,nt,port}.h` — state machine, storage, cipher, NT/UTF conversion, port layer.
- `src/ac_selftest.cpp` — the single 193-case suite (shared by both hosts); `src/ac_selftest.h` — its contract
  (`check` / `skip` / `run_all` / `AC_CASE`).
- `src/DriverMain.cpp`, `src/user_main.cpp` — the two entry points.
- `TestACString.vcxproj` (WDM driver, Musa imports), `TestACStringExe.vcxproj` (console, `RequireAdministrator`
  manifest), `TestACString.sln`, `Build.cmd`.
- `tools/verify-header-only.ps1`, `tools/verify-reveal-guard.ps1`, `tools/verify-cipher.ps1`,
  `tools/secret-literals.txt`, `tools/fetch-musa.ps1`.
- `openspec/changes/{acstring-driver,acstring-test-expansion,acstring-robustness,acstring-pystring-methods}/plan.md` —
  binding design decisions and verification expectations (`design.md` / `proposal.md` / `tasks.md` are intentional
  0-byte scaffolds where present).

## Runtime/Tooling Preferences

- **Windows x64 only.** VS 18 Professional at a hardcoded path (`Build.cmd`, `verify-header-only.ps1`); MSBuild amd64;
  WDK `WindowsKernelModeDriver10.0`, target `10.0.26100.0`; C++20 with `/utf-8` in both projects (mandatory — source
  and execution charset must both be UTF-8).
- **No package manager, no CI**: Musa (UCXXRT) arrives as four NuGet packages unpacked by `tools/fetch-musa.ps1` into
  `ThirdParty/musa/<Name>/`; the driver project imports
  `ThirdParty\musa\<Name>\build\native\Config\<Name>.Config.props` / `.targets` (Veil → CoreLite → Core → Runtime).
  The console project does not use Musa at all.
- **Kernel constraints**: SSE2 only (`JM_XORSTR_DISABLE_AVX_INTRINSICS`); payload lives in NonPagedPool so methods
  touching it are safe at `IRQL <= DISPATCH_LEVEL`, while `to_utf8` / `to_utf16` and the `std::string` / `std::wstring`
  paths use the Musa CRT (PagedPool) and require `IRQL <= APC_LEVEL`.
- **Git**: two remotes, both private — `origin` (the internal GitLab mirror; `main` tracks it, full history) and
  `github` (`https://github.com/Tapirus-Team/ACString`), which deliberately holds a **single squashed snapshot** of
  the current tree instead of the full history (the early history embedded an internal hostname). Refresh the mirror
  on purpose, never by an ordinary push:
  `git checkout --orphan gh-snapshot && git commit -m "chore: import ACString (squashed snapshot)" && git push --force-with-lease github gh-snapshot:main && git checkout main && git branch -D gh-snapshot`.
  Inside `origin`, rebase as usual; force-pushing either remote needs that same deliberate intent.
  Conventional Commits with these scopes so far: `acstring`, `exe`, `tools`, `openspec`
  (`test(acstring): expand self-test to 145 cases`, `build(exe): require elevation for the user-mode twin`).

## Testing & QA

- **One suite, two hosts**: `src/ac_selftest.cpp` compiles into both `TestACString.sys` and `TestACStringExe.exe`.
  Case ids 1–193, English names encrypted through `ACSTR()`; expressions are never stringified (that would embed
  plaintext in the image).
- **Verdicts**: per case `[ACString] PASS|FAIL|SKIP id=<n> name=<name>`; summary
  `[ACString] cases passed=193 skipped=0 failed=0 total=193`; user-mode `[ACString] exit failed=0` with process exit
  code 0/1; kernel `[ACString] driver self-test done, failed=0` with `STATUS_SUCCESS`/`STATUS_UNSUCCESSFUL`.
- **Count invariant**: adding or removing a case requires updating `kExpectedCases` (`src/ac_selftest.cpp:13`) **and**
  the `total=` expectation in the matching plan, in the same commit. The `id=0` counter self-check must never be
  deleted.
- **Adding cases**: use `AC_RUN(id, name, expr)`, appended inside the last *range-named* group function with that
  group's name and range comment updated in step, or added as a new
  `static __declspec(noinline) void run_cases_<first>_<last>(Tally& t_)` registered in `run_all()`; the `// Case 9:`
  block stays at the tail of the last group. Update `kExpectedCases` (`src/ac_selftest.cpp:13`) **and** the matching
  plan's `total=` expectation in the same commit. Unique English names; non-ASCII payloads `\x`-escaped; any
  "ciphertext ≠ plaintext" / "no plaintext" assertion needs a needle of ≥16 unique bytes. Keep both hosts compiling:
  no exceptions, no `assert`, only `AC_LOG`, only `std::string` / `std::wstring` / plain arrays.
- **Never weaken an assertion to get green** — a newly failing assertion means the library is wrong; fix the library
  and keep the assertion.
- **Stack budget**: case groups must stay in small `static __declspec(noinline)` functions. A single function holding
  all cases built a 23,744-byte frame and the first pool allocation inside a case crossed the guard page of the 24 KB
  kernel thread stack (bugcheck `0x7F`, arg1 8, double fault).
- **Gates** (each exits 0 = contract holds, 1 = broken): `verify-header-only.ps1` compiles one positive and five
  negative consumers (no-translation-unit can see `detail::Peek`; implicit `char*` construction, Reveal copy,
  Reveal move-assign and Reveal→`const char*` decay must all fail to compile, with a real `error C` and no
  `fatal error`); `verify-reveal-guard.ps1` shows a second `reveal()` on one instance aborts with `NDEBUG` off and is
  not caught with `NDEBUG` on; `verify-cipher.ps1` requires **0** manifest-secret hits (ASCII and UTF-16LE) in each
  `-Binary`, and **≥1** hit under `-Sources` so the scan cannot pass vacuously.
- **Kernel-side checks worth repeating after pool work**: `verifier /query` per-driver block (special-pool coverage,
  untracked/failed allocation counters) and, after unloading, `!poolused 2 bSCA` = 0 — the `'ACSb'` tag reads
  byte-reversed as `bSCA` in dumps (`!poolused` output).
