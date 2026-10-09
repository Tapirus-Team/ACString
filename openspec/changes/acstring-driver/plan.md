# ACString — 基于 Musa.Runtime 的编译期/Run-time 加密字符串库 + 例子驱动 + 用户态自检

## 1. Context

在仓库根（当前为空目录）新建一个解决方案，含两个工程：

- **`TestACString`（WDM 驱动，x64）** — 基于 [Musa.Runtime](https://github.com/MiroKaku/Musa.Runtime)（内核模式 MSVC 运行时）的例子驱动，入口 `DriverMain`，加载时调用自检。
- **`TestACStringExe`（控制台程序，x64）** — 复用同一套头文件与同一份自检源码，在开发机上直接运行，作为「真在跑」的证据。

核心交付物是 `ACString` 类：

1. 可由 `char*` / `wchar_t*` / `std::string` / `std::wstring` / `ANSI_STRING` / `UNICODE_STRING` 构造，可 `to_*` 回这些类型；
2. 提供查找、替换、比较、裁剪、大小写等字符串接口；
3. 内部**永远只存密文**，底层加密机制源自 [JustasMasiulis/xorstr](https://github.com/JustasMasiulis/xorstr)。

**内部编码统一为 UTF-8**（用户决策）。原始编码只在构造/导出的边界上转换。

### 已核实的环境事实（本机实测）

| 项 | 事实 |
|---|---|
| OS | Windows 11 Enterprise 10.0.26200，x64 |
| Visual Studio | `C:\Program Files\Microsoft Visual Studio\18\Professional`（VS 18 / MSBuild v180） |
| MSBuild | `…\18\Professional\MSBuild\Current\Bin\amd64\MSBuild.exe` 存在 |
| MSVC 工具集 | 已装 `14.16 / 14.29 / 14.42 / 14.44 / 14.50.35717`（**无 14.51**） |
| 原生工具集名 | `v180\Platforms\x64\PlatformToolsets\v145`（VS18 的原生工具集就是 `v145`） |
| 内核工具集 | `v180\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0` 存在 |
| WDK | `C:\Program Files (x86)\Windows Kits\10\build\10.0.26100.0`（`WindowsDriver.KernelMode.*.props` 齐备） |
| WDK VS 扩展 | `…\Common7\IDE\Extensions\WDK` 已安装（含 `WindowsKernelModeDriver10.0` 项目模板） |
| Windows SDK | `Include` 仅有 `10.0.10240.0` 与 `10.0.26100.0`；`um\x64\ntdll.lib` 存在 |
| 用户态 NT 头 | `um\winternl.h` 定义了 `ANSI_STRING`，并声明 `RtlInitAnsiString` / `RtlInitUnicodeString` / `RtlAnsiStringToUnicodeString` / `RtlUnicodeStringToAnsiString` / `RtlFreeAnsiString` / `RtlFreeUnicodeString` |

### 已核实的 Musa.Runtime 事实（解包 `Musa.Runtime.1451.28000.0` + `Musa.Core 0.7.0`）

- 包布局：`build/native/{Config,Include,Library,Musa.Runtime.props}`；库为**预编译** `Library/{Debug,Release}/x64/Musa.Runtime.lib` 与 `Musa.Runtime.DriverEntry.obj`。
- `Config.props`：把 `build/native/Include`、`Library\$(Configuration)\$(Platform)` 加进 `IncludePath`/`LibraryPath`；
  `PlatformToolset` 含 `KernelMode` 时置 `DisableKernelFlag=true`、追加 `$(VC_IncludePath)`（STL 头），
  定义 `_NO_CRT_STDIO_INLINE;_HAS_EXCEPTIONS;_KERNEL_MODE;NTOS_KERNEL_RUNTIME`，统一 `/EHa` 与 `/Zc:threadSafeInit-`。
- `Config.targets`：链接 `Musa.Runtime.DriverEntry.obj;Musa.Runtime.lib`。
- `Musa.Core.Config.targets`：链接 `Musa.Core.StaticLibraryForDriver.lib;Cng.lib`，加 `/INTEGRITYCHECK`；
  `IsKernelModeToolset != true` 时**直接报错**（Musa.Core 只支持内核态）。
- 包内 `Include/` 只有 `kallocator.h`、`kmalloc.h`、`knew.h`、`thread_local.h`；**`MusaLOG` 不在包内**（那是 Musa 自己测试工程里的宏），本工程不依赖它。
- `kmalloc.h`：`kmalloc(size, pool, tag)` / `kfree(block, tag)` / `kcalloc` / `krealloc(block, old, new, pool, tag)` / `krecalloc`。
- 包 `releaseNotes` 声明构建基线：**MSVC 14.51.36231 / UCRT 10.0.28000.0**。
- 入口点约定：运行库自带 `DriverEntry`，**用户代码必须命名为 `DriverMain`**，否则链接冲突。

### 已核实的 xorstr 事实（上游 `include/xorstr.hpp`，Apache-2.0）

- 仅支持**编译期字面量**：`xorstr(str)` → `jm::xor_string<CharT, Size, integer_sequence<Key...>, index_sequence<...>>`，
  密文由 `detail::load_xored_str8` 在编译期算出并以立即数内联进代码 → 明文字面量不进 `.rdata`；密钥 `key8<Index>()` 由 `__TIME__` 推导，同样以立即数形式出现。
- `_storage` 为 `alignas(16或32) std::uint64_t _storage[keys]`；`crypt()`/`crypt_get()` 原地 XOR（自反，再调一次即重新加密）；`size()` 返回 `Size-1`。
- 默认走 AVX 分支（`_mm256_xor_si256`，`alignment = 32`）；定义 `JM_XORSTR_DISABLE_AVX_INTRINSICS` 后退化为 SSE2（`_mm_xor_si128`，`alignment = 16`）。
- 需 C++17。本机已有 3 份 vendored 副本（`TestDMAProtect/inc/xorstr.hpp` 等），证明该头在本机 MSVC 下可编译。

### 已核实的 AVX/SSE 内核约束（load-bearing）

Microsoft 文档 *Using Extended Processor Features in Windows Drivers*：

- SSE 寄存器（`XSTATE_MASK_LEGACY_SSE`）：“This is unnecessary on x64 systems”——x64 无需 save/restore；
- AVX 寄存器（YMM0–YMM15)：“To use the AVX registers in kernel mode, drivers (x86 and x64) must explicitly save and restore the AVX registers”，
  且 “AVX registers cannot be used in an interrupt service routine”。

⇒ 内核态**必须**定义 `JM_XORSTR_DISABLE_AVX_INTRINSICS`，全程只用 SSE2。本工程自有的运行期加密层同样只用 SSE2，且用 unaligned 指令消除对齐约束。

## 2. 关键设计决策

### D1 两层加密：编译期 xorstr（字面量）+ 运行期逐实例密钥（全部）

xorstr 只能加密编译期字面量，而需求 1 要求能从运行期数据构造，所以内部存储必须是「运行期密钥加密的密文缓冲」，字面量路径只是它的一个来源：

```
ACSTR("lit")      → xorstr 编译期密文 → 临时解密（UTF-8）→ 立即用运行期密钥重新加密进 ACString 缓冲
ACSTR(L"lit")     → xorstr 编译期密文 → 临时解密（UTF-16）→ 转 UTF-8 → 用运行期密钥加密
运行期数据        → 转 UTF-8 → 直接用运行期密钥加密
```

- 明文字面量不进二进制（xorstr 保证）；`ACSTR` 的临时 `xor_string` 在销毁前会被 `crypt()` 复密，栈上不留明文。
- 构造完成后，静态可见的编译期密钥即失效；缓冲区只受**每次重新封装都轮换**的运行期密钥保护。

### D2 单一表示：UTF-8 密文 + 字节长度

```cpp
struct State {
    EncBuffer     buf;       // 密文（含结尾 NUL 字节，NUL 同样被加密）
    std::uint64_t key;       // 当前运行期密钥，永不为 0
    std::size_t   len;       // UTF-8 字节数，不含结尾 NUL
    bool          revealed;  // 是否已有 Reveal 生效（防重入）
};
```

- 缓冲字节数恒为 `len + 1`。
- 加密/解密是同一函数（XOR 自反）；`Edit` 析构时重新加密即完成明文擦除，无需额外清零。
- **所有下标/偏移都是 UTF-8 字节偏移**（与 `std::string` 一致）。`size()` 返回字节数。
- 需要位置参数的接口（`insert`/`erase`/`substr`）要求 `pos == size()` 或 `pos` 落在 UTF-8 码点边界（`(byte & 0xC0) != 0x80`），否则视为非法参数 —— 避免产出非法 UTF-8。`find`/`rfind` 的返回值天然落在边界上。

### D3 编码边界规则（唯一定义，无歧义）

| 出入口 | 语义 |
|---|---|
| `const char*` / `std::string` | **UTF-8**，零转换直接存入（两个工程都必须开 `/utf-8`，见步骤 1/10） |
| `const wchar_t*` / `std::wstring` / `UNICODE_STRING` | **UTF-16**，转 UTF-8 存入 |
| `ANSI_STRING` | **系统 ANSI 代码页（CP_ACP）**，`RtlAnsiStringToUnicodeString` → UTF-16 → UTF-8 |
| `to_string()` | 返回内部 UTF-8 字节，零转换 |
| `to_wstring()` / `to_unicode_string()` | UTF-8 → UTF-16 |
| `to_ansi_string()` | UTF-8 → UTF-16 → `RtlUnicodeStringToAnsiString`（CP_ACP），与 `ANSI_STRING` 构造对称 |

### D4 明文只在 `Reveal` 作用域内存在

```cpp
{
    ac::ACString::Reveal v = s.reveal();   // 原地解密
    AC_LOG("value=%s\n", v.bytes());       // 明文仅在此作用域可见（UTF-8）
}                                          // 析构：用新密钥原地重新加密
```

- 无 `operator const char*`、无隐式 `c_str()`，避免明文指针逃逸。
- 同一实例不允许同时存在两个 `Reveal`：`NT_ASSERT`（内核）/ `assert`（用户态）兜底，头文件写明约束。

### D5 16 字节块 XOR，SSE2 only，无对齐要求

```cpp
namespace ac::detail {
inline void xor_bytes(void* data, std::size_t bytes, std::uint64_t key) noexcept
{
    auto* p = static_cast<std::uint8_t*>(data);
    const std::uint64_t k0 = key ^ 0x4D4F53544552494Bull;
    const std::uint64_t k1 = key ^ 0x414320537472696Eu;
    const __m128i k = _mm_set_epi64x(static_cast<long long>(k1), static_cast<long long>(k0));
    std::size_t i = 0;
    for (; i + 16 <= bytes; i += 16) {
        _mm_storeu_si128(reinterpret_cast<__m128i*>(p + i),
                         _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i)), k));
    }
    for (; i < bytes; ++i) {
        const std::uint64_t w = ((i & 15) < 8) ? k0 : k1;
        p[i] ^= static_cast<std::uint8_t>(w >> ((i & 7) * 8));
    }
}
} // namespace ac::detail
```

- 与 xorstr 的 SSE 分支同构（整块常量密钥 XOR），尾字节沿用同一 16 字节密钥流，不引入第二个算法。
- ACString 的字符串通常只占 1 个块，块间密钥重复在实际形态下不成立，故不做逐块密钥派生（保持与 xorstr 一致的最小实现）。
- 用 `_mm_loadu_si128`/`_mm_storeu_si128`：inline 数组、堆块、位移后指针三种情况都不需要额外对齐假设。

### D6 失败语义（统一契约）

| 场景 | 行为 |
|---|---|
| 构造函数转换失败 / 分配失败 | 构造出**空串**（构造函数无法返回错误码），头文件写明 |
| `to_ansi_string` / `to_unicode_string` 失败（超 `USHORT` 上限、CP 无法表示、分配失败） | 返回 `false`，`out` 被重置为空 |
| 修改类方法（`append`/`insert`/`erase`/`replace`/`to_lower`…）失败 | 返回 `false`，**对象保持原值不变** |
| 非法 `pos`（越界或非码点边界） | `insert`/`erase` 返回 `false`；`substr` 返回空串 |
| `find`/`rfind` 未命中 | 返回 `npos` |

### D7 大小写一律 ASCII-only

`to_lower` / `to_upper` / `equals_ignore_case` 只折叠 `A-Z`↔`a-z`，非 ASCII 字节原样保留。
理由：单一表示下做完整 Unicode 折叠需要额外的 UTF-16 转换与区域设置依赖；ASCII-only 语义清晰、可测、零分配。
**头文件必须写明该语义**，避免调用方误判。

### D8 自检日志不使用 `__FILE__` / `#expr`

断言宏只记录**编号 + 名称 + 行号**。若把表达式字符串化，`AC_CHECK(s.equals(ACSTR("abc")))` 会把 `"abc"` 以明文写进二进制，
既破坏「无明文字面量」断言，也是真实代码里的泄漏陷阱。用例名走 `ACSTR("…")`，同样不落明文。

## 3. 目标文件布局

```
TestACString/
├─ TestACString.sln                      # 含 TestACString(驱动) + TestACStringExe(控制台)
├─ TestACString.vcxproj                  # WDM 驱动
├─ TestACStringExe.vcxproj               # 用户态控制台（无 Musa）
├─ Build.cmd                             # 命令行构建包装（Debug/Release，两个工程）
├─ .gitignore                            # ThirdParty/musa/、x64/、*.log
├─ src/
│   ├─ DriverMain.cpp                    # 仅内核：DriverMain / DriverUnload / 调自检
│   ├─ user_main.cpp                     # 仅用户态：main() / 调自检 / 返回退出码
│   ├─ ac_selftest.h                     # namespace ac::test { int run_all(); }
│   └─ ac_selftest.cpp                   # 共用自检用例（见 §5）
├─ include/ac/
│   ├─ ACString.h                        # 公开类 + ACSTR 宏
│   ├─ ACString.inl                      # 实现（header-only）
│   ├─ detail/port.h                     # 平台层：alloc/free/AC_LOG/头文件分流
│   ├─ detail/cipher.h                   # next_key / xor_bytes
│   ├─ detail/buffer.h                   # EncBuffer（64B inline + 堆回退）
│   ├─ detail/state.h                    # State / Edit
│   ├─ detail/nt.h                       # UTF-8↔UTF-16 编解码 + NT 字符串封装与 Rtl 转换
│   └─ compat/xorstr.hpp                 # vendored 上游（Apache-2.0）
├─ ThirdParty/musa/                      # 由 tools/fetch-musa.ps1 生成（gitignore）
│   ├─ Musa.Core/build/native/…
│   └─ Musa.Runtime/build/native/…
└─ tools/
    ├─ fetch-musa.ps1                    # 下载并解包两个 nupkg
    ├─ secret-literals.txt               # 静态校验「必须不存在」清单
    └─ verify-cipher.ps1                 # 按字节模式扫描 .sys
```

## 4. 实施步骤

### 步骤 1：铺 Musa 依赖

`tools/fetch-musa.ps1`：

1. 从 `https://api.nuget.org/v3-flatcontainer/musa.runtime/1451.28000.0/musa.runtime.1451.28000.0.nupkg`
   与 `https://api.nuget.org/v3-flatcontainer/musa.core/0.7.0/musa.core.0.7.0.nupkg` 下载；
2. `Expand-Archive`（先重命名为 `.zip`）到 `ThirdParty/musa/Musa.Runtime` 与 `ThirdParty/musa/Musa.Core`，保持包内 `build/native/...` 结构；
3. 幂等：目标目录已存在且含 `build/native/Config/Musa.Runtime.Config.props` 则直接退出。

### 步骤 2：`include/ac/detail/port.h`

```cpp
#pragma once
#if defined(AC_BUILD_KERNEL)
#  include <ntddk.h>
#  define AC_LOG(...) ::DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, __VA_ARGS__)
#else
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <winternl.h>
#  include <cstdio>
#  define AC_LOG(...) std::printf(__VA_ARGS__)
#endif
#include <intrin.h>
#include <cstddef>
#include <cstdint>
#include <string>

namespace ac::detail {

inline void* pool_alloc(std::size_t bytes) noexcept
{
#if defined(AC_BUILD_KERNEL)
    return ::ExAllocatePoolWithTag(NonPagedPool, bytes, 'ACSb');
#else
    return ::HeapAlloc(::GetProcessHeap(), 0, bytes);
#endif
}

inline void pool_free(void* p) noexcept
{
    if (p == nullptr) return;
#if defined(AC_BUILD_KERNEL)
    ::ExFreePoolWithTag(p, 'ACSb');
#else
    ::HeapFree(::GetProcessHeap(), 0, p);
#endif
}

inline void* pool_realloc(void* p, std::size_t old_bytes, std::size_t new_bytes) noexcept
{
#if defined(AC_BUILD_KERNEL)
    return ::krealloc(p, old_bytes, new_bytes, NonPagedPool, 'ACSb');
#else
    void* np = pool_alloc(new_bytes);
    if (np == nullptr) return nullptr;
    if (p != nullptr) { memcpy(np, p, old_bytes < new_bytes ? old_bytes : new_bytes); pool_free(p); }
    return np;
#endif
}

inline void ac_assert(bool ok) noexcept
{
#if defined(AC_BUILD_KERNEL)
    NT_ASSERT(ok); UNREFERENCED_PARAMETER(ok);
#else
    assert(ok);    (void)ok;
#endif
}

} // namespace ac::detail
```

- `krealloc` 由 `kmalloc.h`（Musa.Runtime 包）提供，内核分支必须 `#include "kmalloc.h"`，用户态分支不包含该头。
  实现时在 `AC_BUILD_KERNEL` 分支内加 `#include "kmalloc.h"`（`Musa_Runtime_Include` 已在 `IncludePath` 中）。
- `AC_LOG` 不带统一前缀，格式串自带 `[ACString] `；这样变参宏无需 `##__VA_ARGS__` 技巧。

### 步骤 3：`include/ac/detail/cipher.h`

- `next_key()`：
  ```cpp
  inline std::uint64_t next_key() noexcept
  {
      static volatile long long counter = 0;
      const std::uint64_t c = static_cast<std::uint64_t>(_InterlockedIncrement64(&counter));
      std::uint64_t h = static_cast<std::uint64_t>(__rdtsc()) ^ (c * 0x9E3779B97F4A7C15ull);
      h ^= h >> 33; h *= 0xFF51AFD7ED558CCDull; h ^= h >> 33;
      return h != 0 ? h : 0xA5A5A5A5A5A5A5A5ull;
  }
  ```
  `_InterlockedIncrement64` 与 `__rdtsc` 在内核态和用户态都由 `<intrin.h>` 提供，两条路径共用一份代码。
- `xor_bytes()`：按 D5 实现。

### 步骤 4：`include/ac/detail/buffer.h` — `EncBuffer`

```cpp
namespace ac::detail {
class EncBuffer {
public:
    static constexpr std::size_t kInlineBytes = 64;

    EncBuffer() noexcept;                                  // data_ = inline_，cap_ = kInlineBytes
    ~EncBuffer();
    EncBuffer(const EncBuffer&) = delete;
    EncBuffer& operator=(const EncBuffer&) = delete;
    EncBuffer(EncBuffer&& o) noexcept;
    EncBuffer& operator=(EncBuffer&& o) noexcept;

    std::uint8_t* data() const noexcept;                   // 内容可能是密文或（Edit 作用域内）明文
    std::size_t   capacity() const noexcept;               // 字节
    bool          reserve(std::size_t used, std::size_t want) noexcept;  // 只在字节层面搬移，不感知密钥
    void          release() noexcept;                      // 释放堆块，回到 inline 状态
private:
    alignas(16) std::uint8_t inline_[kInlineBytes];
    std::uint8_t*            data_;
    std::size_t              cap_;
};
}
```

- 三态：`want <= kInlineBytes` 用 inline；否则 `pool_alloc(want)`；已在堆上则 `pool_realloc`。
- 分配失败返回 `false`，绝不抛异常。
- 类**不感知密钥**；加密唯一发生在 `Edit` 生命周期的边界上。

### 步骤 5：`include/ac/detail/state.h` — `State` 与 `Edit`

```cpp
namespace ac::detail {
struct State {
    EncBuffer     buf;
    std::uint64_t key      = 0;
    std::size_t   len      = 0;
    bool          revealed = false;
};

class Edit {
public:
    explicit Edit(State& st) noexcept;      // ac_assert(!st.revealed); st.revealed = true; 用 st.key 原地解密 len+1 字节
    ~Edit();                                // 用 next_key() 原地加密 len+1 字节; st.key = 新密钥; st.revealed = false
    Edit(const Edit&) = delete;
    Edit& operator=(const Edit&) = delete;
    Edit(Edit&& o) noexcept;
    Edit& operator=(Edit&&) = delete;

    std::uint8_t* plain() const noexcept;               // 解密后的字节
    std::size_t   size() const noexcept;                // = st_->len
    bool          reserve(std::size_t bytes) noexcept;  // 保证 bytes 容量
    void          set_size(std::size_t bytes) noexcept; // 写结尾 NUL，更新 st_->len
private:
    State* st_;
};
}
```

实现者必须保持的不变量：

1. `Edit` 存在期间 `st_->key` 不变；析构后 `st_->key` 必为**新**密钥。
2. `Edit` 是唯一解密/加密入口。
3. `Edit` 析构即完成明文擦除（新密文覆盖旧明文），不做额外 memset。
4. 任何 `State` 的 `key` 都必须是 `next_key()` 的真实值，**绝不为 0**——使「0 密钥 = 不加密」的退化路径不存在。
5. 空串也要有一个被加密的 NUL 字节（`len == 0` 时仍加密 1 字节）。

### 步骤 6：`include/ac/detail/nt.h`

**A. UTF-8 ↔ UTF-16 编解码（自实现，内核/用户态共用，无 Rtl 依赖）**

```cpp
namespace ac::detail {
// 输入 UTF-8 字节流（可含非法序列：非法字节按 U+FFFD 处理，不失败）
std::size_t utf8_to_utf16_len(const char* s, std::size_t bytes) noexcept;         // 需要的 wchar_t 个数
void        utf8_to_utf16(const char* s, std::size_t bytes, wchar_t* out) noexcept;
// UTF-16 -> UTF-8；返回所需字节数（不含 NUL）
std::size_t utf16_to_utf8_len(const wchar_t* s, std::size_t chars) noexcept;
void        utf16_to_utf8(const wchar_t* s, std::size_t chars, char* out) noexcept;
bool        is_utf8_continuation(std::uint8_t b) noexcept;   // (b & 0xC0) == 0x80
}
```

**B. NT 字符串归属型封装**

```cpp
namespace ac {
class AnsiString {                      // move-only
public:
    AnsiString() noexcept = default;
    AnsiString(AnsiString&&) noexcept;
    AnsiString& operator=(AnsiString&&) noexcept;
    AnsiString(const AnsiString&) = delete;
    AnsiString& operator=(const AnsiString&) = delete;
    ~AnsiString();
    const ANSI_STRING& get() const noexcept;   // {Length, MaximumLength, Buffer}
    const char*        c_str() const noexcept; // NUL 结尾；空串时指向静态 ""
    bool               empty() const noexcept;
private:
    friend class ACString;
    void reset() noexcept;
    ANSI_STRING value_{};
};

class UnicodeString { /* 同构，内部 UNICODE_STRING */ };
}
```

- Buffer 用 `pool_alloc` 分配、`kfree`/`pool_free` 释放；`MaximumLength = Length + 1` 个元素，末尾补 NUL。
- **注意**：`RtlAnsiStringToUnicodeString(..., TRUE)` 分配出来的 Buffer 必须用 `RtlFreeUnicodeString` 释放，不能与我们的 `pool_free` 混用——中间缓冲一律用 `TRUE` 分配 + `RtlFreeXxxString` 释放，最终结果再拷贝进我们自己的 `pool_alloc` 缓冲。

**C. CP_ACP 边界转换（只用 Rtl，两平台都可用）**

| 函数 | 实现 |
|---|---|
| `ansi_to_utf8(const ANSI_STRING&, char*& out, std::size_t& bytes) -> bool` | `RtlAnsiStringToUnicodeString(&us, &as, TRUE)` → `utf16_to_utf8` 到 `pool_alloc` 缓冲 → `RtlFreeUnicodeString` |
| `utf8_to_ansi(const char*, std::size_t bytes, ANSI_STRING& out) -> bool` | `utf8_to_utf16` → `RtlUnicodeStringToAnsiString(&as, &us, TRUE)` → 拷进 `pool_alloc` 缓冲 → `RtlFreeAnsiString` |

- 任一 Rtl 调用返回失败（如 `STATUS_BUFFER_OVERFLOW`）→ 返回 `false`。
- `nt_len_ok(chars, elem_size)`：校验 `(chars + 1) * elem_size <= 0xFFFF`，超限直接 `false`。

### 步骤 7：`include/ac/ACString.h` + `ACString.inl`

```cpp
#pragma once
#include "ac/detail/port.h"
#include "ac/detail/cipher.h"
#include "ac/detail/buffer.h"
#include "ac/detail/state.h"
#include "ac/detail/nt.h"
#include "ac/compat/xorstr.hpp"

namespace ac {

class ACString {
public:
    static constexpr std::size_t npos = static_cast<std::size_t>(-1);

    class Reveal {                                  // move-only 作用域守卫
    public:
        Reveal(Reveal&&) noexcept;
        Reveal& operator=(Reveal&&) = delete;
        ~Reveal();
        const char* bytes() const noexcept;         // UTF-8，NUL 结尾
        std::size_t size() const noexcept;          // 字节数，不含 NUL
    private:
        friend class ACString;
        explicit Reveal(const ACString& owner) noexcept;
        detail::Edit edit_;
    };

    // 生命周期
    ACString() noexcept;
    ACString(const ACString&);
    ACString(ACString&&) noexcept;
    ACString& operator=(const ACString&);
    ACString& operator=(ACString&&) noexcept;
    ~ACString();

    // 构造（UTF-8 / UTF-16 / CP_ACP 入口，见 D3）
    ACString(const char* s);                              // UTF-8，NUL 结尾；nullptr → 空串
    ACString(const char* s, std::size_t bytes);           // UTF-8，显式长度（允许内嵌 NUL）
    ACString(const wchar_t* s);                           // UTF-16；nullptr → 空串
    ACString(const wchar_t* s, std::size_t chars);
    ACString(const std::string& s);
    ACString(const std::wstring& s);
    ACString(const ANSI_STRING& s);                       // CP_ACP；转换失败 → 空串
    ACString(const UNICODE_STRING& s);

    // 编译期加密字面量（ACSTR 的目标）
    template <class CharT, std::size_t Size, class Keys, class Indices>
    ACString(::jm::xor_string<CharT, Size, Keys, Indices>&& sealed) noexcept;

    Reveal reveal() const noexcept;

    // 导出
    std::string  to_string() const;                       // UTF-8
    std::wstring to_wstring() const;                      // UTF-16
    bool         to_ansi_string(AnsiString& out) const;   // CP_ACP，与 ANSI_STRING 构造对称
    bool         to_unicode_string(UnicodeString& out) const;

    // 观察
    bool        empty() const noexcept;
    std::size_t size() const noexcept;                    // UTF-8 字节数
    void        clear() noexcept;

    // 比较
    bool equals(const ACString& rhs) const;
    bool equals_ignore_case(const ACString& rhs) const;   // ASCII-only（D7）
    int  compare(const ACString& rhs) const;              // <0 / 0 / >0（memcmp 语义）
    bool operator==(const ACString& rhs) const;
    bool operator!=(const ACString& rhs) const;

    // 查找（字节偏移）
    std::size_t find(const ACString& needle, std::size_t from = 0) const;
    std::size_t rfind(const ACString& needle, std::size_t from = npos) const;
    bool        contains(const ACString& needle) const;
    bool        starts_with(const ACString& prefix) const;
    bool        ends_with(const ACString& suffix) const;

    // 修改
    bool append(const ACString& rhs);
    bool insert(std::size_t pos, const ACString& rhs);
    bool erase(std::size_t pos, std::size_t count = npos);
    bool replace(const ACString& from, const ACString& to);         // 全部替换
    bool replace_first(const ACString& from, const ACString& to);
    bool to_lower();                                                // ASCII-only（D7）
    bool to_upper();                                                // ASCII-only（D7）
    bool trim();                                                    // 去 ASCII 空白 " \t\r\n\v\f"
    bool trim_left();
    bool trim_right();
    ACString substr(std::size_t pos, std::size_t count = npos) const;   // 非法 pos → 空串

private:
    struct State;                        // 即 detail::State
    mutable State st_;
    friend struct detail::Peek;          // 自检用只读窥视（步骤 8）
};

} // namespace ac

#define ACSTR(lit)                                                                                             \
    ::ac::ACString(::jm::xor_string([]() { return lit; },                                                      \
                                    std::integral_constant<std::size_t, sizeof(lit) / sizeof(*lit)>{},         \
                                    std::make_index_sequence<::jm::detail::_buffer_size<sizeof(lit)>()>{}))
```

实现约束（避免实现者自行发挥）：

1. **`ACSTR` 模板构造**：`sealed.crypt_get()` 取明文 → 转成 UTF-8 写入自身缓冲（`CharT == wchar_t` 时先 `utf16_to_utf8`，`CharT == char` 时直接拷贝）→
   再调一次 `sealed.crypt()` 让临时对象恢复成密文后才销毁。
2. **搜索全部基于长度**，用 `memcmp`，不用 `strstr`（允许内嵌 NUL）。
3. **`find` 从 `from` 开始**；`from > size()` → `npos`。`rfind` 的 `from == npos` 表示从末尾反向找第一次出现；`from` 会被夹到 `size()`。
4. **`replace`（全部替换）就地完成，不建第二份明文**：先数出现次数得最终长度 → `Edit::reserve()` → 从最后一次出现向前用 `memmove` 腾挪/收缩后写入 `to`。
   未命中返回 `true` 且内容不变（与 `std::string::replace` 不同，注释写明）。
5. **`insert`/`erase`/`substr` 的位置校验**：`pos > size()` 或 `is_utf8_continuation(buf[pos])` → 非法（`false` / 空串）。
6. **`compare`**：`memcmp` 前 `min(len)` 字节；相等则比长度。
7. **`trim` 只去 ASCII 空白**，用 `memcmp` 风格的逐字节判断，不依赖 `isspace` 的区域设置。
8. `Reveal` 构造时 `ac_assert(!st_.revealed)`；`~Reveal` 由 `Edit` 析构自动复密并轮换密钥。
9. 头文件顶部注释必须写明：UTF-8 内部表示、字节偏移语义、ASCII-only 大小写、`Reveal` 的 RAII 契约与不可重入约束、构造函数失败即空串。

### 步骤 8：自检窥视钩子

```cpp
namespace ac::detail {
struct Peek {
    static const std::uint8_t* bytes(const ACString& s) noexcept;    // 当前缓冲原始字节（密文）
    static std::size_t         byte_len(const ACString& s) noexcept; // = s.size() + 1
    static std::uint64_t       key(const ACString& s) noexcept;
};
}
```

只为自检存在（验证「密文 ≠ 明文」「每次 reveal 后 key 变化」），不进入正常使用路径。
`Peek` 必须是 `ACString` 的 `friend`（在 `ACString.h` 内声明），定义放在 `ACString.inl`。

### 步骤 9：共用自检 `src/ac_selftest.{h,cpp}`

```cpp
namespace ac::test {
int run_all();     // 返回失败用例数（0 = 全过）
}
```

- `void check(int id, const ACString& name, bool ok)`：打印
  `[ACString] PASS|FAIL id=%d name=%s\n`，`name` 通过 `Reveal` 取 `bytes()` 后走 `%s`。
- `void skip(int id, const ACString& name)`：打印 `[ACString] SKIP id=%d name=%s\n`（用于环境相关的用例）。
- `#define AC_CASE(id, name, expr) ::ac::test::check((id), ACSTR(name), (expr))`
- 末尾打印 `[ACString] cases passed=P skipped=S failed=F total=T`。
- 只使用 `AC_LOG` 与 `ACSTR`，不出现 `printf`/`DbgPrint` 的直接调用 → 同一份源码在两个工程下都能编译。
- 文件顶部 `#define` 一段 ASCII 空白与测试用常量（如 `MUSA_ACSTRING_SECRET_LITERAL_7f3a`）只在 `ACSTR(...)` 中出现。

### 步骤 10：工程文件

**A. `TestACString.vcxproj`（WDM 驱动）**

- `Globals`：`WindowsTargetPlatformVersion=10.0.26100.0`、`Platform=x64`、`ProjectGuid`。
- `Configuration`：`ConfigurationType=Driver`、`DriverType=WDM`、`PlatformToolset=WindowsKernelModeDriver10.0`、`TargetName=TestACString`。
- 导入顺序（**硬约束**）：
  `Microsoft.Cpp.Default.props` → `Configuration` 组 → `Microsoft.Cpp.props`
  → `ThirdParty\musa\Musa.Core\build\native\Config\Musa.Core.Config.props`
  → `ThirdParty\musa\Musa.Runtime\build\native\Config\Musa.Runtime.Config.props`
  → `ItemDefinitionGroup`（下面的编译选项）→ `Microsoft.Cpp.targets`
  → `Musa.Core.Config.targets` → `Musa.Runtime.Config.targets`。
- `ClCompile`：`LanguageStandard=stdcpp20`；`AdditionalIncludeDirectories=$(ProjectDir)include`；
  `AdditionalOptions=/utf-8 %(AdditionalOptions)`；`PreprocessorDefinitions` 追加 `AC_BUILD_KERNEL;JM_XORSTR_DISABLE_AVX_INTRINSICS`。
- `ClInclude`：`include/**`、`src/ac_selftest.h`；`ClCompile`：`src/DriverMain.cpp`、`src/ac_selftest.cpp`。
- Driver Signing = Test Sign；**不生成 INF**（用 `sc create` 手工装载，无 PnP，本次不装载）。

**B. `TestACStringExe.vcxproj`（控制台）**

- `PlatformToolset=v145`、`ConfigurationType=Application`、`CharacterSet=MultiByte`、`SubSystem=Console`。
- `ClCompile`：`LanguageStandard=stdcpp20`；`AdditionalIncludeDirectories=$(ProjectDir)include`；
  `AdditionalOptions=/utf-8 %(AdditionalOptions)`；`PreprocessorDefinitions` 追加 `JM_XORSTR_DISABLE_AVX_INTRINSICS`（**不定义** `AC_BUILD_KERNEL`）。
- `Link`：`AdditionalDependencies=ntdll.lib;%(AdditionalDependencies)`（`RtlAnsiStringToUnicodeString` 等）。
- `ClCompile`：`src/user_main.cpp`、`src/ac_selftest.cpp`。

**C. `src/DriverMain.cpp`（仅内核）**

```cpp
#include "ac/ACString.h"
#include "ac_selftest.h"

EXTERN_C NTSTATUS DriverMain(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    DriverObject->DriverUnload = [](PDRIVER_OBJECT obj) {
        UNREFERENCED_PARAMETER(obj);
        AC_LOG("[ACString] unload\n");
    };
    const int failed = ac::test::run_all();
    AC_LOG("[ACString] driver self-test done, failed=%d\n", failed);
    return STATUS_SUCCESS;
}
```

- 必须叫 `DriverMain`（Musa 自带 `DriverEntry`）。
- 自检直接跑在 `DriverMain`（PASSIVE_LEVEL），调用链浅；若实测栈溢出 → 见 §8 A4。

**D. `src/user_main.cpp`（仅用户态）**

```cpp
#include "ac_selftest.h"

int main()
{
    const int failed = ac::test::run_all();
    std::printf("[ACString] exit failed=%d\n", failed);
    return failed == 0 ? 0 : 1;
}
```

### 步骤 11：`tools/verify-cipher.ps1` + `tools/secret-literals.txt`

`secret-literals.txt` 两行：

```
MUSA_ACSTRING_SECRET_LITERAL_7f3a
MUSA_ACSTRING_SECRET_WIDE_9c41
```

`verify-cipher.ps1 -Binary <path.sys> -Manifest tools\secret-literals.txt -Sources src`：

1. 把 `.sys` 整体读为字节数组；对每条 secret 生成 **ASCII** 与 **UTF-16LE** 两种字节模式，做朴素搜索；
2. 断言 `.sys` 命中数 = 0；
3. 断言 `src\*.cpp` 文本命中数 ≥ 1（保证脚本本身有效，防止恒为 0 的假绿）；
4. 任一不满足 → 打印命中偏移并 `exit 1`。

## 5. 自检用例（`src/ac_selftest.cpp`，共 59 条，id 即 `AC_CASE` 的第一个参数）

| 编号 | 名称 | 验证内容 |
|---|---|---|
| 1 | ctor char* | `ACString("hello")`：`size()==5`、`to_string()=="hello"`、`!empty()` |
| 2 | ctor char*+len | `ACString("a\0b", 3)`：`size()==3`、`to_string().size()==3`（内嵌 NUL 保留） |
| 3 | ctor char* null | `ACString((const char*)nullptr)`：`empty()`、`to_string().empty()`、不崩 |
| 4 | ctor wchar_t* | `ACString(L"hello")`：`to_string()=="hello"` |
| 5 | ctor wchar_t*+len | 含内嵌 NUL 的宽串，字节长度与内容正确 |
| 6 | ctor std::string | 与 #1 结果一致 |
| 7 | ctor std::wstring | 与 #4 结果一致 |
| 8 | ctor ANSI_STRING Length | 构造 `{Length=3, MaximumLength=8, Buffer="abc\0XXXX"}`：结果 == `"abc"`（尊重 `Length` 而非 `MaximumLength`） |
| 9 | ctor ANSI_STRING CP_ACP | `ACString(L"中")` → `to_unicode_string` → `RtlUnicodeStringToAnsiString(...,TRUE)`；失败则 `skip(9,…)`；成功则 `ACString(ansi).equals(原对象)`；`RtlFreeAnsiString` |
| 10 | ctor UNICODE_STRING | `RtlInitUnicodeString(L"hello")` 构造后 `to_string()=="hello"` |
| 11 | ctor UNICODE_STRING 空 | `{Length=0, MaximumLength=0, Buffer=nullptr}` → `empty()`、不崩 |
| 12 | literal ansi | `ACSTR("MUSA_ACSTRING_SECRET_LITERAL_7f3a")`：`size()` 与 `to_string()` 与运行期构造的同一串相等 |
| 13 | literal wide | `ACSTR(L"MUSA_ACSTRING_SECRET_WIDE_9c41")`：`to_wstring()` 等于 `L"MUSA_ACSTRING_SECRET_WIDE_9c41"` |
| 14 | literal empty | `ACSTR("")`：`empty()`、`size()==0` |
| 15 | 默认构造 + clear | `ACString()` 为空；对非空对象 `clear()` 后 `empty()`、`reveal().bytes()[0]=='\0'` |
| 16 | to_string UTF-8 往返 | `ACString(L"中文😀")` → `to_string()` 等于 `u8"中文😀"` 的字节序列；再构造回同一对象 `equals` |
| 17 | to_wstring 往返 | 上一条的 `to_wstring()` == `L"中文😀"` |
| 18 | to_unicode_string | `Length == 2*chars`、`Buffer` 内容正确、末尾有 NUL |
| 19 | to_ansi_string ASCII | `ACString("abc").to_ansi_string(out)` 返回 true，`Length==3`、`Buffer=="abc"` |
| 20 | to_ansi_string 超限 | 构造 40000 个 `'a'` 的串 → `to_ansi_string` 返回 `false`（`Length` 为 `USHORT`，容纳不下） |
| 21 | equals / == / != | 相等、不等、空对空 |
| 22 | equals_ignore_case ASCII | `"AbC"` vs `"aBc"` 为 true；`"AbC"` vs `"aBd"` 为 false |
| 23 | equals_ignore_case 非 ASCII | UTF-8 的 `"Ä"` 与 `"ä"` 判为**不等**（ASCII-only 语义） |
| 24 | compare | `"a" < "b"`、`"a" == "a"`、`"b" > "a"`、`"ab" > "a"` |
| 25 | find 命中 | `"abcdef".find("cd") == 2` |
| 26 | find 未命中 | `"abc".find("zz") == npos`；`find("") == 0` |
| 27 | find from | `"abab".find("ab", 1) == 2`；`find("ab", 99) == npos` |
| 28 | rfind | `"abab".rfind("ab") == 2`；`"abab".rfind("ab", 1) == 0`；`rfind("zz") == npos` |
| 29 | contains | 命中 true / 未命中 false |
| 30 | starts_with | 命中 true / 未命中 false / 空前缀 true |
| 31 | ends_with | 命中 true / 未命中 false / 空后缀 true |
| 32 | append 短（inline） | `"ab" + "cd" == "abcd"`，仍未触发堆回退 |
| 33 | append 超 64B | 追加到 200 字节，内容与长度正确（覆盖 inline→堆回退） |
| 34 | append 空串 | 追加空串返回 true 且内容不变 |
| 35 | insert 头 | `insert(0, "X")` |
| 36 | insert 中 | `insert(2, "XY")` |
| 37 | insert 尾 | `insert(size(), "Z")` 成功 |
| 38 | insert 非边界 | 对含多字节字符的串，在续字节位置 `insert` 返回 `false` 且内容不变 |
| 39 | insert 越界 | `insert(size()+1, "X")` 返回 `false` |
| 40 | erase 中段 | `"abcdef".erase(2, 2) == "abef"` |
| 41 | erase 到尾 | `erase(2)`（`count=npos`）== `"ab"`；`erase(0, 0)` 不变 |
| 42 | erase 非法 pos | `erase(size()+1)` 与续字节位置均返回 `false` |
| 43 | replace grow | `"aXbX".replace("X","YY") == "aYYbYY"` |
| 44 | replace shrink | `"aXXb".replace("XX","") == "ab"` |
| 45 | replace 未命中 | 返回 `true` 且内容不变 |
| 46 | replace_first | `"aXaX".replace_first("X","Y") == "aYaX"` |
| 47 | substr 常规 | `"abcdef".substr(2, 3) == "cde"` |
| 48 | substr 到尾 | `substr(3)` == `"def"`；`substr(0, 0)` 为空 |
| 49 | substr 非法 | `substr(size()+1)` 与续字节位置 → 空串 |
| 50 | trim | `" \t\r\nab \n"` → `"ab"`；全空白 → 空串 |
| 51 | trim_left | 只去左侧 |
| 52 | trim_right | 只去右侧 |
| 53 | to_lower | ASCII 全部转小写；非 ASCII 字节原样 |
| 54 | to_upper | ASCII 全部转大写；非 ASCII 字节原样 |
| 55 | move 语义 | move 后源 `empty()`、目标内容正确；`size()` 一致 |
| 56 | copy 语义 | 深拷贝后修改一份，另一份不变 |
| 57 | cipher != plain | 对 `ACSTR("MUSA_ACSTRING_SECRET_LITERAL_7f3a")`：`Peek::bytes()` 的前 `byte_len()` 字节与明文字节序列**不相同** |
| 58 | key 轮换 | 同一实例两次 `reveal` 作用域之间，`Peek::key()` 必须不同 |
| 59 | 大串往返 | 构造 5000 字节的 `'a'…` 串，`to_string()` 与原文完全一致（覆盖多块加解密与堆回退） |

用例 57、58 是「底层确实是加密串」的直接证据，汇总行必须单独输出它们的结果。

## 6. Critical files & anchors

| 文件 | 锚点 | 理由 |
|---|---|---|
| `TestACString.vcxproj` | `<Import>` 顺序 | Musa props 必须在 `Microsoft.Cpp.props` 之后、targets 必须在 `Microsoft.Cpp.targets` 之前，顺序错则库路径/链接项不生效 |
| `include/ac/detail/state.h` | `Edit::~Edit` | 「重新加密即擦除明文 + 轮换密钥」是全部安全性质的落点 |
| `include/ac/ACString.inl` | `replace`、`ACString(xor_string&&)` | 就地替换算法与「临时 xor_string 复密再销毁」是仅有的两处易错点 |
| `include/ac/detail/nt.h` | `ansi_to_utf8` / `utf8_to_ansi` | `RtlXxxString(..., TRUE)` 的缓冲必须用 `RtlFreeXxxString` 释放，不可混用 `pool_free` |
| `include/ac/compat/xorstr.hpp` | `crypt()` 的 SSE 分支 | 必须走非 AVX 分支（`JM_XORSTR_DISABLE_AVX_INTRINSICS`） |

## 7. Verification

前置：`ThirdParty/musa/` 已由 `tools/fetch-musa.ps1` 填充（仅驱动工程需要）；VS18 Pro + WDK 10.0.26100 已装（已核实）。

1. **构建**
   ```
   cd <仓库根>
   "C:\Program Files\Microsoft Visual Studio\18\Professional\MSBuild\Current\Bin\amd64\MSBuild.exe" ^
       TestACString.sln /p:Configuration=Debug /p:Platform=x64 /m /v:m
   ```
   期望：`x64\Debug\TestACString.sys` 与 `x64\Debug\TestACStringExe.exe` 均生成；
   日志含 Musa 横幅且 `Kernel Mode : true`、`Configuration : x64\Debug`。

2. **运行期自检（主证据）**
   ```
   x64\Debug\TestACStringExe.exe
   ```
   期望：
   - 逐行 `[ACString] PASS id=… name=…`（若出现 `SKIP` 仅允许 id=9）；
   - 汇总 `[ACString] cases passed=59 skipped=0 failed=0 total=59`（id=9 被 skip 时 `passed=58 skipped=1`）；
   - `id=57`、`id=58` 两行均 PASS；
   - 退出码 0。

3. **静态密文校验（证明明文字面量未进二进制）**
   ```
   powershell -ExecutionPolicy Bypass -File tools\verify-cipher.ps1 ^
       -Binary x64\Debug\TestACString.sys -Manifest tools\secret-literals.txt -Sources src
   ```
   期望：两条 secret 在 `.sys` 中 ASCII / UTF-16LE 命中数均为 0；在 `src\*.cpp` 中命中数 ≥ 1；退出码 0。

4. **Release 回归**：把第 1–3 步换成 `/p:Configuration=Release` 重跑，期望相同。

5. **内核路径的验证边界（必须如实报告）**：驱动只验证到「编译链接通过 + 无明文字面量」；
   其运行期行为未实测——`ACString` 的全部行为由用户态 exe 覆盖（同一份头文件实现、同一个分配器抽象，仅 `pool_alloc`/`AC_LOG` 分支不同）。
   若后续需要实测内核侧，附录命令：`bcdedit /set testsigning on` + 重启 → `sc create TestACString type= kernel binPath= <绝对路径>` → `sc start` → DbgView 抓输出 → `sc stop` + `sc delete`。

## 8. Assumptions & contingencies

- **A1 入口点命名**：本工程定义 `DriverMain`，不定义 `DriverEntry`。若链接报 `DriverEntry` 重复定义，说明误定义了 `DriverEntry`，删掉它（不改 Musa）。
- **A2 预编译库与已装工具集的版本错配（已确认存在）**：包 `Musa.Runtime 1451.28000.0` 声明基线
  **MSVC 14.51.36231 / UCRT 10.0.28000.0**；本机实际为 **MSVC 14.50.35717 / SDK 10.0.26100.0**。按序兜底：
  1. 直接构建。链接通过即停，不动环境。
  2. 链接报未解析符号 / STL ABI 错配 → 用 VS Installer 把 VS 18 更新到含 **MSVC 14.51.x** 与 **Windows SDK 10.0.28000** 的版本，重试。
  3. 仍失败 → 换 `Musa.Runtime 0.6.0` + `Musa.Core 0.5.1`（`releaseNotes` 同样基于 UCRT 10.0.28000.0，但 MSVC 基线更旧），重试。
  4. 仍失败 → 克隆 Musa.Runtime 源码，按官方 `BuildAllTargets.cmd` 用本机工具集自建，再按 `MusaRuntimeOnlyHeader=false` 手工 Import 其 `config\Musa.Runtime.Config.props/targets`
     （源码路径下该 props 会执行 `ValidateMusaRuntimeVersions`，overlay 与 base SDK 版本必须一致，需按报错调整 SDK）。
  > 注意：**用户态 exe 工程不依赖 Musa**，第 1–4 步的兜底只影响驱动工程；ACString 本身的验证（第 2、3、4 项）不受阻。
- **A3 `/utf-8`**：两个工程都必须带 `/utf-8`（等价 `/source-charset:utf-8 /execution-charset:utf-8`）。
  否则窄字面量按系统 ANSI 代码页编码，而 D3 规定 `const char*` 输入是 UTF-8，语义会错位。
- **A4 内核自检栈溢出**：若驱动加载蓝屏 `STACK_OVERFLOW` 或栈溢出 → 用
  `KeExpandKernelStackAndCalloutEx(Callout, nullptr, 64 * 1024, TRUE, nullptr)` 包裹 `ac::test::run_all()`（回调内执行全部用例），回调需 `PKSYSTEM_ROUTINE` 签名。
- **A5 命名冲突**：本工程只定义 `ACSTR(...)`、`AC_LOG(...)` 与 `ac` 命名空间；不占用上游 `xorstr` / `xorstr_` 宏名。
- **A6 IRQL 与池**：密文缓冲固定 `NonPagedPool`（tag `'ACSb'`），故 ACString 在 `IRQL <= DISPATCH_LEVEL` 可用；
  但 `to_string()` / `to_wstring()` 返回的 `std::string` / `std::wstring` 走默认 `operator new`（Musa 下为 `PagedPool`），只能在 `IRQL <= APC_LEVEL` 使用。
  头文件注释必须写明这一点。
- **A7 用户态 `pool_realloc`**：`HeapReAlloc` 不保证在缩小后释放尾部，直接按「分配新块 + 拷贝 + 释放旧块」实现（见步骤 2），行为与内核 `krealloc` 对齐。
- **A8 用例 23**：断言的是「非 ASCII 不折叠」这一既定语义，不是 bug——若调用方需要完整 Unicode 折叠，属于后续扩展，不在本次范围。
