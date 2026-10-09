# ACString

[English](README.en.md) | **中文**（默认）

一个 header-only 的 C++20 字符串类型：**载荷常驻密文**，用户态与 Windows 内核驱动可用同一份代码。明文只存在于限定作用域的 `Reveal` 中，对象自身从不保存明文。

```cpp
ac::ACString secret = ACSTR("MUSA_ACSTRING_SECRET_7f3a");   // 编译期即封存
{
    ac::ACString::Reveal r = secret.reveal();                // 唯一的明文作用域
    compare(r.bytes(), r.size());
}                                                            // 以新密钥重新封存
```

## 设计

- **密文即表示。** 实例只保存 `{buffer, key, length}`。构造入参立即封存；每次读或改都开启一个 `detail::Edit` 作用域，就地解密，并在析构时以*新*密钥重新加密 `max(length + 1, span)`。换钥即擦除 —— 不靠 `memset`，释放后的块里也不留明文；缓冲归还池之前会先擦洗。
- **两种密钥来源。** 编译期字面量经 `ACSTR()` 宏走 [`xorstr`](include/ac/compat/xorstr.hpp)；运行期的值取 interlocked 计数器混合 `__rdtsc` 得到的每实例密钥（永不为 0）。
- **流密码，仅 SSE2。** `xor_bytes` 用两个固定域分隔常量构造 16 字节 keystream 做 XOR，非对齐加载，自逆（同一次调用既加密也解密）。内核构建必须保持 SSE2 —— `JM_XORSTR_DISABLE_AVX_INTRINSICS`。
- **唯一的明文出口。** `reveal()` 返回 move-only 的 `Reveal`；同一实例上嵌套两个存活作用域属编程错误，会触发内部断言。开了断言的构建（`_DEBUG`、未定义 `NDEBUG`）直接 abort；`NDEBUG` 构建跳过该检查、不为它付代价。
- **内部统一 UTF-8。** 入口只有 `from_utf8` / `from_utf16` / `from_acp` / `from_ansi` / `from_unicode`；出口只有 `to_utf8` / `to_utf16` / `to_acp` / `to_unicode`，导出的文本归调用者所有。两个方向都不做隐式 `const char*` 转换。
- **不用异常。** 无法表示输入的构造函数给出空串；变更类操作返回 `bool`，失败时对象原样不动。

## 环境要求

- Windows x64、MSBuild（Visual Studio 18 Professional）、WDK `WindowsKernelModeDriver10.0`，目标 `10.0.26100.0`。
- 辅助与校验脚本需要 PowerShell 5.1。
- C++20，且**两个**字符集都要 `/utf-8` —— 库假定执行字符集为 UTF-8。
- 驱动侧需要 Musa（UCXXRT）运行时：四个 NuGet 包解包到 `ThirdParty/musa/`（自动获取，见下）。控制台侧不需要任何第三方运行时。

## 目录结构

| 路径 | 内容 |
| --- | --- |
| `include/ac/ACString.h`、`ACString.inl` | 公共 API 与全部定义（header-only，`inline`） |
| `include/ac/detail/` | `state.h`（Edit/State）、`buffer.h`（64 字节内联 + 池）、`cipher.h`（密钥 + XOR）、`nt.h`（UTF/NT 转换）、`port.h`（内核/用户分叉） |
| `include/ac/compat/xorstr.hpp` | 内置的编译期字面量加密 |
| `src/DriverMain.cpp` | 内核入口（`DriverMain`，由 Musa 的 `DriverEntry` 调用） |
| `src/user_main.cpp` | 控制台入口 |
| `src/ac_selftest.{h,cpp}` | 193 条自测，编进两个宿主 |
| `tools/` | PowerShell 校验门、Musa 获取、明文字面量清单 |
| `openspec/changes/*/plan.md` | 设计决策与验证预期 |

## 构建

```
Build.cmd            :: 默认 Debug
Build.cmd Release
```

`Build.cmd` 通过 MSBuild 驱动 `TestACString.sln`，Musa props 缺失时自动调用 `tools/fetch-musa.ps1`。产物落在（已被 git 忽略的）`x64\<Configuration>\`：

```
TestACString.sys        驱动（含 TestACString.cer / .pdb）
TestACStringExe.exe     控制台自测宿主（需提权清单）
```

等价的手工调用：
`MSBuild.exe TestACString.sln /p:Configuration=Release /p:Platform=x64 /m /v:m`。

## 使用

把 `include/` 加进包含路径，然后 `#include "ac/ACString.h"`。

```cpp
// 运行期字节：编码在调用点写明，出入两个方向都如此。
ac::ACString s = ac::ACString::from_utf8(buffer, byte_count);

if (s.contains(ac::ACString::from_utf8("needle")))
{
    const bool changed = s.replace(ac::ACString::from_utf8("old"),
                                   ac::ACString::from_utf8("new"));
}

std::string text = s.to_utf8();      // 这份明文归调用者所有
std::wstring wide = s.to_utf16();

ac::AnsiString     ansi{};           // NT 形状的导出走 out 参数
ac::UnicodeString  uni{};
const bool ok = s.to_acp(ansi) && s.to_unicode(uni);
```

这一族方法都不引入 `<vector>`，所以内核侧同样可用：切分 / 合并 / 分区把结果写进**调用方缓冲**，大小写与填充就地修改，路径分量按值返回：

```cpp
// 承接上一段的 `s`（运行期 UTF-8 字节）。
ac::ACString s = ac::ACString::from_utf8(buffer, byte_count);

const std::size_t count = s.split(ac::ACString::from_utf8(","), nullptr, 0);   // 先量尺寸：返回字段总数

ac::ACString      fields[8];
const std::size_t kept = s.split(ac::ACString::from_utf8(","), fields, 8);     // kept > 8 表示被截断
if (count > 8) { /* 只有前 8 个字段写进了 fields */ }

ac::ACString joined;
ac::ACString::join(ac::ACString::from_utf8("-"), fields, kept < 8 ? kept : 8, joined);
```

内核侧消费者需定义 `AC_BUILD_KERNEL`（见 `TestACString.vcxproj`）以及 `JM_XORSTR_DISABLE_AVX_INTRINSICS`；此时 `detail::port.h` 会选择 `ExAllocatePool2` / `DbgPrintEx` / `NT_ASSERT` 这套内核实现，替代用户态那套。

## 测试

一套用例，两个宿主 —— `src/ac_selftest.cpp` 同时编进驱动*和*控制台可执行文件。

```
x64\Release\TestACStringExe.exe     :: 退出码 0 = 全部用例通过
```

每条用例一行 `[ACString] PASS id=<n> name=<name>`（否则为 `FAIL` / `SKIP`）；运行中还会打印一行 `cipher-evidence` 证据行（在 case 58 之后，属运行中段而非汇总），末尾汇总：

```
[ACString] cipher-evidence id=57=PASS id=58=PASS
[ACString] cases passed=193 skipped=0 failed=0 total=193
[ACString] exit failed=0
```

内核侧用 `DbgPrintEx` 输出同一批用例，并把结果变成装载状态：仅当 `failed == 0` 时 `DriverMain` 返回 `STATUS_SUCCESS`。`DbgPrintEx` 默认被过滤 —— 每次引导用 `ed nt!Kd_IHVDRIVER_Mask 0xFFFFFFFF` 打开（需挂着内核调试器），或者直接以 `sc start` 的退出状态作为判据。

### 校验门

```
powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-header-only.ps1
powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-reveal-guard.ps1
powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-cipher.ps1 ^
    -Binary "x64\Release\TestACString.sys,x64\Release\TestACStringExe.exe" ^
    -Manifest tools\secret-literals.txt -Sources src
```

各自只有在契约成立时才退出 `0`：未定义 `AC_ENABLE_SELFTEST` 时头文件仍可用；`Peek` 与 Reveal 的类型契约保持封闭（负向探针必须*编译失败*）；未定义 `NDEBUG` 时同一实例二次 `Reveal` 会 abort；两个二进制里都不得出现清单中的明文 —— 同时该夹具必须仍能在 `-Sources` 里被找到，否则这次扫描等于空过。

### 手工装载驱动

```
bcdedit /set testsigning on         :: 然后重启
sc create TestACString type= kernel binPath= C:\path\to\TestACString.sys
sc start  TestACString              :: NTSTATUS 即自测判据
sc stop   TestACString
sc delete TestACString
```

## 约束与语义（使用前需知）

- **IRQL（内核）**：载荷在 NonPagedPool，因此只触碰载荷的方法在 `<= DISPATCH_LEVEL` 可用。`to_utf8` / `to_utf16` 以及 `from_utf8` / `from_utf16` 的 `std::string` / `std::wstring` 重载经 Musa CRT（PagedPool）分配，要求 `<= APC_LEVEL`。
- **非线程安全、非可重入**：一个实例同一时刻只有一个作用域；跨线程共享 `ACString` 需外部同步。
- **大小写折叠仅 ASCII**；多字节序列原样通过。
- **`trim` 有两条路径**：无参 `trim` / `trim_left` / `trim_right` 只认那六个 ASCII 空白字节（`" \t\r\n\v\f"`）；带 `(const ACString& cutset)` 的重载按**字节集合**裁剪 —— 只有目标码点的每个字节都出现在集合里才删除它，绝不劈开码点。
- **NT 字符串上限 `(chars + 1) * element_size <= 0xFFFE`** —— 超出会被转换辅助函数拒绝，而不是截断。
- **`replace` 在未命中时返回 `true`** 且不改内容（刻意不同于 `std::string::replace`，便于调用方连续替换而不必先试探）。
- **`to_acp` 按设计有损**：目标代码页无法表示的字符变成 `?`，与平台的 `WideCharToMultiByte` 行为一致，而不是让调用失败。
- 非法 UTF-8 位置（落在序列中间、越界）会让 `insert` / `erase` / `substr` 失败或返回空串；绝不会劈开一个码点。
- **分类谓词只认 ASCII**：`is_alpha` / `is_digit` / `is_alnum` / `is_space` / `is_lower` / `is_upper` / `is_title` / `is_ascii` 里，≥0x80 的字节既不算字母、数字也不算空白；空串对除 `is_ascii` 外一律 `false`，且 `is_lower` / `is_upper` / `is_title` 还要求串里**至少有一个 ASCII 字母** —— 所以 `"123".is_lower()`、`" \t".is_upper()`、`"\xE4".is_title()` 全都是 `false`。
- **`title` / `center` / `rsplit` 与 CPython 刻意不同**：`"IT'S".title()` 是 `"It's"`（词以空白为界，不是 CPython 的 `"It'S"`；词内非字母既不开启也不结束词，所以 `"a1b".title()` 是 `"A1b"`）；`center` 多出的那个填充字节补在**右侧**；**空分隔符**下 `rsplit` 还会把串首的前导空白从首个字段里去掉，所以该模式下未给 `max_split` 时 `rsplit` 与 `split` 结果一致，而**非空分隔符**时两者不同 —— `"aaa".rsplit("aa")` 是 `a` + `""`，`"aaa".split("aa")` 是 `""` + `a`。所有宽度都按**字节**计，不是字符数。
- **按字节匹配的方法不校验操作数**：`split`/`rsplit`/`partition`/`remove_prefix`/`remove_suffix` 的 `sep`/`affix` 是逐字节比对的，操作数自身不是合法 UTF-8 时切点可能不落在码点边界上；操作数合法时不可能错位。
- **路径方法只识别 `<字母>:` 形式的驱动器前缀**：`basename` / `dirname` / `split_ext` 按 `/` 与 `\` 两个字节切分，不解释 UNC（`\\server\share`）与设备路径（`\\?\C:`）。
- **`count` 与 `find` 同规则**：纯字节匹配、不查码点边界；非重叠、从左到右计数。
- **`remove_prefix` / `remove_suffix` 在未命中、空 affix 或 affix 比串还长时返回 `true`** 且不改动（同 `replace` 的约定）。
- **`partition` / `rpartition` 只在找到分隔符时返回 `true`**；未命中或 `sep` 为空时 `head` = 原串、`tail` 清空，并返回 `false`。`head` / `tail`（以及 `split_ext` 的 `root` / `ext`）必须是**不同对象**，这是被断言的前提。

## 仓库文档

- `AGENTS.md` —— AI 助手的工作约定：架构地图、惯例、不变式、用例规则。
- `openspec/changes/{acstring-driver,acstring-test-expansion,acstring-robustness,acstring-pystring-methods,acstring-fuzz-hardening}/plan.md` —— 现有代码背后的设计决策、用例清单与验证步骤。
