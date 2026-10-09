# ACString 测试扩展：66 个新用例 + Reveal 守卫探针

## Context

用户要求「详细编写更多的测试例子，覆盖方方面面，越严格越好」。当前 `src/ac_selftest.cpp` 已有 59 个用例（id 1–59，其中 9 走 SKIP 分支、57/58 单独走 `check()`），两面都要加厚：**新用例**（id 60–125，66 个）与**更严判据**（现有骨架不变）。

同一份 `ac_selftest.cpp` 同时编进 `TestACString.sys`（内核，Musa.Runtime）与 `TestACStringExe.exe`（用户态），所以新用例必须保持两平台可编译、无异常、不用 `assert`、只用 `AC_LOG` 打印、只用 `std::string`/`std::wstring`/朴素数组。

新增覆盖面按七类组织：编解码边界（非法 UTF-8 / 孤立代理 / 编码长度档位）、NT_STRING 长度上限的**精确取整**、密文纪律（对象内无明文、密钥轮换、拷贝独立封存、`revealed` 不变量、移动后仍可用）、就地编辑刀刃（`replace` 右到左不重叠 / 不自我喂入 / 空针）、搜索精度（内嵌 NUL、重叠、越界夹取、字节搜索与边界感知的不对称）、大小写与裁剪的**集合精确性**、Reveal 生命周期（原地解密可观测、移动只封一次、100 次作用域）。另加一个**守卫探针**验证头文件里 `assert` 那句承诺（双 Reveal 必须被挡住），以及一个**用例计数自检**防止将来漏跑用例而不自知。

## Approach

### 步骤 1：`include/ac/ACString.h` — `Peek` 增加两个只读窗口

`ac::detail::Peek`（`#if defined(AC_ENABLE_SELFTEST)` 段内）现有 `bytes` / `byte_len` / `key`，追加两个成员声明，保持同一门控、同一 `friend struct detail::Peek;`（无需改 friend）：

```cpp
	static std::size_t capacity(const ACString& s) noexcept;  // allocated bytes of the payload block
	static bool        revealed(const ACString& s) noexcept;  // an Edit is currently open
```

理由：`capacity` 是「收缩后残留区不得含明文」唯一可扫描的边界（`byte_len` 只给 `len+1`）；`revealed` 是 `Edit` 不变量唯一的可观测出口。两者都只在自检构建里存在，消费者 TU 仍看不到 `Peek` —— `tools/verify-header-only.ps1` 的 Direction 2 探针只引用 `Peek::key`，新增成员不改变其失败原因。

### 步骤 2：`include/ac/ACString.inl` — 两个定义

在现有 `#if defined(AC_ENABLE_SELFTEST)` 段的 `Peek` 定义之间追加：

```cpp
inline std::size_t Peek::capacity(const ACString& s) noexcept { return s.st_.buf.capacity(); }

inline bool Peek::revealed(const ACString& s) noexcept { return s.st_.revealed; }
```

### 步骤 3：`src/ac_selftest.cpp` — 辅助函数（匿名命名空间，现有 helper 之后）

复用现有 `repeat_char` / `buffer_is_inline` / `ansi_secret_runtime` / `wide_secret_runtime`，新增两个：

```cpp
// `needle` must be >= 16 distinctive bytes: a shorter or repetitive pattern could match pool
// garbage that has nothing to do with this instance.
//
// Scans the instance's own storage (which includes the inline array an inline -> pool
// promotion abandons) and the whole payload block, not just the live payload: after a shrink
// the bytes past the new length were decrypted too, and they must be re-encrypted as well.
bool no_plaintext_in(const ac::ACString& s, const std::string& needle)
{
	const auto*        objLo = reinterpret_cast<const std::uint8_t*>(&s);
	const auto*        objHi = objLo + sizeof(ac::ACString);
	const std::uint8_t* buf  = ac::detail::Peek::bytes(s);
	const std::size_t   cap  = ac::detail::Peek::capacity(s);

	for (std::size_t i = 0; i + needle.size() <= sizeof(ac::ACString); ++i) {
		if (memcmp(objLo + i, needle.data(), needle.size()) == 0) {
			return false;
		}
	}
	for (std::size_t i = 0; i + needle.size() <= cap; ++i) {
		const std::uint8_t* p = buf + i;
		if (p >= objLo && p + needle.size() <= objHi) {
			continue; // already covered by the object scan
		}
		if (memcmp(p, needle.data(), needle.size()) == 0) {
			return false;
		}
	}
	return true;
}

// Encodes one code point the way the library's decoder must reject it.
```

第二个不需要——删。只加 `no_plaintext_in`。

再在文件顶部（同一个匿名命名空间）加：

```cpp
// Cases are counted, not trusted: an early return or a deleted AC_RUN would otherwise show up
// only as a smaller total that still says failed=0.
constexpr int kExpectedCases = 125;
```

### 步骤 4：`src/ac_selftest.cpp` — 用例 id 60–125

插入位置：**id 59 的 `AC_RUN` 之后、`// Case 9:` 块之前**。全部用现有 `AC_RUN(id, name, expr)` 宏，名字一律英文、唯一。非 ASCII 载荷一律写 `\x` 转义（与现有风格一致，不依赖 `/utf-8`）。每类前加一行 `// --- <类名> ---` 分隔注释。

断言里凡出现「密文 ≠ 明文」或「无明文」的，载荷必须 ≥ 16 字节，避免偶然匹配导致 flaky。

#### A 编解码边界（60–69）

- **60 `utf8 truncated 2-byte`**：`from_utf8("\xC3")` → `size() == 1`、`to_utf8() == "\xC3"`（原样存）、`to_utf16() == L"\uFFFD"`（1 个替换符）。
- **61 `utf8 truncated 3-byte`**：`from_utf8("\xE4\xB8")` → `to_utf16() == L"\uFFFD\uFFFD"`、`to_utf16().size() == 2`（缺尾字节按单字节推进，每个字节一个替换符）。
- **62 `utf8 truncated 4-byte`**：`from_utf8("\xF0\x9F\x98")` → `to_utf16() == L"\uFFFD\uFFFD\uFFFD"`（3 个）。
- **63 `utf8 overlong`**：`from_utf8("\xC0\xAF")` → 2 个替换符；`from_utf8("\xE0\x80\xAF")` → 3 个替换符。理由：`utf8_next` 对 `0xC0/0xC1` 走 stray 分支，对 `0xE0` 把第二字节下界抬到 `0xA0`。
- **64 `utf8 surrogate via CESU`**：`from_utf8("\xED\xA0\x80")` → 3 个替换符（`0xED` 把上界压到 `0x9F`，于是 `0xA0` 不合法，随后两字节又是孤立续字节）。
- **65 `utf8 beyond U+10FFFF`**：`from_utf8("\xF4\x90\x80\x80")` → 4 个替换符（`0xF4` 上界 `0x8F`）；`from_utf8("\xF5\x80\x80\x80")` → 4 个替换符（`0xF5` 直接 stray）。
- **66 `utf8 stray bytes`**：`from_utf8("\xFF")`、`from_utf8("\xFE")`、`from_utf8("\x80")` 各 → 1 个替换符；且三者 `to_utf8()` 都等于输入原字节（原样存）。
- **67 `utf8 length range edges`**：表驱动，`{输入字节, 期望 UTF-16}`：
  `{"\x7F", L"\x7F"}`、`{"\xC2\x80", L"\x80"}`、`{"\xDF\xBF", L"\x7FF"}`、`{"\xE0\xA0\x80", L"\x800"}`、`{"\xEF\xBF\xBF", L"\xFFFF"}`、`{"\xF0\x90\x80\x80", L"\xD800\xDC00"}`、`{"\xF4\x8F\xBF\xBF", L"\xDBFF\xDFFF"}`。每条还要 `to_utf16()` churn 回 `to_utf8()` 等于原字节（编码器对合法输入精确可逆）。
- **68 `utf8 decode never yields a lone surrogate`**：对 60–66 的全部非法输入逐个 `to_utf16()`，断言每个 `wchar_t` 都不落在 `0xD800..0xDFFF`，且 `from_utf8(x).to_utf8() == x`。这条把「从不产出非法 UTF-8」写成可执行判据。
- **69 `utf16 lone surrogates`**：`from_utf16(L"\xD800")` → `to_utf8() == "\xEF\xBF\xBD"`；`from_utf16(L"\xDC00")` 同；`from_utf16(L"\xD800A")` → `"\xEF\xBF\xBD" "A"`；`from_utf16(L"\xDC00\xD800")` → 2 个替换符。

#### B NT_STRING 长度上限的精确取整（70–73）

判据来源：`nt_len_ok(chars, elem) = (chars + 1) * elem <= 0xFFFE`。导出侧 `utf8_to_ansi` 与 `to_unicode` 都用 `elem == sizeof(wchar_t)`，所以两者的界都是 `chars <= 32766`（32766 收、32767 拒）——这条把「两侧同取整」钉死。

- **70 `to_unicode oversize`**：`from_utf8(repeat_char('a', 40000))` → `to_unicode(out)` 返回 `false`，且 `out` 被重置（`out.get().Buffer == nullptr`、`out.empty()`）；先用一个短串把 `out` 填上，再调这次失败的转换，证明是「重置」而不是「未触碰」。
- **71 `to_unicode boundary`**：32766 个 `'a'` → `to_unicode` 返回 `true`、`get().Length == 32766 * sizeof(wchar_t)`、`get().Buffer[32766] == L'\0'`；32767 个 `'a'` → 返回 `false` 且 `out.empty()`。
- **72 `to_acp boundary`**：同一对象再走 `to_acp`：32766 个 `'a'` → `true`、`get().Length == 32766`、`c_str()[32766] == '\0'`、`strlen(c_str()) == 32766`；32767 个 `'a'` → `false` 且 `out.empty()`。
- **73 `from_acp large accept`**：30000 个 `'a'` 的 ACP 字节 → `from_acp(p, 30000)` 非空、`size() == 30000`、`to_utf8()` 等于原串（ASCII 在任何代码页都是 1:1，与 ACP 无关）。**不要**断言 32767..65533 区间的行为，见 Assumptions A1。

#### C 密文纪律（74–80）

- **74 `no plaintext after heap insert`**：`head = repeat_char('Q', 60)`（60 字节仍 inline）；`s = from_utf8(head + repeat_char('c', 200))`（已堆上）；`s.insert(3, from_utf8(repeat_char('Z', 8)))` → 内容正确（`head` 前 3 字节 + 8 个 `Z` + 余下）、`!buffer_is_inline(s)`、且 `no_plaintext_in(s, head)` 与 `no_plaintext_in(s, repeat_char('Z', 8))` 都成立。insert 中途会走 `Edit::reserve` 的搬迁，这条就是「搬迁前先封存」的判据。
- **75 `no plaintext after heap replace`**：`s = from_utf8(repeat_char('a', 40) + "SECRETMARKER0123456789" + repeat_char('b', 40))`（含 16+ 字节特征载荷）；`replace` 该特征载荷为 `repeat_char('k', 100)` → 内容正确、`!buffer_is_inline(s)`、`no_plaintext_in(s, "SECRETMARKER0123456789")`（旧明文不得残留）且 `no_plaintext_in(s, repeat_char('k', 100))`（新明文同样不得以明文留存）。
- **76 `no plaintext after shrink`**：`s = from_utf8(repeat_char('Q', 60) + "AUDITMARKER0123456789" + repeat_char('r', 140))`；`s.erase(60)`（砍掉后 160 字节）→ `size() == 60`、`to_utf8() == repeat_char('Q', 60)`、且 `no_plaintext_in(s, "AUDITMARKER0123456789")`。这条钉的是 `Edit::~Edit` 里 `max(st_->len + 1, span_)` 那个 max——只封 `len+1` 会把被砍掉的明文留在块子里。
- **77 `key rotates on mutation`**：取 `k0 = Peek::key(s)`，依次 `append` / `insert` / `replace` / `erase` / `trim` / `to_lower`，每次操作后 `Peek::key(s)` 都与上一次不同且非 0。每次比较都存下前值再比，别只比首尾。
- **78 `copy reseals independently`**：`a = from_utf8(repeat_char('m', 32))`；`b(a)`；`c(a)`。断言 `Peek::key(a) != Peek::key(b)`、`Peek::key(b) != Peek::key(c)`、`memcmp(Peek::bytes(a), Peek::bytes(b), Peek::byte_len(a)) != 0`，且三者 `to_utf8()` 相同。
- **79 `revealed flag`**：新实例 `!Peek::revealed(s)`；`to_utf8()` 之后仍 `!Peek::revealed(s)`（导出内部开过 `Edit`，必须已经关闭）；进入 `Reveal` 作用域内 `Peek::revealed(s)` 为真；作用域结束后为假。再对 `append` / `clear` / `erase` 各验一次「操作后为假」。
- **80 `moved-from stays valid`**：`a = from_utf8("hello")`；`b(std::move(a))` → `b.to_utf8() == "hello"`、`a.empty()`、`a.size() == 0`、`Peek::key(a) != 0`；`a` 仍可用：`a.append(from_utf8("xy"))` 成功且 `a.to_utf8() == "xy"`，`a` 能再 `to_utf16()` 成 `L"xy"`。再补 `a = std::move(b)`（移动赋值回填）后 `a.to_utf8() == "hello"`。

#### D 就地编辑刀刃（81–90）

`replace` 的语义判据来自实现：出现次数**从右往左、不重叠**数出（`find_last_utf8_bytes`），改写走同一序列。

- **81 `replace non-overlap right to left`**：`from_utf8("aaa").replace(from_utf8("aa"), from_utf8("X"))` → `"aX"`（右到左不重叠；左到右实现会给出 `"Xa"`）。
- **82 `replace does not rescan`**：`from_utf8("aa").replace(from_utf8("a"), from_utf8("aa"))` → `"aaaa"`（2 处，不是自我喂入的指数增长）。
- **83 `replace empty needle`**：`from_utf8("abc").replace(from_utf8(""), from_utf8("X"))` → 返回 `true`、内容仍是 `"abc"`；`replace_first` 同判据。
- **84 `replace needle longer`**：`from_utf8("ab").replace(from_utf8("abcdef"), from_utf8("X"))` → `true` 且不变；`replace_first` 同。
- **85 `replace shrink to empty`**：`from_utf8(repeat_char('Q', 200)).replace(from_utf8(repeat_char('Q', 200)), from_utf8(""))` → `true`、`empty()`、`to_utf8().empty()`、`no_plaintext_in(s, repeat_char('Q', 200))`（整块缩到 0 后残留区不得留明文）。
- **86 `replace_first edges`**：`from_utf8("abX").replace_first(from_utf8("X"), from_utf8("YZ"))` → `"abYZ"`（命中在末尾）；`from_utf8("aaa").replace_first(from_utf8("aa"), from_utf8("X"))` → `"Xa"`（首次命中在最左）；未命中返回 `true` 且不变。
- **87 `replace_first heap growth`**：`from_utf8(repeat_char('a', 60) + "T").replace_first(from_utf8("T"), from_utf8(repeat_char('b', 40)))` → `size() == 100`、`to_utf8() == repeat_char('a', 60) + repeat_char('b', 40)`、`!buffer_is_inline(s)`。
- **88 `replace multibyte`**：`from_utf8("\xE4\xB8\xAD\xE4\xB8\xAD")`（两个 U+4E2D）`.replace(from_utf8("\xE4\xB8\xAD"), from_utf8("Z"))` → `"ZZ"`；反向 `from_utf8("Z").replace(from_utf8("Z"), from_utf8("\xE4\xB8\xAD\xE4\xB8\xAD"))` → 6 字节的 `\xE4\xB8\xAD\xE4\xB8\xAD`。
- **89 `insert heap middle`**：`s = from_utf8(repeat_char('a', 200))`；`s.insert(100, from_utf8(repeat_char('B', 20)))` → `size() == 220`、`to_utf8()` 精确等于 100 个 `a` + 20 个 `B` + 100 个 `a`；随后 `s.erase(100, 20)` → 回到 200 个 `a`、`!buffer_is_inline(s)`。
- **90 `erase all then reuse`**：`from_utf8(repeat_char('a', 200))` → `erase(0)` → `empty()`、`!Peek::revealed`、`no_plaintext_in(s, repeat_char('a', 200))`；然后 `append(from_utf8("tail"))` → `to_utf8() == "tail"`（清空后对象仍可用）。

#### E 搜索精度（91–97）

- **91 `find with embedded NUL`**：`h = from_utf8("a\0b\0c", 5)`；`h.find(from_utf8("\0b", 2)) == 1`、`h.find(from_utf8("\0c", 2)) == 3`、`h.rfind(from_utf8("\0", 1)) == 3`。搜索走 `memcmp`，不是 `strstr`。
- **92 `find overlapping`**：`h = from_utf8("aaaa")`；`h.find(from_utf8("aa")) == 0`、`h.find(from_utf8("aa"), 1) == 1`、`h.find(from_utf8("aa"), 2) == 2`、`h.rfind(from_utf8("aa"), 1) == 1`。
- **93 `find from at end`**：`h = from_utf8("abc")`；`h.find(from_utf8(""), 3) == 3`、`h.find(from_utf8("a"), 3) == npos`、`h.find(from_utf8(""), 4) == npos`、`h.find(from_utf8(""), npos) == npos`（`from > hn` 先返回 `npos`）。
- **94 `rfind clamping`**：`h = from_utf8("abab")`；`h.rfind(from_utf8("ab"), 0) == 0`、`h.rfind(from_utf8("ab"), 1) == 0`、`h.rfind(from_utf8("ab")) == 2`、`h.rfind(from_utf8(""), 2) == 2`、`h.rfind(from_utf8("ababab")) == npos`。
- **95 `prefix suffix longer than haystack`**：`h = from_utf8("abc")`；`!h.starts_with(from_utf8("abcd"))`、`!h.ends_with(from_utf8("zabc"))`、`!h.contains(from_utf8("abcd"))`。
- **96 `find is byte search, replace is not`**：`h = from_utf8("\xE4\xB8\xAD")`；`h.find(from_utf8("\xB8")) == 1`（字节命中）、`h.find(from_utf8("\xE4\xB8")) == 0`（截断针也命中）；同一内容 `replace(from_utf8("\xB8"), from_utf8("Z"))` 返回 `true` 且**不变**（`utf8_match_at` 两端边界感知）。这条把两者的不对称写成判据。
- **97 `search on empty haystack`**：`e` 为空实例；`e.find(from_utf8("")) == 0`、`e.find(from_utf8("a")) == npos`、`e.rfind(from_utf8("")) == 0`、`e.starts_with(from_utf8(""))`、`e.ends_with(from_utf8(""))`、`!e.starts_with(from_utf8("a"))`、`e.contains(from_utf8(""))`。

#### F 大小写与裁剪的集合精确性（98–102）

- **98 `trim all six whitespace`**：`s = from_utf8("\x20\x09\x0A\x0B\x0C\x0D" "ab" "\x0D\x0C\x0B\x0A\x09\x20")` → `trim()` 后 `to_utf8() == "ab"`、`size() == 2`；再对六个字符各建一个「只含该字符」的实例（两个字符串拼接的写法：`from_utf8("\x20\x20")` 等），`trim()` 后都 `empty()`。
- **99 `trim ignores non-ASCII space`**：`from_utf8("ab\xC2\xA0")`（NBSP）→ `trim()` 后不变、`size() == 4`；`from_utf8("\xE3\x80\x80" "ab")`（全角空格）→ `trim_left()` 后不变、`size() == 5`。
- **100 `folding preserves 0x80..0xFF`**：构造含字节 `0x80..0xFF`（128 字节，逐一 push）的 `std::string`，`from_utf8` 后分别 `to_lower()` / `to_upper()`，两次都返回 `true` 且 `to_utf8()` 等于原 128 字节。ASCII-only 折叠不得碰到高位字节。
- **101 `equals_ignore_case keeps multibyte`**：`from_utf8("\xE4\xB8\xAD" "A").equals_ignore_case(from_utf8("\xE4\xB8\xAD" "a"))` 为真；`from_utf8("\xE4\xB8\xAD\xE4\xB8\xAE")`（U+4E2D vs U+4E2E，多字节尾部差一）与其自身比较为真、与改了一个 ASCII 字节的串比较为假；`to_lower()` 后 `from_utf8("\xE4\xB8\xAD" "A")` 等于 `from_utf8("\xE4\xB8\xAD" "a")`。
- **102 `trim idempotent`**：`s = from_utf8("  ab  ")` → 第一次 `trim()` 后 `"ab"`；第二次 `trim()` 返回 `true` 且仍 `"ab"`；`trim_left()` / `trim_right()` 各自连调两次结果稳定。

#### G Reveal 生命周期（103–108）

- **103 `reveal decrypts in place`**：`s = from_utf8("PAYLOAD-CLEAR-TEXT-0123456789")`；作用域外 `no_plaintext_in(s, "PAYLOAD-CLEAR-TEXT-0123456789")` 成立；作用域内 `memcmp(Peek::bytes(s), "PAYLOAD-CLEAR-TEXT-0123456789", 29) == 0`（缓冲区确实被就地解密）；作用域结束后该串又不在对象里。这条把 Reveal 的两半都变成可观测判据。
- **104 `empty instance invariant`**：新实例 `s`（默认构造）→ `Peek::byte_len(s) == 1`（空串也有一个被加密的 NUL）、`Peek::key(s) != 0`、`Peek::capacity(s) >= 65`（64 字节 inline + 至少 1）、`size() == 0`；`Reveal` 作用域内 `bytes()[0] == '\0'`（钉 `init_state` 里 `p[0] = 0` 后立即 `xor_bytes` 那一步）。不要断言那一个密文字节非 0——0 密钥下会偶然为 0。
- **105 `many reveal scopes`**：`s = from_utf8("rotate-me-0123456789")`；循环 100 次，每次进 `Reveal` 断言 `size() == 20` 且 `memcmp(bytes(), "rotate-me-0123456789", 20) == 0`，并在循环外记录 `Peek::key(s)`，断言与上一次不同（首发用循环前的值，之后用上一次迭代后的值）。这条会抓到 `span_` 记账漂移与密钥只轮换一次的实现。
- **106 `reveal move seals once`**：`s = from_utf8("MOVE-REVEAL-0123456789")`；`{ Reveal a = s.reveal(); Reveal b = std::move(a); }` → `b` 作用域内 `b.size() == 20`、`b.bytes()` 内容正确；两个作用域都结束后 `no_plaintext_in(s, "MOVE-REVEAL-0123456789")` 必须成立。若 `Edit` 的移动构造忘了把源置空，析构会第二次封存（用新密钥异或已封存内容）→ 正好留下明文，被这条抓住。
- **107 `size and peeks inside reveal`**：作用域内 `s.empty() == false`、`s.size() == 20`、`Peek::byte_len(s) == 21`、`Peek::revealed(s) == true`，且 `Peek::bytes(s)[20] == '\0'`（NUL 也在作用域内可见）；作用域结束后 `Peek::revealed(s) == false`。这些都不开第二个 `Edit`，是契约允许在 Reveal 里做的观察。
- **108 `reveal leaves value unchanged`**：`s = from_utf8("stable-value-0123456789")`；进入并离开 `Reveal` 后 `s.to_utf8()` 不变、`s.equals(from_utf8("stable-value-0123456789"))`、`s.size() == 22`；连续三次 Reveal 后仍相同。

#### H 对象协议（109–113）

- **109 `self copy assign`**：`s = from_utf8("self-assign-0123456789")`；`s = s`（自赋值）→ `to_utf8()` 不变；随后 `append` 仍正确。
- **110 `self move assign`**：`s = from_utf8("self-move-0123456789")`；`s = std::move(s)` → `to_utf8()` 不变（`operator=(ACString&&)` 有 `this != &rhs` 守卫）、`Peek::key(s) != 0`、随后 `to_utf16()` 正确。
- **111 `move assign into non-empty`**：`dst = from_utf8(repeat_char('d', 200))`（堆上）、`src = from_utf8("short")`；`dst = std::move(src)` → `dst.to_utf8() == "short"`、`dst.size() == 5`、`buffer_is_inline(dst)`（旧堆块已释放、回到 inline）、`src.empty()`；`no_plaintext_in(dst, repeat_char('d', 200))` 成立。
- **112 `assign different sizes`**：`a = from_utf8("x")`、`b = from_utf8(repeat_char('y', 300))`；`a = b` → `a.size() == 300`；`b = from_utf8("x")` → `b.size() == 1`；两者都 `to_utf8()` 与各自期望逐字节相同。
- **113 `clear heap then reuse`**：`s = from_utf8(repeat_char('s', 300))`；`s.clear()` → `empty()`、`!buffer_is_inline(s)`（堆块保留，只是长度归零）、`no_plaintext_in(s, repeat_char('s', 300))`；`s.append(from_utf8("back"))` → `to_utf8() == "back"`。

#### I 字面量 ACSTR（114–118）

- **114 `literal wide non-ASCII`**：`ACSTR(L"\x4E2D\x6587").to_utf8() == "\xE4\xB8\xAD\xE6\x96\x87"`、`size() == 6`、`to_utf16() == L"\x4E2D\x6587"`。
- **115 `literal wide astral`**：`ACSTR(L"\xD83D\xDE00").to_utf8() == "\xF0\x9F\x98\x80"`、`size() == 4`、`to_utf16().size() == 2`。
- **116 `literal embedded NUL`**：`ACSTR("a\0b")` → `size() == 3`、`to_utf8() == std::string("a\0b", 3)`、`to_utf16() == std::wstring(L"a\0b", 3)`。
- **117 `literal narrow multibyte`**：`ACSTR("\xE4\xB8\xAD").to_utf16() == L"\x4E2D"`、`size() == 3`，且与 `from_utf16(L"\x4E2D")` 相等。
- **118 `literal equals runtime`**：窄/宽各三条字面量与运行期构造互比：`ACSTR("MUSA_ACSTRING_SECRET_LITERAL_7f3a")` 与 `from_utf8(ansi_secret_runtime())` 相等；`ACSTR(L"MUSA_ACSTRING_SECRET_WIDE_9c41")` 与 `from_utf16(wide_secret_runtime())` 相等；`ACSTR("\xE4\xB8\xAD")` 与 `from_utf16(L"\x4E2D")` 相等；三者都要 `size()` 相符。

#### J NT 字符串与 CP_ACP 管路（119–125）

- **119 `from_unicode respects Length`**：`wchar_t pad[8] = {L'a', L'b', L'c', L'\0', L'X', L'X', L'X', L'\0'}`；`us = {Length: 6, MaximumLength: 16, Buffer: pad}`（`Length` 是**字节**数）→ `from_unicode(us).to_utf8() == "abc"`（尊重 `Length` 而非 `MaximumLength`，与 id 8 的 ANSI 侧对称）。
- **120 `from_unicode embedded NUL`**：`wchar_t raw[3] = {L'a', L'\0', L'b'}`；`us = {Length: 6, MaximumLength: 6, Buffer: raw}` → `size() == 3`、`to_utf8() == std::string("a\0b", 3)`。
- **121 `UnicodeString move`**：`from_utf8("hello").to_unicode(us)` → `UnicodeString moved(std::move(us))` → `moved.get().Length == 10`、`us.get().Buffer == nullptr`、`us.empty()`、`us.c_str()[0] == L'\0'`（静态空串）、`moved.c_str()[5] == L'\0'`；再把 `moved` 移动赋值进一个已填充的另一个实例，替换后旧值不再出现在新实例里。
- **122 `AnsiString move`**：同构：`c_str()` 内容、`get().Length`、移动后源 `Buffer == nullptr`、`empty()`、`c_str()[0] == '\0'`；移动赋值进已填充实例后内容为新值。
- **123 `unicode roundtrip table`**：对样本表 `{"", "a", "abc", "\xE4\xB8\xAD\xE6\x96\x87", "\xF0\x9F\x98\x80", "\xE4\xB8\xAD" "A" "\xF0\x9F\x98\x80"}`：每个 `from_utf8(x).to_unicode(out)` 为真，`from_unicode(out.get()).to_utf8() == x`，且 `out.get().Length == out.get().MaximumLength - sizeof(wchar_t)`、末尾 NUL 存在。UTF-16 路径无损，这条对全部样本都要成立。
- **124 `acp roundtrip ASCII`**：对 `{"", "a", "abc", "A-Z a-z 0-9 %s %d"}`：`from_utf8(x).to_acp(out)` 为真，`out.get().Length == x.size()`、`out.c_str()` 与 `x` 逐字节相同，且 `from_ansi(out.get()).to_utf8() == x`（ASCII 在任何代码页都无损，与 ACP 无关）。
- **125 `ansi without NUL room`**：`char raw[3] = {'a', 'b', 'c'}`；`as = {Length: 3, MaximumLength: 3, Buffer: raw}` → `from_ansi(as).to_utf8() == "abc"`（Rtl 只读 `Length` 字节，不需要 NUL 余地）；另 `as = {Length: 0, MaximumLength: 0, Buffer: raw}` → `from_ansi(as).empty()`、不崩。

### 步骤 5：`src/ac_selftest.cpp` — 用例计数自检

在 case 9 的块之后、`#undef AC_RUN` 之前插入：

```cpp
	// The counters are incremented by hand in three places (the macro, 57/58, and 9), so the
	// printed total is not evidence that every case ran.  Compare against the constant.
	const int total = passed + skipped + failed;
	if (total != kExpectedCases) {
		AC_LOG("[ACString] FAIL id=0 name=case count counted=%d expected=%d\n", total, kExpectedCases);
		++failed;
	}
```

`id=0` 是刻意的带外编号（真实用例从 1 开始）。汇总行格式**不改**（`[ACString] cases passed=%d skipped=%d failed=%d total=%d`），新增/删除用例时同一提交里改 `kExpectedCases`。

### 步骤 6：`tools/verify-reveal-guard.ps1` — 双 Reveal 守卫探针（新文件）

头文件写了「nesting one on the *same* object is a programming error and asserted against (NT_ASSERT in kernel, assert in user mode)」，但没有任何构建验证过这句话。新脚本结构照抄 `tools/verify-header-only.ps1`：参数 `-Root`（默认 `$PSScriptRoot` 的父目录）、`vcvars64.bat` 路径、`%TEMP%` 下 `acreveal.<guid>` 工作目录、`try/finally` 清理、逐条 `exit 0/1`。

判据两条，同一个 TU 编两次：

```cpp
#include "ac/ACString.h"
#include <cstdio>
#include <cstdlib>

int main()
{
    // Keep a failed assert from opening a WER dialog that would hang the script.
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    ac::ACString s = ac::ACString::from_utf8("guard");
    ac::ACString::Reveal a = s.reveal();
    ac::ACString::Reveal b = s.reveal(); // must be caught by assert(!st.revealed)
    std::printf("reached=%zu\n", b.size());
    return 0;
}
```

- 方向 1（`assert` 生效）：与兄弟脚本同样的 `$common` 旗标（`/nologo /std:c++20 /utf-8 /EHsc /W4 /I <includeDir> /DJM_XORSTR_DISABLE_AVX_INTRINSICS`，**不带** `/DNDEBUG`）编译链接（`ntdll.lib`）→ 运行 → 断言必须**非 0 退出**（`abort()`，典型为 3）。带 `_set_abort_behavior` 是必需的，否则默认的 `_CALL_REPORTFAULT` 可能弹 WER 对话框卡住脚本。同时断言 stdout 里**没有** `reached=`（证明是在第二个 Reveal 处停下，而不是别处退出）。
- 方向 2（门控事实）：同样的 TU 加 `/DNDEBUG` 再编一次 → 必须**正常退出 0** 且打印 `reached=`。这条钉的是「该守卫只在 Debug/`NDEBUG` 未定义时存在」，是诚实的事实而不是把未定义行为当作契约——**不要**断言这次运行后对象里残留什么内容。

脚本最后：两方向都符合 → 打印 `[verify-reveal-guard] OK: a second Reveal on the same instance aborts with NDEBUG off and is not caught with NDEBUG on.` 并 `exit 0`；否则逐条打印 `FAILED:` 原因并 `exit 1`。

## Critical files & anchors

- `src/ac_selftest.cpp` — 匿名命名空间 helper 区（加 `no_plaintext_in`、`kExpectedCases`）、id 59 的 `AC_RUN` 之后（插 id 60–125）、case 9 块之后 `#undef AC_RUN` 之前（插计数自检）。既有 `check`/`skip`/`AC_CASE`/`AC_RUN`/`repeat_char`/`buffer_is_inline` 全部复用，不要另造。
- `include/ac/detail/state.h` — `Edit` 的构造/析构/`reserve`/`span_` 是 id 74–79、103–108 的判据来源；改库前先读这里。
- `include/ac/detail/nt.h` — `utf8_next`/`utf16_next` 的非法输入分支决定 id 60–69 的**确切**替换符个数；`nt_len_ok` 决定 id 70–73 的临界值;`ansi_to_utf8` 是 A1 的落点。
- `include/ac/ACString.inl` — `replace`/`replace_first` 的右到左改写循环是 id 81–88 的判据来源；`Peek` 定义区加两个成员。
- `tools/verify-header-only.ps1` — 新脚本按它的骨架写（`$common` 旗标、`run.cmd` 拼装、`-match` 判定、`finally` 清理）。

## Verification

前置：无。全部在仓库根执行；构建用 `Build.cmd` 或
`"C:\Program Files\Microsoft Visual Studio\18\Professional\MSBuild\Current\Bin\amd64\MSBuild.exe" TestACString.sln /p:Configuration=<Cfg> /p:Platform=x64 /m /v:m`。

1. **用例数与逐条结果（主证据）**
   ```
   Build.cmd Debug   && x64\Debug\TestACStringExe.exe
   Build.cmd Release && x64\Release\TestACStringExe.exe
   ```
   期望两者都：无任何 `FAIL`、无 `SKIP`（本机 ACP 936 下 case 9 取到无损样本）、
   `[ACString] cipher-evidence id=57=PASS id=58=PASS`、
   `[ACString] cases passed=125 skipped=0 failed=0 total=125`、退出码 0。
   逐条核对新用例出现在日志里（`grep` 每个 id 一次）；特别确认 `id=0` 的计数 FAIL 行**不出现**。
2. **静态密文校验**：对两个配置各跑一次
   ```
   powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-cipher.ps1 -Binary "x64\<Cfg>\TestACString.sys,x64\<Cfg>\TestACStringExe.exe" -Manifest tools/secret-literals.txt -Sources src
   ```
   期望 `[verify-cipher] OK: no manifest secret appears in the clear in any binary.`、退出码 0。注意 id 114–118 新增了非 ASCII 与含 NUL 的字面量：这些不是 manifest 里的秘密，但必须仍是密文形态——若这条转红，说明新字面量绕过了 xorstr。
3. **门控脚本**：`powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-header-only.ps1`
   期望 `consumer_build_rc=0` / `consumer_run_rc=0` / `peek_build_rc=[1-9]` / `implicit_build_rc=[1-9]`，OK 行、退出码 0（`Peek` 新增两个成员不得让 Direction 2 变成因别的原因失败）。
4. **新守卫探针**：`powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-reveal-guard.ps1`
   期望两个方向都符合并打印 OK、退出码 0。脚本会打印两次运行的原始输出，人工确认方向 1 的输出停在 `assert` 之前（无 `reached=`）。
5. **内核工程仍可编译**：`TestACString.sln` 的 Debug 配置构建成功、`.sys` 产出、构建日志无新增 warning，且仍含 Musa 横幅 `Kernel Mode : true` / `Configuration : x64\Debug`。同一份 `ac_selftest.cpp` 编进内核，`Peek` 两处新增与全部新用例都必须在这里过编译。
6. **变异验证（证明新判据承重）**——每条都是「改库 → 重建 → 跑 → 恰好失败预期 id → 还原 → 断言无残留 `*.bak`」。用 `shutil.copy(p, p+".bak")` 备份、恢复后断言 `not bak.exists()`，与既有手法一致。Release 配置即可：

   |变异（改哪处） | 期望结果 |
   |---|---|
   | `state.h` `Edit::~Edit` 去掉 `st_->revealed = false;` | `FAIL id=79`，`failed` 计数 +1 |
   | `state.h` `Edit(Edit&& o)` 去掉 `o.st_ = nullptr;` | `FAIL id=106`（对象内残留明文） |
   | `state.h` `Edit::~Edit` 的 `span` 改成只用 `st_->len + 1`（去掉 max） | `FAIL id=76`、`FAIL id=85`、`FAIL id=90` |
   | `state.h` `Edit::reserve` 改成不 seal 直接 `buf.reserve(...)`（一行式） | `FAIL id=33`、`FAIL id=74`、`FAIL id=75` |
   | `nt.h` `is_ascii_space` 追加 `\|\| b == 0xA0` | `FAIL id=99` |
   | `nt.h` `ascii_lower`/`ascii_upper` 改成整字节位运算（`b \| 0x20` / `b & ~0x20`） | `FAIL id=100`、`FAIL id=53`、`FAIL id=54` |
   | `nt.h` `utf8_next` 里 `0xE0` 不抬下界（删 `lo = 0xA0`） | `FAIL id=63` |
   | `nt.h` `utf8_next` 里 `0xED` 不压上界（删 `hi = 0x9F`） | `FAIL id=64`、`FAIL id=68` |
   | `nt.h` `utf16_next` 让孤立代理原样返回（两个 `return 0xFFFD` 改 `return c`） | `FAIL id=69` |
   | `nt.h` `nt_len_ok` 的 `<= 0xFFFEu` 改 `< 0xFFFEu` | `FAIL id=71`、`FAIL id=72` |
   | `ACString.inl` `find` 的 `memcmp` 换成 `utf8_match_at` | `FAIL id=96` |
   | `ACString.inl` `replace` 的计数循环换成从左往右 | `FAIL id=81`、`FAIL id=82` |
   | `ACString.inl` `replace`/`replace_first` 的 `if (fn == 0 \|\| fn > hn) return true;` 改成返回 `false` | `FAIL id=83`、`FAIL id=84`、`FAIL id=86` |
   | `ACString.inl` `ACString(const ACString&)` 改成直接复制 `st_`（不重新封存） | `FAIL id=78` |

   变异脚本一次改一处、跑完还原；任何一次「期望失败却全绿」都说明该用例没有承重，必须加强用例而不是删除变异。

## Assumptions & contingencies

- **A1 `from_acp`/`from_ansi` 在 32767..65533 字节区间的行为未实测。** 现状只守 `nt_len_ok(len, 1)`（`len <= 65533`），而 `RtlAnsiStringToUnicodeString` 的目的 `UNICODE_STRING.Length` 是 `USHORT` 字节数：ASCII 输入解出的 wchar 数等于字节数，超过 32766 就可能被静默截断（与已修掉的 `from_acp` USHORT 回绕是同一类缺陷，只是阈值更高）。执行时先测：用一次性探针跑 `from_acp(repeat_char('a', 40000), 40000)`，看 `size()`。
  - 若得到 `0`（Rtl 干净失败）→ 把 `from_acp(40000 个 'a').empty()` 作为 id 73 的第二条断言写进用例，库不改。
  - 若得到一个 **32766 或类似的非零**值（静默截断）→ 在 `include/ac/detail/nt.h` 的 `ansi_to_utf8` 开头（唯一的 Rtl 入口，`from_ansi` 也走这里）加与导出侧同取整的守卫，然后重跑：
    ```cpp
    // Rtl writes the decoded length into a USHORT, so a source that can expand past 32766
    // wide characters would come back silently truncated.  Refuse instead - same rounding
    // the export side applies in utf8_to_ansi.
    if (!nt_len_ok(as.Length, sizeof(wchar_t))) {
        return false;
    }
    ```
    并在 id 73 里加 `from_acp(40000 个 'a').empty()` 断言。副作用：32767 字节以上的 ACP 输入一律拒绝（对 DBCS 是保守拒绝），这与「宁可明确拒绝，不给部分结果」的既定契约一致，写进 `from_acp` 的注释。
- **A2 `kExpectedCases = 125`。** 实施过程中若最终用例数不同（例如 A1 落地后某条被拆成两条），必须同一提交里把常量改成实际值，并同步本计划的 Verification 第 1 条期望的 `total=`。计数自检本身不得为了迁就数字而删除。
- **A3 新用例全部跑在 `DriverMain`（PASSIVE_LEVEL）的单次调用里。** 若内核侧出现 `STACK_OVERFLOW`／栈溢出，按既有驱动计划的 A4 兜底：用 `KeExpandKernelStackAndCalloutEx(Callout, nullptr, 64 * 1024, TRUE, nullptr)` 包裹 `ac::test::run_all()`，回调签名 `PKSYSTEM_ROUTINE`。不要为了省栈而删用例。
- **A4 若某条新断言暴露出库的真实缺陷，修库、保留断言。** 唯一例外是 A1 明确标注为「未实测」的那一条区间探针。禁止把判据改弱（改成 `>= 0`、恒真的 `contains`、只比长度的比较）来让测试变绿——那正是这次扩展要防的东西。
- **A5 不加的测试类型**：并发/时序（本类明示非线程安全也不可重入，无法确定性判定）、`Reveal` 嵌套后的内容（未定义行为，只由步骤 6 的探针断言「被 assert 挡住」）、依赖堆分配失败注入的路径（无法在现有两个工程里确定性触发）。这些留给注释与文档，不写用例。
