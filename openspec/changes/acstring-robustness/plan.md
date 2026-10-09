# ACString 异常输入与鲁棒性用例批次（id 126–145）

## Context

`src/ac_selftest.cpp` 现有 125 条用例，覆盖编解码边界、NT 长度上限、密文纪律、就地编辑、搜索、折叠、Reveal 生命周期。**异常路径**仍有整片空白：库里有 11 处 `if (&x == this)` 自别名守卫（每处都带注释）、`insert`/`erase` 的位置拒绝优先级、`erase`/`substr` 的**末端**边界校验、`from_unicode` 的畸形结构处理、`to_acp` 的「不可表示字符替换为 `?`」契约、以及 `AnsiString`/`UnicodeString` 的空实例与自移动赋值——这些分支零用例覆盖。

本批新增 20 条用例（id 126–145，`kExpectedCases` 125 → 145），只打异常/误用/边界，不改既有判据；另在 `tools/verify-header-only.ps1` 增加 3 个**必须编译失败**的类型契约探针（Reveal 不可拷贝、不可移动赋值、不可隐式转 `const char*`）。

若新用例暴露库的真缺陷：**修库 + 保留断言**（A4，与上一批修 `replace` 同则）。

## Approach

### 步骤 1：`src/ac_selftest.cpp` — 插入用例 126–145

位置：`AC_RUN(125, "ansi without NUL room", …)` 的 `}()));` 之后、`// Case 9: UTF-8 -> UTF-16 -> CP_ACP -> UTF-8 must be a round trip.` 注释块之前。沿用现有 `AC_RUN(id, name, expr)` + 立即调用 lambda；名字英文、唯一；非 ASCII 载荷一律 `\x` 转义。每类前加一行 `// --- <类名> (id 范围) ---`。

**不新增 helper**：`repeat_char` / `buffer_is_inline` / `no_plaintext_in` 已足够；扫掠用的 LCG 写在 case 内（单处使用）。

#### `// --- position and range refusals (126-129) ---`

**126 `insert rejects npos and mid-sequence`**

```cpp
ac::ACString ascii = ac::ACString::from_utf8("abc");
const std::string before = ascii.to_utf8();
if (ascii.insert(ac::ACString::npos, ac::ACString::from_utf8("X"))) return false;  // npos > hn
if (!ascii.insert(ascii.size(), ac::ACString())) return false;                    // pos == hn, 空 rhs -> true
if (!ascii.insert(1, ac::ACString())) return false;                               // 边界上的空操作 -> true
if (ascii.insert(ascii.size() + 1, ac::ACString())) return false;                 // 位置校验先于空 rhs 提前返回
if (ascii.to_utf8() != before || ascii.size() != 3 || ac::detail::Peek::revealed(ascii)) return false;

ac::ACString mb = ac::ACString::from_utf8("\xE4\xB8\xAD\xE6\x96\x87");             // 6 字节，边界 0/3/6
if (mb.insert(1, ac::ACString())) return false;                                   // 序列内部：即使不插入也拒绝
if (mb.insert(2, ac::ACString::from_utf8("Z"))) return false;
if (!mb.insert(3, ac::ACString::from_utf8("Z"))) return false;
return mb.to_utf8() == "\xE4\xB8\xAD" "Z" "\xE6\x96\x87";
```

依据：`insert` 的顺序是 `pos > hn` → `is_utf8_boundary` → 空 rhs 提前返回（`include/ac/ACString.inl`）。第三行与第四行钉的是**拒绝优先于空操作**：位置非法时空 rhs 也必须返回 false。

**127 `erase rejects an end inside a sequence`**

```cpp
ac::ACString a = ac::ACString::from_utf8("\xE4\xB8\xAD\xE6\x96\x87");   // 6 字节；边界 0/3/6，1/2/4/5 为续字节
if (a.erase(0, 2)) return false;          // 末端 2 落在序列内
if (a.erase(2, 0)) return false;          // 位置非法，先于 count == 0 的提前返回
if (!a.erase(3, 0)) return false;         // 边界 + count 0 -> true
if (a.erase(ac::ACString::npos)) return false;
if (!a.erase(6)) return false;            // pos == hn
if (!a.erase(3)) return false;            // 删掉尾字符
return a.size() == 3 && a.to_utf8() == "\xE4\xB8\xAD" && !ac::detail::Peek::revealed(a);
```

依据：`erase` 里 `is_utf8_boundary(h, hn, pos + del)` 是既有用例（id 42 只打起始位置）没覆盖的那一行；`a.erase(3)` 后 hn=3，可用它再确认一次 `erase(0,2)` 仍被拒（此处可选，若加了则须写在 `return` 之前）。

**128 `substr rejects a range ending inside a sequence`**

```cpp
const ac::ACString u = ac::ACString::from_utf8("\xE4\xB8\xAD\xE6\x96\x87");
return u.substr(0, 2).empty()                                  // 末端 2 落在序列内
    && u.substr(ac::ACString::npos).empty()
    && u.substr(0, 3).to_utf8() == "\xE4\xB8\xAD"
    && u.substr(3).to_utf8() == "\xE6\x96\x87"
    && u.substr(3, 0).empty() && u.substr(6).empty();
```

（不要重复 id 49 已覆盖的 `substr(1)` 与 `substr(size()+1)`。）

**129 `rejected operations leave the instance sealed`**

```cpp
const std::string marker = "REJECTMARKER0123456789";                       // 20 字节
ac::ACString s = ac::ACString::from_utf8(marker + repeat_char('q', 40) + "\xE4\xB8\xAD"); // 63 字节，inline
const std::string before = s.to_utf8();
if (s.insert(61, ac::ACString())) return false;          // 61 是续字节（60/61/62 = E4 B8 AD）
if (s.insert(64, ac::ACString::from_utf8("X"))) return false;
if (s.erase(61, 0)) return false;
if (s.erase(64)) return false;
if (!s.substr(0, 62).empty()) return false;
if (s.size() != 63 || s.to_utf8() != before) return false;
if (ac::detail::Peek::revealed(s) || ac::detail::Peek::key(s) == 0) return false;
return no_plaintext_in(s, marker);
```

判据：被拒绝的调用不得留下打开的 Edit、不得改动内容、并证明一次完整的「解密→操作→重新加密」循环走完（残留区无明文）。

#### `// --- self-aliasing operands (130-134) ---`

库对每个接口的「参数就是自己」都有专门分支（复制一份再递归），无任一现有用例打过它。**这些分支的变异体要么在 Debug 触发 `ac_assert(!st.revealed)`（`include/ac/detail/state.h`），要么在 Release 产出被双重解密的内容**，因此以下用例必须在 Debug 与 Release 两个配置下都跑。

**130 `append self aliases`**

```cpp
const std::string text = "ALIASMARKER0123456789" + repeat_char('p', 40);   // 60 字节，inline
ac::ACString s = ac::ACString::from_utf8(text);
if (!buffer_is_inline(s)) return false;                                    // 前置条件
if (!s.append(s) || s.size() != 120 || s.to_utf8() != text + text || buffer_is_inline(s)) return false;
if (!no_plaintext_in(s, "ALIASMARKER0123456789")) return false;
if (!s.append(s) || s.size() != 240) return false;                          // 已在池上再翻倍
return s.to_utf8() == text + text + text + text && !ac::detail::Peek::revealed(s);
```

**131 `insert self aliases`**

```cpp
ac::ACString s = ac::ACString::from_utf8("abcd");
if (!s.insert(2, s) || s.to_utf8() != "ababcdcd" || s.size() != 8) return false;
ac::ACString t = ac::ACString::from_utf8("xy");
if (!t.insert(0, t) || t.to_utf8() != "xyxy") return false;
return t.insert(t.size(), t) && t.to_utf8() == "xyxyxyxy" && t.size() == 8;
```

**132 `replace with a self operand`**

```cpp
ac::ACString a = ac::ACString::from_utf8("abcd");
if (!a.replace(a, ac::ACString::from_utf8("Z")) || a.to_utf8() != "Z" || a.size() != 1) return false;
ac::ACString b = ac::ACString::from_utf8("ab");
if (!b.replace(ac::ACString::from_utf8("a"), b) || b.to_utf8() != "abb" || b.size() != 3) return false;
ac::ACString c = ac::ACString::from_utf8("selfswap0123456789");
if (!c.replace(c, c) || c.to_utf8() != "selfswap0123456789") return false;   // &from == &to -> 恒等
ac::ACString d = ac::ACString::from_utf8("aaa");
if (!d.replace(d, ac::ACString::from_utf8("")) || !d.empty()) return false;  // 整串匹配 -> 空
ac::ACString e = ac::ACString::from_utf8("XY");
if (!e.replace_first(e, ac::ACString::from_utf8("Q")) || e.to_utf8() != "Q") return false;
ac::ACString f = ac::ACString::from_utf8("abab");
return f.replace_first(ac::ACString::from_utf8("ab"), f) && f.to_utf8() == "ababab" && f.size() == 6;
```

期望值推导（供核对）：`b` 是 `"ab"` 中 `"a"` 出现 1 次、替换为 `"ab"` → `"ab"+"b"`；`d` 的 needle 等于自身 → 右到左不重叠计数 1 次 → 新长度 0；`f` 首个 `"ab"` 在 0，`tn=4 > fn=2` → 先把 h[2..4) 挪到 h[4..6)，再写入 `"abab"` → `"ababab"`。

**133 `find and compare with a self operand`**

```cpp
const ac::ACString s = ac::ACString::from_utf8("abcdef");
if (s.find(s) != 0 || s.find(s, 1) != ac::ACString::npos) return false;      // 6 字节针装不进 from=1
if (s.rfind(s) != 0 || s.rfind(s, 3) != 0) return false;
if (!s.contains(s) || !s.starts_with(s) || !s.ends_with(s)) return false;
if (!s.equals(s) || !s.equals_ignore_case(s) || s.compare(s) != 0 || !(s == s) || (s != s)) return false;
if (s.to_utf8() != "abcdef" || ac::detail::Peek::revealed(s)) return false;

const ac::ACString e;
return e.find(e) == 0 && e.rfind(e) == 0 && e.contains(e) && e.starts_with(e) && e.ends_with(e) && e.equals(e)
    && e.compare(e) == 0;
```

**134 `self aliasing on an empty instance`**

```cpp
ac::ACString e;
if (!e.append(e) || !e.empty()) return false;
if (!e.insert(0, e) || !e.empty()) return false;
if (!e.replace(e, e) || !e.empty()) return false;
if (!e.replace(e, ac::ACString::from_utf8("x")) || !e.empty()) return false;   // fn == 0 -> 恒等
if (!e.replace(ac::ACString::from_utf8("x"), e) || !e.empty()) return false;   // fn > hn -> 恒等
return ac::detail::Peek::byte_len(e) == 1 && ac::detail::Peek::key(e) != 0 && !ac::detail::Peek::revealed(e)
    && buffer_is_inline(e);
```

#### `// --- moved-from and empty holders (135-137) ---`

**135 `moved-from instance is fully usable`** — 移动后源对象必须仍是合法空实例，且整个接口可用：

```cpp
const std::string text = "MOVEMARKER0123456789" + repeat_char('v', 40);   // 60 字节，inline
ac::ACString a = ac::ACString::from_utf8(text);
ac::ACString b(std::move(a));
if (b.to_utf8() != text) return false;
if (!a.empty() || a.size() != 0 || !a.to_utf8().empty() || !a.to_utf16().empty()) return false;
if (ac::detail::Peek::key(a) == 0 || ac::detail::Peek::byte_len(a) != 1 || !buffer_is_inline(a)) return false;
if (!a.append(ac::ACString::from_utf8("xy")) || a.to_utf8() != "xy") return false;
if (!a.insert(1, ac::ACString::from_utf8("Z")) || a.to_utf8() != "xZy") return false;
if (!a.replace(ac::ACString::from_utf8("Z"), ac::ACString::from_utf8("")) || a.to_utf8() != "xy") return false;
if (!a.erase(0, 1) || a.to_utf8() != "y") return false;
if (!a.insert(0, ac::ACString::from_utf8("  ")) || !a.trim() || a.to_utf8() != "y") return false;
if (!a.to_upper() || a.to_utf8() != "Y" || a.find(ac::ACString::from_utf8("Y")) != 0) return false;
if (a.to_utf16() != L"Y") return false;
ac::AnsiString aout;
if (!a.to_acp(aout) || aout.get().Length != 1 || aout.c_str()[0] != 'Y') return false;
ac::UnicodeString uout;
if (!a.to_unicode(uout) || uout.get().Length != 2 || uout.c_str()[0] != L'Y') return false;
{
	const ac::ACString::Reveal r = a.reveal();
	if (r.size() != 1 || r.bytes()[0] != 'Y') return false;
}
if (ac::detail::Peek::revealed(a)) return false;
if (!(a = std::move(b)), a.to_utf8() != text) return false;   // 回填到同一变量
return b.empty() && ac::detail::Peek::key(b) != 0;
```

`buffer_is_inline(a)` 是「移动把池块带走了、源对象只剩 inline 数组」的可观测形式（`EncBuffer::operator=` 先 `release()` 再窃取）。

**136 `chained moves leave every instance valid`**

```cpp
ac::ACString a = ac::ACString::from_utf8("chained-0123456789");
ac::ACString b(std::move(a));
ac::ACString c(std::move(b));
if (c.to_utf8() != "chained-0123456789") return false;
if (!a.empty() || !b.empty() || ac::detail::Peek::revealed(a) || ac::detail::Peek::revealed(b)) return false;
if (!a.append(ac::ACString::from_utf8("A")) || !b.append(ac::ACString::from_utf8("B"))) return false;
return a.to_utf8() == "A" && b.to_utf8() == "B" && c.to_utf8() == "chained-0123456789"
    && ac::detail::Peek::key(a) != ac::detail::Peek::key(b);
```

**137 `NT string wrappers without a payload`** — 默认实例、自移动赋值、移动后源：

```cpp
ac::AnsiString a;
ac::UnicodeString u;
if (a.get().Buffer != nullptr || a.get().Length != 0 || a.get().MaximumLength != 0 || !a.empty()) return false;
if (a.c_str() == nullptr || a.c_str()[0] != '\0') return false;      // 静态空串兜底，绝不是空指针
if (u.get().Buffer != nullptr || u.get().Length != 0 || !u.empty()) return false;
if (u.c_str() == nullptr || u.c_str()[0] != L'\0') return false;

// 自移动赋值发生在**已填充**实例上：不得先释放再窃取自己
if (!ac::ACString::from_utf8("hello").to_acp(a) || a.get().Length != 5) return false;
a = std::move(a);
if (a.c_str()[0] != 'h' || a.get().Length != 5 || a.empty()) return false;
if (!ac::ACString::from_utf8("hello").to_unicode(u) || u.get().Length != 10) return false;
u = std::move(u);
if (u.c_str()[0] != L'h' || u.get().Length != 10) return false;

ac::AnsiString taken(std::move(a));
if (taken.c_str()[0] != 'h' || taken.get().Length != 5) return false;
if (a.get().Buffer != nullptr || !a.empty() || a.c_str()[0] != '\0') return false;
ac::UnicodeString takenU(std::move(u));
return takenU.get().Length == 10 && u.get().Buffer == nullptr && u.empty() && u.c_str()[0] == L'\0';
```

#### `// --- malformed NT structures (138-139) ---`

**138 `from_unicode malformed shapes`**

```cpp
wchar_t raw[3] = {L'a', L'b', L'\0'};
UNICODE_STRING bad{};
bad.Length = 5; bad.MaximumLength = 5; bad.Buffer = nullptr;       // 声明了长度却没有缓冲
if (!ac::ACString::from_unicode(bad).empty()) return false;

UNICODE_STRING zero{};
zero.Length = 0; zero.MaximumLength = 6; zero.Buffer = raw;        // 有缓冲但长度为 0
if (!ac::ACString::from_unicode(zero).empty()) return false;

UNICODE_STRING odd{};
odd.Length = 3; odd.MaximumLength = 6; odd.Buffer = raw;           // Length 是字节数：向下取整成 1 个字符
if (ac::ACString::from_unicode(odd).size() != 1 || ac::ACString::from_unicode(odd).to_utf8() != "a") return false;

UNICODE_STRING pad{};
pad.Length = 4; pad.MaximumLength = 8; pad.Buffer = raw;           // MaximumLength 更大必须被忽略（id 8 的宽字符镜像）
return ac::ACString::from_unicode(pad).size() == 2 && ac::ACString::from_unicode(pad).to_utf8() == "ab";
```

不要写「`Length` 超出真实缓冲」的用例：库必须信任调用者声明的 `Length`，越界读取由构造决定，无法判定（见 Assumptions）。

**139 `from_utf16 null and length`**

```cpp
if (!ac::ACString::from_utf16(static_cast<const wchar_t*>(nullptr)).empty()) return false;
if (!ac::ACString::from_utf16(static_cast<const wchar_t*>(nullptr), 5).empty()) return false;   // 空指针优先于显式长度
if (!ac::ACString::from_utf16(L"abc", 0).empty()) return false;
if (!ac::ACString::from_utf8(static_cast<const char*>(nullptr), 7).empty()) return false;
return ac::ACString::from_utf8(static_cast<const char*>(nullptr), 0).empty();
```

#### `// --- CP_ACP substitution and ragged DBCS (140-141) ---`

**140 `to_acp substitutes instead of failing`** — 钉 `ACString.h` 里「代码页无法表示的字符变成 `?` 而不是失败」这句话。断言写成**与代码页无关**的形式：要么原样往返，要么退化为 `?`。

```cpp
struct Row { const wchar_t* w; };
static const Row kRows[] = {L"a", L"ab", L"\x4E2D", L"\x1F600", L"\x00A0"};
for (const Row& row : kRows) {
	const ac::ACString orig = ac::ACString::from_utf8(ac::ACString::from_utf16(row.w).to_utf8());
	const std::wstring wide = orig.to_utf16();
	ac::AnsiString     out;
	if (!orig.to_acp(out)) return false;                       // 绝不失败
	if (out.get().Length < wide.size()) return false;          // 每个 UTF-16 单元至少占一个 ACP 字节
	if (out.get().Length == 0) return false;
	const ac::ACString back = ac::ACString::from_acp(out.c_str(), out.get().Length);
	const bool exact = back.equals(orig);
	bool       question_marks = back.size() >= 1 && back.size() <= wide.size();
	for (std::size_t i = 0; question_marks && i < back.size(); ++i) {
		question_marks = back.to_utf8()[i] == '?';
	}
	if (!exact) {
		if (!question_marks) return false;
	} else if (row.w[0] == L'a' || row.w[0] == L'A') {
		// ASCII 行在任何代码页都必须逐字节无损
		if (row.w[1] == L'\0' && (back.size() != 1 || back.to_utf8() != "a")) return false;
	}
}
return true;
```

期望（本机 ACP 936，实测环境）：`L"\x4E2D"` 往返无损；`L"\x1F600"` 退化为 1~2 个 `0x3F`；`L"a"`/`L"ab"` 逐字节无损。ASCII 行的第二次比较是为了避免把退化为 `?` 也当作通过。

**141 `truncated DBCS byte stays representable`** — 孤儿前导字节/后导字节：解码结果必须**能再次被该代码页表示**（半个字符做不到这一点）。

```cpp
static const char* const kRagged[] = {"\xC4", "\x81", "\xA1", "\xFF"};
for (const char* const bytes : kRagged) {
	const ac::ACString r = ac::ACString::from_acp(bytes, 1);
	if (r.size() > 4) return false;                            // 最多一个码点
	ac::AnsiString out;
	if (!r.to_acp(out)) return false;
	if (!ac::ACString::from_acp(out.c_str(), out.get().Length).equals(r)) return false;
	const std::wstring w = r.to_utf16();
	for (const wchar_t c : w) {
		if (c >= 0xD800 && c <= 0xDFFF) return false;          // 解码结果里不得有孤立代理
	}
}
return true;
```

#### `// --- size and capacity boundaries (142-143) ---`

**142 `inline to pool boundary is exact`**

```cpp
for (std::size_t n = 0; n <= 70; ++n) {
	const ac::ACString s = ac::ACString::from_utf8(repeat_char('a', n));
	if (s.size() != n || ac::detail::Peek::byte_len(s) != n + 1) return false;
	if (ac::detail::Peek::capacity(s) < n + 1) return false;
	if (buffer_is_inline(s) != ((n + 1) <= ac::detail::EncBuffer::kInlineBytes)) return false;  // 63 字节仍 inline
}

ac::ACString g = ac::ACString::from_utf8(repeat_char('a', 40));
const std::size_t cap40 = ac::detail::Peek::capacity(g);
if (!g.append(ac::ACString::from_utf8(repeat_char('a', 23)))) return false;      // 63 -> 仍 inline
if (!buffer_is_inline(g) || ac::detail::Peek::capacity(g) != cap40) return false;
if (!g.append(ac::ACString::from_utf8(repeat_char('a', 1)))) return false;       // 64 -> 上池
if (buffer_is_inline(g) || ac::detail::Peek::capacity(g) < 65) return false;
const std::size_t cap64 = ac::detail::Peek::capacity(g);
return g.erase(63) && g.size() == 1 && !buffer_is_inline(g) && ac::detail::Peek::capacity(g) == cap64;
```

判据来源：`EncBuffer::kInlineBytes == 64`（`data` 存 `len + 1` 字节，故 payload 63 字节仍 inline），`Edit::reserve` 只在 `bytes + 1 > capacity()` 时扩容。

**143 `payload far beyond a USHORT`**

```cpp
const std::string big = repeat_char('a', 70000);
ac::ACString      s   = ac::ACString::from_utf8(big);
if (s.size() != 70000 || s.to_utf8() != big || buffer_is_inline(s)) return false;
ac::UnicodeString over;
if (s.to_unicode(over) || !over.empty()) return false;      // 70000 个码点装不进 USHORT 字节数
if (s.find(ac::ACString::from_utf8(repeat_char('a', 70000))) != 0) return false;
if (s.rfind(ac::ACString::from_utf8(repeat_char('a', 1000))) != 69000) return false;
if (!s.replace(ac::ACString::from_utf8(repeat_char('a', 1000)), ac::ACString::from_utf8("Z"))) return false;
if (s.size() != 70 || s.to_utf8() != repeat_char('Z', 70)) return false;   // 70 处不重叠，70000 - 70*999
return no_plaintext_in(s, repeat_char('a', 1000));
```

#### `// --- ordering (144) ---`

**144 `compare orders by length after a common prefix`**

```cpp
if (ac::ACString::from_utf8("ab").compare(ac::ACString::from_utf8("abc")) >= 0) return false;
if (ac::ACString::from_utf8("abc").compare(ac::ACString::from_utf8("ab")) <= 0) return false;
if (ac::ACString::from_utf8("ab").compare(ac::ACString::from_utf8("ab")) != 0) return false;
const std::string c = std::string("ab\0c", 4);
const std::string d = std::string("ab\0d", 4);
if (ac::ACString::from_utf8(c).compare(ac::ACString::from_utf8(d)) >= 0) return false;   // NUL 是普通字节
if (ac::ACString::from_utf8(c).compare(ac::ACString::from_utf8(c)) != 0) return false;
const ac::ACString empty;
return empty.compare(ac::ACString::from_utf8("a")) < 0;
```

#### `// --- seeded malformed sweep (145) ---`

**145 `seeded malformed sweep`** — 512 组固定种子伪随机畸形串，每组跑一遍全套 API，只断言**精确不变量**。种子写死，不用 `rand()`/时间（内核与用户态必须同结果）。

```cpp
std::uint32_t state = 0x9E3779B9u;
auto          next  = [&state]() {
	state = state * 1664525u + 1013904223u;
	return state >> 16;
};

for (int iter = 0; iter < 512; ++iter) {
	std::string raw;
	const std::size_t n = 1 + (next() % 48);
	for (std::size_t k = 0; k < n; ++k) {
		const std::uint32_t pick = next() % 4;
		const std::uint8_t  b    = (pick == 0)   ? static_cast<std::uint8_t>(next() % 0x80)
		                         : (pick == 1) ? static_cast<std::uint8_t>(0xC0u + next() % 0x40)   // 前导/overlong 边界
		                         : (pick == 2) ? static_cast<std::uint8_t>(0x80u + next() % 0x40)   // 续字节
		                                       : static_cast<std::uint8_t>(0xE0u + next() % 0x20);  // 3/4 字节前导
		raw.push_back(static_cast<char>(b));
	}

	const ac::ACString s = ac::ACString::from_utf8(raw);
	if (s.size() != raw.size() || s.to_utf8() != raw) return false;        // 原样存储
	if (ac::detail::Peek::byte_len(s) != raw.size() + 1) return false;

	const std::wstring w = s.to_utf16();
	if (w.size() > raw.size()) return false;                              // 畸形字节永不膨胀单元数
	for (const wchar_t c : w) {
		if (c >= 0xD800 && c <= 0xDFFF) return false;                     // 永不产出孤立代理
	}

	// 以续字节开头的针永远不可能匹配（按字素边界匹配，且 utf8_match_at 先拒首字节为续字节）
	const ac::ACString no_match = s;
	ac::ACString       r        = no_match;
	if (!r.replace(ac::ACString::from_utf8("\x80", 1), ac::ACString::from_utf8(""))) return false;
	if (r.to_utf8() != raw) return false;

	// 折叠与裁剪：幂等、长度安全、不碰非 ASCII 字节
	ac::ACString f1 = s, f2 = s;
	if (!f1.to_lower() || !f2.to_lower() || !f2.to_lower() || !f1.equals(f2)) return false;
	ac::ACString f3 = s, f4 = s;
	if (!f3.to_upper() || !f4.to_upper() || !f4.to_upper() || !f3.equals(f4)) return false;
	ac::ACString t1 = s, t2 = s;
	if (!t1.trim() || !t2.trim() || !t2.trim() || !t1.equals(t2)) return false;
	if (t1.size() > raw.size()) return false;

	// 自别名族在随机畸形数据上同样成立（这些分支若被删掉，Debug 会在 assert 中止）
	if (s.find(s) != 0 || s.rfind(s) != 0 || !s.contains(s) || !s.starts_with(s) || !s.ends_with(s)) return false;
	if (!s.equals(s) || s.compare(s) != 0 || !s.substr(0, s.size()).equals(s)) return false;

	ac::ACString ins = s;
	if (!ins.insert(0, ins) || ins.to_utf8() != raw + raw) return false;
	ac::ACString grew = s;
	if (!grew.append(grew) || grew.to_utf8() != raw + raw) return false;

	if (ac::detail::Peek::revealed(s) || ac::detail::Peek::revealed(ins) || ac::detail::Peek::revealed(grew)) return false;
}
return true;
```

该用例的价值是**覆盖宽度**（512 组随机畸形串 × 自别名/边界/折叠路径）；它引用的每条不变量在上面的变异表里都各自有主判据（见 Verification）。不要给它加随机时间、线程或文件依赖。

### 步骤 2：`src/ac_selftest.cpp` — 计数常量

`constexpr int kExpectedCases = 125;` → **145**（125 + 20）。计数自检本身（`id=0` 带外编号）与汇总行格式都不动。

### 步骤 3：`tools/verify-header-only.ps1` — 三个类型契约探针

该脚本已有 Direction 3「裸 `char*` 不得隐式构造 ACString」，这里按同一形态（`Set-Content` 写 TU → `run.cmd` 里 `cl $common /c …` → `-match '<name>_build_rc=[1-9]'`）加三个**必须编译失败**的探针：

```cpp
// revealcopy.cpp — Reveal 是 move-only：拷贝必须不编译
#include "ac/ACString.h"
int main()
{
    ac::ACString                s = ac::ACString::from_utf8("x");
    const ac::ACString::Reveal a = s.reveal();
    ac::ACString::Reveal       b = a;
    return static_cast<int>(b.size());
}
```

```cpp
// revealassign.cpp — 移动赋值已删除：赋值会要求「先封存目标」且让两份 Reveal 共管一个 Edit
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
```

```cpp
// revealescape.cpp — 明文指针不得隐式逃出作用域
#include "ac/ACString.h"
int main()
{
    ac::ACString s = ac::ACString::from_utf8("x");
    const char*  p = s.reveal();
    return static_cast<int>(*p);
}
```

`run.cmd` 追加三段 `cl $common /c <tu>.cpp` + `echo <name>_build_rc=%ERRORLEVEL%`；判定除 `-match '<name>_build_rc=[1-9]'` 外，还必须**不出现 `fatal error`**（`C1083` 之类是找不到头文件——那是探针因错误原因失败）；输出里须出现 `error C`。OK 行扩展为：

```
[verify-header-only] OK: macro-off consumer builds and runs; Peek stays gated; conversions stay explicit; Reveal is move-only and cannot leak plaintext.
```

文件头注释同步补一句 Direction 4–6 的说明。**不要**把负向探针改成「任意失败即通过」以外的放宽——`fatal error` 检查就是防这个的。

## Critical files & anchors

- `src/ac_selftest.cpp` — 插入点：`AC_RUN(125, "ansi without NUL room", …)` 的收尾 `}()));` 之后、`// Case 9: UTF-8 -> UTF-16 -> CP_ACP -> UTF-8 must be a round trip.` 之前；计数常量在文件顶部（`kExpectedCases`，当前 125）。helper 区已具备 `repeat_char`/`buffer_is_inline`/`no_plaintext_in`。
- `include/ac/ACString.inl` — 用例依据：`append`/`insert`/`replace`/`replace_first`/`find`/`rfind`/`starts_with`/`ends_with`/`equals`/`equals_ignore_case`/`compare` 开头的 `if (&x == this)` 守卫；`insert`/`erase`/`substr` 的 `is_utf8_boundary` 校验顺序；`from_utf16`/`from_unicode`/`from_ansi` 的空指针与长度分支；文件末尾的 `Peek` 定义。`include/ac/ACString.h` 的 `Reveal`（deleted 成员）与「`?` 替换」文档句是被钉的契约。
- `include/ac/detail/buffer.h` — `EncBuffer::kInlineBytes = 64`、`reserve` 的 `if (want <= cap_) return true;`、`release()`（id 142 的三个判据来源）。
- `include/ac/detail/nt.h` — `is_utf8_boundary`、`utf8_match_at`（首字节为续字节即拒，id 145 的针用例）、`nt_len_ok`、`AnsiString`/`UnicodeString` 的 `c_str()` 静态空串兜底与自移动守卫（id 137）。
- `tools/verify-header-only.ps1` — Direction 3 的 TU 与 `run.cmd`/`-match` 骨架照抄；新增 Direction 4–6 与 OK 行。

## Verification

工作目录为仓库根。

1. **用例数与逐条结果（主证据）**
   ```
   cmd /c Build.cmd Debug   && x64\Debug\TestACStringExe.exe
   cmd /c Build.cmd Release && x64\Release\TestACStringExe.exe
   ```
   期望两配置都：退出码 0、无 warning、`ids=126..145` 全部出现且 `missing=[]`、`FAIL=[]`、`SKIP=[]`、无 `id=0` 行、末行 `[ACString] cases passed=145 skipped=0 failed=0 total=145`。新用例不得出现 SKIP（140/141 的断言与代码页无关）。
2. **静态密文校验**（两配置各一次）：
   ```
   powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-cipher.ps1 -Binary "x64\<Cfg>\TestACString.sys,x64\<Cfg>\TestACStringExe.exe" -Manifest tools/secret-literals.txt -Sources src
   ```
   期望 OK 行、退出码 0（id 145 的 512 组随机字节里不得含有 `tools/secret-literals.txt` 的明文——随机串是运行期构造，本就不该出现在映像里）。
3. **门控脚本**：
   ```
   powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-header-only.ps1
   powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-reveal-guard.ps1
   ```
   期望 `consumer_build_rc=0`、`consumer_run_rc=0`、`peek_build_rc=[1-9]`、`implicit_build_rc=[1-9]`、`revealcopy_build_rc=[1-9]`、`revealassign_build_rc=[1-9]`、`revealescape_build_rc=[1-9]`，且三段负向输出都不含 `fatal error`；两个脚本退出码 0。
4. **内核工程**：`TestACString.sln` 的 Debug 与 Release 都构建成功、产出 `.sys`、无新增 warning、仍含 `Kernel Mode : true` 与对应 `Configuration : x64\<Cfg>`；同一份 `ac_selftest.cpp`（含 512 组扫掠）必须在内核侧过编译。
5. **变异验证**（改库 → 重建 → 跑 → 核对探测结果 → 还原 → 断言无残留 `*.bak`）。一次只改一处，`shutil.copy(p, p+".bak")` 备份、`finally` 还原并断言 `not bak.exists()`；**还原后必须重建再跑**，否则跑的是变异二进制。

   | 变异 | 期望探测结果 |
   |---|---|
   | `ACString.inl` `append` 去掉 `if (&rhs == this)` | Release `FAIL id=130`（内容被双重解密）；Debug 在第二个 `Edit` 的 `ac_assert(!st.revealed)` 处中止 |
   | `insert` 去掉 `if (&rhs == this)` | Release `FAIL id=131`；Debug 中止 |
   | `replace` 去掉 `if (&from == this \|\| &to == this)` | Release `FAIL id=132`；Debug 中止 |
   | `replace_first` 去掉同一守卫 | Release `FAIL id=132`；Debug 中止 |
   | `find` 去掉 `if (&needle == this)` | Debug 中止；Release 答案不变（同样返回 0）→ **只有 Debug 运行能抓** |
   | `rfind` 去掉同守卫 | 同上 |
   | `starts_with` / `ends_with` 去掉 `if (&x == this)` | 同上 |
   | `equals` / `equals_ignore_case` / `compare` 去掉 `if (&rhs == this)` | 同上 |
   | `from_utf16` 的 `(s != nullptr \|\| …)` 三元改成直接 `wcslen(s)` | 两配置都中止（空指针解引用，不会出现 `FAIL id=139`） |
   | `from_unicode` 的 `s.Length / sizeof(wchar_t)` 改 `(s.Length + 1) / sizeof(wchar_t)` | Release `FAIL id=138`（奇数字节行） |
   | `nt.h` `is_utf8_boundary` 改成 `return pos <= hn;`（去掉续字节判断） | Release `FAIL id=126`、`127`、`128`、`129`（另有既有 38/42/49） |
   | `buffer.h` `EncBuffer::kInlineBytes` 64 → 32 | Release `FAIL id=142` |
   | `buffer.h` `reserve` 的 `if (want <= cap_) return true;` 改 `if (false)` | Release `FAIL id=142`（append 23 字节那次不该扩容却扩了） |
   | `ACString.inl` `compare` 去掉长度兜底（`return an < bn ? -1 : 1;` → `return 0;`） | Release `FAIL id=144` |
   | `nt.h` `to_unicode` 前置的 `nt_len_ok` 检查去掉 | Release `FAIL id=143`（USHORT 回绕：`Length` 变 9432） |
   | `nt.h` `AnsiString::operator=` 去掉 `if (this != &o)` | Release `FAIL id=137`（自移动后 `c_str()` 指向已释放块）或中止 |
   | `nt.h` `UnicodeString::operator=` 去掉同一守卫 | Release `FAIL id=137` |
   | `nt.h` `AnsiString::c_str()` 去掉静态空串兜底 | Release `FAIL id=137`（默认实例返回 nullptr） |
   | `nt.h` `utf8_match_at` 去掉 `is_utf8_continuation(h[i])` 判断 | Release `FAIL id=96`（既有）与 `FAIL id=145`（续字节针在 512 组随机数据里开始匹配） |

   表中两个**不列为变异**的防御性代码，实施时不要写进变异表：`Edit::reserve` 里的 `span_ = st_->len + 1;`（每个调用点处它都恒等于 `st_->len + 1`，改动不可观测）、`from_unicode` 的空 Buffer 判断（`assign_utf16` 内还有一层空指针守卫，任何单点删除都不可观测）。

## Assumptions & contingencies

- **A1（沿用本仓 A4）** 新用例暴露真缺陷 → 修库 + 保留断言；不得把判据改成恒真、`>= 0`、只比长度之类来让套件变绿。
- **A2 `kExpectedCases = 145`。** 若最终用例数不同（例如某条被拆成两条），同一提交里改常量，并同步 Verification 第 1 条的 `total=`。计数自检本身不得为迁就数字而删除。
- **A3 代码页相关的两条用例（140/141）断言与代码页无关**，因此不需要 `skip()`：环境分类沿用 `src/ac_selftest.cpp` case 9 的做法（用纯 Rtl 对照组判定该代码页是否能无损表示样本），而 140 直接接受「无损往返」或「退化为 `?`」两种结果。若某代码页替换成 `?` 以外的字符（本机 ACP 936 未观察到），**把实测字符补进断言的允许集合、并在注释里记录实测环境**——这是补充证据，不是削弱；禁止把断言改成无条件通过。
- **A4 明确不写的用例**（无法确定性判定，写了只能钉未定义行为）：
  - `ANSI_STRING`/`UNICODE_STRING` 的 `Length` 超出真实缓冲：库必须信任调用者声明的 `Length`，按声明读取是构造决定的未定义行为，不是库能守的契约。
  - 分配失败注入（`pool_alloc` 返回 `nullptr`）：两个工程都无法确定性触发；失败分支只靠代码审阅。
  - 并发/重入、`Reveal` 活得比其 `ACString` 长：头文件已声明为禁止，无确定性判据。
  - 同一实例上嵌套两个 `Reveal`：已由 `tools/verify-reveal-guard.ps1` 覆盖（Debug 中止 / NDEBUG 下不中止），不要重复写进 selftest。
- **A5 扫掠（id 145）必须确定性**：固定种子、无 `rand()`/时间/线程/文件依赖，内核与用户态结果一致；每组数据 ≤ 48 字节，512 组保证两个工程的运行时间仍在秒级。
