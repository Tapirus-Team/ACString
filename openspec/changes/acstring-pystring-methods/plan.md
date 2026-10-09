# ACString pystring 风格方法批次（id 146–181）

## Context

`ac::ACString` 现有 26 个字符串方法（构造/导出 12、观察 3、比较 5、搜索 5、变更类 12），缺 pystring 那一类日常字符串工具：出现次数、字符分类谓词、大小写与填充、按分隔符切分/合并、路径分量。本批新增 **28 个字符串方法 + 3 个路径方法**，语义以 [pystring](https://github.com/imageworks/pystring)（CPython 字符串方法到 `std::string` 的移植）为参照，但沿用 ACString 三条既有契约：字节偏移、ASCII-only 折叠、无异常（变更类返回 `bool` 且失败原样不动；构造类失败给空串）。

已定的三条选择（不做别的形态）：**调用方缓冲**、零新 STL 依赖（不引入 `<vector>`：内核 `.sys` 侧 `<vector>` 未实测，`<string>` 已证实可用）；只做字符串方法 + 3 个常用路径方法，不做 pystring 的 `translate` / `expandtabs` / `slice` / `index` 别名 / 整个 `os::path` 模块；不新增任何返回裸字节/指针的接口（`operator[]` / `c_str` / `data`），Reveal-only 契约不变。

产物：`include/ac/ACString.h`（契约段 + 31 个声明）、`include/ac/ACString.inl`（实现 + 6 个 detail 助手）、`src/ac_selftest.cpp`（用例 146–181，`kExpectedCases` 145 → 181）、计数与语义文案（`README.md` / `README.en.md` / `AGENTS.md` / 两处注释）、`openspec/changes/acstring-pystring-methods/`（本文件 + 三个 0 字节脚手架）。

## Approach

### 步骤 0：全局实现规则（每个新方法都适用）

- 明文窗口只有 `detail::Edit`。新方法在 `st_` 上开**恰好一个** Edit（const 方法写 `detail::Edit self(const_cast<State&>(st_));`），**禁止**调用任何自身会再开 Edit 的公开方法（`find`/`replace`/`trim` 等会撞上 `ac_assert(!st.revealed)`）——需要的扫描一律内联。
- 参数是 `ACString` 时先做别名判定，照抄既有模式（inl:419-422）：`if (&x == this) { const ACString copy(*this); return f(copy, …); }`；两个参数互为同一对象时照抄 `replace` 的 `if (&from == &to)` 写法（inl:495-504）。
- `e.reserve(n)` 之后**必须重新取 `e.plain()`**（reserve 先封后搬，inl:549 的注释）。
- 失败语义：变更类 `return false` 且对象原样；`basename`/`dirname` 失败返回空串（同 `substr`）；`join`/`partition`/`rpartition` 用 out 参数 + `bool`，失败时按 `to_acp` 的约定重置 out。
- 新方法一律**不加** `noexcept`、不加 `[[nodiscard]]`（与 `equals`/`find`/`append`/`trim` 一致）；签名全部用 `std::size_t`/`char`，不引入新类型。
- 复用，不另造：`detail::ascii_lower` / `ascii_upper` / `is_ascii_space`（inl:27-40）、`detail::is_utf8_continuation` / `is_utf8_boundary`（nt.h:33/37）、`detail::pool_alloc` / `pool_free_scrubbed`（port.h:47/73）、私有 `assign_utf8`（inl:58）。**不用** `memchr`（cutset 判定写成手写字节循环），不新增任何 include。
- 内核栈预算：新用例每组 12 条、各自 `static __declspec(noinline)`；单条用例里的 `ACString` 数组 ≤ 8 个元素（`sizeof(ACString)` ≈ 104 B）。

### 步骤 1：`include/ac/ACString.inl` — 6 个 detail 助手

加进现有 detail 块（inl:13-40，紧邻 `is_ascii_space`）：

```cpp
inline bool is_ascii_alpha(std::uint8_t b) noexcept;   // (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
inline bool is_ascii_digit(std::uint8_t b) noexcept;   // b >= '0' && b <= '9'

// 正向 / 反向的纯 memcmp 扫描（无码点边界检查，匹配规则与 find() 相同）。
inline std::size_t mem_find(const std::uint8_t* h, std::size_t hn, std::size_t from,
                            const std::uint8_t* n, std::size_t nn) noexcept;
inline std::size_t mem_rfind(const std::uint8_t* h, std::size_t limit,
                             const std::uint8_t* n, std::size_t nn) noexcept;

inline bool cutset_has(const std::uint8_t* c, std::size_t cn, std::uint8_t b) noexcept;  // 字节集合成员判定
// ↑ 后续批次已把它换成 `detail::CutSet`（32 字节栈上位图，查询 O(1)，语义逐字节不变），
//   见 openspec/changes/acstring-fuzz-hardening/plan.md 的「审查后的加固 A4」。

// NT 路径三分：驱动器前缀 / 目录部分 / 末段。
inline void split_path(const std::uint8_t* h, std::size_t hn, std::size_t& drive_len,
                       std::size_t& head_len, std::size_t& tail_len) noexcept;
```

- `mem_find`：`nn == 0` → `from <= hn ? from : npos`；`from >= hn || nn > hn - from` → `npos`；否则 `for (i = from; i + nn <= hn; ++i) if (memcmp(h + i, n, nn) == 0) return i;`。
- `mem_rfind`：`nn == 0 || nn > limit` → `npos`；否则 `for (i = limit - nn + 1; i-- > 0;) if (memcmp(h + i, n, nn) == 0) return i;`。
- `cutset_has`：`for (k < cn) if (c[k] == b) return true;`。三个 cutset 版 trim 共用，避免同一段 8 行循环抄三遍。
- `split_path`：`drive_len = (hn >= 2 && is_ascii_alpha(h[0]) && h[1] == ':') ? 2 : 0`；从 `pn = hn - drive_len` 反向找最后一个 `/` 或 `\`，`head_len` 含尾部分隔符，`tail_len = pn - head_len`。

### 步骤 2：`include/ac/ACString.inl` — 实现（插在 `substr()` 定义之后、`Reveal::bytes()` 之前，即 inl:751 与 inl:762 之间，按下面的分组各加一行 `// --- name ---` 分隔）

#### 2.1 分类谓词（8 个，const，单 Edit，恒不失败）

| 方法 | 语义（全部 ASCII-only、逐字节） |
|---|---|
| `bool is_alpha() const` | 非空且每个字节 ∈ `A-Za-z` |
| `bool is_digit() const` | 非空且每个字节 ∈ `0-9` |
| `bool is_alnum() const` | 非空且每个字节 ∈ `A-Za-z0-9` |
| `bool is_space() const` | 非空且每个字节 ∈ `" \t\r\n\v\f"`（用 `detail::is_ascii_space`） |
| `bool is_lower() const` | 至少 1 个 `A-Za-z`，且无 `A-Z` |
| `bool is_upper() const` | 至少 1 个 `A-Za-z`，且无 `a-z` |
| `bool is_ascii() const` | 每个字节 < 0x80；空串 → `true`（其余谓词空串 → `false`） |
| `bool is_title() const` | 至少 1 个 `A-Za-z`，且每个“词”的首个字母大写、其余字母小写；“词”= 非空白字节的极大连续段（空白 = 六个 ASCII 空白字节） |

`is_lower`/`is_upper`/`is_title` 用 `detail::ascii_lower(b) != b` 判定大写字母、`detail::ascii_upper(b) != b` 判定小写字母；≥0x80 的字节视为“无大小写”，不参与判定也不打断词。

#### 2.2 大小写与填充（const 变更类，单 Edit）

- `bool capitalize()`：`h[0]` 若为 `a-z` 则大写；`h[1..hn)` 全部 ASCII 大写→小写；空串直接 `true`。多字节首字节非字母 → 原样。
- `bool swap_case()`：逐字节，`A-Z` → 小写、`a-z` → 大写，其余不动；恒 `true`。
- `bool title()`：`in_word = false`；遇空白字节 → `in_word = false`；遇 ASCII 字母 → `h[i] = in_word ? ascii_lower(b) : ascii_upper(b), in_word = true`；其余字节不动（也不改变 `in_word`）。即 `"IT'S A TEST"` → `"It's A Test"`（与 CPython 的 `"It'S A Test"` 刻意不同，见步骤 6 文案）。
- `bool zfill(std::size_t width)`：`width <= hn` → `true`；`sign = (hn > 0 && (h[0] == '+' || h[0] == '-')) ? 1 : 0`；`pad = width - hn`；`e.reserve(width)` 失败 → `false`；重新取 `h`；`memmove(h + sign + pad, h + sign, hn - sign); memset(h + sign, '0', pad); e.set_size(width);`。
- `bool ljust(std::size_t width, char pad = ' ')` / `bool rjust(...)` / `bool center(...)`：
  - `const std::uint8_t p = static_cast<std::uint8_t>(pad);` **`p >= 0x80 || width == npos` → `return false`（不改动）** —— 前者拒绝用续字节填充，维持“绝不产出非法 UTF-8”的既有不变量；后者是因为 `Edit::reserve` 内部算的是 `bytes + 1`，`width == npos` 会让它回绕成 0、`want <= capacity` 成立而不分配，随后 `memset`/`memmove` 就越界了。`width == npos` 只能从调用方传进来（既有方法都是「真实长度之和」，到不了 npos），所以在四个填充方法入口显式拒绝，与 `repeat` 的“分配前拒绝”同一风格。`zfill` 同理。
  - `width <= hn` → `true`（无操作）。
  - `ljust`：`reserve(width)` → `memset(h + hn, p, width - hn)` → `set_size(width)`。
  - `rjust`：`reserve(width)` → `memmove(h + (width - hn), h, hn)` → `memset(h, p, width - hn)` → `set_size(width)`。
  - `center`：`marg = width - hn; left = marg / 2;` → 移动后左侧填 `left` 个、右侧填 `marg - left` 个（**多出的一个补在右侧**；与 CPython 的 `left = marg/2 + (marg & width & 1)` 刻意不同，见步骤 6 文案）。
  - 三者都是**字节宽度**，不是字符宽度；空串照常填充。

#### 2.3 cutset 版 trim（3 个重载）+ 前后缀移除 + 重复

- `bool trim(const ACString& cutset)` / `bool trim_left(const ACString& cutset)` / `bool trim_right(const ACString& cutset)`：
  - `&cutset == this` → 拷贝后递归（模式 B）。空 cutset → `true` 无操作。
  - 一个**码点**可被删除 ⇔ 它的每个字节都出现在 cutset 里（字节集合，逐字节 `memcmp`/手写循环判定）。
  - 左扫：`i = 0`；取 `len = 1 + 后续连续 continuation 字节数`（`detail::is_utf8_continuation`）；若 `h[i..i+len)` 全部 ∈ cutset → `i += len`，否则停。
  - 右扫：`j = hn`；回退到最后一个码点的起始 `k`（`while (k > 0 && is_utf8_continuation(h[k-1])) --k; start = k - 1;`）；若 `h[start..j)` 全部 ∈ cutset → `j = start`，否则停。
  - 收尾 `memmove(h, h + i, j - i); e.set_size(j - i);`；`trim` = 两扫都做，`trim_left` 只左、`trim_right` 只右。恒 `true`。
- `bool remove_prefix(const ACString& prefix)` / `bool remove_suffix(const ACString& suffix)`：
  - 别名按模式 B 处理；`prefix.size() > size()` 或 `memcmp` 不等 → `true` 且不改动（**未命中不是失败**，与 `replace` 的未命中返回 `true` 同一约定）；命中则 `memmove` 收尾 + `set_size`。空 affix → `true` 无操作。恒 `true`。
- `bool repeat(std::size_t n)`：
  - `n == 0` → `e.set_size(0); return true;`；`n == 1 || hn == 0` → `true` 无操作。
  - 溢出拒绝：`if (hn > (npos - 1) / n) return false;`（保证 `hn * n + 1` 可表示，且不触发分配）。
  - `e.reserve(hn * n)` → 重新取 `h` → `for (i = 1; i < n; ++i) memcpy(h + i * hn, h, hn);` → `set_size(hn * n)`。

#### 2.4 计数（const）

- `std::size_t count(const ACString& needle, std::size_t from = 0) const`：
  - `&needle == this` → 拷贝后递归。
  - `from > hn` → `0`；`nn == 0` → `hn - from + 1`（CPython 对空 needle 的语义）。
  - 非空：`i = from; while (mem_find(h, hn, i, n, nn) is j) { ++n; i = j + nn; }` —— 非重叠、正向、纯 `memcmp`（与 `find()` 同一匹配规则，不查码点边界）。

#### 2.5 切分 / 合并（调用方缓冲）

统一契约（写进头文件注释）：`out` 为调用方所有，`capacity` 是槽位数；**返回字段总数**，因此 `split(sep, nullptr, 0)` 是一次“量尺寸”调用；返回值 > `capacity` 表示数组只装了前 `capacity` 个字段。`out != nullptr && capacity > 0` 时，调试构建用 `ac_assert` 断言没有任何 `&out[i]` 等于 `this` 或 `&sep`（越界别名是编程错误，不做静默处理）。匹配一律用 `detail::mem_find`/`mem_rfind`（与 `find()` 相同的字节语义）。

- `std::size_t split(const ACString& sep, ACString* out, std::size_t capacity, std::size_t max_split = npos) const`：
  - **sep 非空**（CPython `str.split(sep, maxsplit)`）：`pos = 0; splits = 0;` 循环：若 `splits == max_split` 或 `mem_find(h, hn, pos, n, nn)` 返回 `npos` → 跳出；否则发出字段 `[pos, j)`，`++splits`，`pos = j + nn`。最后发出 `[pos, hn)`（尾随空字段保留：`"a,b,,c,"` → `a b "" c ""`）。`max_split == 0` → 整串一个字段。
  - **sep 为空**（CPython 的空白模式）：循环 `从 i 跳过空白`；若 `i == hn` → 结束；若 `splits == max_split` → 发出 `[i, hn)` 后结束；否则扫到下一个空白字节 `j`，发出 `[i, j)`，`++splits`，`i = j` 继续。`"  a  b  "` → `a b`；`""`/`"   "` → 0 个字段；`max_split == 1` → `a`, `b  `（末字段原样保留尾部空白）。
  - 发出 = `if (out != nullptr && fields < capacity) out[fields].assign_utf8(h + start, len);`（`assign_utf8` 是私有成员，同类的另一个实例可直接调用；`out[i]` 上开的 Edit 与 `this` 的 Edit 作用在不同 State，安全）。
- `std::size_t rsplit(同上签名) const`：切点取**从右数**的最后 `min(max_split, 分离点个数)` 个，字段顺序不变。实现用两遍扫描：
  - 遍 1（只读，反向计数）：sep 非空时 `for (end = hn; k != max_split;)` 反复取 `j = mem_rfind(h, end, n, nn)`、`end = j`，直到 `npos`，得到右到左不重叠的命中数 `k`；sep 为空时反向跳过尾部空白后，重复「回退到词首 → 反向跳过空白」`min(max_split, 词数-1)` 次，记 `first_end` = 停止处的位置。
  - 遍 2（发出）：sep 非空 → 再从 `end = hn` 反向走 `k` 次命中原路，边走边填 `out[k]`、`out[k-1]`……（字段必须从左到右存放，而匹配只能从右往左走，所以写出索引是递减的），最后填 `out[0] = [0, 最左命中点)`，共 `k + 1` 个字段；sep 为空 → 先发 `[首个非空白字节, first_end)`，再正向按词发出后续字段（尾部空白自然被排除）。
  - 结果：`"a,b,,c,".rsplit(",", …, 1)` → `a,b,,c` + `""`；`"a b c".rsplit("", …, 1)` → `a b` + `c`；`"a  b  c".rsplit("", …, 1)` → `a  b` + `c`（字段内部空白原样保留）；`"aaa".rsplit("aa")` → `a` + `""`。
  - **实施修正**：本文件原先写的「遍 2 从 `left` 起正向用 `mem_find` 发完 `used` 个字段」在 `"aaaaa".rsplit("aa")` 这类串上会落到 `mem_find` 返回 `npos` 的分支（右到左的不重叠命中集合与左到右的前缀集合不是同一集合），并且 `"aaa".rsplit("aa")` 会错成 `"" + "a"`。改成上面的索引递减写法后与 CPython 一致（`"aaaaa".rsplit("aa")` → `a`、`""`、`""`）。由此 `split(sep)` 与 `rsplit(sep)` 在**无** `max_split` 时并不无条件相等（`"aaa"` 配 `"aa"`：前者 `"" + "a"`，后者 `a + ""`），这一点由用例 175 钉死。
- `std::size_t split_lines(ACString* out, std::size_t capacity, bool keep_ends = false) const`：按 `bytes.splitlines` 语义，只在 `\r\n` / `\r` / `\n` 处断行（`\v`/`\f` **不是**终止符）；`hn == 0` → 0 个字段；逐段发 `[start, end)`（`keep_ends == true` 时含终止符）；末尾终止符不再产出空字段。`"a\n"` → `a`；`"\n"` → `""`；`"a\n\nb"` → `a`, `""`, `b`；`"a\nb\r\nc\rd"` → `a b c d`。
- `bool partition(const ACString& sep, ACString& head, ACString& tail) const` / `bool rpartition(...)`：
  - `sep.empty()` → `head = *this; tail` 清空；`return false`。
  - `&sep == this` → 拷贝后递归；`ac_assert(&head != &tail)`（两者必须是不同对象）。
  - 命中（`partition` 取第一个、`rpartition` 取最后一个 `mem_find`/`mem_rfind`）：`head = [0, j)`、`tail = [j + nn, hn)`、`return true`；未命中：`head = *this`、`tail` 清空、`return false`。
  - 所有写入都在 Edit 窗口关闭**之后**（先算进两个局部 `ACString`，再 `head = h_local; tail = t_local;`），这样 head/tail 与 `*this`/`sep` 的任何别名都安全。
- `static bool join(const ACString& sep, const ACString* parts, std::size_t count, ACString& out)`：
  - `count != 0 && parts == nullptr` → `out.clear(); return false;`。长度先算：`total = Σ parts[i].size() + sep.size() * (count - 1)`，加法溢出 → `out.clear(); return false;`。
  - `char* buf = static_cast<char*>(detail::pool_alloc(total + 1));` 失败 → `out.clear(); return false;`。逐元素按顺序把 `sep` 与 `parts[i]` 的明文字节拷进 `buf`（每个元素各自开一次 `detail::Edit`，作用域内 `memcpy`，随即关闭；**不要**用 `append()` 逐个拼，那会每次重新分配，O(n²)）。
  - `out.assign_utf8(buf, total)`（私有、一次分配）→ `detail::pool_free_scrubbed(buf, total + 1)` → `return true;`。`count == 0` → 空串、`true`；`count == 1` → 等于 `parts[0]`。
  - 别名：`parts[i]`/`sep` 与 `out` 同对象也安全（先只读入 `buf`，最后才写 `out`）。

#### 2.6 路径分量（const 成员，NT 语义，逐字节）

内部先做一个文件作用域的 `detail::split_path(h, hn, drive_len, head_len, tail_len)` 式纯计算（或等价的局部逻辑），规则固定为：

1. **驱动器前缀**：`hn >= 2 && is_ascii_alpha(h[0]) && h[1] == ':'` → 长度 2，否则 0。**不识别 UNC（`\\server\share`）与设备路径**——这一点必须写进头文件注释。
2. `pn = hn - drive_len`；`i = pn; while (i && h[drive_len + i - 1] != '/' && h[drive_len + i - 1] != '\\') --i;`（`i` = tail 起点，含前的分隔符）
3. `head = [drive_len, drive_len + i)`；若 `head` 非空且不全是分隔符 → 去掉尾部分隔符；`tail = [drive_len + i, hn)`。

- `ACString basename() const` → `tail`（空串表示路径以分隔符结尾，或路径恰好是驱动器前缀）；失败（分配）给空串。
- `ACString dirname() const` → `drive + head`（全为分隔符的 head 保留，如 `"/a"` → `"/"`）。
- `void split_ext(ACString& root, ACString& ext) const`：
  - 令 `L` = `basename()` 在 `*this` 中的区间；在 `L` 内找「不是 L 前导点」的最后一个 `'.'` 的位置 `dot`（即忽略 L 起始处的连续 `.`；`".bashrc"`/`"."`/`".."` → 无可用点）。找不到 → `root = *this, ext` 清空。
  - 找到 → `root = [0, dot), ext = [dot, hn)`。别名：`&root == &ext` 时以 `ext` 后写为准（`ac_assert(&root != &ext)` 更省事——两个 out 都断言不同对象）。
  - 期望值：`"C:\\a\\b.c.d"` → `("C:\\a\\b.c", ".d")`；`".bashrc"` → `(".bashrc", "")`；`"a."` → `("a", ".")`；`"a..b"` → `("a.", ".b")`；`"."`/`".."` → 原样 + 空 ext；`"C:\\a\\b"` → 原样 + 空 ext；`"x/.hidden.txt"` → `("x/.hidden", ".txt")`。

### 步骤 3：`include/ac/ACString.h` — 契约段与声明

1. 顶部契约块补三段（放在现有 "Case folding" 段落之后）：
   - **分类谓词**：`is_*` 全部 ASCII-only（≥0x80 的字节既不算字母/数字，也不算空白；`is_lower`/`is_upper`/`is_title` 要求至少一个 ASCII 字母，空串对除 `is_ascii` 外一律 `false`）。
   - **切分/合并的存储契约**：调用方缓冲、返回字段总数的两遍用法、`out[i]` 不得与 `*this`/`sep` 同一对象。
   - **与 CPython 的刻意差异**（一句话一条）：宽度按**字节**；`title`/`is_title` 的“词”以空白为界（`"IT'S".title()` → `"It's"`）；`center` 多出的填充放在右侧；`count` 匹配与 `find()` 相同（纯字节，不查码点边界）；路径方法只认 `<letter>:` 驱动器前缀，不识别 UNC。
   - IRQL 段落追加一句：本批新增方法只触碰载荷（大结果的分配走 `pool_alloc` → NonPagedPool），因此全部 `<= DISPATCH_LEVEL` 可用；`to_utf8`/`to_utf16` 的 `<= APC_LEVEL` 约束不变。
2. 在 `// --- mutation ---` 段之后、`// --- plaintext scope ---` 之前插入下列声明（原样，含注释分组）：

```cpp
	// --- classification (ASCII-only) ---------------------------------------------------
	bool is_alpha() const;   // non-empty, every byte an ASCII letter
	bool is_digit() const;   // non-empty, every byte 0-9
	bool is_alnum() const;   // non-empty, every byte an ASCII letter or digit
	bool is_space() const;   // non-empty, every byte one of " \t\r\n\v\f"
	bool is_lower() const;   // >= 1 ASCII letter and no ASCII uppercase letter
	bool is_upper() const;   // >= 1 ASCII letter and no ASCII lowercase letter
	bool is_ascii() const;   // every byte < 0x80; the empty string qualifies
	bool is_title() const;   // >= 1 ASCII letter; each whitespace-delimited word starts upper, continues lower

	// --- case, padding, repetition -----------------------------------------------------
	bool capitalize();                        // first byte up if a-z, every later ASCII letter down
	bool swap_case();                         // ASCII letters flipped, everything else untouched
	bool title();                             // whitespace-delimited words title-cased (ASCII only)
	bool zfill(std::size_t width);            // zero pad to `width` bytes, after a leading +/- sign
	bool ljust(std::size_t width, char pad = ' ');
	bool rjust(std::size_t width, char pad = ' ');
	bool center(std::size_t width, char pad = ' ');   // the odd byte of padding goes right
	bool repeat(std::size_t n);               // in place `*this * n`

	// --- trimming against a byte set ---------------------------------------------------
	bool trim(const ACString& cutset);
	bool trim_left(const ACString& cutset);
	bool trim_right(const ACString& cutset);

	// --- affix removal -----------------------------------------------------------------
	bool remove_prefix(const ACString& prefix);   // no-op (true) when absent, like replace()
	bool remove_suffix(const ACString& suffix);

	// --- occurrence counting -----------------------------------------------------------
	std::size_t count(const ACString& needle, std::size_t from = 0) const;

	// --- splitting and joining: caller-owned output storage -----------------------------
	// The return value is the number of fields produced, so `split(sep, nullptr, 0)` sizes
	// the array; more than `capacity` means the result was truncated.
	std::size_t split(const ACString& sep, ACString* out, std::size_t capacity, std::size_t max_split = npos) const;
	std::size_t rsplit(const ACString& sep, ACString* out, std::size_t capacity, std::size_t max_split = npos) const;
	std::size_t split_lines(ACString* out, std::size_t capacity, bool keep_ends = false) const;
	bool        partition(const ACString& sep, ACString& head, ACString& tail) const;   // true iff sep found
	bool        rpartition(const ACString& sep, ACString& head, ACString& tail) const;
	static bool join(const ACString& sep, const ACString* parts, std::size_t count, ACString& out);

	// --- path components (NT separators; no UNC or device-path handling) ----------------
	ACString basename() const;
	ACString dirname() const;
	void     split_ext(ACString& root, ACString& ext) const;
```

### 步骤 4：`src/ac_selftest.cpp` — 用例 146–181

- 插入位置：`AC_RUN(145, "seeded malformed sweep", …)` 的收尾 `}()));`（:2457）之后、`// Case 9: UTF-8 -> UTF-16 -> CP_ACP -> UTF-8 must be a round trip.`（:2459）之前。
- 结构改动：把 `run_cases_133_145` 在用例 145 之后**闭合**（Case 9 块整体剪切走），新增三个组函数 `static __declspec(noinline) void run_cases_146_157(Tally& t_)`、`run_cases_158_169(Tally& t_)`、`run_cases_170_181(Tally& t_)`，Case 9 块**原样**移到最后那个组函数的末尾（保持“Case 9 在最后一个组里”的既有形态）。
- `run_all()`（:2541）在 `run_cases_133_145(t_);`（:2556）之后追加三行调用；`kExpectedCases`（:13）`145` → `181`；组前加一行段注释 `// --- pystring-style methods (146-181) ---`。
- 每组的 12 条用例（`AC_RUN(id, name, expr)`，名字英文唯一，非 ASCII 载荷 `\x` 转义，断言用 `ACString` 比较；数组用例先 `ACString f[8];` 再比较）：

**146–157（分类谓词 + 大小写 + 计数）**
| id | name | 断言要点 |
|---|---|---|
| 146 | `count non-overlapping` | `"aaa".count("aa") == 1`；`"a,b,,c,".count(",") == 4`；`"abc".count("z") == 0` |
| 147 | `count empty needle and from` | `"abc".count("") == 4`；`"ab".count("", 1) == 2`；`"abc".count("", 5) == 0`；`"abc".count("c", 3) == 0` |
| 148 | `is alpha` | `"abc"` true、`"abc1"` false、`""` false、`"\xE4\xB8\xAD"` false |
| 149 | `is digit and alnum` | `"0123"`/`"a9Z"` true、`"12a"`/`"a9 "`/`""` false |
| 150 | `is space` | `" \t\r\n\v\f"` true、`" x"`/`""`/`"\xE4"` false |
| 151 | `is lower and is upper` | `"abc1"` lower true、`"abC"` false、`"123"` 两者 false、`"ABC"` upper true、`"\xE4\xB8\xAD"` 两者 false |
| 152 | `is ascii and is title` | `is_ascii("")` true / `"\x80"` false；`is_title("Hello World")` true、`"It'S"` false、`"A1 B2"` true、`"中文"`/`""` false |
| 153 | `capitalize` | `"hello"` → `"Hello"`；`"hELLO wORLD"` → `"Hello world"`；`"\xE4\xB8\xAD" "abc"`（相邻字面量，否则 `\x` 会吃掉后面的 a/b/c）原样；空串不变且 true |
| 154 | `swap case` | `"aBc1\xE4"` → `"AbC1\xE4"`；`"123"` 不变 |
| 155 | `title whitespace words` | `"hello world"` → `"Hello World"`；`"IT'S A TEST"` → `"It's A Test"`（钉住与 CPython 的差异）；`"12ab cd"` → `"12Ab Cd"` |
| 156 | `title and is title agree` | `t = "Hello World"; t.title(); t.is_title()` true；`"It'S".is_title()` false 且 `"It'S".title() == "It's"` |
| 157 | `zfill` | `"-42"` w6 → `"-00042"`；`"+42"` w6 → `"+00042"`；`""` w3 → `"000"`；`"ab"` w2 不变；`"abc"` w6 → `"000abc"` |

**158–169（填充 / cutset trim / 前后缀 / repeat）**
| id | name | 断言要点 |
|---|---|---|
| 158 | `ljust` | `"ab"` w5 → `"ab   "`；w2 不变；`""` w3 → `"   "` |
| 159 | `rjust` | `"ab"` w5 → `"   ab"`；`""` w3 → `"   "` |
| 160 | `center pads right` | `"ab"` w5 → `" ab  "`；`"a"` w4 → `" a  "`；`"abc"` w6 → `" abc  "`；w1 不变 |
| 161 | `padding refuses a non-ascii pad` | `ljust/rjust/center(5, static_cast<char>(0xAB))` 全部 false 且内容不变；`"ab"` w5 pad `'-'` → `"ab---"` 等（正控） |
| 162 | `trim cutset` | `"xxabcxx".trim("x")` → `"abc"`；`"; a ;".trim(" ;")` → `"a"` |
| 163 | `trim cutset keeps whole code points` | `"x" "\xE4\xB8\xAD" "x".trim("x")` → `"\xE4\xB8\xAD"`；`"\xE4\xB8\xAD" "a" "\xE4\xB8\xAD".trim("\xE4\xB8\xAD")` → `"a"`；`"\xC3\xA9x".trim("\xA9")` 不变（不得劈掉半个码点） |
| 164 | `trim left and right cutset` | `"xxabc".trim_left("x")` → `"abc"`；`"abcxx".trim_right("x")` → `"abc"`；`"xabcx".trim_left("x") == "abcx"` |
| 165 | `trim cutset no-ops` | `"".trim("x")`、`"abc".trim("")`、`"abc".trim("z")` 都 true 且 `to_utf8()` 与 size 不变 |
| 166 | `remove prefix and suffix` | `"hello".remove_prefix("he")` → `"llo"`；未命中 / 空 affix / 超长 affix → true 且不变；`"hello".remove_suffix("lo")` → `"hel"` |
| 167 | `repeat` | `"ab"` n3 → `"ababab"`；n1 不变；n0 → `""`；`"\xE4\xB8\xAD"` n2 → 两遍拼接 |
| 168 | `size edge cases: overflow and relocation` | `ACString u = "ab"; u.repeat(ACString::npos)` 与 `u.repeat(ACString::npos / 2 + 1)` 都 false 且内容仍为 `"ab"`；同一串上 `ljust/rjust/center/zfill(ACString::npos)` 也全 false 且内容不变（`width + 1` 会在分配器里回绕成 0，必须在写之前拒绝）；另取 60 字节 `repeat_char('a', 60)` 载荷（起始内联）对 `ljust(200)/rjust(200)/zfill(200)/repeat(4)` 断言 size 与内容，并断言缓冲区已搬出内联存储（覆盖 `reserve` 先封后搬、必须重取 `e.plain()` 的路径） |
| 169 | `repeat keeps embedded NUL` | `from_utf8("a\0b", 3)` n2 → size 6 且 `to_utf8()` 等于 `std::string("a\0b a\0b", 3+)` 拼接（用 `std::string` 显式长度比较） |

**170–181（切分 / 合并 / 路径）**
| id | name | 断言要点 |
|---|---|---|
| 170 | `split with separator` | `"a,b,,c,"` → 5 个字段 `a b "" c ""`；`split(",", nullptr, 0) == 5`（量尺寸调用） |
| 171 | `split max split` | `"a,b,,c,"` `max_split=1` → `a` + `b,,c,`；`max_split=0` → 整串一个字段 |
| 172 | `split whitespace mode` | `"  a  b  "` → `a b`；`""`/`"   "` → 0 个字段；`"a"` → 1 个 |
| 173 | `split whitespace max split` | `"  a  b  "` `max_split=1` → `a` + `b  `（末字段保留尾部空白） |
| 174 | `split miss and truncation` | `"abc".split(",")` → 1 个字段 `abc`；`"a,b,c".split(",", f, 2) == 3` 且 `f[0]=="a"`、`f[1]=="b"` |
| 175 | `rsplit with separator` | `"a,b,,c,"` `max_split=1` → `a,b,,c` + `""`；不带 `max_split` 与 `split` 同结果；`"aaa".rsplit("aa")` → `a` + `""` |
| 176 | `rsplit whitespace mode` | `"a b c"` `max_split=1` → `a b` + `c`；`"a  b  c"` `max_split=1` → `a  b` + `c`（内部空白保留） |
| 177 | `split lines and keep ends` | `"a\nb\r\nc\rd"` → `a b c d`；`keep_ends=true` → `"a\n" "b\r\n" "c\r" "d"` |
| 178 | `split lines edge cases` | `"a\n"` → `a`；`"\n"` → `""`；`""` → 0；`"a\n\nb"` → `a "" b`；`"a\vb"` → 1 个字段（`\v` 不是终止符） |
| 179 | `partition and rpartition` | `"a=b=c"`：partition → (`a`, `b=c`) 且 true；rpartition → (`a=b`, `c`) 且 true；`"abc"` 未命中 → head == `"abc"`、tail 空、false；空 sep → false |
| 180 | `join` | `join(",", {a,b,c}, 3, out)` → `"a,b,c"`；count 0 → 空且 true；count 1 → 等于该元素；`nullptr,0` → 空且 true；`nullptr,1` → false 且 out 被清空 |
| 181 | `path components` | `basename`：`"C:\a\b.txt"`→`"b.txt"`、`"C:\a\"`→`""`、`"C:"`→`""`、`"a/b"`→`"b"`；`dirname`：`"C:\a\b.txt"`→`"C:\a"`、`"C:\a\"`→`"C:\a"`、`"C:"`→`"C:"`、`"/a"`→`"/"`、`"a"`→`""`；`split_ext`：`"C:\a\b.c.d"`→(`"C:\a\b.c"`, `".d"`)、`".bashrc"`/`"."`/`".."`→原样 + 空 ext、`"a."`→(`"a"`, `"."`)、`"a..b"`→(`"a."`, `".b"`)、`"C:\a\b"`→原样 + 空 ext。（源码里路径写作 `"C:\\a\\b.txt"`。） |

- 不新增文件级 helper：数组比较写在各 case 内的小 lambda 里；`no_plaintext_in` 本批用不上。
- 若某条新用例暴露库的真缺陷：**修库 + 保留断言**（沿上一批的约定）。

### 步骤 5：计数与语义文案同步

- `src/ac_selftest.cpp:127` 注释里的 `145` → `181`；`src/DriverMain.cpp:16` 注释里的 `145` → `181`。
- `AGENTS.md`：:93 `single 145-case suite`、:127 `Case ids 1–145`、:130 `total=145` → 181。
- `README.md`：:40（目录表 `145 条自测`）、:97（示例汇总 `passed=145 … total=145`）→ 181；「使用」章节加一段新方法族示例（split/join 的调用方缓冲用法），「约束与语义」章节补三条：分类谓词 ASCII-only、`title`/`center` 与 CPython 的差异、路径方法不识别 UNC。
- `README.en.md`：:53、:113 同样改 181，并同步同样两段说明。

### 步骤 6：`openspec/changes/acstring-pystring-methods/`

新建目录，放入 `plan.md`（内容 = 本文件，标题与 `total=` 期望改为 181）+ 三个 0 字节脚手架 `design.md`、`proposal.md`、`tasks.md`（与既有三个批次一致）；`README.md`/`README.en.md` 的「仓库文档」清单加上这个目录。

## Critical files & anchors

| 文件 | 位置 | 为什么 |
|---|---|---|
| `include/ac/ACString.h` | 契约块 ~28-40（折叠/失败/IRQL 段）、声明插入点 = `// --- mutation ---` 段之后（`substr` 声明后、`// --- plaintext scope ---` 前） | 公开签名与语义契约，本批的对外面 |
| `include/ac/ACString.inl` | detail 助手块 13-40；实现插入点 = `substr` 定义结束后（~751）到 `Reveal::bytes()` 定义（~762）之间 | 全部实现；`Edit` 语义与 `reserve` 重取 `plain()` 的规则都在这 |
| `src/ac_selftest.cpp` | :13 `kExpectedCases`；:2457-2459 插入锚点；:2535 组函数闭合；:2541/2556 `run_all`；:127 注释 | 用例与计数不变量 |
| `openspec/changes/acstring-pystring-methods/plan.md` | 新建 | 仓库规定设计/验证文档的落点，`total=` 期望随 `kExpectedCases` 同批 |
| `README.md` / `README.en.md` | :40/:97 与 :53/:113 | 用户可见的用例数与语义说明 |

## Verification

前置：在仓库根 `E:/Project/NetEase/TestProject/TestACString`；先跑一次基线（已完成，记录用）：`./x64/Release/TestACStringExe.exe` → `[ACString] cases passed=145 skipped=0 failed=0 total=145`，exit 0。

1. Debug 全链路：`cmd /c Build.cmd Debug` → `./x64/Debug/TestACStringExe.exe` → 退出码 0，末两行
   `[ACString] cases passed=181 skipped=0 failed=0 total=181`、`[ACString] exit failed=0`（id=9 若被 skip 则 `passed=180 skipped=1`）。任一 `FAIL` → 按「修库不弱化断言」处理。
2. Release 同样跑一遍：`cmd /c Build.cmd Release` → `./x64/Release/TestACStringExe.exe`（同上期望）。
   > **历史：** 上面两行的 `total=181` 是本批交付当时的总数。`acstring-fuzz-hardening` 批次随后把
   > `kExpectedCases` 提到 **193**，Debug/Release 的期望值现在是
   > `[ACString] cases passed=193 skipped=0 failed=0 total=193`；引用本文件时不要再用 181 当现状。
3. 内核侧编译证明：上面两步的 MSBuild 已产出 `x64\<Cfg>\TestACString.sys`；`TestACStringExe.exe` 与 `.sys` 共用一个 selftest TU，因此新方法/新用例在内核配置下也通过编译与链接（`std::string`/STL 使用面不变）。手工装载（`sc create/start`）可选，需要 `testsigning`。
4. `powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-header-only.ps1` → 退出 0，输出 OK 行（新方法在未定义 `AC_ENABLE_SELFTEST` 时仍可编译；不新增隐式转换，探针脚本不改）。
5. `powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-reveal-guard.ps1` → 退出 0（Reveal 契约未被新方法破坏）。
6. `powershell -ExecutionPolicy Bypass -NoProfile -File tools\verify-cipher.ps1 -Binary "x64\Release\TestACString.sys,x64\Release\TestACStringExe.exe" -Manifest tools/secret-literals.txt -Sources src` → 退出 0（新用例的英文用例名走 `ACSTR()`，二进制里仍无明文字面量；`-Sources` 正控仍命中）。
7. 风险点对应的专项断言已在用例内钉死：切分语义（170-176）、`reserve` 后重取 `plain()`（157/159/160/167 都会走 reserve 路径）、多码点 cutset 不劈码点（163）、溢出拒绝（168）、别名安全（166/179/180 各自用同对象参数）。

## Assumptions & contingencies

- A1（已定，非待定）：不引入 `<vector>`/`<algorithm>`；`split`/`join` 走调用方缓冲。若实施时发现调用方缓冲写法在某处必须依赖 STL → 停下来回到本文件的形态，不要偷偷改成 vector。
- A2：若某条新用例暴露库的真缺陷（例如 `Edit` 双开、边界判定）→ 修库并保留断言，不删用例、不放宽期望。
- A3：若某条用例触发了内核栈预算告警（`noinline` 组函数栈帧过大 / bugcheck `0x7F`）→ 把该组再拆成两个 12 条以内的组函数并同步组名区间与 `run_all` 调用，用例 id/数量不变（`kExpectedCases` 仍是 181）。
- A4：若内核 `.sys` 编译因某个 helper 失败（例如此处未预见到的 CRT 依赖）→ 改用手写字节循环/`memcpy` 实现，不新增 include、不引入 Musa 之外的东西。
- A5：`center` 与 `title` 的 CPython 差异是**刻意**的（多出的填充放右侧；词以空白为界），已在头文件与 README 写明并用 155/156/160 钉死；不要为了“对齐 Python”改实现或改期望。
