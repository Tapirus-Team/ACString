# ACString fuzz 硬化批次（id 182–193）

## Context

`ac_selftest.cpp` 原有 181 条用例（1–181），全部是「定向期望值」风格：给定输入、断言输出。这
种写法对**语义**很有效，但对「任意字节 × 任意参数」下的**不变量**（越界、回绕、产出非法
UTF-8、密文纪律、有界性）覆盖是点状的。本批新增 12 条 fuzz 用例（182–193），把上一批
（146–181）新增的 pystring 风格方法压到随机 + 定向的畸形语料上，并用一份独立参考实现做差分对拍。

产物：
- `src/ac_selftest.cpp`：语料生成器、独立参考实现、不变式探针、12 条用例，`kExpectedCases` 181 → **193**。
- 计数与文案：`AGENTS.md`（三处）、`README.md` / `README.en.md`（各两处）、`src/DriverMain.cpp` 注释、
  `openspec/changes/acstring-pystring-methods/plan.md` 的历史 `total=` 注记。
- 本目录（`plan.md` + 三个 0 字节脚手架）。

与库的关系：本批**不改库**（默认）。唯一例外是 fuzz 命中真缺陷时的修库——本次确实命中过一处
（见「已发现并回退的问题」），最终按协调结论保持库现状，仅记录为文档口径问题。

## 不变量清单（本批断言用的名字）

对每个载荷、每次方法调用之后：

| 名字 | 内容 |
|---|---|
| INV-A | 返回 false 的方法，载荷逐字节不变（`equals` 比对，不分配） |
| INV-B | `!Peek::revealed(x)` 且 `Peek::key(x) != 0` |
| INV-C | `Peek::byte_len(x) == x.size() + 1` 且 `x.to_utf8().size() == x.size()` |
| INV-D | 未被写入的 out 槽位保持调用前的哨兵值（`out[capacity]` 也是哨兵） |
| INV-E | `size()` 放得进缓冲（`Peek::byte_len(x) <= Peek::capacity(x)`） |
| INV-F | **合法**输入下每个产出字段/部件自身是合法 UTF-8 |

INV-C / INV-E 一律**先于** `to_utf8()` 判定：扫描回绕出来的长度如果直接交给分配器，测试本身就
会以 `SIZE_MAX` 分配的形态失败（Debug 下是 `std::length_error` → `terminate`），那样掩盖的是
库缺陷。

## 语料

- **畸形语料**（`fuzz_malformed_payload`）：case 145 的四分支字节混合（ASCII / 前导 `0xC0+` /
  续字节 `0x80+` / 3–4 字节前导 `0xE0+`，长度 1–48），前 12 个 `iter` 换成定向形状
  （`FuzzShape` 字节数组，避免十六进制转义吞字符）：空串、`"a\0b"`、`"\0\0\0"`、`"\x80"`、
  `"\x80\x81\xBF"`、`"\xC0"`、`"\xC0\xAF"`（overlong）、`"\xE4\xB8"`（截断 3 字节）、
  `"\xF0\x9F\x98"`（截断 4 字节）、`"\xFF\xFE"`、`"\xE4\xB8\xAD"`（U+4E2D，合法）、
  `"\xF0\x9F\x98\x80"`（U+1F600，合法）。
- **ASCII 语料**（`fuzz_ascii_payload`）：空串、`"a"`、`","`、`",,"`、`"   "`、`"a,b,,c,"`、
  `"ab,ab,,ab,"`、`"  a  b  "`、63/64/65 个 `'a'`（正好跨 64 字节内联边界）、`"a\tb\rc\nd"`，
  之后是 0–23 字节的 LCG 文本，字母表以分隔符为主。
- 生成器与 case 145 完全相同（`state = state * 1664525u + 1013904223u; return state >> 16;`，
  固定种子），无 `rand`/时钟/线程/文件/未初始化内存，两个宿主逐字节相同。

## 用例与族

| id | 名字 | 族 | 断言要点 |
|---|---|---|---|
| 182 | malformed payload method invariants | F1 | 64 个载荷 × 每个新方法（参数同源 LCG 派生），逐调用查 INV-A…E；ASCII 载荷额外查「产出保持 ASCII」；谓词与字节级参考逐位对拍 |
| 183 | directed shapes classify and stay valid | F1 | 定向形状；三只「不发明字节」（大小写族允许 A–Z/a–z，填充族允许 pad 字母表，裁剪族不允许新字节）；INV-F（合法载体 + ASCII 参数）；纯续字节 × 单字节 cutset 的四个形状、cutset 为**字节集合**（乱序同集）、256 字节全集 cutset、半码点 sep 的 split/rsplit |
| 184 | differential split rsplit count | F2 | `split`/`rsplit` × sep ∈ {`""`,`","`, `",,"`, `"ab"`} × `max_split` ∈ {0,1,2,npos} 对拍独立参考；`count` 对拍闭式/扫描参考；INV-D 哨兵（含 `out[capacity]`）与截断前缀 |
| 185 | differential padding and repeat | F2 | `ljust`/`rjust`/`center`/`zfill`/`repeat` 对拍 `std::string` 参考；pad ∈ {`' '`,`'-'`,`'0'`,`'\0'`}；63/64/65 × {n, n+1, 64, 65, 200} 的内联↔池边界 |
| 186 | differential affix and partition | F2 | `remove_prefix`/`remove_suffix`/`partition`/`rpartition` 对拍参考（含未命中/空 affix/超长 affix） |
| 187 | split join round trip and trim algebra | F3 | `join(sep, split(s, sep)) == s`；`trim` 幂等、不增长；`trim_left∘trim_right == trim == trim_right∘trim_left`（畸形载荷同上） |
| 188 | padding algebra on malformed bytes | F3 | 畸形载荷上填充的代数式：长度 = max(w, n)、原字节按序保留、填充字节全等于 pad；`zfill` 的符号位；`repeat` n 份拼接 |
| 189 | partition and path algebra | F3 | `h + sep + t == s`（未命中则 `h == s && t.empty()`）；`dirname`/`basename` 与 `dir + sep + name` 的重建；`split_ext` 的 `root + ext == s` 与 ext 首字节为 `.` |
| 190 | split lines algebra | F3 | 字段与手写扫描一致；`keep_ends` 时 `join("", fields) == s`；否则等于删掉全部终止符的串 |
| 191 | self aliasing battery | F3 | 自别名矩阵：`x.trim(x)`/`x.trim_left(x)`/`x.trim_right(x)`→空、`x.count(x)==1`、`x.split(x,…)`/`x.rsplit(x,…)`→2 个空字段（空载荷→0，切空白模式）、`x.remove_prefix(x)`/`x.remove_suffix(x)`→空、`x.partition(x,…)`/`x.rpartition(x,…)`→头尾皆空、`join(x,&x,1,x)` 不变、`split_ext(x,ext)`；`head == *this`、`ext == *this` 与「先拷贝再调用」的结果逐字段比对 |
| 192 | cipher discipline sweep | F4 | 24 字节随机唯一 needle；构造→增长（内联→池）→收缩（重封更大 span）→再增长→拷贝→移动→大幅收缩，每步查 INV-B 且 `no_plaintext_in`（对象存储 + 整块 payload）；每次 Edit 之后 key 必变、拷贝 key 不同 |
| 193 | bounded widths and truncated sizing | F5 | `repeat`/`ljust`/`rjust`/`center`/`zfill` 在 `npos`、`npos/2+1`、`npos-1` 处拒绝且内容/容量不变（拒绝不得分配）；非 ASCII pad 在改动前就被拒；量尺寸调用（`nullptr`/`capacity == 0`）不写内存；内嵌 NUL 载荷；`split_lines` 尺寸一致性 |

栈预算：每条用例的表达式都是一行 `return fuzz_xxx();`，所有扫描放在各自的
`static __declspec(noinline)` 助手函数里，组函数 `run_cases_182_193` 的帧只装 12 个 `ACSTR()`
临时量。实测（`dumpbin /disasm` 内核 TU 的 `ac_selftest.obj`，Debug）：组函数帧 **2720 B**
（对照旧组 `run_cases_170_181` 2096 B），最大的助手帧 **3720 B**（`fuzz_diff_split`），其余
助手 792–3496 B；最深调用链 ≈ **6.4 KB**，占内核线程 24 KB 栈的约 1/4（用户态 Release 下组帧
1848 B、最大助手帧 3384 B，更小）。助手内同时存活的 `ACString` 控制在 ~8 个。

## 独立参考实现（F2 的真 oracle）

`ref_split` / `ref_rsplit` / `ref_lines` / `ref_count` / `ref_ljust` / `ref_rjust` / `ref_center` /
`ref_zfill` / `ref_classify`：用 `std::string` 自身的 `find`/`rfind`/`substr` 表达文档语义，
不重演库里的下标算术；`ref_rsplit` 的空白模式用「先数词数、再折算首个字段保留几个词」的索引
表述，而不是库里的回退循环。合约一致（返回字段总数、填充 `out[0..min(count,cap))`），所以比对是
「计数相等 + 前 min(count,cap) 个逐字段相等」。

## 验证

1. `cmd /c Build.cmd Debug`（全量用 `/t:Rebuild /m:1`，`/m` 配 Rebuild 会在 exe 项目撞
   `vc145.pdb` 并发写）→ `./x64/Debug/TestACStringExe.exe` → 退出码 0，末两行
   `[ACString] cases passed=193 skipped=0 failed=0 total=193`、`[ACString] exit failed=0`。
2. Release 同样一遍；`x64\Debug\TestACString.sys` 与 `x64\Release\TestACString.sys` 都要重新产出，
   两配置 0 警告（内核 `/W4 /WX`）。
3. 三个门依次退出 0：`tools\verify-header-only.ps1`、`tools\verify-reveal-guard.ps1`、
   `tools\verify-cipher.ps1 -Binary "x64\Release\TestACString.sys,x64\Release\TestACStringExe.exe"
   -Manifest tools/secret-literals.txt -Sources src`。
4. **判别力证明（变异测试）**：临时把库改错 → 构建 → 运行 → 记录**恰好哪些**用例 FAIL → 还原 →
   再跑全绿。本批做了三次：
   - M1（F1）：`count` 的 `from > hn` → `from >= hn`。失败集合 = {182,183,184,191}，**全部是新用例**，
     无一条旧用例失败（旧套件根本没有 `from == size` + 空 needle 这个组合）。
   - M2（F2/F5）：`split` 的 `fields < capacity` → `fields <= capacity`。失败集合 = {174（旧）, 184, 193}，
     即新用例独立地也抓到了这次「多写一个槽位」。
   - M3（历史缺陷形状）：`trim_right` 的 `(k > 0) ? (k - 1) : 0` → `k - 1`。结果不是 FAIL 而是
     **进程中止**：越界写把栈帧改成垃圾，Debug 版的 `/RTC` 栈检查在 158–169 组内 `_RTC_StackFailure`
     → `abort`（exit 3），后续用例根本没机会跑。结论：这类内存安全回归的「失败模式」是崩溃，
     断言的价值在于别的不变量（INV-A…E），而不是更好看的失败信息。
5. 迭代量与 case 145 同量级：182 的 64 个载荷、183 的 24 个、184 的 20 载荷 × 4 sep × 4 max_split、
   其余每条 ~16–24 个载荷；Debug 全量运行（含 181 条旧用例）在秒级。

## 已发现并回退的问题（重要，写进历史）

fuzz 抓到一处**真缺陷**：`remove_prefix` / `remove_suffix` 命中非码点对齐的 affix 时会劈开多字节
序列，合法输入产出非法 UTF-8（实测 `"\xE4\xB8\xAD".remove_suffix("\xAD",1)` → `"\xE4\xB8"`）。
我按流程修了库（命中点要求 `is_utf8_boundary`，否则视为「不存在」），随后协调方裁决**回退**：
上一批 `acstring-pystring-methods` 的 plan 明确把这两个方法定义为**纯字节**语义（`memcmp` 命中即
删，无对齐条件），改语义属于跨批次的规格变更，不该由本批单方面做。因此：

- 库恢复到上一批的状态（`.inl` 的 diff 仍只有本批之前的那 2 个 hunk）。
- 本批的 INV-F 只在**当前内容**本身合法时施加（畸形 affix 后的内容按「调用方违约即
  garbage-in-garbage-out」处理，不施加 INV-F）——F1 的探针本来就只看 INV-A…E。
- 当时的**文档口径**缺口已由「审查后的加固 B4」补上（`ACString.h` 顶部写明「绝不产出非法
  UTF-8」以操作数合法为前提，README 中英各一条）。**此处没有遗留动作项。**
- 维护方最终确认**保持字节语义**，不再翻案。除「改语义属跨批 spec 变更」这条流程理由外，实质
  理由是：
  1. 分歧区只在**操作数已经非法**时可达 —— 合法序列的首字节 ∈ {`<0x80`, `≥0xC2`}，续字节是
     `0x80–0xBF`，两者不相交，所以与合法 affix 的字节匹配必然落在码点边界上；合法区里两种语义
     一字不差。
  2. **全族一致**：`find`/`count`/`split`/`rsplit`/`partition`/`rpartition` 都按字节匹配
     （`"中".split(from_utf8("\xAD",1))` 同样产出两个非法字段）。只硬化 `remove_*` 会让同一类
     非法操作数出现两套策略；连带硬化 `split` 又会动已文档化、已对齐 CPython 的切分语义。
  3. **边界拒绝没有错误通道**：返回 `bool` 已被「命中/未命中」占用，拒绝也只能返回 `true`，
     调用方无法区分「affix 没对齐」与「没有这个后缀」，等于把调用方错误静默吞掉；字节语义至少
     让后果可观察（结果是非法 UTF-8，下游校验器抓得到）。
- **翻案条件**（满足其一才重新讨论）：库引入已校验的输入入口（例如 `from_utf8_checked`）；或实测
  到调用方确实在传非对齐 affix（而非理论上的违约）。在那之前，若调用方不能容忍非法结果，应在
  自己那侧校验 affix，而不是让库猜。
- 审查方（DeepSecurityReview）独立复核了该修复并判定正确、无回归，但同样认可「按规格回退」
  的裁决；两边报告以本文件的结论为准。

## 无法在自测里确定性覆盖的方向

- **并发/时序**：`next_key()` 的 interlocked 计数器只保证实例间密钥不同，不构成线程安全承诺；
  `ACString` 明确不可重入、不可多 CPU 同时访问。自测是单线程顺序执行，无法覆盖竞态。
- **分配失败注入**：用户态 `HeapAlloc` / 内核 `ExAllocatePool2` 没有确定性的「第 N 次分配失败」
  钩子。本批只能覆盖**尺寸本身不可满足**的失败路径（`npos` 系拒绝、`ljust(npos-1)` 让分配器
  自己拒绝），无法覆盖「正常尺寸但分配失败」时 `assign_utf8` 静默置空、`split` 计数与实际存储
  不一致等行为。
- **内核侧运行**：`.sys` 只做到编译+链接证明（与本批之前的批次相同口径），没有 `sc create/start`
  装载执行（需要 `testsigning` 与一次重启环境），所以内核栈预算、IRQL、`DbgPrint` 输出路径都只有
  编译期证据。
- **超大分配**：真的分配 2 GB 级别的 buffer 不在自测预算内（会把 24 KB 内核线程栈之外的系统
  资源也拉进来），只能验证「拒绝发生在分配之前」。
- **Poison 检测**：没有 ASan / PageHeap 级别的越界检测；本批的越界覆盖依赖「哨兵槽 + 值不变」
  与「容量/长度自洽」这两类可观察信号，纯读型越界（读前一个字节但不影响结果）抓不到。

## 审查后的加固（A1–A4 / B1–B6）

第二轮深度审查（Critical 0 / Major 0 / 5 Minor / 4 Nit）之后落地的一批防御性加固与契约收口。
改动只落在 `include/ac/detail/state.h`、`include/ac/ACString.inl`、`include/ac/ACString.h`、
`src/ac_selftest.cpp`、`README.md` / `README.en.md`：**不新增用例、`kExpectedCases` 保持
193、不改任何既有期望值**（155/156 只在既有 lambda 体内加断言）。

### 代码（4 处）

| 编号 | 位置 | 改动 | 判定 |
|---|---|---|---|
| A1 | `include/ac/detail/state.h:65-71` | `Edit::reserve` 开头拒绝 `bytes == (std::size_t)-1`：`ac_assert(false)` + `return false`，堵住 `bytes + 1` 回绕成 0、容量检查假通过却不分配 —— 当初 `zfill(npos)` Critical 的同一源头，现在堵在唯一咽喉点 | 纯防御，**无行为变化**：四个宽度方法（`zfill`/`ljust`/`rjust`/`center`，inl:1029 / 1055 / 1078 / 1102）与 `repeat` 的溢出检查都在调用上自守 |
| A2 | `include/ac/ACString.inl:1699-1703` | `join` 在 `total == 0` 时直接 `out.assign_utf8(nullptr, 0)` 返回 `true`，不再走 `pool_alloc(1)` | **行为变化（有意）**：空 join 不再可能因分配失败返回 `false`，与「count == 0 → 空串且 true」的既有契约一致；`assign_utf8` 对 `bytes == 0` 不解引用指针 |
| A3 | `include/ac/ACString.inl:85-89` | `mem_rfind` 的空 needle 返回 `npos` 约定写成注释，early-return 分支加 `ac_assert(nn != 0)` | **无行为变化**（`nn == 0` 仍返回 `npos`），只把写错调用方的 bug 提前到 debug 断言 |
| A4 | `include/ac/ACString.inl:49-67`（新 `detail::CutSet`）+ 三个 trim 的 4 处查表点 | cutset 成员判定从每次线性扫 O(cn) 换成 32 字节栈上位图 O(1)，`trim`/`trim_left`/`trim_right` 由 O(hn·cn) 降到 O(hn + cn)（64 KB × 64 KB 原本是 DISPATCH_LEVEL 下数秒的 CPU）；已无引用的 `cutset_has` 删除 | **语义逐字节不变**（256 位对 256 个字节值是精确成员判定），等价性见下 |

### 契约与文档（6 处，措辞见 hardening wave brief）

| 编号 | 位置 | 改动 | 判定 |
|---|---|---|---|
| B1 | `include/ac/ACString.h:49-54` | 写明 split/join 输出槽的别名前置条件（`&out[i] != this`、`&out[i] != &sep`、`&head != &tail`、`&root != &ext`）：debug 是断言；release/内核 free build 断言被编译掉，违约会在活着的 Edit 上开第二个 Edit → 双重加密、载荷变垃圾 | 文档口径变化；断言本身早已存在（inl:1403-1404 / 1466-1467 / 1475-1476 / 1567 / 1598 / 1632 / 1776） |
| B2 | `include/ac/ACString.h:83-89` | failure semantics 补三条：partition/rpartition 失败时**仍写** `head = *this` 并清空 `tail`（空 sep 与未命中两条路径都如此）；`join()` 失败清空 `out`；split 族某字段 OOM 时该字段置空但仍计入返回总数 | 文档口径变化（逐条与实现核对过） |
| B3 | `include/ac/ACString.h:77-80` | 「Mutators 返回 false 且对象原样」收窄为「**明文载荷与 size** 原样」：Sealing 不在承诺内 —— 每次 Edit（含 `find()` 这类 const 方法开的那次）退出时都装一把新 key（`detail/state.h`），密文字节与 key 可能变 | 文档口径变化；这是 INV-A（以明文比对判定「未改动」）的正式口径 |
| B4 | `include/ac/ACString.h:17-22`、`README.md:153`、`README.en.md:195-197` | 「绝不产出非法 UTF-8」补上前提**操作数合法**：按字节匹配的族（split/rsplit、partition/rpartition、remove_prefix/remove_suffix、count、find）逐字节比对，畸形操作数可能匹配到码点边界之外；合法操作数（不会以续字节开头）不可能错位 | 文档口径变化；即上文 `remove_prefix`/`remove_suffix` 反向取证点的最终口径 |
| B5 | `include/ac/ACString.h:65`、`README.md:152`、`README.en.md:188-190` | `title()`/`is_title()` 的词内非字母既不开启也不结束词，`"a1b".title()` 是 `"A1b"` | 文档口径变化（行为早已如此） |
| B6 | `src/ac_selftest.cpp:4577-4595` | 用例 155 加 `"a1b"` → `"A1b"`；用例 156 加 `"A1b".is_title()` 为 true、`"a'b".title()` == `"A'b"` | 不新增 id、`kExpectedCases` 仍 193、既有期望未改 |

### A4 等价性证明（位图 vs 线性扫法）

把三个 trim 函数临时换回 A4 之前的线性 `cutset_has` 扫法（同一份代码，只换查表实现），
Debug 重建后运行：

```
[ACString] cases passed=193 skipped=0 failed=0 total=193
[ACString] exit failed=0
```

与位图版（Debug / Release 两配置均 `passed=193 skipped=0 failed=0 total=193`）**计数完全一致**，
覆盖全部 trim 用例（162–165、183、187）与 fuzz 覆盖；随后换回位图并重新全量重建复验。

### 加固后的验证

1. `cmd /c Build.cmd Debug` / `cmd /c Build.cmd Release`：rc=0；另做 `-t:Rebuild ... -m:1`
   两配置全量重建，均 `0 个警告 / 0 个错误`（内核 `/W4 /WX`）。
2. `./x64/Debug/TestACStringExe.exe`、`./x64/Release/TestACStringExe.exe`：均
   `passed=193 skipped=0 failed=0 total=193`、`exit failed=0`、rc=0。
3. 三个门：`verify-header-only.ps1`、`verify-reveal-guard.ps1`、
   `verify-cipher.ps1 -Binary "x64\Release\TestACString.sys,x64\Release\TestACStringExe.exe"
   -Manifest tools/secret-literals.txt -Sources src` 全部 rc=0（新用例英文名走 `ACSTR()`，
   二进制 `hits = 0`，`-Sources` 正控仍命中）。
