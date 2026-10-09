// ACString self-test.  Compiled into both TestACString.sys (kernel) and TestACStringExe.exe
// (user mode) from this single file; only allocation and logging differ between the two.
//
// Logging rules (see ac_selftest.h): case numbers and ACSTR() names only, never a
// stringified expression, so no sensitive literal can leak into the binary through the
// test harness itself.
#include "ac_selftest.h"

namespace {

// Cases are counted, not trusted: an early return or a deleted AC_RUN would otherwise show up
// only as a smaller total that still says failed=0.
constexpr int kExpectedCases = 193;

// The two manifests secrets exist in three forms in this file:
//   * the full text, only ever as an argument of ACSTR(...) - encrypted at compile time;
//   * split fragments, used to rebuild the same value at run time.  The fragments are never
//     contiguous in the image, so verify-cipher.ps1 finds no plaintext occurrence while the
//     test still exercises the real runtime construction path.
const char    kAnsiSecretHead[] = "MUSA_ACSTRING_SECRET_";
const char    kAnsiSecretTail[] = "LITERAL_7f3a";
const wchar_t kWideSecretHead[] = L"MUSA_ACSTRING_SECRET_WIDE_";
const wchar_t kWideSecretTail[] = L"9c41";

std::string ansi_secret_runtime()
{
	std::string s(kAnsiSecretHead);
	s += kAnsiSecretTail;
	return s;
}

std::wstring wide_secret_runtime()
{
	std::wstring s(kWideSecretHead);
	s += kWideSecretTail;
	return s;
}

std::string repeat_char(char c, std::size_t n) { return std::string(n, c); }

// True while the payload still lives in the object's inline storage (EncBuffer has no
// accessor for this; the address comparison is enough for a self-test).
bool buffer_is_inline(const ac::ACString& s)
{
	const std::uint8_t* base = reinterpret_cast<const std::uint8_t*>(&s);
	const std::uint8_t* p    = ac::detail::Peek::bytes(s);
	return p >= base && p < base + sizeof(ac::ACString);
}

// `needle` must be >= 16 distinctive bytes: a shorter or repetitive pattern could match pool
// garbage that has nothing to do with this instance.
//
// Scans the instance's own storage (which includes the inline array an inline -> pool
// promotion abandons) and the whole payload block, not just the live payload: after a shrink
// the bytes past the new length were decrypted too, and they must be re-encrypted as well.
bool no_plaintext_in(const ac::ACString& s, const std::string& needle)
{
	const std::uint8_t* obj_lo = reinterpret_cast<const std::uint8_t*>(&s);
	const std::uint8_t* obj_hi = obj_lo + sizeof(ac::ACString);
	const std::uint8_t* buf    = ac::detail::Peek::bytes(s);
	const std::size_t   cap    = ac::detail::Peek::capacity(s);

	for (std::size_t i = 0; i + needle.size() <= sizeof(ac::ACString); ++i) {
		if (memcmp(obj_lo + i, needle.data(), needle.size()) == 0) {
			return false;
		}
	}
	for (std::size_t i = 0; i + needle.size() <= cap; ++i) {
		const std::uint8_t* p = buf + i;
		if (p >= obj_lo && p + needle.size() <= obj_hi) {
			continue; // already covered by the object scan
		}
		if (memcmp(p, needle.data(), needle.size()) == 0) {
			return false;
		}
	}
	return true;
}

// 57: the stored bytes must not equal the plaintext they were built from.
bool cipher_differs_from_plain()
{
	const ac::ACString  s = ACSTR("MUSA_ACSTRING_SECRET_LITERAL_7f3a");
	const std::string   plain = ansi_secret_runtime();
	const std::size_t   n     = ac::detail::Peek::byte_len(s);
	if (n != plain.size() + 1) {
		return false;
	}
	return memcmp(ac::detail::Peek::bytes(s), plain.data(), plain.size()) != 0;
}

// 58: re-sealing must install a different key every time.
bool key_rotates()
{
	ac::ACString        s  = ACSTR("key rotation");
	const std::uint64_t k1 = ac::detail::Peek::key(s);
	{
		ac::ACString::Reveal r = s.reveal();
		if (r.size() != 12 || memcmp(r.bytes(), "key rotation", 13) != 0) {
			return false;
		}
	}
	const std::uint64_t k2 = ac::detail::Peek::key(s);
	return k1 != k2 && k1 != 0 && k2 != 0 && s.to_utf8() == "key rotation";
}

// --- fuzz corpus, independent reference and probe (cases 182-193) --------------------------
//
// The generator is case 145's: two constants, a fixed seed, and no rand(), clock, thread, file
// or uninitialised memory, so both hosts sweep byte for byte the same payloads.  The reference
// functions exist so that the differential cases compare two *independent* implementations
// rather than the library against itself: they are written against the documented behaviour and
// search with std::string's own find/rfind, so a slip in ACString's index arithmetic cannot be
// mirrored in them.

inline std::uint32_t fuzz_next(std::uint32_t& state) noexcept
{
	state = state * 1664525u + 1013904223u;
	return state >> 16;
}

inline bool fuzz_is_space(char c) noexcept
{
	const unsigned char b = static_cast<unsigned char>(c);
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f';
}

// A separator or cutset built from ASCII bytes can only meet a multi-byte sequence at a code
// point boundary, which is what makes INV-F applicable to the fields it produces.
inline bool fuzz_is_ascii(const std::string& s) noexcept
{
	for (std::size_t i = 0; i < s.size(); ++i) {
		if (static_cast<unsigned char>(s[i]) >= 0x80u) {
			return false;
		}
	}
	return true;
}

// Directed shapes are byte arrays, not string literals, so that a hex escape can never swallow
// the character after it.
struct FuzzShape {
	unsigned char bytes[8];
	std::size_t   len;
};

// Twelve shapes the four-way random byte mix reaches only by accident: the empty payload,
// embedded NULs, a pure continuation run, an isolated lead byte, an overlong pair, a truncated
// 3- and 4-byte sequence, stray 0xFF, and two well-formed controls that the "valid in, valid
// out" invariant needs.
static const FuzzShape kFuzzShapes[12] = {
    {{0}, 0},
    {{'a', 0, 'b'}, 3},
    {{0, 0, 0}, 3},
    {{0x80}, 1},
    {{0x80, 0x81, 0xBF}, 3},
    {{0xC0}, 1},
    {{0xC0, 0xAF}, 2},
    {{0xE4, 0xB8}, 2},
    {{0xF0, 0x9F, 0x98}, 3},
    {{0xFF, 0xFE}, 2},
    {{0xE4, 0xB8, 0xAD}, 3},
    {{0xF0, 0x9F, 0x98, 0x80}, 4},
};
constexpr int kFuzzShapeCount = 12;

static std::string fuzz_shape(int iter)
{
	const FuzzShape& sh = kFuzzShapes[iter];
	return std::string(reinterpret_cast<const char*>(sh.bytes), sh.len);
}

// Case 145's four-way byte mix; `iter` below kFuzzShapeCount yields the directed shapes.
static std::string fuzz_malformed_payload(std::uint32_t& state, int iter)
{
	if (iter < kFuzzShapeCount) {
		return fuzz_shape(iter);
	}
	std::string       raw;
	const std::size_t n = 1 + fuzz_next(state) % 48;
	for (std::size_t k = 0; k < n; ++k) {
		const std::uint32_t pick = fuzz_next(state) % 4;
		const std::uint8_t  b    = (pick == 0)   ? static_cast<std::uint8_t>(fuzz_next(state) % 0x80u)
		                           : (pick == 1) ? static_cast<std::uint8_t>(0xC0u + fuzz_next(state) % 0x40u)
		                           : (pick == 2) ? static_cast<std::uint8_t>(0x80u + fuzz_next(state) % 0x40u)
		                                         : static_cast<std::uint8_t>(0xE0u + fuzz_next(state) % 0x20u);
		raw.push_back(static_cast<char>(b));
	}
	return raw;
}

// The ASCII corpus: boundary samples first (63/64/65 straddle the 64-byte inline boundary,
// "a,b,,c," has adjacent and trailing separators, "  a  b  " reaches whitespace mode), then LCG
// text over an alphabet that is mostly separators so that field counts and truncation are hit.
static std::string fuzz_ascii_payload(std::uint32_t& state, int iter)
{
	switch (iter) {
	case 0: return std::string();
	case 1: return std::string("a");
	case 2: return std::string(",");
	case 3: return std::string(",,");
	case 4: return std::string("   ");
	case 5: return std::string("a,b,,c,");
	case 6: return std::string("ab,ab,,ab,");
	case 7: return std::string("  a  b  ");
	case 8: return std::string(63, 'a');
	case 9: return std::string(64, 'a');
	case 10: return std::string(65, 'a');
	case 11: return std::string("a\tb\rc\nd");
	default: break;
	}
	static const char  kAlphabet[] = "ab,; \t";
	std::string        raw;
	const std::size_t  n = fuzz_next(state) % 24;
	for (std::size_t k = 0; k < n; ++k) {
		raw.push_back(kAlphabet[fuzz_next(state) % (sizeof(kAlphabet) - 1)]);
	}
	return raw;
}

// A 1..max_len byte slice of `raw` at a random offset; empty when `raw` is empty, which is how
// the whitespace modes of split()/rsplit() get selected.
static std::string fuzz_slice(const std::string& raw, std::uint32_t& state, std::size_t max_len)
{
	if (raw.empty()) {
		return std::string();
	}
	const std::size_t off = fuzz_next(state) % raw.size();
	std::size_t       len = 1 + fuzz_next(state) % max_len;
	if (len > raw.size() - off) {
		len = raw.size() - off;
	}
	return raw.substr(off, len);
}

// INV-F's validator, the acceptance rules of detail::utf8_next applied to a whole string: the
// same lead-byte ranges, the same overlong rejections (0xC0/0xC1, 0xE0 needs A0, 0xF0 needs 90)
// and the same range checks (0xED rejects surrogates, 0xF4 rejects above U+10FFFF).  "Valid"
// therefore means exactly "the decoder would not substitute U+FFFD anywhere".
static bool fuzz_utf8_wellformed(const std::string& s)
{
	std::size_t i = 0;
	while (i < s.size()) {
		const unsigned char b0   = static_cast<unsigned char>(s[i]);
		std::size_t         need = 0;
		unsigned char       lo   = 0x80u;
		unsigned char       hi   = 0xBFu;
		if (b0 < 0x80u) {
			++i;
			continue;
		} else if (b0 >= 0xC2u && b0 <= 0xDFu) {
			need = 1;
		} else if (b0 >= 0xE0u && b0 <= 0xEFu) {
			need = 2;
			if (b0 == 0xE0u) {
				lo = 0xA0u; // overlong
			} else if (b0 == 0xEDu) {
				hi = 0x9Fu; // surrogate
			}
		} else if (b0 >= 0xF0u && b0 <= 0xF4u) {
			need = 3;
			if (b0 == 0xF0u) {
				lo = 0x90u; // overlong
			} else if (b0 == 0xF4u) {
				hi = 0x8Fu; // above U+10FFFF
			}
		} else {
			return false; // stray continuation, 0xC0/0xC1, or 0xF5..0xFF
		}
		if (s.size() - i < need + 1) {
			return false; // truncated
		}
		for (std::size_t k = 1; k <= need; ++k) {
			const unsigned char bk = static_cast<unsigned char>(s[i + k]);
			const unsigned char l  = (k == 1) ? lo : static_cast<unsigned char>(0x80u);
			const unsigned char h  = (k == 1) ? hi : static_cast<unsigned char>(0xBFu);
			if (bk < l || bk > h) {
				return false;
			}
		}
		i += need + 1;
	}
	return true;
}

// INV-C/E before anything allocates.  A wrapped length (the `0 - 1` of an unclamped scan) has
// to be caught by a size comparison, never by asking the allocator for SIZE_MAX bytes from
// inside a test - so every to_utf8() on a derived object is preceded by one of these.
static bool fuzz_size_sane(const ac::ACString& s, std::size_t bound)
{
	return s.size() <= bound && ac::detail::Peek::byte_len(s) <= ac::detail::Peek::capacity(s);
}

// The case-fold family rewrites A-Z <-> a-z in place, so those bytes are the only ones it may
// introduce beyond the payload's own; everything else must be a byte that was already there.
const char kFuzzAsciiLetters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

// The current content of an instance under test, with a bound so that a wrapped length can never
// reach the allocator (INV-C / INV-E first, then one allocation).  4096 is far above anything
// this batch can legitimately produce: a 48 byte corpus payload padded to 200 and repeated three
// times tops out at 600.
static bool fuzz_snapshot(const ac::ACString& s, std::string& out)
{
	if (!fuzz_size_sane(s, 4096)) {
		return false;
	}
	out = s.to_utf8();
	return true;
}

// A byte-level occurrence test: the split/partition family matches raw bytes, while find() and
// contains() additionally require a code point boundary on both sides, so contains() is *not*
// the oracle for a malformed payload.
static bool fuzz_contains_bytes(const std::string& s, const std::string& n)
{
	if (n.empty() || n.size() > s.size()) {
		return false;
	}
	for (std::size_t i = 0; i + n.size() <= s.size(); ++i) {
		if (memcmp(s.data() + i, n.data(), n.size()) == 0) {
			return true;
		}
	}
	return false;
}

// "Nothing is invented": every byte of `out` is either a byte of `src` or one of the ASCII
// bytes in `extra`.  A mutator may copy, drop, or insert its padding alphabet - never conjure a
// byte the caller did not supply, and in particular never manufacture one >= 0x80.
static bool fuzz_no_new_bytes(const std::string& out, const std::string& src, const char* extra)
{
	bool allowed[256] = {};
	for (std::size_t i = 0; i < src.size(); ++i) {
		allowed[static_cast<unsigned char>(src[i])] = true;
	}
	for (const char* q = extra; *q != '\0'; ++q) {
		allowed[static_cast<unsigned char>(*q)] = true;
	}
	for (std::size_t i = 0; i < out.size(); ++i) {
		if (!allowed[static_cast<unsigned char>(out[i])]) {
			return false;
		}
	}
	return true;
}

// The eight is_*() predicates, decided from the raw bytes.  They are pure byte questions, so
// this reference answers for *any* payload - the malformed corpus included, where a wrong
// "byte >= 0x80 is a letter" style rule shows up at once.
struct RefClass {
	bool alpha = false;
	bool digit = false;
	bool alnum = false;
	bool space = false;
	bool lower = false;
	bool upper = false;
	bool ascii = true;
	bool title = false;
};

static RefClass ref_classify(const std::string& s)
{
	RefClass r;
	if (s.empty()) {
		return r; // every predicate false, is_ascii() true
	}
	r.alpha = true;
	r.digit = true;
	r.alnum = true;
	r.space = true;
	r.title = true;
	bool no_upper     = true; // an ASCII uppercase letter would break is_lower()
	bool no_lower     = true; // an ASCII lowercase letter would break is_upper()
	bool has_letter   = false;
	bool word_letter  = false; // an ASCII letter already seen in this whitespace-delimited word
	for (std::size_t i = 0; i < s.size(); ++i) {
		const unsigned char b  = static_cast<unsigned char>(s[i]);
		const bool          up = b >= 'A' && b <= 'Z';
		const bool          lo = b >= 'a' && b <= 'z';
		const bool          di = b >= '0' && b <= '9';
		r.alpha  = r.alpha && (up || lo);
		r.digit  = r.digit && di;
		r.alnum  = r.alnum && (up || lo || di);
		r.space  = r.space && fuzz_is_space(s[i]);
		r.ascii  = r.ascii && b < 0x80u;
		no_upper = no_upper && !up;
		no_lower = no_lower && !lo;
		if (up || lo) {
			has_letter = true;
			if (!word_letter) {
				if (lo) {
					r.title = false; // a word opens with an uppercase letter
				}
				word_letter = true;
			} else if (up) {
				r.title = false; // and continues lowercase
			}
		}
		if (fuzz_is_space(s[i])) {
			word_letter = false;
		}
	}
	r.lower = no_upper && has_letter;
	r.upper = no_lower && has_letter;
	r.title = r.title && has_letter;
	return r;
}

// --- the reference: count / split / rsplit / split_lines -----------------------------------
//
// Same contract as the library: the return value is the field count and out[0 .. min(count,
// cap)) is filled, so a comparison is one count check plus a field-by-field check.

static constexpr std::size_t kRefCap  = 8;  // fields a case compares
static constexpr std::size_t kRefCuts = 64; // split points ref_rsplit can remember

static std::size_t ref_count(const std::string& s, const std::string& needle, std::size_t from)
{
	if (from > s.size()) {
		return 0;
	}
	if (needle.empty()) {
		return s.size() - from + 1;
	}
	std::size_t hits = 0;
	for (std::size_t i = from;;) {
		const std::size_t j = s.find(needle, i);
		if (j == std::string::npos) {
			break;
		}
		++hits;
		i = j + needle.size();
	}
	return hits;
}

static std::size_t ref_split(const std::string& s, const std::string& sep, std::size_t max_split,
                             std::string* out, std::size_t cap)
{
	std::size_t fields = 0;
	std::size_t splits = 0;
	auto        emit   = [&](const std::string& f) {
		if (fields < cap) {
			out[fields] = f;
		}
		++fields;
	};
	if (!sep.empty()) {
		std::size_t pos = 0;
		while (splits != max_split) {
			const std::size_t j = s.find(sep, pos);
			if (j == std::string::npos) {
				break;
			}
			emit(s.substr(pos, j - pos));
			++splits;
			pos = j + sep.size();
		}
		emit(s.substr(pos)); // a trailing separator leaves a trailing empty field
	} else {
		std::size_t i = 0;
		for (;;) {
			while (i < s.size() && fuzz_is_space(s[i])) {
				++i;
			}
			if (i == s.size()) {
				break;
			}
			if (splits == max_split) {
				emit(s.substr(i)); // the last field keeps the whitespace that follows it
				break;
			}
			std::size_t j = i;
			while (j < s.size() && !fuzz_is_space(s[j])) {
				++j;
			}
			emit(s.substr(i, j - i));
			++splits;
			i = j;
		}
	}
	return fields;
}

// Words (maximal non-whitespace runs) of a whitespace-mode split.  Counting them first turns
// "at most max_split splits, from the right" into arithmetic on indices instead of a
// back-stepping walk, which is what keeps this an independent formulation.
static std::size_t ref_word_count(const std::string& s)
{
	std::size_t words = 0;
	for (std::size_t i = 0; i < s.size();) {
		while (i < s.size() && fuzz_is_space(s[i])) {
			++i;
		}
		if (i == s.size()) {
			break;
		}
		++words;
		while (i < s.size() && !fuzz_is_space(s[i])) {
			++i;
		}
	}
	return words;
}

static std::size_t ref_ws_rsplit(const std::string& s, std::size_t max_split, std::string* out,
                                 std::size_t cap)
{
	const std::size_t words = ref_word_count(s);
	if (words == 0) {
		return 0;
	}
	// The first field keeps this many leading words; every later field is exactly one word.
	const std::size_t keep   = (max_split >= words - 1) ? 1 : words - max_split;
	std::size_t       fields = 0;
	std::size_t       seen   = 0;
	std::size_t       i      = 0;
	std::size_t       first_begin = 0;
	std::size_t       first_stop  = 0;
	bool              first_done  = false;
	auto              emit = [&](const std::string& f) {
		if (fields < cap) {
			out[fields] = f;
		}
		++fields;
	};
	while (i < s.size()) {
		while (i < s.size() && fuzz_is_space(s[i])) {
			++i;
		}
		if (i == s.size()) {
			break;
		}
		const std::size_t wb = i;
		while (i < s.size() && !fuzz_is_space(s[i])) {
			++i;
		}
		const std::size_t we = i;
		++seen;
		if (!first_done) {
			if (seen == 1) {
				first_begin = wb;
			}
			first_stop = we;
			if (seen == keep) {
				emit(s.substr(first_begin, first_stop - first_begin));
				first_done = true;
			}
			continue;
		}
		emit(s.substr(wb, we - wb));
	}
	return fields;
}

// `fields_ok` is false when the walk needed more split points than the fixed array holds: the
// count is still exact, but nothing was stored, so the caller must not compare fields.
static std::size_t ref_rsplit(const std::string& s, const std::string& sep, std::size_t max_split,
                              std::string* out, std::size_t cap, bool& fields_ok)
{
	fields_ok = true;
	if (sep.empty()) {
		return ref_ws_rsplit(s, max_split, out, cap);
	}
	// Split points are matched right to left, and the next match may end exactly where the
	// previous one began (adjacent matches count), which is what makes rsplit() differ from
	// split() for a repeated needle: "aaa".rsplit("aa") is ["a", ""].
	std::size_t cuts[kRefCuts];
	std::size_t k   = 0;
	std::size_t end = s.size();
	while (k != max_split) {
		if (end < sep.size()) {
			break;
		}
		const std::size_t j = s.rfind(sep, end - sep.size());
		if (j == std::string::npos) {
			break;
		}
		if (k < kRefCuts) {
			cuts[k] = j;
		} else {
			fields_ok = false;
		}
		++k;
		end = j;
	}
	if (!fields_ok) {
		return k + 1;
	}
	if (k == 0) {
		// No split point at all: one field, the whole string.  (cuts[0] is not written in this
		// case, so the loop below must not read it.)
		if (cap != 0) {
			out[0] = s;
		}
		return 1;
	}
	// cuts[0] is the rightmost split point.  Field i (i < k) runs from the end of the (i+1)-th
	// cut from the left to the i-th cut from the left; the last field is everything after the
	// rightmost cut.
	for (std::size_t i = 0; i <= k && i < cap; ++i) {
		const std::size_t begin = (i == k) ? cuts[0] + sep.size() : ((i == 0) ? 0 : cuts[k - i] + sep.size());
		const std::size_t stop  = (i == k) ? s.size() : cuts[k - 1 - i];
		out[i]                  = s.substr(begin, stop - begin);
	}
	return k + 1;
}

static std::size_t ref_lines(const std::string& s, bool keep_ends, std::string* out, std::size_t cap)
{
	std::size_t fields = 0;
	std::size_t start  = 0;
	std::size_t i      = 0;
	auto        emit   = [&](std::size_t begin, std::size_t end) {
		if (fields < cap) {
			out[fields] = s.substr(begin, end - begin);
		}
		++fields;
	};
	while (i < s.size()) {
		const char c = s[i];
		if (c != '\n' && c != '\r') {
			++i;
			continue;
		}
		const std::size_t term = (c == '\r' && i + 1 < s.size() && s[i + 1] == '\n') ? 2u : 1u;
		emit(start, keep_ends ? i + term : i);
		i += term;
		start = i;
	}
	if (start < s.size()) {
		emit(start, s.size()); // a terminator at the very end adds no empty field
	}
	return fields;
}

// The padding family, as std::string arithmetic: the shape of the answer, not a second index
// computation.
static std::string ref_ljust(const std::string& s, std::size_t w, char pad)
{
	return s.size() >= w ? s : s + std::string(w - s.size(), pad);
}

static std::string ref_rjust(const std::string& s, std::size_t w, char pad)
{
	return s.size() >= w ? s : std::string(w - s.size(), pad) + s;
}

static std::string ref_center(const std::string& s, std::size_t w, char pad)
{
	if (s.size() >= w) {
		return s;
	}
	const std::size_t marg = w - s.size();
	const std::size_t left = marg / 2; // the odd byte goes right
	return std::string(left, pad) + s + std::string(marg - left, pad);
}

static std::string ref_zfill(const std::string& s, std::size_t w)
{
	if (s.size() >= w) {
		return s;
	}
	const std::size_t sign = (!s.empty() && (s[0] == '+' || s[0] == '-')) ? 1u : 0u;
	return s.substr(0, sign) + std::string(w - s.size(), '0') + s.substr(sign);
}

static bool fuzz_fields_equal(const ac::ACString* out, std::size_t count, const std::string* ref,
                              std::size_t cap)
{
	const std::size_t n = count < cap ? count : cap;
	for (std::size_t i = 0; i < n; ++i) {
		if (out[i].to_utf8() != ref[i]) {
			return false;
		}
	}
	return true;
}

// Every stored field must be a sealed, keyed object that is no longer than the payload it was
// cut from (INV-B, INV-C, INV-E, decided without allocating).
static bool fuzz_fields_sealed(const ac::ACString* out, std::size_t count, std::size_t payload)
{
	for (std::size_t i = 0; i < count; ++i) {
		if (ac::detail::Peek::revealed(out[i]) || ac::detail::Peek::key(out[i]) == 0) {
			return false;
		}
		if (ac::detail::Peek::byte_len(out[i]) > ac::detail::Peek::capacity(out[i])) {
			return false;
		}
		if (out[i].size() > payload) {
			return false;
		}
	}
	return true;
}

// INV-F for a produced field array.  Only called for a valid payload cut by an ASCII separator,
// where every field has to be valid UTF-8 as well - the direct check of "never produce invalid
// UTF-8", which no other case in this suite makes.  Sizes are shown sane by
// fuzz_fields_sealed() before this ever runs.
static bool fuzz_fields_wellformed(const ac::ACString* out, std::size_t count, std::size_t cap)
{
	const std::size_t n = count < cap ? count : cap;
	for (std::size_t i = 0; i < n; ++i) {
		if (!fuzz_utf8_wellformed(out[i].to_utf8())) {
			return false;
		}
	}
	return true;
}

// --- the probe: one instance under test and the per-call contract ---------------------------
//
// After *every* method call:
//   INV-A  a call that returned false left the payload byte for byte alone;
//   INV-B  the instance is sealed again (!revealed) with a non-zero key;
//   INV-C  byte_len() == size() + 1 and to_utf8().size() == size();
//   INV-E  size() fits the buffer (byte_len() <= capacity());
//   plus, for the ASCII corpus, the corollary that nothing here may invent a byte >= 0x80.
// A call that returned before opening an Edit (the key did not move - a padding call with a
// non-ASCII pad byte, or a width of npos) cannot have changed anything either.
//
// INV-C and INV-E are decided *before* to_utf8() is called: a length that wrapped in a scan
// would otherwise be handed to the allocator as a SIZE_MAX string, turning a test into an
// allocation of its own.
struct FuzzProbe {
	ac::ACString  s;
	ac::ACString  snapshot;
	std::string   raw;
	bool          ascii_input = false;
	std::uint64_t kb          = 0;

	explicit FuzzProbe(const std::string& bytes) : s(ac::ACString::from_utf8(bytes)), snapshot(s), raw(bytes)
	{
		ascii_input = s.is_ascii();
	}

	bool constructed_ok() const
	{
		if (s.size() != raw.size() || s.to_utf8() != raw) {
			return false;
		}
		if (ac::detail::Peek::byte_len(s) != raw.size() + 1) {
			return false;
		}
		if (ac::detail::Peek::capacity(s) < ac::detail::Peek::byte_len(s)) {
			return false;
		}
		return !ac::detail::Peek::revealed(s) && ac::detail::Peek::key(s) != 0;
	}

	void mark() { kb = ac::detail::Peek::key(s); }

	bool after(bool ret)
	{
		if (ac::detail::Peek::revealed(s) || ac::detail::Peek::key(s) == 0) {
			return false; // INV-B
		}
		if (ac::detail::Peek::key(s) == kb) {
			return s.equals(snapshot); // no Edit ran, so nothing may have changed
		}
		if (!ret) {
			return s.equals(snapshot); // INV-A
		}
		const std::size_t n = s.size();
		if (n == ac::ACString::npos || n + 1 != ac::detail::Peek::byte_len(s)
		    || ac::detail::Peek::byte_len(s) > ac::detail::Peek::capacity(s)) {
			return false; // INV-C / INV-E, decided without allocating
		}
		const std::string now = s.to_utf8();
		if (now.size() != n) {
			return false; // INV-C
		}
		if (!ac::ACString::from_utf8(now).equals(s)) {
			return false; // not its own round trip
		}
		if (ascii_input && !s.is_ascii()) {
			return false; // a byte >= 0x80 appeared in an ASCII payload
		}
		snapshot = s;
		return true;
	}

	// A const observer: it opens an Edit (the payload must be decrypted to be read) but cannot
	// change the content (INV-A by construction, INV-B, INV-C via size()).
	bool after_obs() const
	{
		return !ac::detail::Peek::revealed(s) && ac::detail::Peek::key(s) != 0 && s.equals(snapshot);
	}
};

static __declspec(noinline) bool fuzz_case_padding(FuzzProbe& p, std::uint32_t& state)
{
	// Eight predicates against the byte-level reference, then the case/padding/repeat family.
	// A width of 64 and of 200 are both reachable: the first stays inline, the second forces the
	// inline -> pool promotion that reserve() has to survive.
	const RefClass r = ref_classify(p.raw);
	if (p.s.is_alpha() != r.alpha || p.s.is_digit() != r.digit || p.s.is_alnum() != r.alnum
	    || p.s.is_space() != r.space || p.s.is_lower() != r.lower || p.s.is_upper() != r.upper
	    || p.s.is_ascii() != r.ascii || p.s.is_title() != r.title) {
		return false;
	}
	if (!p.after_obs()) {
		return false;
	}

	const std::size_t width[5] = {0, p.raw.size(), p.raw.size() + 1, 64, 200};
	const std::size_t w        = width[fuzz_next(state) % 5];
	const char        pads[3]  = {' ', '-', '0'};
	const char        pad      = pads[fuzz_next(state) % 3];
	const char        bad      = static_cast<char>(0xAB);

	p.mark();
	if (!p.after(p.s.capitalize())) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.swap_case())) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.title())) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.zfill(w))) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.ljust(w, pad))) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.rjust(w, pad))) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.center(w, pad))) {
		return false;
	}
	// A pad byte >= 0x80 is refused before the payload is even decrypted; the key must therefore
	// not have moved, and the bytes must be bit for bit what they were.
	p.mark();
	if (!p.after(p.s.ljust(w, bad))) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.rjust(w, bad))) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.center(w, bad))) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.repeat(fuzz_next(state) % 4))) {
		return false;
	}
	return true;
}

static __declspec(noinline) bool fuzz_trim_count(FuzzProbe& p, std::uint32_t& state)
{
	const ac::ACString cutset = ac::ACString::from_utf8(fuzz_slice(p.raw, state, 3));
	const ac::ACString pre    = ac::ACString::from_utf8(fuzz_slice(p.raw, state, 3));
	const ac::ACString suf    = ac::ACString::from_utf8(fuzz_slice(p.raw, state, 3));
	const ac::ACString needle = ac::ACString::from_utf8(fuzz_slice(p.raw, state, 3));

	p.mark();
	if (!p.after(p.s.trim(cutset))) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.trim_left(cutset))) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.trim_right(cutset))) {
		return false;
	}
	// Removing an affix is a no-op (and still true) whenever it is absent, so the byte count can
	// only shrink - never grow, never wrap.
	const std::size_t before = p.s.size();
	p.mark();
	if (!p.after(p.s.remove_prefix(pre))) {
		return false;
	}
	if (p.s.size() > before) {
		return false;
	}
	p.mark();
	if (!p.after(p.s.remove_suffix(suf))) {
		return false;
	}
	if (p.s.size() > before) {
		return false;
	}

	const std::size_t from = (fuzz_next(state) % 4 == 0) ? p.s.size() : fuzz_next(state) % (p.s.size() + 1);
	const std::size_t hits = p.s.count(needle, from);
	// An empty needle matches at every offset from `from` on; a non-empty one cannot fit more
	// than size()/needle.size() times, so the product is a real upper bound either way.
	if (needle.empty()) {
		if (hits != (from > p.s.size() ? 0 : p.s.size() - from + 1)) {
			return false;
		}
	} else if (hits * needle.size() > p.s.size()) {
		return false;
	}
	return p.after_obs();
}

static __declspec(noinline) bool fuzz_split_lines(FuzzProbe& p, std::uint32_t& state)
{
	// The last slot of each array is a sentinel: a `fields <= capacity` slip (or rsplit's
	// `index <= capacity`) stores one field too many and overwrites it - that is INV-D.
	ac::ACString       out[kRefCap + 1];
	ac::ACString       lines[kRefCap + 1];
	const ac::ACString sentinel = ac::ACString::from_utf8("SENTINEL");
	out[kRefCap]                = sentinel;
	lines[kRefCap]              = sentinel;

	const std::string sep_s = (fuzz_next(state) % 2 == 0) ? std::string() : fuzz_slice(p.raw, state, 3);
	const ac::ACString sep   = ac::ACString::from_utf8(sep_s);
	const std::size_t  maxs[3] = {0, 1, ac::ACString::npos};
	const std::size_t  ms      = maxs[fuzz_next(state) % 3];

	const std::size_t n = p.s.split(sep, out, kRefCap, ms);
	if (sep_s.empty()) {
		if (n > (p.s.size() + 1) / 2) {
			return false; // a run of whitespace is never a field of its own
		}
	} else if (n < 1 || n > p.s.size() + 1) {
		return false; // a non-empty separator always yields one field, and bytes bound the rest
	}
	if (!fuzz_fields_sealed(out, kRefCap, p.s.size()) || !out[kRefCap].equals(sentinel)) {
		return false;
	}
	if (p.s.split(sep, nullptr, 0, ms) != n) {
		return false; // the sizing call must agree with the counted one
	}
	const std::size_t m = p.s.rsplit(sep, out, kRefCap, ms);
	if (!sep_s.empty() && m < 1) {
		return false;
	}
	if (p.s.rsplit(sep, nullptr, 0, ms) != m) {
		return false;
	}
	if (!fuzz_fields_sealed(out, kRefCap, p.s.size()) || !out[kRefCap].equals(sentinel)) {
		return false;
	}

	const bool        keep = (fuzz_next(state) & 1u) != 0;
	const std::size_t nl   = p.s.split_lines(lines, kRefCap, keep);
	if (nl > p.s.size() + 1) {
		return false;
	}
	if (!fuzz_fields_sealed(lines, kRefCap, p.s.size()) || !lines[kRefCap].equals(sentinel)) {
		return false;
	}
	if (p.s.split_lines(nullptr, 0, keep) != nl) {
		return false;
	}
	// INV-F: with an ASCII separator (or none at all) a valid payload can only be cut at code
	// point boundaries, so every field has to be valid UTF-8 as well.  The premise is the
	// *current* content, not p.raw: the earlier helpers in this sweep remove affixes byte-wise
	// by contract, so a payload that started out valid need not still be.
	std::string cur;
	if (!fuzz_snapshot(p.s, cur)) {
		return false;
	}
	if (fuzz_is_ascii(sep_s) && fuzz_utf8_wellformed(cur)) {
		if (!fuzz_fields_wellformed(out, m, kRefCap) || !fuzz_fields_wellformed(lines, nl, kRefCap)) {
			return false;
		}
	}
	return p.after_obs();
}

static __declspec(noinline) bool fuzz_partition_join(FuzzProbe& p, std::uint32_t& state)
{
	const std::string  sep_s = fuzz_slice(p.raw, state, 3);
	const ac::ACString sep   = ac::ACString::from_utf8(sep_s);
	ac::ACString       head;
	ac::ACString       tail;

	const bool hit  = p.s.partition(sep, head, tail);
	const bool hit2 = p.s.rpartition(sep, head, tail);
	// Both find the separator exactly when the raw bytes occur somewhere (partition/split match
	// bytes, unlike contains()), and an empty separator is never found.  A refusal still writes
	// its two out parameters (head == *this, tail empty) - the documented contract, asserted
	// rather than assumed.
	// The separator's presence is decided against the *current* content: the earlier helpers in
	// this sweep trim and pad, so p.raw is no longer what partition() sees.
	std::string cur;
	if (!fuzz_snapshot(p.s, cur)) {
		return false;
	}
	if (hit != fuzz_contains_bytes(cur, sep_s) || hit2 != fuzz_contains_bytes(cur, sep_s)
	    || (sep_s.empty() && hit)) {
		return false;
	}
	if (!fuzz_size_sane(head, p.s.size()) || !fuzz_size_sane(tail, p.s.size())) {
		return false; // INV-C / INV-E decided before to_utf8()
	}
	if (hit) {
		if (head.to_utf8() + sep_s + tail.to_utf8() != p.s.to_utf8()) {
			return false;
		}
	} else if (!head.equals(p.s) || !tail.empty()) {
		return false;
	}
	// INV-F: an ASCII separator can only split a valid payload at a code point boundary.  As in
	// the split sweep, the premise is the current content: the affix helpers before this one are
	// byte-wise by contract and can leave a payload that was valid in a non-valid state.
	if (fuzz_is_ascii(sep_s) && fuzz_utf8_wellformed(cur)
	    && (!fuzz_utf8_wellformed(head.to_utf8()) || !fuzz_utf8_wellformed(tail.to_utf8()))) {
		return false;
	}
	if (!p.after_obs()) {
		return false;
	}

	const std::string  a_s      = fuzz_slice(p.raw, state, 3);
	const std::string  b_s      = fuzz_slice(p.raw, state, 3);
	const ac::ACString parts[2] = {ac::ACString::from_utf8(a_s), ac::ACString::from_utf8(b_s)};
	ac::ACString       joined;
	if (!ac::ACString::join(sep, parts, 2, joined)) {
		return false;
	}
	if (!fuzz_size_sane(joined, a_s.size() + b_s.size() + sep_s.size())) {
		return false;
	}
	if (joined.to_utf8() != a_s + sep_s + b_s) {
		return false;
	}
	if (ac::detail::Peek::revealed(joined) || ac::detail::Peek::key(joined) == 0) {
		return false;
	}
	// count == 0 is the empty string, and a null array with a non-zero count fails and clears
	// the output; `joined` already has content, so "cleared" is observable.
	if (!ac::ACString::join(sep, parts, 0, joined) || !joined.empty()) {
		return false;
	}
	joined = ac::ACString::from_utf8("keep");
	if (ac::ACString::join(sep, nullptr, 1, joined) || !joined.empty()) {
		return false;
	}
	return p.after_obs();
}

static __declspec(noinline) bool fuzz_path_parts(FuzzProbe& p, std::uint32_t& /*state*/)
{
	const ac::ACString base = p.s.basename();
	const ac::ACString dir  = p.s.dirname();
	// Both are cuts of the payload, so neither can be longer.  INV-C / INV-E first: the
	// to_utf8() calls below must never be handed a wrapped length.
	if (!fuzz_size_sane(base, p.s.size()) || !fuzz_size_sane(dir, p.s.size())) {
		return false;
	}
	if (ac::detail::Peek::revealed(base) || ac::detail::Peek::key(base) == 0
	    || ac::detail::Peek::revealed(dir) || ac::detail::Peek::key(dir) == 0) {
		return false;
	}
	ac::ACString root;
	ac::ACString ext;
	p.s.split_ext(root, ext);
	if (!fuzz_size_sane(root, p.s.size()) || !fuzz_size_sane(ext, p.s.size())) {
		return false;
	}
	// root and ext partition the payload at a separator or a dot, so they always re-join to it.
	if (root.to_utf8() + ext.to_utf8() != p.s.to_utf8()) {
		return false;
	}
	// INV-F: every cut here lands on an ASCII byte (a separator or a dot), so a *valid* content
	// yields valid pieces.  The premise is the current content for the same reason as above.
	std::string cur;
	if (!fuzz_snapshot(p.s, cur)) {
		return false;
	}
	if (fuzz_utf8_wellformed(cur)
	    && (!fuzz_utf8_wellformed(root.to_utf8()) || !fuzz_utf8_wellformed(ext.to_utf8())
	        || !fuzz_utf8_wellformed(base.to_utf8()) || !fuzz_utf8_wellformed(dir.to_utf8()))) {
		return false;
	}
	if (ac::detail::Peek::revealed(root) || ac::detail::Peek::key(root) == 0 || ac::detail::Peek::revealed(ext)
	    || ac::detail::Peek::key(ext) == 0) {
		return false;
	}
	return p.after_obs();
}

// One payload through every method of this batch.  Kept in its own frame: the group functions
// hold the ACSTR() temporaries, and a sweep inlined into one of them would put this frame on
// top of theirs, which is the shape that overflowed the kernel stack at 145 cases.
static __declspec(noinline) bool fuzz_new_methods(const std::string& raw, std::uint32_t& state)
{
	FuzzProbe p(raw);
	if (!p.constructed_ok()) {
		return false;
	}
	return fuzz_case_padding(p, state) && fuzz_trim_count(p, state) && fuzz_split_lines(p, state)
	       && fuzz_partition_join(p, state) && fuzz_path_parts(p, state);
}

static bool fuzz_sealed(const ac::ACString& s, const std::string& needle)
{
	return !ac::detail::Peek::revealed(s) && ac::detail::Peek::key(s) != 0 && no_plaintext_in(s, needle);
}

// Runs one padding mutator on a fresh instance; `ok` reports the return value, and the result
// is returned as bytes so a case can compare it with the reference.
static std::string fuzz_pad_result(const std::string& s, int which, std::size_t w, char pad, bool& ok)
{
	ac::ACString x = ac::ACString::from_utf8(s);
	if (which == 0) {
		ok = x.ljust(w, pad);
	} else if (which == 1) {
		ok = x.rjust(w, pad);
	} else if (which == 2) {
		ok = x.center(w, pad);
	} else if (which == 3) {
		ok = x.zfill(w);
	} else {
		ok = x.repeat(w);
	}
	return ok ? x.to_utf8() : std::string("\x01" "refused", 8);
}

// The algebraic contract of one padded result: it is exactly as long as the wider of the two,
// the payload survives in order at `lead` bytes in, everything before that and everything after
// is the pad byte, and nothing else moved.
static bool fuzz_check_padded(const std::string& got, const std::string& src, std::size_t w, char pad,
                              std::size_t lead)
{
	const std::size_t want = w > src.size() ? w : src.size();
	if (got.size() != want) {
		return false;
	}
	if (got.compare(lead, src.size(), src) != 0) {
		return false;
	}
	for (std::size_t i = 0; i < lead; ++i) {
		if (got[i] != pad) {
			return false;
		}
	}
	for (std::size_t i = lead + src.size(); i < got.size(); ++i) {
		if (got[i] != pad) {
			return false;
		}
	}
	return true;
}

// --- 182/183: F1, malformed payload invariants ----------------------------------------------

// The whole malformed corpus through every method of this batch, under the per-call contract
// documented on FuzzProbe.  This is the case that presses out-of-bounds writes, length wrap,
// invented bytes and cipher discipline onto the same inputs at once.
static __declspec(noinline) bool fuzz_sweep_malformed()
{
	std::uint32_t state = 0x9E3779B9u;
	for (int iter = 0; iter < 64; ++iter) {
		if (!fuzz_new_methods(fuzz_malformed_payload(state, iter), state)) {
			return false;
		}
	}
	return true;
}

// The directed shapes spelled out, plus the two invariants that only mean something on a
// payload that is not well-formed: no method may invent a byte, and only ASCII bytes may be
// inserted around a payload that was valid UTF-8 to begin with.
static __declspec(noinline) bool fuzz_directed_shapes()
{
	std::uint32_t state = 0x00C0FFEEu;
	for (int iter = 0; iter < 24; ++iter) {
		const std::string  raw = fuzz_malformed_payload(state, iter);
		const ac::ACString s   = ac::ACString::from_utf8(raw);
		const bool         wf  = fuzz_utf8_wellformed(raw);

		// Case folding rewrites ASCII letters only: no byte appears, none disappears.
		ac::ACString c = s;
		if (!c.capitalize() || !c.swap_case() || !c.title()) {
			return false;
		}
		if (!fuzz_no_new_bytes(c.to_utf8(), raw, kFuzzAsciiLetters)) {
			return false; // only the case alphabet may appear besides the payload's own bytes
		}
		if (wf && !fuzz_utf8_wellformed(c.to_utf8())) {
			return false;
		}

		// Padding inserts ASCII bytes at the ends (zfill after the sign), which leaves a
		// well-formed payload well-formed.
		const std::size_t widen = s.size() + 3;
		ac::ACString      p     = s;
		if (!p.ljust(widen, '-') || !p.rjust(widen + 2, '.') || !p.center(widen + 5, ' ')
		    || !p.zfill(widen + 8) || !p.repeat(2)) {
			return false;
		}
		if (!fuzz_no_new_bytes(p.to_utf8(), raw, "-. 0")) {
			return false;
		}
		if (wf && !fuzz_utf8_wellformed(p.to_utf8())) {
			return false;
		}

		// Trimming drops whole code points, so it removes bytes and inserts none - and a
		// well-formed payload survives even a cutset that is a bare continuation byte.
		ac::ACString t = s;
		if (!t.trim(ac::ACString::from_utf8("x")) || !t.trim_left(ac::ACString::from_utf8(" "))
		    || !t.trim_right(ac::ACString::from_utf8("\x80", 1))) {
			return false;
		}
		if (!fuzz_no_new_bytes(t.to_utf8(), raw, "")) {
			return false;
		}
		if (wf && !fuzz_utf8_wellformed(t.to_utf8())) {
			return false;
		}

		// Directed: a lone continuation byte is one code point of length 1, so a cutset that
		// does not name it cannot reach it, and a cutset that does names it exactly.
		if (raw == fuzz_shape(3)) {
			ac::ACString a = s;
			if (!a.trim(ac::ACString::from_utf8("x")) || !a.equals(s)) {
				return false;
			}
			ac::ACString b = s;
			if (!b.trim(ac::ACString::from_utf8(raw)) || !b.empty()) {
				return false;
			}
		}
		// Directed: a pure continuation run is *one* code point to the cutset scan, so it can
		// only be dropped whole - a byte-wise scan would peel the leading 0x80 off.
		if (raw == fuzz_shape(4)) {
			ac::ACString a = s;
			if (!a.trim(ac::ACString::from_utf8("\x80", 1)) || !a.equals(s)) {
				return false;
			}
			ac::ACString b = s;
			if (!b.trim(ac::ACString::from_utf8(raw)) || !b.empty()) {
				return false;
			}
			ac::ACString d = s;
			if (!d.trim_right(ac::ACString::from_utf8("\x80", 1)) || !d.equals(s)) {
				return false;
			}
		}
		// Directed: an isolated lead byte is not a letter, not a digit, not a space and has no
		// case, so nothing in the case family may move it.
		if (raw == fuzz_shape(5)) {
			ac::ACString a = s;
			if (!a.capitalize() || !a.title() || !a.equals(s)) {
				return false;
			}
			if (a.is_alpha() || a.is_digit() || a.is_space() || a.is_lower() || a.is_upper() || a.is_title()) {
				return false;
			}
		}
		// count() with from == size(): the empty needle still matches at exactly that one
		// position, so the closed form has to be evaluated, not short-circuited away.
		if (s.count(ac::ACString(), s.size()) != 1) {
			return false;
		}
	}

	// --- the shapes Main's review flagged, spelled out ---------------------------------------
	//
	// Every assertion below reads size() *before* it reads any bytes: a scan that wrapped would
	// otherwise be handed to to_utf8()/equals() as a SIZE_MAX-length string, and a self-test must
	// not answer a library bug with an allocation of its own.
	const std::string  cut80 = std::string("\x80", 1); // a bare continuation byte as the cutset
	const std::string  cc1   = std::string("\x80", 1);       // one continuation byte
	const std::string  cc2   = std::string("\x80" "\x80", 2); // a two-byte continuation run
	const std::string  cc3   = std::string("\x80" "\x81", 2); // ditto, mixed
	const std::string  cc4   = std::string("\x80" "\x80" "\x80", 3);

	{
		// "\x80\x80" trimmed by "\x80": the whole run is one code point and every byte is in the
		// cutset, so it goes - and a scan that stepped past its own start used to wrap here.
		ac::ACString p = ac::ACString::from_utf8(cc2);
		if (!p.trim(ac::ACString::from_utf8(cut80))) {
			return false;
		}
		if (p.size() != 0) {
			return false; // size() before to_utf8()
		}
		if (!p.to_utf8().empty()) {
			return false;
		}
		p = ac::ACString::from_utf8(cc4);
		if (!p.trim(ac::ACString::from_utf8(cut80)) || p.size() != 0) {
			return false;
		}
		// "\x80\x81" trimmed by "\x80": 0x81 is not in the cutset, so the run stays whole.
		p = ac::ACString::from_utf8(cc3);
		if (!p.trim_right(ac::ACString::from_utf8(cut80))) {
			return false;
		}
		if (p.size() != 2) {
			return false;
		}
		if (p.to_utf8() != cc3) {
			return false;
		}
		// and the same run with a cutset that does not name it at all.
		p = ac::ACString::from_utf8(cc1);
		if (!p.trim_right(ac::ACString::from_utf8("x"))) {
			return false;
		}
		if (p.size() != 1) {
			return false;
		}
		if (p.to_utf8() != cc1) {
			return false;
		}
	}

	{
		// The cutset is a *byte set*, not a substring: the same three bytes in a different order
		// still delete the ideograph.
		ac::ACString p = ac::ACString::from_utf8("\xE4\xB8\xAD");
		if (!p.trim(ac::ACString::from_utf8("\xAD\xE4\xB8", 3))) {
			return false;
		}
		if (p.size() != 0) {
			return false;
		}
		// and a cutset holding every byte deletes any payload, NULs and all.
		std::string all;
		for (int b = 0; b < 256; ++b) {
			all.push_back(static_cast<char>(b));
		}
		const ac::ACString cut_all = ac::ACString::from_utf8(all);
		p                          = ac::ACString::from_utf8("\xE4\xB8\xAD");
		if (!p.trim(cut_all) || p.size() != 0) {
			return false;
		}
		p = ac::ACString::from_utf8(std::string("a\0b", 3));
		if (!p.trim(cut_all) || p.size() != 0) {
			return false;
		}
	}

	{
		// A separator may be half a code point.  Matching is byte-level by contract, so the
		// halves come back as they are - garbage in, garbage out, but never a crash, a wrapped
		// length or an object left revealed.
		const ac::ACString cjk = ac::ACString::from_utf8("\xE4\xB8\xAD");
		const ac::ACString cut = ac::ACString::from_utf8("\xE4", 1);
		ac::ACString       half[4];
		const std::size_t  ns = cjk.split(cut, half, 4);
		if (ns != 2 || !fuzz_fields_sealed(half, 2, 3)) {
			return false;
		}
		if (half[0].size() != 0 || half[1].size() != 2) {
			return false;
		}
		if (half[1].to_utf8() != std::string("\xB8\xAD", 2)) {
			return false;
		}
		const std::size_t nr = cjk.rsplit(cut, half, 4);
		if (nr != 2 || !fuzz_fields_sealed(half, 2, 3)) {
			return false;
		}
		if (half[0].size() != 0 || half[1].size() != 2 || half[1].to_utf8() != std::string("\xB8\xAD", 2)) {
			return false;
		}
	}
	return true;
}

// --- 184/185/186: F2, differential against the reference ------------------------------------

static __declspec(noinline) bool fuzz_diff_split()
{
	std::uint32_t      state   = 0x10203040u;
	const char* const  seps[4] = {"", ",", ",,", "ab"};
	const std::size_t  maxs[4] = {0, 1, 2, ac::ACString::npos};
	const ac::ACString sentinel = ac::ACString::from_utf8("SENTINEL");
	for (int iter = 0; iter < 20; ++iter) {
		const std::string  s    = fuzz_ascii_payload(state, iter);
		const ac::ACString s_ac = ac::ACString::from_utf8(s);
		for (std::size_t si = 0; si < 4; ++si) {
			const std::string  sep   = seps[si];
			const ac::ACString sep_a = ac::ACString::from_utf8(sep);
			for (std::size_t mi = 0; mi < 4; ++mi) {
				const std::size_t ms = maxs[mi];
				// The slot past the capacity is a sentinel: one field too many (a
				// `fields <= capacity` slip, or rsplit's `index <= capacity`) overwrites it and
				// is caught instead of tolerated - INV-D.
				ac::ACString out[kRefCap + 1];
				ac::ACString small[kRefCap + 1];
				std::string  ref[kRefCap];
				out[kRefCap] = sentinel;
				for (std::size_t i = 0; i <= kRefCap; ++i) {
					small[i] = sentinel;
				}
				const std::size_t n  = s_ac.split(sep_a, out, kRefCap, ms);
				const std::size_t rn = ref_split(s, sep, ms, ref, kRefCap);
				if (n != rn || !out[kRefCap].equals(sentinel)) {
					return false;
				}
				if (!fuzz_fields_sealed(out, n < kRefCap ? n : kRefCap, s.size())) {
					return false;
				}
				if (!fuzz_fields_equal(out, n, ref, kRefCap)) {
					return false;
				}
				// Truncation: the return value is the *full* field count, only the first three
				// fields are stored, and every other slot keeps its sentinel.
				if (s_ac.split(sep_a, small, 3, ms) != n) {
					return false;
				}
				for (std::size_t i = 3; i <= kRefCap; ++i) {
					if (!small[i].equals(sentinel)) {
						return false;
					}
				}
				for (std::size_t i = 0; i < 3 && i < n; ++i) {
					if (!small[i].equals(ac::ACString::from_utf8(ref[i]))) {
						return false;
					}
				}
				// rsplit counts its split points from the right, so it is *not* split's mirror;
				// the reference walks the same way and the comparison pins that down.
				bool              cut_ok = false;
				const std::size_t m      = s_ac.rsplit(sep_a, out, kRefCap, ms);
				const std::size_t rm     = ref_rsplit(s, sep, ms, ref, kRefCap, cut_ok);
				if (m != rm || !out[kRefCap].equals(sentinel)) {
					return false;
				}
				if (cut_ok && !fuzz_fields_equal(out, m, ref, kRefCap)) {
					return false;
				}
				if (!fuzz_fields_sealed(out, m < kRefCap ? m : kRefCap, s.size())) {
					return false;
				}
				if (s_ac.rsplit(sep_a, nullptr, 0, ms) != m) {
					return false;
				}
				for (std::size_t i = 0; i <= kRefCap; ++i) {
					small[i] = sentinel;
				}
				if (s_ac.rsplit(sep_a, small, 3, ms) != m) {
					return false;
				}
				for (std::size_t i = 3; i <= kRefCap; ++i) {
					if (!small[i].equals(sentinel)) {
						return false;
					}
				}
				if (cut_ok) {
					for (std::size_t i = 0; i < 3 && i < m; ++i) {
						if (!small[i].equals(ac::ACString::from_utf8(ref[i]))) {
							return false;
						}
					}
				}
			}
		}
		const std::string needles[4] = {std::string(), std::string(","), std::string(",,"), std::string("a")};
		for (std::size_t ni = 0; ni < 4; ++ni) {
			const std::size_t from = (fuzz_next(state) % 4 == 0) ? s.size() : fuzz_next(state) % (s.size() + 1);
			if (s_ac.count(ac::ACString::from_utf8(needles[ni]), from) != ref_count(s, needles[ni], from)) {
				return false;
			}
		}
	}
	return true;
}

static __declspec(noinline) bool fuzz_diff_padding()
{
	std::uint32_t state   = 0x55667788u;
	const char    pads[4] = {' ', '-', '0', '\0'}; // a NUL pad byte is legal and must round trip
	for (int iter = 0; iter < 20; ++iter) {
		const std::string s         = fuzz_ascii_payload(state, iter);
		const std::size_t widths[4] = {0, s.size(), s.size() + 1, 200};
		const std::size_t w         = widths[fuzz_next(state) % 4];
		const char        pd        = pads[fuzz_next(state) % 4];
		bool              ok        = false;
		if (fuzz_pad_result(s, 0, w, pd, ok) != ref_ljust(s, w, pd) || !ok) {
			return false;
		}
		if (fuzz_pad_result(s, 1, w, pd, ok) != ref_rjust(s, w, pd) || !ok) {
			return false;
		}
		if (fuzz_pad_result(s, 2, w, pd, ok) != ref_center(s, w, pd) || !ok) {
			return false;
		}
		if (fuzz_pad_result(s, 3, w, pd, ok) != ref_zfill(s, w) || !ok) {
			return false;
		}
		const std::size_t nrep = fuzz_next(state) % 4;
		std::string       rep_expected;
		for (std::size_t i = 0; i < nrep; ++i) {
			rep_expected += s;
		}
		if (fuzz_pad_result(s, 4, nrep, ' ', ok) != rep_expected || !ok) {
			return false;
		}
		if (fuzz_pad_result(s, 0, s.size(), pd, ok) != s || !ok) {
			return false;
		}
	}

	// The inline/pool boundary, spelled out: 63, 64 and 65 byte payloads padded to each of
	// n, n + 1, 64, 65 and 200 bytes are the only path that has to re-read e.plain() after
	// reserve() promoted the payload out of the inline array.  repeat() with the same payloads
	// covers hn * n crossing it in one step.
	const char pad = '~';
	for (int k = 0; k < 3; ++k) {
		const std::string base(63 + static_cast<std::size_t>(k), 'a');
		const std::size_t ws[5] = {base.size(), base.size() + 1, 64, 65, 200};
		for (int wi = 0; wi < 5; ++wi) {
			const std::size_t w  = ws[wi];
			bool              ok = false;
			if (fuzz_pad_result(base, 0, w, pad, ok) != ref_ljust(base, w, pad) || !ok) {
				return false;
			}
			if (fuzz_pad_result(base, 1, w, pad, ok) != ref_rjust(base, w, pad) || !ok) {
				return false;
			}
			if (fuzz_pad_result(base, 2, w, pad, ok) != ref_center(base, w, pad) || !ok) {
				return false;
			}
			if (fuzz_pad_result(base, 3, w, pad, ok) != ref_zfill(base, w) || !ok) {
				return false;
			}
		}
		for (std::size_t nrep = 0; nrep <= 3; ++nrep) {
			bool        ok = false;
			std::string exp;
			for (std::size_t i = 0; i < nrep; ++i) {
				exp += base;
			}
			if (fuzz_pad_result(base, 4, nrep, pad, ok) != exp || !ok) {
				return false;
			}
		}
	}
	return true;
}

static __declspec(noinline) bool fuzz_diff_affix()
{
	std::uint32_t state = 0x0BADF00Du;
	for (int iter = 0; iter < 20; ++iter) {
		const std::string s   = fuzz_ascii_payload(state, iter);
		const std::string pre = fuzz_slice(s, state, 4);
		const std::string suf = fuzz_slice(s, state, 4);
		ac::ACString      x   = ac::ACString::from_utf8(s);
		if (!x.remove_prefix(ac::ACString::from_utf8(pre))) {
			return false;
		}
		std::string exp = s;
		if (!pre.empty() && pre.size() <= exp.size() && exp.compare(0, pre.size(), pre) == 0) {
			exp = exp.substr(pre.size());
		}
		if (x.to_utf8() != exp) {
			return false;
		}
		if (!x.remove_suffix(ac::ACString::from_utf8(suf))) {
			return false;
		}
		if (!suf.empty() && suf.size() <= exp.size() && exp.compare(exp.size() - suf.size(), suf.size(), suf) == 0) {
			exp = exp.substr(0, exp.size() - suf.size());
		}
		if (x.to_utf8() != exp) {
			return false;
		}
		// "true with nothing changed" for an absent or empty affix is not a failure, and an
		// over-long affix must not be read past the payload either.
		ac::ACString over = ac::ACString::from_utf8(exp);
		if (!over.remove_prefix(ac::ACString::from_utf8(exp + "!")) || over.to_utf8() != exp) {
			return false;
		}
		if (!over.remove_suffix(ac::ACString::from_utf8("")) || over.to_utf8() != exp) {
			return false;
		}

		const std::string sep = (fuzz_next(state) % 4 == 0) ? std::string() : fuzz_slice(s, state, 2);
		ac::ACString      head;
		ac::ACString      tail;
		const bool        hit  = x.partition(ac::ACString::from_utf8(sep), head, tail);
		const std::size_t j    = sep.empty() ? std::string::npos : exp.find(sep);
		if (hit != (j != std::string::npos)) {
			return false;
		}
		if (hit && (head.to_utf8() != exp.substr(0, j) || tail.to_utf8() != exp.substr(j + sep.size()))) {
			return false;
		}
		if (!hit && (!head.equals(x) || !tail.empty())) {
			return false;
		}
		const bool        hit2 = x.rpartition(ac::ACString::from_utf8(sep), head, tail);
		const std::size_t k    = sep.empty() ? std::string::npos : exp.rfind(sep);
		if (hit2 != (k != std::string::npos)) {
			return false;
		}
		if (hit2 && (head.to_utf8() != exp.substr(0, k) || tail.to_utf8() != exp.substr(k + sep.size()))) {
			return false;
		}
		if (!hit2 && (!head.equals(x) || !tail.empty())) {
			return false;
		}
	}
	return true;
}

// --- 187-191: F3, algebra and round trips ----------------------------------------------------

static __declspec(noinline) bool fuzz_algebra_split_join()
{
	std::uint32_t state = 0x31415926u;
	for (int iter = 0; iter < 20; ++iter) {
		const std::string  raw = (iter < 12) ? fuzz_ascii_payload(state, iter) : fuzz_malformed_payload(state, iter - 12);
		const ac::ACString s   = ac::ACString::from_utf8(raw);
		const ac::ACString sep = ac::ACString::from_utf8(",");
		ac::ACString       f[kRefCap];
		const std::size_t  n = s.split(sep, f, kRefCap);
		if (n <= kRefCap) {
			// Re-joining with the same separator must reproduce the payload, trailing empty
			// fields included - for malformed bytes as well, since both are byte-level.
			ac::ACString joined;
			if (!ac::ACString::join(sep, f, n, joined) || !joined.equals(s)) {
				return false;
			}
		}
		if (s.split(sep, nullptr, 0) != n) {
			return false;
		}

		// trim: idempotent, never longer, and the left/right halves compose into it in either
		// order because each scan is local to one code point.
		const ac::ACString cut = ac::ACString::from_utf8(" ,x");
		ac::ACString       t   = s;
		if (!t.trim(cut)) {
			return false;
		}
		ac::ACString t2 = t;
		if (!t2.trim(cut) || !t2.equals(t) || t.size() > s.size()) {
			return false;
		}
		ac::ACString l = s;
		if (!l.trim_left(cut) || !l.trim_right(cut) || !l.equals(t)) {
			return false;
		}
		ac::ACString r = s;
		if (!r.trim_right(cut) || !r.trim_left(cut) || !r.equals(t)) {
			return false;
		}
	}
	return true;
}

static __declspec(noinline) bool fuzz_algebra_padding()
{
	std::uint32_t state   = 0x27182818u;
	const char    pad     = '~';
	for (int iter = 0; iter < 20; ++iter) {
		const std::string  raw = (iter < 12) ? fuzz_ascii_payload(state, iter) : fuzz_malformed_payload(state, iter - 12);
		const ac::ACString s   = ac::ACString::from_utf8(raw);
		const std::size_t  orig = raw.size();
		const std::size_t  widths[4] = {0, orig, orig + 1, 71};
		const std::size_t  w         = widths[fuzz_next(state) % 4];

		ac::ACString a = s;
		if (!a.ljust(w, pad) || !fuzz_check_padded(a.to_utf8(), raw, w, pad, 0)) {
			return false;
		}
		ac::ACString b = s;
		if (!b.rjust(w, pad) || !fuzz_check_padded(b.to_utf8(), raw, w, pad, w > orig ? w - orig : 0)) {
			return false;
		}
		ac::ACString c = s;
		if (!c.center(w, pad) || !fuzz_check_padded(c.to_utf8(), raw, w, pad, w > orig ? (w - orig) / 2 : 0)) {
			return false;
		}

		// zfill: the same contract with a leading sign kept in front of the zero run.
		ac::ACString      z    = s;
		const std::size_t sign = (!raw.empty() && (raw[0] == '+' || raw[0] == '-')) ? 1u : 0u;
		if (!z.zfill(w)) {
			return false;
		}
		const std::string zg   = z.to_utf8();
		const std::size_t zlen = w > orig ? w : orig;
		if (zg.size() != zlen || (sign != 0 && zg[0] != raw[0])) {
			return false;
		}
		for (std::size_t i = sign; i < sign + (zlen - orig); ++i) {
			if (zg[i] != '0') {
				return false;
			}
		}
		if (orig > sign && zg.compare(sign + (zlen - orig), orig - sign, raw, sign, orig - sign) != 0) {
			return false;
		}

		// repeat: n copies, the identity for 1 and the empty string for 0.
		ac::ACString      rp   = s;
		const std::size_t nrep = fuzz_next(state) % 4;
		std::string       exp;
		for (std::size_t i = 0; i < nrep; ++i) {
			exp += raw;
		}
		if (!rp.repeat(nrep) || rp.to_utf8() != exp) {
			return false;
		}
	}
	return true;
}

static __declspec(noinline) bool fuzz_algebra_partition_path()
{
	std::uint32_t state = 0x14142135u;
	for (int iter = 0; iter < 24; ++iter) {
		// dir + separator + name: the two halves then re-join exactly, which a payload with no
		// separator at all is the degenerate case of.  No payload here starts with a drive
		// prefix, so dirname() has no "C:" to keep.
		const std::string sep_s = (iter % 2 == 0) ? "/" : "\\";
		std::string       dir;
		std::string       name;
		if (iter % 4 != 0) {
			for (std::size_t k = 0, n = fuzz_next(state) % 7; k < n; ++k) {
				dir.push_back("abc"[fuzz_next(state) % 3]);
			}
		}
		for (std::size_t k = 0, n = 1 + fuzz_next(state) % 6; k < n; ++k) {
			name.push_back("xyz"[fuzz_next(state) % 3]);
		}
		const bool         slashed = iter % 3 != 0;
		const std::string  full    = slashed ? dir + sep_s + name : name;
		const ac::ACString p       = ac::ACString::from_utf8(full);
		const ac::ACString base    = p.basename();
		const ac::ACString dn      = p.dirname();
		if (!base.equals(ac::ACString::from_utf8(name))) {
			return false;
		}
		if (slashed) {
			// A head that is nothing but separators is kept ("/a" -> "/"), so with a non-empty
			// directory part the two halves re-join with the separator that was used; with an
			// empty one the separator is already part of dirname().
			const std::string dn_s = dn.to_utf8();
			if (dir.empty()) {
				if (dn_s != sep_s) {
					return false;
				}
			} else {
				if (dn_s != dir || dn_s + sep_s + base.to_utf8() != full) {
					return false;
				}
			}
		} else {
			if (!dn.empty() || !base.equals(p)) {
				return false;
			}
		}
		// split_ext partitions the payload at one dot that is not part of a leading dot run.
		ac::ACString root;
		ac::ACString ext;
		p.split_ext(root, ext);
		if (root.to_utf8() + ext.to_utf8() != full) {
			return false;
		}
		if (!ext.empty() && ext.to_utf8()[0] != '.') {
			return false;
		}
		// partition/rpartition on the same payload: the pieces always reconstitute it, and a
		// separator that does not occur is a refusal that still writes both halves.
		const ac::ACString sep = ac::ACString::from_utf8(sep_s);
		ac::ACString       head;
		ac::ACString       tail;
		if (slashed) {
			if (!p.partition(sep, head, tail) || head.to_utf8() + sep_s + tail.to_utf8() != full) {
				return false;
			}
			if (!p.rpartition(sep, head, tail) || head.to_utf8() + sep_s + tail.to_utf8() != full) {
				return false;
			}
		} else {
			if (p.partition(sep, head, tail) || !head.equals(p) || !tail.empty()) {
				return false;
			}
			if (p.rpartition(sep, head, tail) || !head.equals(p) || !tail.empty()) {
				return false;
			}
		}
	}
	return true;
}

static __declspec(noinline) bool fuzz_algebra_lines()
{
	std::uint32_t     state   = 0x16180339u;
	const char        kAxis[] = "ab\r\n";
	for (int iter = 0; iter < 16; ++iter) {
		std::string       raw;
		const std::size_t n = fuzz_next(state) % 16;
		for (std::size_t k = 0; k < n; ++k) {
			raw.push_back(kAxis[fuzz_next(state) % (sizeof(kAxis) - 1)]);
		}
		if (iter == 0) {
			raw = std::string();
		} else if (iter == 1) {
			raw = std::string("\r\n");
		} else if (iter == 2) {
			raw = std::string("\n\n\n");
		} else if (iter == 3) {
			raw = std::string("\r");
		}
		const ac::ACString s = ac::ACString::from_utf8(raw);
		ac::ACString       f[16];
		std::string        ref[16];
		const std::size_t  nf = s.split_lines(f, 16);
		const std::size_t  rn = ref_lines(raw, false, ref, 16);
		if (nf != rn || !fuzz_fields_equal(f, nf, ref, 16)) {
			return false;
		}
		// keep_ends keeps every byte, so the fields with an empty separator re-join to the
		// payload exactly; without it, all that disappeared are the terminators.
		const std::size_t nk = s.split_lines(f, 16, true);
		const std::size_t rk = ref_lines(raw, true, ref, 16);
		if (nk != rk || !fuzz_fields_equal(f, nk, ref, 16) || nk > 16) {
			return false;
		}
		ac::ACString joined;
		if (!ac::ACString::join(ac::ACString(), f, nk, joined) || joined.to_utf8() != raw) {
			return false;
		}
		std::string stripped;
		for (std::size_t i = 0; i < raw.size(); ++i) {
			if (raw[i] != '\r' && raw[i] != '\n') {
				stripped.push_back(raw[i]);
			}
		}
		const std::size_t nd = s.split_lines(f, 16);
		if (nd > 16 || !ac::ACString::join(ac::ACString(), f, nd, joined) || joined.to_utf8() != stripped) {
			return false;
		}
	}
	return true;
}

// Every method the batch documents as self-aliasing, with the operand being the receiver: the
// copy paths must hold, and none of them may leave the object revealed, wedged, or with a zero
// key.
static __declspec(noinline) bool fuzz_alias_battery()
{
	std::uint32_t state = 0x5A5A1234u;
	for (int iter = 0; iter < 20; ++iter) {
		const std::string  raw = (iter % 2 == 0) ? fuzz_malformed_payload(state, iter / 2) : fuzz_ascii_payload(state, iter / 2);
		const ac::ACString s0  = ac::ACString::from_utf8(raw);

		// The cutset is the payload itself, so every code point qualifies and the result is
		// empty - including for a payload of pure continuation bytes, where the right scan used
		// to step past its own start and wrap.
		ac::ACString x = s0;
		if (!x.trim(x) || !x.empty()) {
			return false;
		}
		x = s0;
		if (!x.trim_left(x) || !x.empty()) {
			return false;
		}
		x = s0;
		if (!x.trim_right(x) || !x.empty()) {
			return false;
		}
		// A string occurs in itself exactly once, empty payload included (the empty needle has
		// the closed form).
		x = s0;
		if (x.count(x) != 1) {
			return false;
		}
		// split/rsplit against itself: the match sits at offset 0, so a non-empty payload gives
		// two empty fields and an empty one gives none (its own separator is the empty string,
		// i.e. whitespace mode).
		ac::ACString      f[4];
		const std::size_t n = (x = s0).split(x, f, 4);
		if (raw.empty() ? n != 0 : (n != 2 || !f[0].empty() || !f[1].empty())) {
			return false;
		}
		const std::size_t m = (x = s0).rsplit(x, f, 4);
		if (raw.empty() ? m != 0 : (m != 2 || !f[0].empty() || !f[1].empty())) {
			return false;
		}
		// Removing the payload from itself removes all of it.
		x = s0;
		if (!x.remove_prefix(x) || !x.empty()) {
			return false;
		}
		x = s0;
		if (!x.remove_suffix(x) || !x.empty()) {
			return false;
		}
		// partition against itself matches the whole payload at 0 and leaves both halves empty;
		// an empty payload has no separator at all.
		ac::ACString head;
		ac::ACString tail;
		x = s0;
		if (raw.empty()) {
			if (x.partition(x, head, tail) || !head.empty() || !tail.empty()) {
				return false;
			}
			if (x.rpartition(x, head, tail) || !head.empty() || !tail.empty()) {
				return false;
			}
		} else if (!x.partition(x, head, tail) || !head.empty() || !tail.empty()) {
			return false;
		} else {
			x = s0;
			if (!x.rpartition(x, head, tail) || !head.empty() || !tail.empty()) {
				return false;
			}
		}
		{
			// head may be the receiver: both halves are computed before either is written, so
			// the receiver must end up holding exactly what a plain call would have put there.
			x                       = s0;
			const ac::ACString sep_a = ac::ACString::from_utf8(std::string(","));
			ac::ACString       h2;
			ac::ACString       t2;
			const bool         expect = s0.partition(sep_a, h2, t2);
			const bool         got    = x.partition(sep_a, x, t2);
			if (got != expect || !x.equals(h2)) {
				return false;
			}
		}
		{
			// ext may be the receiver as well; the root is a separate object here.
			x = s0;
			ac::ACString r2;
			ac::ACString e2;
			s0.split_ext(r2, e2);
			x.split_ext(r2, x);
			if (!x.equals(e2)) {
				return false;
			}
		}
		{
			// A part that *is* the separator object takes the copy path (parts[0] has to be the
			// same instance for this, so the separator is the first element of the array).
			ac::ACString arr[2];
			arr[0] = ac::ACString::from_utf8(std::string("|"));
			arr[1] = ac::ACString::from_utf8(std::string("z"));
			ac::ACString out;
			if (!ac::ACString::join(arr[0], arr, 2, out) || out.to_utf8() != "||z") {
				return false;
			}
		}
		// join with the single part being the output as well: the buffer is built first.
		x = s0;
		if (!ac::ACString::join(x, &x, 1, x) || !x.equals(s0) || ac::detail::Peek::revealed(x)) {
			return false;
		}
		// split_ext with the receiver as the root output.
		x = s0;
		ac::ACString ext;
		x.split_ext(x, ext);
		if (x.size() + ext.size() != s0.size()) {
			return false;
		}
		if (ac::detail::Peek::revealed(x) || ac::detail::Peek::revealed(ext) || ac::detail::Peek::key(x) == 0
		    || ac::detail::Peek::key(ext) == 0) {
			return false;
		}
	}
	return true;
}

// --- 192: F4, cipher discipline --------------------------------------------------------------

// Grows, shrinks, copies, moves and grows again, checking after every step that no copy of the
// payload is left readable anywhere the object owns.  The needle is 24 bytes from the LCG: long
// and unique enough that a hit cannot be pool garbage, and it survives every step (nothing here
// rewrites its bytes), so the check never goes vacuous.
static __declspec(noinline) bool fuzz_cipher_discipline()
{
	std::uint32_t state = 0x5EED5EEDu;
	for (int iter = 0; iter < 4; ++iter) {
		std::string needle;
		for (int k = 0; k < 24; ++k) {
			needle.push_back(static_cast<char>('A' + fuzz_next(state) % 26));
		}
		std::string raw = needle;
		raw.append(20 + static_cast<std::size_t>(iter) * 30, 'z'); // 44 .. 134 bytes: inline and pool
		ac::ACString s = ac::ACString::from_utf8(raw);
		if (!fuzz_sealed(s, needle)) {
			return false;
		}

		std::uint64_t k0 = ac::detail::Peek::key(s);
		if (!s.ljust(200) || ac::detail::Peek::key(s) == k0) {
			return false; // grow: the inline array is abandoned and must hold ciphertext
		}
		if (!fuzz_sealed(s, needle)) {
			return false;
		}

		k0 = ac::detail::Peek::key(s);
		if (!s.trim_right(ac::ACString::from_utf8(" ")) || ac::detail::Peek::key(s) == k0) {
			return false; // shrink: the bytes past the new length must be re-sealed
		}
		if (!fuzz_sealed(s, needle)) {
			return false;
		}

		k0 = ac::detail::Peek::key(s);
		if (!s.repeat(2) || ac::detail::Peek::key(s) == k0) {
			return false; // and grow again, into an existing pool block
		}
		if (!fuzz_sealed(s, needle)) {
			return false;
		}

		// The copy is independent; the move leaves the source valid and the destination sealed.
		ac::ACString c(s);
		if (ac::detail::Peek::key(c) == ac::detail::Peek::key(s)) {
			return false;
		}
		if (!fuzz_sealed(c, needle)) {
			return false;
		}
		ac::ACString m(std::move(c));
		if (!fuzz_sealed(m, needle) || !fuzz_sealed(c, needle)) {
			return false;
		}

		// A large shrink: everything past the new length has to be re-encrypted too.
		k0 = ac::detail::Peek::key(m);
		if (!m.trim_right(ac::ACString::from_utf8("z")) || ac::detail::Peek::key(m) == k0) {
			return false;
		}
		if (!fuzz_sealed(m, needle)) {
			return false;
		}
	}
	return true;
}

// --- 193: F5, bounded widths and sizing calls ------------------------------------------------

static __declspec(noinline) bool fuzz_bounded_widths()
{
	const char* const payloads[3] = {"ab", "", "-1234567890"};
	for (int iter = 0; iter < 3; ++iter) {
		const std::string  raw = payloads[iter];
		const ac::ACString ref = ac::ACString::from_utf8(raw);
		for (int which = 0; which < 6; ++which) {
			ac::ACString      x    = ref;
			const std::size_t cap0 = ac::detail::Peek::capacity(x);
			bool              ok   = false;
			switch (which) {
			case 0:
				// npos / 2 + 1 is the smallest count the overflow guard must catch on a
				// two-byte payload; on an empty one 0 * n is exactly 0, so it is a no-op.
				ok = raw.empty() ? (x.repeat(ac::ACString::npos) && x.repeat(ac::ACString::npos / 2 + 1))
				                 : (!x.repeat(ac::ACString::npos) && !x.repeat(ac::ACString::npos / 2 + 1));
				break;
			case 1:
				ok = !x.ljust(ac::ACString::npos) && !x.ljust(ac::ACString::npos - 1);
				break;
			case 2:
				ok = !x.rjust(ac::ACString::npos) && !x.rjust(ac::ACString::npos / 2 + 1);
				break;
			case 3:
				ok = !x.center(ac::ACString::npos) && !x.center(ac::ACString::npos - 1);
				break;
			case 4:
				ok = !x.zfill(ac::ACString::npos) && !x.zfill(ac::ACString::npos - 1);
				break;
			default:
				ok = !x.ljust(5, static_cast<char>(0x80)) && !x.rjust(5, static_cast<char>(0xAB))
				     && !x.center(5, static_cast<char>(0xFF));
				break;
			}
			// Either the call refused, or it was a no-op: in both cases the bytes are untouched,
			// the buffer was not grown, and the instance is still sealed with a live key.
			if (!ok || !x.equals(ref) || ac::detail::Peek::capacity(x) != cap0
			    || ac::detail::Peek::revealed(x) || ac::detail::Peek::key(x) == 0) {
				return false;
			}
		}
	}

	// A sizing call writes nothing: cap == 0 must leave the object it was handed alone, and a
	// null array must be accepted as "count only".
	const ac::ACString s    = ac::ACString::from_utf8("a,b,c");
	const ac::ACString sep  = ac::ACString::from_utf8(",");
	const ac::ACString keep = ac::ACString::from_utf8("SENTINEL");
	ac::ACString       guard = keep;
	if (s.split(sep, &guard, 0) != 3 || !guard.equals(keep)) {
		return false;
	}
	if (s.rsplit(sep, &guard, 0) != 3 || !guard.equals(keep)) {
		return false;
	}
	if (s.split_lines(&guard, 0) != 1 || !guard.equals(keep)) {
		return false;
	}
	if (s.split(sep, nullptr, 4) != 3 || s.rsplit(sep, nullptr, 4) != 3 || s.split_lines(nullptr, 4) != 1) {
		return false;
	}
	if (!guard.equals(keep)) {
		return false;
	}
	// The sizing call and a call that really stores the fields must agree on the count.
	ac::ACString five[5];
	if (s.split(sep, five, 5) != s.split(sep, nullptr, 0) || s.rsplit(sep, five, 5) != s.rsplit(sep, nullptr, 0)) {
		return false;
	}

	// Embedded NULs are ordinary bytes to every one of these methods: a suffix, a repeat, a
	// count and a join carry them through, and the comparison is size-aware throughout.
	const ac::ACString nul = ac::ACString::from_utf8(std::string("a\0b", 3));
	ac::ACString       n1  = nul;
	if (!n1.remove_suffix(ac::ACString::from_utf8(std::string("\0b", 2))) || n1.to_utf8() != "a") {
		return false;
	}
	ac::ACString n2 = nul;
	if (!n2.repeat(2) || n2.size() != 6
	    || n2.to_utf8() != std::string("a\0b", 3) + std::string("a\0b", 3)) {
		return false;
	}
	if (nul.count(ac::ACString::from_utf8(std::string("\0", 1))) != 1) {
		return false;
	}
	const ac::ACString nul_parts[2] = {nul, nul};
	ac::ACString       nul_join;
	if (!ac::ACString::join(ac::ACString::from_utf8(std::string("-")), nul_parts, 2, nul_join)
	    || nul_join.to_utf8() != std::string("a\0b", 3) + std::string("-") + std::string("a\0b", 3)) {
		return false;
	}
	return true;
}

} // namespace

namespace ac::test {

bool check(int id, const ACString& name, bool ok)
{
	const ACString::Reveal r = name.reveal();
	AC_LOG("[ACString] %s id=%d name=%s\n", ok ? "PASS" : "FAIL", id, r.bytes());
	return ok;
}

void skip(int id, const ACString& name)
{
	const ACString::Reveal r = name.reveal();
	AC_LOG("[ACString] SKIP id=%d name=%s\n", id, r.bytes());
}

// The case list is split across sixteen functions instead of living in one.
//
// Every case name travels through ACSTR(), whose xor_string temporary is ~164 bytes, and the
// compiler gives each of them its own stack slot.  One function holding the whole list does not
// fit: measured at 145 cases, its frame alone was 23,744 bytes of a kernel thread's 24 KB stack,
// the first pool allocation inside a case (ExAllocatePoolWithTag -> RtlpHpSegMgrCommit) crossed
// the guard page and the machine bugchecked with 0x7F / arg1 8 (double fault) before the first
// verdict was ever printed - and every batch since has only made the list longer.  Consecutive
// ids therefore run in small noinline groups: noinline because an inlining compiler would put
// the frames straight back together, and small because ~2 KB does not crowd the allocation paths
// a case may call.  The cases, their order and their verdicts are unchanged.
struct Tally {
	int passed  = 0;
	int failed  = 0;
	int skipped = 0;
};

#define AC_RUN(id, name, expr)                    \
	do {                                          \
		if (AC_CASE(id, name, expr)) {            \
			++t_.passed;                          \
		} else {                                  \
			++t_.failed;                          \
		}                                         \
	} while (0)


static __declspec(noinline) void run_cases_001_012(Tally& t_)
{
	AC_RUN(1, "ctor char*",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8("hello");
		       return s.size() == 5 && s.to_utf8() == "hello" && !s.empty();
	       }()));

	AC_RUN(2, "ctor char*+len",
	       ([] {
		       const char         raw[3] = {'a', '\0', 'b'};
		       const ac::ACString s      = ac::ACString::from_utf8(raw, 3);
		       return s.size() == 3 && s.to_utf8() == std::string("a\0b", 3);
	       }()));

	AC_RUN(3, "ctor char* null",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8(static_cast<const char*>(nullptr));
		       return s.empty() && s.to_utf8().empty();
	       }()));

	AC_RUN(4, "ctor wchar_t*", ([] { return ac::ACString::from_utf16(L"hello").to_utf8() == "hello"; }()));

	AC_RUN(5, "ctor wchar_t*+len",
	       ([] {
		       const wchar_t      raw[3] = {L'a', L'\0', L'b'};
		       const ac::ACString s      = ac::ACString::from_utf16(raw, 3);
		       return s.size() == 3 && s.to_utf8() == std::string("a\0b", 3);
	       }()));

	AC_RUN(6, "ctor std::string",
	       ([] {
		       const std::string  in("hello");
		       const ac::ACString s = ac::ACString::from_utf8(in);
		       return s.size() == 5 && s.to_utf8() == "hello";
	       }()));

	AC_RUN(7, "ctor std::wstring",
	       ([] {
		       const std::wstring in(L"hello");
		       const ac::ACString s = ac::ACString::from_utf16(in);
		       return s.to_utf8() == "hello";
	       }()));

	AC_RUN(8, "ctor ANSI_STRING Length",
	       ([] {
		       char        raw[9] = {'a', 'b', 'c', '\0', 'X', 'X', 'X', 'X', '\0'};
		       ANSI_STRING as{};
		       as.Length        = 3; // MaximumLength is deliberately larger than Length
		       as.MaximumLength = 8;
		       as.Buffer        = raw;
		       const ac::ACString s = ac::ACString::from_ansi(as);
		       // from_acp wraps the same bytes into an ANSI_STRING, so the two must agree
		       // whatever the code page does with them.
		       if (s.size() != 3 || s.to_utf8() != "abc" || !ac::ACString::from_acp(raw, 3).equals(s)) {
			       return false;
		       }
		       // A null source collapses to empty whatever the explicit length claims -
		       // otherwise Rtl would read bytes through a null Buffer.
		       if (!ac::ACString::from_acp(static_cast<const char*>(nullptr), 5).empty()) {
			       return false;
		       }
		       // An ANSI_STRING with a non-zero Length but a null Buffer is malformed; Rtl
		       // would read through the null pointer.  Same shape from_acp now rejects.
		       ANSI_STRING malformed{};
		       malformed.Length        = 5;
		       malformed.MaximumLength = 5;
		       malformed.Buffer        = nullptr;
		       if (!ac::ACString::from_ansi(malformed).empty()) {
			       return false;
		       }
		       // An ANSI_STRING counts its bytes in a USHORT, so anything longer must be
		       // refused rather than truncated to its low 16 bits and decoded as a prefix.
		       const std::string huge(70000, 'a');
		       return ac::ACString::from_acp(huge.data(), 70000).empty()
		              && ac::ACString::from_acp(huge.data(), 0xFFFE).empty();
	       }()));

	// 9 is handled below: it may legitimately be skipped on a code page that cannot
	// represent the sample character.

	AC_RUN(10, "ctor UNICODE_STRING",
	       ([] {
		       UNICODE_STRING us{};
		       ::RtlInitUnicodeString(&us, L"hello");
		       const ac::ACString s = ac::ACString::from_unicode(us);
		       return s.to_utf8() == "hello";
	       }()));

	AC_RUN(11, "ctor UNICODE_STRING empty",
	       ([] {
		       UNICODE_STRING     us{};
		       const ac::ACString s = ac::ACString::from_unicode(us);
		       return s.empty() && s.to_utf8().empty();
	       }()));

	AC_RUN(12, "literal ansi",
	       ([] {
		       const ac::ACString lit = ACSTR("MUSA_ACSTRING_SECRET_LITERAL_7f3a");
		       const ac::ACString run = ac::ACString::from_utf8(ansi_secret_runtime());
		       return lit.size() == run.size() && lit.equals(run) && lit.size() == 33;
	       }()));
}


static __declspec(noinline) void run_cases_013_024(Tally& t_)
{
	AC_RUN(13, "literal wide",
	       ([] {
		       const ac::ACString lit = ACSTR(L"MUSA_ACSTRING_SECRET_WIDE_9c41");
		       return lit.to_utf16() == wide_secret_runtime();
	       }()));

	AC_RUN(14, "literal empty",
	       ([] {
		       const ac::ACString s = ACSTR("");
		       return s.empty() && s.size() == 0;
	       }()));

	AC_RUN(15, "default ctor + clear",
	       ([] {
		       ac::ACString empty;
		       if (!empty.empty() || empty.size() != 0) {
			       return false;
		       }
		       ac::ACString s = ac::ACString::from_utf8("hello");
		       s.clear();
		       if (!s.empty() || s.size() != 0) {
			       return false;
		       }
		       const ac::ACString::Reveal r = s.reveal();
		       return r.bytes()[0] == '\0';
	       }()));

	AC_RUN(16, "to_utf8 UTF-8 roundtrip",
	       ([] {
		       const ac::ACString wide = ac::ACString::from_utf16(L"\x4E2D\x6587\xD83D\xDE00"); // U+4E2D U+6587 U+1F600
		       const std::string  utf8 = wide.to_utf8();
		       if (utf8 != "\xE4\xB8\xAD\xE6\x96\x87\xF0\x9F\x98\x80") {
			       return false;
		       }
		       const ac::ACString back = ac::ACString::from_utf8(utf8);
		       return back.equals(wide) && back.size() == 10;
	       }()));

	AC_RUN(17, "to_utf16 roundtrip",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf16(L"\x4E2D\x6587\xD83D\xDE00");
		       return s.to_utf16() == L"\x4E2D\x6587\xD83D\xDE00" && s.to_utf16().size() == 4;
	       }()));

	AC_RUN(18, "to_unicode",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8("hello");
		       ac::UnicodeString   us;
		       if (!s.to_unicode(us)) {
			       return false;
		       }
		       const UNICODE_STRING& get = us.get();
		       return static_cast<std::size_t>(get.Length) == 5 * sizeof(wchar_t) && get.Buffer[5] == L'\0'
		              && memcmp(get.Buffer, L"hello", 5 * sizeof(wchar_t)) == 0;
	       }()));

	AC_RUN(19, "to_acp ASCII",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8("abc");
		       ac::AnsiString      out;
		       if (!s.to_acp(out)) {
			       return false;
		       }
		       if (out.get().Length != 3 || out.c_str()[3] != '\0' || strcmp(out.c_str(), "abc") != 0) {
			       return false;
		       }
		       // A zero-length payload is the only input that reaches
		       // RtlUnicodeStringToAnsiString with a NULL, zero-length source UNICODE_STRING -
		       // and success must still be reported, with a NUL terminated empty result.
		       const ac::ACString empty_text = ac::ACString::from_utf8("");
		       ac::AnsiString     empty_out;
		       return empty_text.to_acp(empty_out) && empty_out.empty()
		              && empty_out.get().Buffer != nullptr && empty_out.c_str()[0] == '\0';
	       }()));

	AC_RUN(20, "to_acp oversize",
	       ([] {
		       // Rejected inside nt_len_ok, before Rtl is ever reached: a USHORT cannot hold
		       // the 40001 elements this would need.
		       const ac::ACString big = ac::ACString::from_utf8(repeat_char('a', 40000));
		       ac::AnsiString      out;
		       if (big.to_acp(out) || !out.empty() || big.size() != 40000) {
			       return false;
		       }
		       // U+1F600 is astral.  Measured: RtlUnicodeStringToAnsiString does NOT fail on
		       // it - CP_ACP substitutes, returning "??" (3F 3F) here, and CP1252 behaves the
		       // same way for U+4E2D.  So this asserts the substitution contract instead: the
		       // populated destination is replaced either by the conversion result or by an
		       // empty string, never left holding its previous contents.
		       ac::AnsiString seeded;
		       if (!ac::ACString::from_utf8("seed").to_acp(seeded) || seeded.empty()) {
			       return false;
		       }
		       const ac::ACString emoji = ac::ACString::from_utf16(L"\xD83D\xDE00"); // U+1F600
		       if (emoji.to_acp(seeded)) {
			       return !seeded.empty();
		       }
		       return seeded.empty() && seeded.get().Buffer == nullptr;
	       }()));

	AC_RUN(21, "equals / == / !=",
	       ([] {
		       const ac::ACString a = ac::ACString::from_utf8("abc");
		       const ac::ACString b = ac::ACString::from_utf8("abc");
		       const ac::ACString c = ac::ACString::from_utf8("abd");
		       const ac::ACString e1;
		       const ac::ACString e2;
		       // The two empty instances are distinct objects, so this exercises the n == 0
		       // short-circuit in equals() rather than the self-alias path.
		       const bool plain =
		           a == b && a.equals(b) && a != c && !a.equals(c) && e1.equals(e2) && !(e1 != e2);
		       // Self-comparison must short-circuit: a second reveal on the same state would
		       // decrypt it twice and leave the instance unreadable once both scopes close.
		       const bool self = a.equals(a) && a == a && e1.equals(e1);
		       return plain && self && a.to_utf8() == "abc" && e1.to_utf8().empty();
	       }()));

	AC_RUN(22, "equals_ignore_case ASCII",
	       ([] {
		       const ac::ACString a = ac::ACString::from_utf8("AbC");
		       const ac::ACString b = ac::ACString::from_utf8("aBc");
		       const ac::ACString c = ac::ACString::from_utf8("aBd");
		       return a.equals_ignore_case(b) && !a.equals_ignore_case(c);
	       }()));

	AC_RUN(23, "equals_ignore_case non-ASCII",
	       ([] {
		       const ac::ACString upper = ac::ACString::from_utf8("\xC3\x84"); // U+00C4
		       const ac::ACString lower = ac::ACString::from_utf8("\xC3\xA4"); // U+00E4
		       return !upper.equals_ignore_case(lower) && !upper.equals(lower);
	       }()));

	AC_RUN(24, "compare",
	       ([] {
		       const ac::ACString ab = ac::ACString::from_utf8("ab");
		       const bool plain = ac::ACString::from_utf8("a").compare(ac::ACString::from_utf8("b")) < 0
		                          && ac::ACString::from_utf8("a").compare(ac::ACString::from_utf8("a")) == 0
		                          && ac::ACString::from_utf8("b").compare(ac::ACString::from_utf8("a")) > 0
		                          && ac::ACString::from_utf8("ab").compare(ac::ACString::from_utf8("a")) > 0;
		       return plain && ab.compare(ab) == 0 && ab.to_utf8() == "ab";
	       }()));
}


static __declspec(noinline) void run_cases_025_036(Tally& t_)
{
	AC_RUN(25, "find hit",
	       ([] {
		       const ac::ACString h = ac::ACString::from_utf8("abcdef");
		       const bool plain = h.find(ac::ACString::from_utf8("cd")) == 2 && h.find(ac::ACString::from_utf8("a")) == 0
		                          && h.find(ac::ACString::from_utf8("f")) == 5 && h.contains(ac::ACString::from_utf8("cde"));
		       const bool self = h.find(h) == 0 && h.contains(h);
		       return plain && self && h.to_utf8() == "abcdef";
	       }()));

	AC_RUN(26, "find miss",
	       ([] {
		       const ac::ACString h = ac::ACString::from_utf8("abc");
		       return h.find(ac::ACString::from_utf8("zz")) == ac::ACString::npos && h.find(ac::ACString::from_utf8("")) == 0;
	       }()));

	AC_RUN(27, "find from",
	       ([] {
		       const ac::ACString h = ac::ACString::from_utf8("abab");
		       return h.find(ac::ACString::from_utf8("ab"), 1) == 2 && h.find(ac::ACString::from_utf8("ab"), 99) == ac::ACString::npos
		              && h.find(ac::ACString::from_utf8("ab"), 2) == 2;
	       }()));

	AC_RUN(28, "rfind",
	       ([] {
		       const ac::ACString h = ac::ACString::from_utf8("abab");
		       const bool plain = h.rfind(ac::ACString::from_utf8("ab")) == 2 && h.rfind(ac::ACString::from_utf8("ab"), 1) == 0
		                          && h.rfind(ac::ACString::from_utf8("zz")) == ac::ACString::npos
		                          && h.rfind(ac::ACString::from_utf8("")) == 4;
		       return plain && h.rfind(h) == 0 && h.to_utf8() == "abab";
	       }()));

	AC_RUN(29, "contains",
	       ([] {
		       const ac::ACString h = ac::ACString::from_utf8("abc");
		       return h.contains(ac::ACString::from_utf8("b")) && !h.contains(ac::ACString::from_utf8("d"));
	       }()));

	AC_RUN(30, "starts_with",
	       ([] {
		       const ac::ACString h = ac::ACString::from_utf8("abc");
		       const bool plain = h.starts_with(ac::ACString::from_utf8("ab")) && !h.starts_with(ac::ACString::from_utf8("bc"))
		                          && h.starts_with(ac::ACString::from_utf8("")) && h.starts_with(ac::ACString::from_utf8("abc"));
		       return plain && h.starts_with(h) && h.to_utf8() == "abc";
	       }()));

	AC_RUN(31, "ends_with",
	       ([] {
		       const ac::ACString h = ac::ACString::from_utf8("abc");
		       const bool plain = h.ends_with(ac::ACString::from_utf8("bc")) && !h.ends_with(ac::ACString::from_utf8("ab"))
		                          && h.ends_with(ac::ACString::from_utf8("")) && h.ends_with(ac::ACString::from_utf8("abc"));
		       return plain && h.ends_with(h) && h.to_utf8() == "abc";
	       }()));

	AC_RUN(32, "append inline",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("ab");
		       const bool   was_inline = buffer_is_inline(s);
		       const bool   ok         = s.append(ac::ACString::from_utf8("cd"));
		       if (!was_inline || !ok || !buffer_is_inline(s) || s.size() != 4 || s.to_utf8() != "abcd") {
			       return false;
		       }
		       ac::ACString t = ac::ACString::from_utf8("ab");
		       return t.append(t) && t.to_utf8() == "abab" && buffer_is_inline(t);
	       }()));

	AC_RUN(33, "append beyond 64B",
	       ([] {
		       // 60 'Q' still fits inline; appending past 64 bytes forces the inline -> pool
		       // promotion while the payload is decrypted.  The abandoned inline array is the
		       // first 64 bytes of the object, so nothing in the object may still hold the
		       // payload in the clear.  A 61-byte run of 'Q' cannot occur by chance.
		       const std::string  head(60, 'Q');
		       ac::ACString       s = ac::ACString::from_utf8(head);
		       const bool        ok = s.append(ac::ACString::from_utf8(repeat_char('c', 200)));
		       if (!ok || s.size() != 260 || buffer_is_inline(s)
		           || s.to_utf8() != head + repeat_char('c', 200)) {
			       return false;
		       }
		       const std::uint8_t* base = reinterpret_cast<const std::uint8_t*>(&s);
		       for (std::size_t i = 0; i + head.size() <= sizeof(ac::ACString); ++i) {
			       if (memcmp(base + i, head.data(), head.size()) == 0) {
				       return false;
			       }
		       }
		       return true;
	       }()));

	AC_RUN(34, "append empty",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("ab");
		       const bool   ok = s.append(ac::ACString());
		       return ok && s.to_utf8() == "ab" && s.size() == 2;
	       }()));

	AC_RUN(35, "insert head",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("bcd");
		       if (!s.insert(0, ac::ACString::from_utf8("a")) || s.to_utf8() != "abcd") {
			       return false;
		       }
		       ac::ACString t = ac::ACString::from_utf8("ab");
		       return t.insert(0, t) && t.to_utf8() == "abab";
	       }()));

	AC_RUN(36, "insert middle",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("abef");
		       return s.insert(2, ac::ACString::from_utf8("cd")) && s.to_utf8() == "abcdef";
	       }()));
}


static __declspec(noinline) void run_cases_037_048(Tally& t_)
{
	AC_RUN(37, "insert tail",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("abc");
		       return s.insert(s.size(), ac::ACString::from_utf8("Z")) && s.to_utf8() == "abcZ";
	       }()));

	AC_RUN(38, "insert on continuation byte",
	       ([] {
		       ac::ACString       s = ac::ACString::from_utf8("\xE4\xB8\xAD\xE6\x96\x87"); // U+4E2D U+6587
		       const std::string  before = s.to_utf8();
		       const bool         ok     = s.insert(1, ac::ACString::from_utf8("X")); // 0xB8 is a continuation
		       return !ok && s.to_utf8() == before && s.size() == 6;
	       }()));

	AC_RUN(39, "insert out of range",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("abc");
		       return !s.insert(s.size() + 1, ac::ACString::from_utf8("X")) && s.to_utf8() == "abc";
	       }()));

	AC_RUN(40, "erase middle",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("abcdef");
		       return s.erase(2, 2) && s.to_utf8() == "abef" && s.size() == 4;
	       }()));

	AC_RUN(41, "erase to end",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("abcdef");
		       ac::ACString b = ac::ACString::from_utf8("abcdef");
		       return a.erase(2) && a.to_utf8() == "ab" && b.erase(0, 0) && b.to_utf8() == "abcdef"
		              && b.erase(b.size()) && b.to_utf8() == "abcdef";
	       }()));

	AC_RUN(42, "erase invalid pos",
	       ([] {
		       const ac::ACString c = ac::ACString::from_utf8("\xE4\xB8\xAD\xE6\x96\x87"); // U+4E2D U+6587
		       const std::string  before = c.to_utf8();
		       ac::ACString       probe(c);
		       const bool branch_ok = !probe.erase(1) && !probe.erase(c.size() + 1);
		       // An end offset landing inside a sequence must be refused too, otherwise the
		       // tail would begin with a stray continuation byte.
		       const bool end_ok = !probe.erase(0, 1) && !probe.erase(0, 2);
		       if (!branch_ok || !end_ok || probe.to_utf8() != before) {
			       return false;
		       }
		       ac::ACString whole(c);
		       return whole.erase(0, 3) && whole.to_utf8() == "\xE6\x96\x87";
	       }()));

	AC_RUN(43, "replace grow",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("aXbX");
		       if (!s.replace(ac::ACString::from_utf8("X"), ac::ACString::from_utf8("YY")) || s.to_utf8() != "aYYbYY") {
			       return false;
		       }
		       ac::ACString u = ac::ACString::from_utf8("ab");
		       if (!u.replace(u, ac::ACString::from_utf8("Z")) || u.to_utf8() != "Z") { // from aliases *this
			       return false;
		       }
		       ac::ACString v = ac::ACString::from_utf8("ab");
		       ac::ACString w = ac::ACString::from_utf8("a");
		       if (!v.replace(w, v) || v.to_utf8() != "abb") { // to aliases *this
			       return false;
		       }
		       // from and to naming the same *other* instance: two edits on that instance
		       // would decrypt it twice, so assert the third object survives too.
		       ac::ACString       p = ac::ACString::from_utf8("aXb");
		       const ac::ACString q = ac::ACString::from_utf8("X");
		       if (!p.replace(q, q) || p.to_utf8() != "aXb" || q.to_utf8() != "X") {
			       return false;
		       }
		       // A needle that can only match inside or across a sequence boundary must not
		       // split it: neither a bare continuation byte nor a truncated sequence matches.
		       ac::ACString han = ac::ACString::from_utf8("\xE4\xB8\xAD"); // U+4E2D
		       if (!han.replace(ac::ACString::from_utf8("\xB8"), ac::ACString::from_utf8("Z")) || han.to_utf8() != "\xE4\xB8\xAD") {
			       return false;
		       }
		       if (!han.replace(ac::ACString::from_utf8("\xE4\xB8"), ac::ACString::from_utf8("Z")) || han.to_utf8() != "\xE4\xB8\xAD") {
			       return false;
		       }
		       return han.replace(ac::ACString::from_utf8("\xE4\xB8\xAD"), ac::ACString::from_utf8("Z")) && han.to_utf8() == "Z";
	       }()));

	AC_RUN(44, "replace shrink",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("aXXb");
		       return s.replace(ac::ACString::from_utf8("XX"), ac::ACString::from_utf8("")) && s.to_utf8() == "ab";
	       }()));

	AC_RUN(45, "replace miss",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("abc");
		       const bool   ok = s.replace(ac::ACString::from_utf8("zz"), ac::ACString::from_utf8("Y"));
		       return ok && s.to_utf8() == "abc";
	       }()));

	AC_RUN(46, "replace_first",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("aXaX");
		       return s.replace_first(ac::ACString::from_utf8("X"), ac::ACString::from_utf8("Y")) && s.to_utf8() == "aYaX";
	       }()));

	AC_RUN(47, "substr middle",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8("abcdef");
		       const ac::ACString p = s.substr(2, 3);
		       return p.to_utf8() == "cde" && p.size() == 3;
	       }()));

	AC_RUN(48, "substr to end",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8("abcdef");
		       return s.substr(3).to_utf8() == "def" && s.substr(0, 0).empty() && s.substr(6).empty();
	       }()));
}


static __declspec(noinline) void run_cases_049_060(Tally& t_)
{
	AC_RUN(49, "substr invalid",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8("\xE4\xB8\xAD\xE6\x96\x87");
		       if (!s.substr(s.size() + 1).empty() || !s.substr(1).empty()) {
			       return false;
		       }
		       // Both ends must be boundaries; 2 bytes of U+4E2D must not be handed out.
		       if (!s.substr(0, 1).empty() || !s.substr(0, 2).empty()) {
			       return false;
		       }
		       return s.substr(0, 3).to_utf8() == "\xE4\xB8\xAD" && s.substr(3).to_utf8() == "\xE6\x96\x87";
	       }()));

	AC_RUN(50, "trim",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8(" \t\r\nab \n");
		       if (!s.trim() || s.to_utf8() != "ab") {
			       return false;
		       }
		       ac::ACString blank = ac::ACString::from_utf8("   \t ");
		       blank.trim();
		       return blank.empty() && blank.to_utf8().empty();
	       }()));

	AC_RUN(51, "trim_left",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8(" \t ab  ");
		       return s.trim_left() && s.to_utf8() == "ab  " && s.size() == 4;
	       }()));

	AC_RUN(52, "trim_right",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("  ab \n");
		       return s.trim_right() && s.to_utf8() == "  ab" && s.size() == 4;
	       }()));

	AC_RUN(53, "to_lower",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("\xC3\x84"
		                      "AbC");
		       return s.to_lower() && s.to_utf8() == "\xC3\x84"
		                                             "abc";
	       }()));

	AC_RUN(54, "to_upper",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("\xC3\x84"
		                      "AbC");
		       return s.to_upper() && s.to_utf8() == "\xC3\x84"
		                                             "ABC";
	       }()));

	AC_RUN(55, "move semantics",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("hello");
		       ac::ACString b(std::move(a));
		       return b.to_utf8() == "hello" && b.size() == 5 && a.empty() && a.size() == 0;
	       }()));

	AC_RUN(56, "copy semantics",
	       ([] {
		       ac::ACString       a = ac::ACString::from_utf8("hello");
		       const ac::ACString b(a);
		       ac::ACString       c(b);
		       c.append(ac::ACString::from_utf8("!"));
		       return a.to_utf8() == "hello" && b.to_utf8() == "hello" && c.to_utf8() == "hello!";
	       }()));

	// 57 and 58 are the direct evidence that the storage really is ciphertext; their
	// verdicts are repeated on a dedicated summary line.
	const bool r57 = AC_CASE(57, "cipher != plain", cipher_differs_from_plain());
	if (r57) {
		++t_.passed;
	} else {
		++t_.failed;
	}

	const bool r58 = AC_CASE(58, "key rotation", key_rotates());
	if (r58) {
		++t_.passed;
	} else {
		++t_.failed;
	}

	AC_LOG("[ACString] cipher-evidence id=57=%s id=58=%s\n", r57 ? "PASS" : "FAIL", r58 ? "PASS" : "FAIL");

	AC_RUN(59, "large roundtrip",
	       ([] {
		       const std::string  text = repeat_char('a', 5000);
		       const ac::ACString s    = ac::ACString::from_utf8(text);
		       return s.size() == 5000 && s.to_utf8() == text;
	       }()));

	// --- encoding boundaries ---------------------------------------------------------------

	AC_RUN(60, "utf8 truncated 2-byte",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8("\xC3");
		       // from_utf8 stores what it is given; only the decoder substitutes.
		       return s.size() == 1 && s.to_utf8() == "\xC3" && s.to_utf16() == L"\uFFFD";
	       }()));
}


static __declspec(noinline) void run_cases_061_072(Tally& t_)
{
	AC_RUN(61, "utf8 truncated 3-byte",
	       ([] {
		       // Missing continuation bytes are not skipped wholesale: a malformed byte advances
		       // one step, so two bytes that cannot form a sequence yield two replacement marks.
		       const ac::ACString s = ac::ACString::from_utf8("\xE4\xB8");
		       return s.size() == 2 && s.to_utf16() == L"\uFFFD\uFFFD" && s.to_utf16().size() == 2;
	       }()));

	AC_RUN(62, "utf8 truncated 4-byte",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8("\xF0\x9F\x98");
		       return s.size() == 3 && s.to_utf16() == L"\uFFFD\uFFFD\uFFFD";
	       }()));

	AC_RUN(63, "utf8 overlong",
	       ([] {
		       // 0xC0/0xC1 is never a lead byte, and 0xE0 raises the lower bound of its first
		       // continuation to 0xA0, so no overlong form decodes: every byte advances alone.
		       const ac::ACString a = ac::ACString::from_utf8("\xC0\xAF");
		       const ac::ACString b = ac::ACString::from_utf8("\xE0\x80\xAF");
		       return a.size() == 2 && a.to_utf16() == L"\uFFFD\uFFFD" && b.size() == 3
		              && b.to_utf16() == L"\uFFFD\uFFFD\uFFFD";
	       }()));

	AC_RUN(64, "utf8 surrogate via CESU",
	       ([] {
		       // 0xED lowers the upper bound of its first continuation to 0x9F, so CESU-8 (the
		       // encoding of a lone surrogate as ED A0 80) is refused byte by byte.
		       const ac::ACString s = ac::ACString::from_utf8("\xED\xA0\x80");
		       return s.size() == 3 && s.to_utf16() == L"\uFFFD\uFFFD\uFFFD";
	       }()));

	AC_RUN(65, "utf8 beyond U+10FFFF",
	       ([] {
		       // 0xF4 caps its first continuation at 0x8F (U+10FFFF), and 0xF5..0xFF is not a
		       // lead byte at all.
		       const ac::ACString a = ac::ACString::from_utf8("\xF4\x90\x80\x80");
		       const ac::ACString b = ac::ACString::from_utf8("\xF5\x80\x80\x80");
		       return a.to_utf16() == L"\uFFFD\uFFFD\uFFFD\uFFFD" && b.to_utf16() == L"\uFFFD\uFFFD\uFFFD\uFFFD";
	       }()));

	AC_RUN(66, "utf8 stray bytes",
	       ([] {
		       static const char* const kStray[] = {"\xFF", "\xFE", "\x80"};
		       for (const char* const b : kStray) {
			       const ac::ACString s = ac::ACString::from_utf8(b);
			       if (s.size() != 1 || s.to_utf16() != L"\uFFFD" || s.to_utf8() != std::string(b, 1)) {
				       return false;
			       }
		       }
		       return true;
	       }()));

	AC_RUN(67, "utf8 length range edges",
	       ([] {
		       // Both ends of every encoded length, plus the character just past the BMP.  Each
		       // row also round trips through UTF-16, which is where the encoder and the decoder
		       // have to agree exactly.
		       static const struct {
			       const char*    utf8;
			       const wchar_t* utf16;
		       } kTable[] = {
		           {"\x7F", L"\x7F"},                           // 1 byte, top of ASCII
		           {"\xC2\x80", L"\x80"},                       // 2 bytes, bottom (C0 80 is overlong)
		           {"\xDF\xBF", L"\x7FF"},                      // 2 bytes, top
		           {"\xE0\xA0\x80", L"\x800"},                  // 3 bytes, bottom
		           {"\xEF\xBF\xBF", L"\xFFFF"},                 // 3 bytes, top
		           {"\xF0\x90\x80\x80", L"\xD800\xDC00"},       // 4 bytes, bottom (U+10000)
		           {"\xF4\x8F\xBF\xBF", L"\xDBFF\xDFFF"},       // 4 bytes, top (U+10FFFF)
		       };
		       for (const auto& e : kTable) {
			       const ac::ACString s = ac::ACString::from_utf8(e.utf8);
			       if (s.to_utf16() != e.utf16) {
				       return false;
			       }
			       if (ac::ACString::from_utf16(s.to_utf16()).to_utf8() != e.utf8) {
				       return false;
			       }
		       }
		       return true;
	       }()));

	AC_RUN(68, "utf8 decode never yields a lone surrogate",
	       ([] {
		       // Every malformed input the decoder has a branch for: 0xC0/0xC1, overlong, CESU,
		       // beyond U+10FFFF, and the stray bytes.  The bytes must survive verbatim - nothing
		       // here validates what it is given - and no code unit may land in the surrogate
		       // range, which is the one thing a decoder can get wrong and still look harmless.
		       static const char* const kBad[] = {"\xC3",     "\xE4\xB8",        "\xF0\x9F\x98",
		                                          "\xC0\xAF", "\xE0\x80\xAF",     "\xED\xA0\x80",
		                                          "\xF4\x90\x80\x80", "\xF5\x80\x80\x80", "\xFF",
		                                          "\xFE",     "\x80"};
		       for (const char* const b : kBad) {
			       const ac::ACString s = ac::ACString::from_utf8(b);
			       if (s.to_utf8() != std::string(b)) {
				       return false;
			       }
			       for (const wchar_t wc : s.to_utf16()) {
				       if (wc >= 0xD800 && wc <= 0xDFFF) {
					       return false;
				       }
			       }
		       }
		       return true;
	       }()));

	AC_RUN(69, "utf16 lone surrogates",
	       ([] {
		       const ac::ACString hi  = ac::ACString::from_utf16(L"\xD800");
		       const ac::ACString lo  = ac::ACString::from_utf16(L"\xDC00");
		       const ac::ACString mix = ac::ACString::from_utf16(L"\xD800"
		                                                         L"A"); // unpaired, then ASCII
		       const ac::ACString rev = ac::ACString::from_utf16(L"\xDC00\xD800"); // reversed pair
		       return hi.to_utf8() == "\xEF\xBF\xBD" && lo.to_utf8() == "\xEF\xBF\xBD"
		              && mix.to_utf8() == "\xEF\xBF\xBD"
		                                  "A"
		              && rev.to_utf8() == "\xEF\xBF\xBD\xEF\xBF\xBD" && rev.size() == 6;
	       }()));

	// --- NT_STRING length limit: (chars + 1) * elem <= 0xFFFE ------------------------------

	AC_RUN(70, "to_unicode oversize",
	       ([] {
		       const ac::ACString big = ac::ACString::from_utf8(repeat_char('a', 40000));
		       ac::UnicodeString   out;
		       // Seed the destination first: a rejected conversion must *reset* it, not leave the
		       // caller's earlier value in place.
		       if (!ac::ACString::from_utf8("seed").to_unicode(out) || out.empty()) {
			       return false;
		       }
		       return big.size() == 40000 && !big.to_unicode(out) && out.empty() && out.get().Buffer == nullptr;
	       }()));

	AC_RUN(71, "to_unicode boundary",
	       ([] {
		       // 32766 code units plus a NUL is the largest count 0xFFFE admits; 32767 would need
		       // 65536 bytes, which no USHORT can hold.
		       const ac::ACString fits = ac::ACString::from_utf8(repeat_char('a', 32766));
		       const ac::ACString over = ac::ACString::from_utf8(repeat_char('a', 32767));
		       ac::UnicodeString   out;
		       if (!fits.to_unicode(out)) {
			       return false;
		       }
		       const UNICODE_STRING& got = out.get();
		       if (static_cast<std::size_t>(got.Length) != 32766 * sizeof(wchar_t)
		           || static_cast<std::size_t>(got.MaximumLength) != 32767 * sizeof(wchar_t)
		           || got.Buffer[32766] != L'\0' || got.Buffer[0] != L'a') {
			       return false;
		       }
		       return !over.to_unicode(out) && out.empty() && out.get().Buffer == nullptr;
	       }()));

	AC_RUN(72, "to_acp boundary",
	       ([] {
		       const ac::ACString fits = ac::ACString::from_utf8(repeat_char('a', 32766));
		       const ac::ACString over = ac::ACString::from_utf8(repeat_char('a', 32767));
		       ac::AnsiString      out;
		       if (!fits.to_acp(out)) {
			       return false;
		       }
		       // ASCII is one byte in every code page, so length and bytes are the same here
		       // whatever CP_ACP is.
		       if (out.get().Length != 32766 || out.c_str()[32766] != '\0' || strlen(out.c_str()) != 32766) {
			       return false;
		       }
		       return !over.to_acp(out) && out.empty() && out.get().Buffer == nullptr;
	       }()));
}


static __declspec(noinline) void run_cases_073_084(Tally& t_)
{
	AC_RUN(73, "from_acp large accept",
	       ([] {
		       const std::string  text = repeat_char('a', 30000);
		       const ac::ACString s    = ac::ACString::from_acp(text.data(), text.size());
		       if (s.size() != 30000 || s.to_utf8() != text) {
			       return false;
		       }
		       // Measured on CP936, and code page independent for ASCII input (one wchar_t per
		       // byte): 32766 bytes decode, 32767 already needs one byte more than Rtl's USHORT
		       // result length can hold and fails outright.  The constructor reports that as an
		       // empty string - a refusal, not a silently truncated prefix.
		       const std::string edge_ok = repeat_char('a', 32766);
		       const std::string edge_no = repeat_char('a', 32767);
		       const std::string huge    = repeat_char('a', 40000);
		       return ac::ACString::from_acp(edge_ok.data(), edge_ok.size()).size() == 32766
		              && ac::ACString::from_acp(edge_no.data(), edge_no.size()).empty()
		              && ac::ACString::from_acp(huge.data(), huge.size()).empty();
	       }()));

	// --- ciphertext discipline --------------------------------------------------------------

	AC_RUN(74, "no plaintext after heap insert",
	       ([] {
		       // 60 bytes still fit inline, so the insert has to promote the payload to the pool
		       // while it is decrypted: Edit::reserve seals it, relocates, and re-opens.  The
		       // abandoned inline array lives inside the object.
		       const std::string  head(60, 'Q');
		       ac::ACString       s = ac::ACString::from_utf8(head + repeat_char('c', 200));
		       if (buffer_is_inline(s)) {
			       return false;
		       }
		       const std::string insert = repeat_char('Z', 8);
		       if (!s.insert(3, ac::ACString::from_utf8(insert)) || buffer_is_inline(s)) {
			       return false;
		       }
		       if (s.size() != 268 || s.to_utf8() != head.substr(0, 3) + insert + head.substr(3) + repeat_char('c', 200)) {
			       return false;
		       }
		       return no_plaintext_in(s, head) && no_plaintext_in(s, insert);
	       }()));

	AC_RUN(75, "no plaintext after heap replace",
	       ([] {
		       const std::string  marker = "SECRETMARKER0123456789";
		       const std::string  grown  = repeat_char('k', 100);
		       ac::ACString       s      = ac::ACString::from_utf8(repeat_char('a', 40) + marker + repeat_char('b', 40));
		       if (!s.replace(ac::ACString::from_utf8(marker), ac::ACString::from_utf8(grown))) {
			       return false;
		       }
		       if (s.size() != 180 || s.to_utf8() != repeat_char('a', 40) + grown + repeat_char('b', 40) || buffer_is_inline(s)) {
			       return false;
		       }
		       // Growing copies only [0, len + 1) into the new block, so the replaced bytes are
		       // never duplicated; and the replacement itself must be ciphertext by the time the
		       // call returns.
		       return no_plaintext_in(s, marker) && no_plaintext_in(s, grown);
	       }()));

	AC_RUN(76, "no plaintext after shrink",
	       ([] {
		       const std::string  marker = "AUDITMARKER0123456789";
		       // The marker sits at the far end of the payload: erasing the head shifts it down by
		       // 60 bytes, which must still leave it outside the region a correct re-seal covers -
		       // sealing only len + 1 would leave it, and everything else that was decrypted, in
		       // the clear.
		       ac::ACString s = ac::ACString::from_utf8(repeat_char('Q', 60) + repeat_char('r', 140) + marker);
		       if (!s.erase(60) || s.size() != 60 || s.to_utf8() != repeat_char('Q', 60)) {
			       return false;
		       }
		       // Edit::~Edit re-encrypts max(len + 1, span_): sealing only len + 1 bytes would
		       // leave the erased tail - marker included - in the clear.
		       return no_plaintext_in(s, marker);
	       }()));

	AC_RUN(77, "key rotates on mutation",
	       ([] {
		       ac::ACString  s    = ac::ACString::from_utf8("ab");
		       std::uint64_t prev = ac::detail::Peek::key(s);
		       if (prev == 0) {
			       return false;
		       }
		       // Every mutator opens its own Edit, so each returns with a fresh key.  Comparing
		       // against the previous value rather than the first one catches an implementation
		       // that rotates only on the first call.
		       const auto rotated = [&s, &prev](bool op_ok) {
			       const std::uint64_t now = ac::detail::Peek::key(s);
			       const bool          ok  = op_ok && now != 0 && now != prev;
			       prev                    = now;
			       return ok;
		       };
		       const bool a = rotated(s.append(ac::ACString::from_utf8("c")));
		       const bool b = rotated(s.insert(0, ac::ACString::from_utf8("d")));
		       const bool c = rotated(s.replace(ac::ACString::from_utf8("d"), ac::ACString::from_utf8("e")));
		       const bool d = rotated(s.erase(0, 1));
		       const bool e = rotated(s.trim());
		       const bool f = rotated(s.to_lower());
		       return a && b && c && d && e && f && s.to_utf8() == "abc";
	       }()));

	AC_RUN(78, "copy reseals independently",
	       ([] {
		       const ac::ACString a = ac::ACString::from_utf8(repeat_char('m', 32));
		       const ac::ACString b(a);
		       const ac::ACString c(a);
		       if (ac::detail::Peek::key(a) == ac::detail::Peek::key(b)
		           || ac::detail::Peek::key(b) == ac::detail::Peek::key(c)) {
			       return false;
		       }
		       // Same plaintext, different ciphertext: a copy is re-sealed under its own key
		       // instead of sharing the source's bytes.
		       if (memcmp(ac::detail::Peek::bytes(a), ac::detail::Peek::bytes(b), ac::detail::Peek::byte_len(a)) == 0) {
			       return false;
		       }
		       const std::string text = repeat_char('m', 32);
		       return a.to_utf8() == text && b.to_utf8() == text && c.to_utf8() == text;
	       }()));

	AC_RUN(79, "revealed flag",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("flag-0123456789");
		       if (ac::detail::Peek::revealed(s)) {
			       return false;
		       }
		       // to_utf8() opens an Edit internally; it must be closed again before the call
		       // returns, or the next operation would find the instance revealed.
		       if (s.to_utf8() != "flag-0123456789" || ac::detail::Peek::revealed(s)) {
			       return false;
		       }
		       {
			       const ac::ACString::Reveal r = s.reveal();
			       if (!ac::detail::Peek::revealed(s) || r.size() != 15) {
				       return false;
			       }
		       }
		       if (ac::detail::Peek::revealed(s)) {
			       return false;
		       }
		       ac::ACString t = ac::ACString::from_utf8("xy");
		       if (!t.append(ac::ACString::from_utf8("z")) || ac::detail::Peek::revealed(t)) {
			       return false;
		       }
		       t.clear();
		       if (ac::detail::Peek::revealed(t)) {
			       return false;
		       }
		       t = ac::ACString::from_utf8("abcd");
		       return t.erase(1, 1) && !ac::detail::Peek::revealed(t) && t.to_utf8() == "acd";
	       }()));

	AC_RUN(80, "moved-from stays valid",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("hello");
		       ac::ACString b(std::move(a));
		       if (b.to_utf8() != "hello" || !a.empty() || a.size() != 0 || ac::detail::Peek::key(a) == 0) {
			       return false;
		       }
		       // The moved-from instance is not merely empty: it holds valid ciphertext under a
		       // fresh key and can be used again.
		       if (!a.append(ac::ACString::from_utf8("xy")) || a.to_utf8() != "xy" || a.to_utf16() != L"xy") {
			       return false;
		       }
		       a = std::move(b);
		       return a.to_utf8() == "hello" && b.empty() && b.to_utf8().empty();
	       }()));

	// --- in-place editing ------------------------------------------------------------------

	AC_RUN(81, "replace non-overlap right to left",
	       ([] {
		       // Occurrences are counted right to left without overlap, so "aa" inside "aaa"
		       // matches once at offset 1: a left-to-right scan would rewrite at 0 and leave "Xa".
		       ac::ACString s = ac::ACString::from_utf8("aaa");
		       return s.replace(ac::ACString::from_utf8("aa"), ac::ACString::from_utf8("X")) && s.to_utf8() == "aX";
	       }()));

	AC_RUN(82, "replace does not rescan",
	       ([] {
		       // The counting pass and the rewrite walk the same original occurrences, so the
		       // replacement is never scanned again: two matches, not a runaway expansion.
		       ac::ACString s = ac::ACString::from_utf8("aa");
		       return s.replace(ac::ACString::from_utf8("a"), ac::ACString::from_utf8("aa")) && s.to_utf8() == "aaaa";
	       }()));

	AC_RUN(83, "replace empty needle",
	       ([] {
		       // An empty needle occurs nowhere; both entry points report success and leave the
		       // value alone.
		       ac::ACString s = ac::ACString::from_utf8("abc");
		       ac::ACString t = ac::ACString::from_utf8("abc");
		       const bool   a = s.replace(ac::ACString::from_utf8(""), ac::ACString::from_utf8("X"));
		       const bool   b = t.replace_first(ac::ACString::from_utf8(""), ac::ACString::from_utf8("X"));
		       return a && b && s.to_utf8() == "abc" && t.to_utf8() == "abc" && s.size() == 3 && t.size() == 3;
	       }()));

	AC_RUN(84, "replace needle longer",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("ab");
		       ac::ACString t = ac::ACString::from_utf8("ab");
		       const bool   a = s.replace(ac::ACString::from_utf8("abcdef"), ac::ACString::from_utf8("X"));
		       const bool   b = t.replace_first(ac::ACString::from_utf8("abcdef"), ac::ACString::from_utf8("X"));
		       return a && b && s.to_utf8() == "ab" && t.to_utf8() == "ab";
	       }()));
}


static __declspec(noinline) void run_cases_085_096(Tally& t_)
{
	AC_RUN(85, "replace shrink to empty",
	       ([] {
		       const std::string marker = "SHRINKMARKER0123456789";
		       const std::string text   = repeat_char('Q', 90) + marker + repeat_char('Q', 90);
		       ac::ACString      s      = ac::ACString::from_utf8(text);
		       if (!s.replace(ac::ACString::from_utf8(text), ac::ACString::from_utf8(""))) {
			       return false;
		       }
		       if (!s.empty() || !s.to_utf8().empty()) {
			       return false;
		       }
		       // The payload shrank to nothing: the whole block, not just the new len + 1 byte,
		       // had to be re-encrypted - the marker is well past that one byte.
		       return no_plaintext_in(s, marker);
	       }()));

	AC_RUN(86, "replace_first edges",
	       ([] {
		       ac::ACString at_end  = ac::ACString::from_utf8("abX");
		       ac::ACString at_head = ac::ACString::from_utf8("aaa");
		       ac::ACString miss    = ac::ACString::from_utf8("abc");
		       if (!at_end.replace_first(ac::ACString::from_utf8("X"), ac::ACString::from_utf8("YZ"))
		           || at_end.to_utf8() != "abYZ") {
			       return false;
		       }
		       // The leftmost match wins even when it is not the cheapest one to rewrite.
		       if (!at_head.replace_first(ac::ACString::from_utf8("aa"), ac::ACString::from_utf8("X"))
		           || at_head.to_utf8() != "Xa") {
			       return false;
		       }
		       return miss.replace_first(ac::ACString::from_utf8("zz"), ac::ACString::from_utf8("Y"))
		              && miss.to_utf8() == "abc";
	       }()));

	AC_RUN(87, "replace_first heap growth",
	       ([] {
		       // 61 bytes still fit inline; replacing the trailing byte by 40 promotes the payload
		       // to the pool while the Edit is open.  The inline array that is abandoned by that
		       // promotion is inside the object, so neither it nor the block may hold the payload in
		       // the clear.
		       const std::string original = repeat_char('a', 60) + "T";
		       ac::ACString      s        = ac::ACString::from_utf8(original);
		       if (!buffer_is_inline(s)
		           || !s.replace_first(ac::ACString::from_utf8("T"), ac::ACString::from_utf8(repeat_char('b', 40)))) {
			       return false;
		       }
		       return s.size() == 100 && s.to_utf8() == repeat_char('a', 60) + repeat_char('b', 40) && !buffer_is_inline(s)
		              && no_plaintext_in(s, original);
	       }()));

	AC_RUN(88, "replace multibyte",
	       ([] {
		       ac::ACString two  = ac::ACString::from_utf8("\xE4\xB8\xAD\xE4\xB8\xAD"); // U+4E2D U+4E2D
		       ac::ACString back = ac::ACString::from_utf8("Z");
		       if (!two.replace(ac::ACString::from_utf8("\xE4\xB8\xAD"), ac::ACString::from_utf8("Z"))
		           || two.to_utf8() != "ZZ") {
			       return false;
		       }
		       // Whole sequences in, whole sequences out: 1 byte becomes 6, still valid UTF-8.
		       if (!back.replace(ac::ACString::from_utf8("Z"), ac::ACString::from_utf8("\xE4\xB8\xAD\xE4\xB8\xAD"))
		           || back.to_utf8() != "\xE4\xB8\xAD\xE4\xB8\xAD" || back.size() != 6) {
			       return false;
		       }
		       // Shrinking with a gap between the occurrences: the bytes between them have to move
		       // left, and a rewrite that walks right to left in place copies them from a region it
		       // has already overwritten - "abZcZZef" instead of "abZcdZef".
		       ac::ACString gap = ac::ACString::from_utf8("ab"
		                                                  "\xE4\xB8\xAD"
		                                                  "cd"
		                                                  "\xE4\xB8\xAD"
		                                                  "ef");
		       if (!gap.replace(ac::ACString::from_utf8("\xE4\xB8\xAD"), ac::ACString::from_utf8("Z"))
		           || gap.to_utf8() != "abZcdZef" || gap.size() != 8) {
			       return false;
		       }
		       // Equal length, so the occurrences keep their positions - but a replacement that
		       // starts with a continuation byte still must not hide the next occurrence: the byte
		       // at a match start is also the boundary the search has to test for its neighbour.
		       ac::ACString even = ac::ACString::from_utf8("\xE4\xB8\xAD\xE4\xB8\xAD"); // U+4E2D U+4E2D
		       return even.replace(ac::ACString::from_utf8("\xE4\xB8\xAD"), ac::ACString::from_utf8("\xB8\xB8\xB8"))
		              && even.to_utf8() == "\xB8\xB8\xB8\xB8\xB8\xB8" && even.size() == 6;
	       }()));

	AC_RUN(89, "insert heap middle",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8(repeat_char('a', 200));
		       if (buffer_is_inline(s) || !s.insert(100, ac::ACString::from_utf8(repeat_char('B', 20)))) {
			       return false;
		       }
		       const std::string expected = repeat_char('a', 100) + repeat_char('B', 20) + repeat_char('a', 100);
		       if (s.size() != 220 || s.to_utf8() != expected) {
			       return false;
		       }
		       // Erasing the same span restores the original bytes exactly; the block stays in the
		       // pool rather than being shrunk back inline.
		       return s.erase(100, 20) && s.size() == 200 && s.to_utf8() == repeat_char('a', 200) && !buffer_is_inline(s);
	       }()));

	AC_RUN(90, "erase all then reuse",
	       ([] {
		       const std::string marker = "ERASEMARKER0123456789";
		       const std::string text   = repeat_char('a', 80) + marker + repeat_char('a', 80);
		       ac::ACString      s      = ac::ACString::from_utf8(text);
		       if (!s.erase(0) || !s.empty() || ac::detail::Peek::revealed(s)) {
			       return false;
		       }
		       // erase(0) leaves every byte it had decrypted behind, so the re-seal has to cover
		       // the block and not just the new (empty) payload.
		       if (!no_plaintext_in(s, marker)) {
			       return false;
		       }
		       // Emptying the instance does not retire it: the key and the payload block stay.
		       return s.append(ac::ACString::from_utf8("tail")) && s.to_utf8() == "tail" && s.size() == 4;
	       }()));

	// --- search -----------------------------------------------------------------------------

	AC_RUN(91, "find with embedded NUL",
	       ([] {
		       // The scan is memcmp based, so a NUL is an ordinary byte and not a terminator.
		       const ac::ACString h = ac::ACString::from_utf8("a\0b\0c", 5);
		       return h.size() == 5 && h.find(ac::ACString::from_utf8("\0b", 2)) == 1
		              && h.find(ac::ACString::from_utf8("\0c", 2)) == 3
		              && h.rfind(ac::ACString::from_utf8("\0", 1)) == 3
		              && h.contains(ac::ACString::from_utf8("\0b", 2));
	       }()));

	AC_RUN(92, "find overlapping",
	       ([] {
		       // Matches may start inside a previous match: find() is not a tokenizer.
		       const ac::ACString h = ac::ACString::from_utf8("aaaa");
		       return h.find(ac::ACString::from_utf8("aa")) == 0 && h.find(ac::ACString::from_utf8("aa"), 1) == 1
		              && h.find(ac::ACString::from_utf8("aa"), 2) == 2 && h.find(ac::ACString::from_utf8("aa"), 3) == ac::ACString::npos
		              && h.rfind(ac::ACString::from_utf8("aa"), 1) == 1;
	       }()));

	AC_RUN(93, "find from at end",
	       ([] {
		       // from == size() is a valid position for the empty needle only; anything larger is
		       // refused before the needle is looked at, npos included.
		       const ac::ACString h = ac::ACString::from_utf8("abc");
		       return h.find(ac::ACString::from_utf8(""), 3) == 3 && h.find(ac::ACString::from_utf8("a"), 3) == ac::ACString::npos
		              && h.find(ac::ACString::from_utf8(""), 4) == ac::ACString::npos
		              && h.find(ac::ACString::from_utf8(""), ac::ACString::npos) == ac::ACString::npos;
	       }()));

	AC_RUN(94, "rfind clamping",
	       ([] {
		       // `from` is clamped to the last position a match could start at, and an empty
		       // needle matches at `from` itself.
		       const ac::ACString h = ac::ACString::from_utf8("abab");
		       return h.rfind(ac::ACString::from_utf8("ab"), 0) == 0 && h.rfind(ac::ACString::from_utf8("ab"), 1) == 0
		              && h.rfind(ac::ACString::from_utf8("ab")) == 2 && h.rfind(ac::ACString::from_utf8(""), 2) == 2
		              && h.rfind(ac::ACString::from_utf8("ababab")) == ac::ACString::npos;
	       }()));

	AC_RUN(95, "prefix suffix longer than haystack",
	       ([] {
		       const ac::ACString h = ac::ACString::from_utf8("abc");
		       return !h.starts_with(ac::ACString::from_utf8("abcd")) && !h.ends_with(ac::ACString::from_utf8("zabc"))
		              && !h.contains(ac::ACString::from_utf8("abcd")) && h.to_utf8() == "abc";
	       }()));

	AC_RUN(96, "find is byte search, replace is not",
	       ([] {
		       // find/rfind/contains are raw byte searches; replace is boundary aware.  Both are
		       // deliberate, so the asymmetry is pinned here rather than left implicit.
		       ac::ACString han       = ac::ACString::from_utf8("\xE4\xB8\xAD"); // U+4E2D
		       const bool   byte_hits = han.find(ac::ACString::from_utf8("\xB8")) == 1
		                             && han.find(ac::ACString::from_utf8("\xE4\xB8")) == 0;
		       const bool   refused = han.replace(ac::ACString::from_utf8("\xB8"), ac::ACString::from_utf8("Z"))
		                            && han.to_utf8() == "\xE4\xB8\xAD";
		       return byte_hits && refused;
	       }()));
}


static __declspec(noinline) void run_cases_097_108(Tally& t_)
{
	AC_RUN(97, "search on empty haystack",
	       ([] {
		       const ac::ACString e;
		       return e.find(ac::ACString::from_utf8("")) == 0 && e.find(ac::ACString::from_utf8("a")) == ac::ACString::npos
		              && e.rfind(ac::ACString::from_utf8("")) == 0 && e.starts_with(ac::ACString::from_utf8(""))
		              && e.ends_with(ac::ACString::from_utf8("")) && e.contains(ac::ACString::from_utf8(""))
		              && !e.starts_with(ac::ACString::from_utf8("a")) && !e.ends_with(ac::ACString::from_utf8("a"));
	       }()));

	// --- case folding and trimming -----------------------------------------------------------

	AC_RUN(98, "trim all six whitespace",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("\x20\x09\x0A\x0B\x0C\x0D"
		                                                "ab"
		                                                "\x0D\x0C\x0B\x0A\x09\x20");
		       if (!s.trim() || s.to_utf8() != "ab" || s.size() != 2) {
			       return false;
		       }
		       static const char kSpace[] = {' ', '\t', '\n', '\v', '\f', '\r'};
		       for (const char c : kSpace) {
			       ac::ACString one = ac::ACString::from_utf8(std::string(2, c));
			       if (!one.trim() || !one.empty() || one.size() != 0) {
				       return false;
			       }
		       }
		       return true;
	       }()));

	AC_RUN(99, "trim ignores non-ASCII space",
	       ([] {
		       // NBSP (U+00A0) and the ideographic space (U+3000) are not ASCII whitespace: the
		       // fold is exactly the six bytes below 0x80.
		       ac::ACString nbsp = ac::ACString::from_utf8("ab\xC2\xA0");
		       ac::ACString wide = ac::ACString::from_utf8("\xE3\x80\x80"
		                                                   "ab");
		       return nbsp.trim() && nbsp.size() == 4 && nbsp.to_utf8() == "ab\xC2\xA0" && wide.trim_left()
		              && wide.size() == 5 && wide.to_utf8() == "\xE3\x80\x80"
		                                                             "ab";
	       }()));

	AC_RUN(100, "folding preserves 0x80..0xFF",
	       ([] {
		       // One byte of every value above 0x7F: ASCII-only folding is the identity on all of
		       // them, in both directions.
		       std::string raw;
		       for (int b = 0x80; b <= 0xFF; ++b) {
			       raw.push_back(static_cast<char>(b));
		       }
		       ac::ACString lower = ac::ACString::from_utf8(raw);
		       ac::ACString upper = ac::ACString::from_utf8(raw);
		       return lower.to_lower() && upper.to_upper() && lower.size() == 128 && lower.to_utf8() == raw
		              && upper.to_utf8() == raw;
	       }()));

	AC_RUN(101, "equals_ignore_case keeps multibyte",
	       ([] {
		       // Only A-Z/a-z are folded, and only byte-wise: the bytes carrying the CJK code point
		       // are untouched, so a difference inside them is still a difference.
		       const ac::ACString a = ac::ACString::from_utf8("\xE4\xB8\xAD"
		                                                      "A"); // U+4E2D A
		       const ac::ACString b = ac::ACString::from_utf8("\xE4\xB8\xAD"
		                                                      "a");
		       const ac::ACString m = ac::ACString::from_utf8("\xE4\xB8\xAD\xE4\xB8\xAE"); // U+4E2D U+4E2E
		       const ac::ACString n = ac::ACString::from_utf8("\xE4\xB8\xAD\xE4\xB8\xAF"); // U+4E2D U+4E2F
		       if (!a.equals_ignore_case(b) || a.equals(b) || !m.equals_ignore_case(ac::ACString::from_utf8("\xE4\xB8\xAD\xE4\xB8\xAE"))
		           || m.equals_ignore_case(n)) {
			       return false;
		       }
		       ac::ACString lowered = a;
		       return lowered.to_lower() && lowered.equals(b);
	       }()));

	AC_RUN(102, "trim idempotent",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("  ab  ");
		       if (!s.trim() || s.to_utf8() != "ab") {
			       return false;
		       }
		       // The second pass has nothing to remove and must still report success, mutating
		       // nothing.
		       if (!s.trim() || s.to_utf8() != "ab" || s.size() != 2) {
			       return false;
		       }
		       ac::ACString l = ac::ACString::from_utf8("  ab  ");
		       ac::ACString r = ac::ACString::from_utf8("  ab  ");
		       return l.trim_left() && l.trim_left() && l.to_utf8() == "ab  " && r.trim_right() && r.trim_right()
		              && r.to_utf8() == "  ab";
	       }()));

	// --- Reveal lifecycle --------------------------------------------------------------------

	AC_RUN(103, "reveal decrypts in place",
	       ([] {
		       const std::string text = "PAYLOAD-CLEAR-TEXT-0123456789";
		       ac::ACString      s    = ac::ACString::from_utf8(text);
		       if (!no_plaintext_in(s, text)) {
			       return false;
		       }
		       bool decrypted = false;
		       {
			       const ac::ACString::Reveal r = s.reveal();
			       // A Reveal does not hand out a copy: the instance's own buffer is decrypted
			       // where it stands, which is exactly what Peek::bytes() observes.
			       decrypted = r.size() == text.size()
			                   && memcmp(ac::detail::Peek::bytes(s), text.data(), text.size()) == 0;
		       }
		       return decrypted && no_plaintext_in(s, text) && s.to_utf8() == text;
	       }()));

	AC_RUN(104, "empty instance invariant",
	       ([] {
		       const ac::ACString s;
		       // Even an empty payload carries one encrypted byte (the terminating NUL) and a real
		       // key, so "nothing to hide" is never a reachable state; the block behind it is the
		       // object's own inline array.
		       if (s.size() != 0 || !s.empty() || ac::detail::Peek::byte_len(s) != 1 || ac::detail::Peek::key(s) == 0
		           || ac::detail::Peek::capacity(s) != ac::detail::EncBuffer::kInlineBytes) {
			       return false;
		       }
		       {
			       const ac::ACString::Reveal r = s.reveal();
			       return r.size() == 0 && r.bytes()[0] == '\0';
		       }
	       }()));

	AC_RUN(105, "many reveal scopes",
	       ([] {
		       const std::string   text = "rotate-me-0123456789";
		       ac::ACString        s    = ac::ACString::from_utf8(text);
		       std::uint64_t       prev = ac::detail::Peek::key(s);
		       if (prev == 0) {
			       return false;
		       }
		       for (int i = 0; i < 100; ++i) {
			       {
				       const ac::ACString::Reveal r = s.reveal();
				       if (r.size() != text.size() || memcmp(r.bytes(), text.data(), text.size()) != 0) {
					       return false;
				       }
			       }
			       // A span_ that drifts, or a key that is only rotated once, shows up here: every
			       // scope must install a different key than the one before it.
			       const std::uint64_t now = ac::detail::Peek::key(s);
			       if (now == 0 || now == prev) {
				       return false;
			       }
			       prev = now;
		       }
		       return s.to_utf8() == text;
	       }()));

	AC_RUN(106, "reveal move seals once",
	       ([] {
		       const std::string text = "MOVE-REVEAL-0123456789";
		       ac::ACString      s    = ac::ACString::from_utf8(text);
		       bool              moved = false;
		       {
			       ac::ACString::Reveal a = s.reveal();
			       ac::ACString::Reveal b = std::move(a);
			       moved = b.size() == text.size() && memcmp(b.bytes(), text.data(), text.size()) == 0;
		       }
		       // Only the destination of the move may seal on destruction.  If the moved-from
		       // Reveal sealed too, the owner would be XOR-ed twice with two different keys: its
		       // value would be destroyed, which the to_utf8() check below would see.
		       return moved && no_plaintext_in(s, text) && s.to_utf8() == text;
	       }()));

	AC_RUN(107, "size and peeks inside reveal",
	       ([] {
		       const std::string text = "abcdefghijklmnopqrst"; // 20 bytes
		       ac::ACString      s    = ac::ACString::from_utf8(text);
		       bool              ok   = false;
		       {
			       const ac::ACString::Reveal r = s.reveal();
			       // size()/empty() open no Edit of their own, so they are allowed inside the
			       // scope; the NUL is part of the revealed region.
			       ok = !s.empty() && s.size() == text.size() && r.size() == text.size()
			            && ac::detail::Peek::byte_len(s) == text.size() + 1
			            && ac::detail::Peek::revealed(s) && ac::detail::Peek::bytes(s)[text.size()] == '\0';
		       }
		       return ok && !ac::detail::Peek::revealed(s) && s.to_utf8() == text;
	       }()));

	AC_RUN(108, "reveal leaves value unchanged",
	       ([] {
		       const std::string  text = "stable-value-0123456789";
		       const ac::ACString original = ac::ACString::from_utf8(text);
		       ac::ACString       s(original);
		       for (int i = 0; i < 3; ++i) {
			       {
				       const ac::ACString::Reveal r = s.reveal();
				       if (r.size() != text.size()) {
					       return false;
				       }
			       }
		       }
		       return s.size() == original.size() && s.equals(original) && s.to_utf8() == text;
	       }()));
}


static __declspec(noinline) void run_cases_109_120(Tally& t_)
{
	// --- object protocol ---------------------------------------------------------------------

	AC_RUN(109, "self copy assign",
	       ([] {
		       ac::ACString      s      = ac::ACString::from_utf8("self-assign-0123456789");
		       const std::string before = s.to_utf8();
		       s                        = s;
		       return s.to_utf8() == before && s.append(ac::ACString::from_utf8("!")) && s.to_utf8() == before + "!";
	       }()));

	AC_RUN(110, "self move assign",
	       ([] {
		       ac::ACString      s      = ac::ACString::from_utf8("self-move-0123456789");
		       const std::string before = s.to_utf8();
		       s                        = std::move(s);
		       // The assignment guards against self-move; without that guard the destination would
		       // release the very block it is about to adopt.
		       return s.to_utf8() == before && s.size() == before.size() && ac::detail::Peek::key(s) != 0
		              && s.to_utf16().size() == before.size();
	       }()));

	AC_RUN(111, "move assign into non-empty",
	       ([] {
		       const std::string old = repeat_char('d', 200);
		       ac::ACString      dst = ac::ACString::from_utf8(old);
		       ac::ACString      src = ac::ACString::from_utf8("short");
		       if (buffer_is_inline(dst) || !buffer_is_inline(src)) {
			       return false;
		       }
		       dst = std::move(src);
		       // The destination's pool block is released and the source's inline array is copied
		       // in, so the result is inline again and holds exactly the source's bytes.
		       return dst.to_utf8() == "short" && dst.size() == 5 && buffer_is_inline(dst) && src.empty() && src.size() == 0
		              && ac::detail::Peek::key(src) != 0;
	       }()));

	AC_RUN(112, "assign different sizes",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("x");
		       ac::ACString b = ac::ACString::from_utf8(repeat_char('y', 300));
		       if (buffer_is_inline(b)) {
			       return false;
		       }
		       a = b;
		       if (a.size() != 300 || a.to_utf8() != repeat_char('y', 300) || !a.equals(b)) {
			       return false;
		       }
		       const ac::ACString small = ac::ACString::from_utf8("x");
		       b                        = small;
		       return b.size() == 1 && b.to_utf8() == "x" && a.to_utf8() == repeat_char('y', 300);
	       }()));

	AC_RUN(113, "clear heap then reuse",
	       ([] {
		       const std::string text = repeat_char('s', 300);
		       ac::ACString      s    = ac::ACString::from_utf8(text);
		       s.clear();
		       // clear() only sets the length: the pool block stays where it is, and the bytes that
		       // are no longer part of the payload must not be left in the clear.
		       if (!s.empty() || buffer_is_inline(s) || !no_plaintext_in(s, text)) {
			       return false;
		       }
		       return s.append(ac::ACString::from_utf8("back")) && s.to_utf8() == "back" && s.size() == 4;
	       }()));

	// --- compile-time literals ---------------------------------------------------------------

	AC_RUN(114, "literal wide non-ASCII",
	       ([] {
		       const ac::ACString s = ACSTR(L"\x4E2D\x6587"); // U+4E2D U+6587
		       return s.size() == 6 && s.to_utf16() == L"\x4E2D\x6587" && s.to_utf16().size() == 2
		              && s.to_utf8() == "\xE4\xB8\xAD\xE6\x96\x87";
	       }()));

	AC_RUN(115, "literal wide astral",
	       ([] {
		       const ac::ACString s = ACSTR(L"\xD83D\xDE00"); // U+1F600
		       return s.size() == 4 && s.to_utf16() == L"\xD83D\xDE00" && s.to_utf16().size() == 2
		              && s.to_utf8() == "\xF0\x9F\x98\x80";
	       }()));

	AC_RUN(116, "literal embedded NUL",
	       ([] {
		       // The literal is copied at its declared size (3), not up to the first NUL.
		       const ac::ACString s = ACSTR("a\0b");
		       return s.size() == 3 && s.to_utf8() == std::string("a\0b", 3) && s.to_utf16() == std::wstring(L"a\0b", 3);
	       }()));

	AC_RUN(117, "literal narrow multibyte",
	       ([] {
		       const ac::ACString s = ACSTR("\xE4\xB8\xAD"); // U+4E2D
		       return s.size() == 3 && s.to_utf16() == L"\x4E2D" && s.equals(ac::ACString::from_utf16(L"\x4E2D"));
	       }()));

	AC_RUN(118, "literal equals runtime",
	       ([] {
		       const ac::ACString  ansi = ACSTR("MUSA_ACSTRING_SECRET_LITERAL_7f3a");
		       const ac::ACString  wide = ACSTR(L"MUSA_ACSTRING_SECRET_WIDE_9c41");
		       const ac::ACString  han  = ACSTR("\xE4\xB8\xAD"); // U+4E2D
		       const std::string   ansi_text = ansi_secret_runtime();
		       const std::wstring  wide_text = wide_secret_runtime();
		       const bool          a = ansi.size() == ansi_text.size() && ansi.equals(ac::ACString::from_utf8(ansi_text));
		       const bool          b = wide.size() == wide_text.size() && wide.equals(ac::ACString::from_utf16(wide_text))
		                             && wide.to_utf16() == wide_text;
		       const bool          c = han.size() == 3 && han.equals(ac::ACString::from_utf16(L"\x4E2D"));
		       return a && b && c;
	       }()));

	// --- NT strings and the CP_ACP pipeline ---------------------------------------------------

	AC_RUN(119, "from_unicode respects Length",
	       ([] {
		       wchar_t        pad[8] = {L'a', L'b', L'c', L'\0', L'X', L'X', L'X', L'\0'};
		       UNICODE_STRING us{};
		       us.Length        = 6; // bytes, not characters - MaximumLength is deliberately larger
		       us.MaximumLength = 16;
		       us.Buffer        = pad;
		       return ac::ACString::from_unicode(us).to_utf8() == "abc";
	       }()));

	AC_RUN(120, "from_unicode embedded NUL",
	       ([] {
		       wchar_t        raw[3] = {L'a', L'\0', L'b'};
		       UNICODE_STRING us{};
		       us.Length        = 6;
		       us.MaximumLength = 6;
		       us.Buffer        = raw;
		       const ac::ACString s = ac::ACString::from_unicode(us);
		       return s.size() == 3 && s.to_utf8() == std::string("a\0b", 3) && s.to_utf16() == std::wstring(L"a\0b", 3);
	       }()));
}


static __declspec(noinline) void run_cases_121_132(Tally& t_)
{
	AC_RUN(121, "UnicodeString move",
	       ([] {
		       ac::UnicodeString us;
		       if (!ac::ACString::from_utf8("hello").to_unicode(us)) {
			       return false;
		       }
		       ac::UnicodeString moved(std::move(us));
		       if (moved.get().Length != 10 || moved.c_str()[5] != L'\0' || us.get().Buffer != nullptr || !us.empty()
		           || us.get().Length != 0 || us.c_str()[0] != L'\0') {
			       return false;
		       }
		       ac::UnicodeString other;
		       if (!ac::ACString::from_utf8("Z").to_unicode(other) || other.get().Length != 2) {
			       return false;
		       }
		       // Move assignment releases the destination's old block before adopting the new one.
		       other = std::move(moved);
		       return other.get().Length == 10 && memcmp(other.c_str(), L"hello", 5 * sizeof(wchar_t)) == 0
		              && moved.empty() && moved.get().Buffer == nullptr && moved.c_str()[0] == L'\0';
	       }()));

	AC_RUN(122, "AnsiString move",
	       ([] {
		       ac::AnsiString as;
		       if (!ac::ACString::from_utf8("hello").to_acp(as)) {
			       return false;
		       }
		       ac::AnsiString moved(std::move(as));
		       if (moved.get().Length != 5 || moved.c_str()[5] != '\0' || strcmp(moved.c_str(), "hello") != 0
		           || as.get().Buffer != nullptr || !as.empty() || as.c_str()[0] != '\0') {
			       return false;
		       }
		       ac::AnsiString other;
		       if (!ac::ACString::from_utf8("Z").to_acp(other) || other.get().Length != 1) {
			       return false;
		       }
		       other = std::move(moved);
		       return other.get().Length == 5 && strcmp(other.c_str(), "hello") == 0 && moved.empty()
		              && moved.get().Buffer == nullptr;
	       }()));

	AC_RUN(123, "unicode roundtrip table",
	       ([] {
		       static const char* const kSamples[] = {"",
		                                              "a",
		                                              "abc",
		                                              "\xE4\xB8\xAD\xE6\x96\x87",
		                                              "\xF0\x9F\x98\x80",
		                                              "\xE4\xB8\xAD"
		                                              "A"
		                                              "\xF0\x9F\x98\x80"};
		       for (const char* const sample : kSamples) {
			       const ac::ACString s = ac::ACString::from_utf8(sample);
			       ac::UnicodeString  out;
			       if (!s.to_unicode(out)) {
				       return false;
			       }
			       const UNICODE_STRING& got = out.get();
			       // Exactly the code units plus one NUL, and no slack: MaximumLength is what
			       // adopt() recorded, so this catches a length that is off by one anywhere.
			       if (static_cast<std::size_t>(got.Length) != static_cast<std::size_t>(got.MaximumLength) - sizeof(wchar_t)
			           || got.Buffer[got.Length / sizeof(wchar_t)] != L'\0') {
				       return false;
			       }
			       if (ac::ACString::from_unicode(got).to_utf8() != std::string(sample)) {
				       return false;
			       }
		       }
		       return true;
	       }()));

	AC_RUN(124, "acp roundtrip ASCII",
	       ([] {
		       static const char* const kSamples[] = {"", "a", "abc", "A-Z a-z 0-9 %s %d"};
		       for (const char* const sample : kSamples) {
			       const std::string  text = sample;
			       const ac::ACString s    = ac::ACString::from_utf8(text);
			       ac::AnsiString     out;
			       if (!s.to_acp(out)) {
				       return false;
			       }
			       if (out.get().Length != text.size() || std::string(out.c_str()) != text) {
				       return false;
			       }
			       // ASCII survives every code page, so this direction is machine independent.
			       if (ac::ACString::from_ansi(out.get()).to_utf8() != text) {
				       return false;
			       }
		       }
		       return true;
	       }()));

	AC_RUN(125, "ansi without NUL room",
	       ([] {
		       char        raw[3] = {'a', 'b', 'c'};
		       ANSI_STRING as{};
		       as.Length        = 3;
		       as.MaximumLength = 3; // no room for a terminator: Rtl reads Length bytes only
		       as.Buffer        = raw;
		       if (ac::ACString::from_ansi(as).to_utf8() != "abc") {
			       return false;
		       }
		       // A zero-length ANSI_STRING with a valid buffer is the degenerate case; it must
		       // yield an empty string rather than read through the pointer.
		       ANSI_STRING empty_as{};
		       empty_as.Length        = 0;
		       empty_as.MaximumLength = 0;
		       empty_as.Buffer        = raw;
		       const ac::ACString e   = ac::ACString::from_ansi(empty_as);
		       return e.empty() && e.size() == 0;
	       }()));

	// --- position and range refusals (126-129) ---

	AC_RUN(126, "insert rejects npos and mid-sequence",
	       ([] {
		       ac::ACString      ascii = ac::ACString::from_utf8("abc");
		       const std::string before = ascii.to_utf8();
		       if (ascii.insert(ac::ACString::npos, ac::ACString::from_utf8("X"))) {
			       return false; // npos is past every valid position
		       }
		       if (!ascii.insert(ascii.size(), ac::ACString())) {
			       return false; // pos == size() with an empty rhs is a valid no-op
		       }
		       if (!ascii.insert(1, ac::ACString())) {
			       return false;
		       }
		       // The position is validated before the empty-rhs early return, so an out-of-range
		       // position is refused even when there is nothing to insert.
		       if (ascii.insert(ascii.size() + 1, ac::ACString())) {
			       return false;
		       }
		       if (ascii.to_utf8() != before || ascii.size() != 3 || ac::detail::Peek::revealed(ascii)) {
			       return false;
		       }

		       // "\xE4\xB8\xAD\xE6\x96\x87": boundaries at 0 / 3 / 6, continuation bytes at 1 2 4 5.
		       ac::ACString mb = ac::ACString::from_utf8("\xE4\xB8\xAD\xE6\x96\x87");
		       if (mb.insert(1, ac::ACString())) {
			       return false; // inside a sequence, refused even though nothing would be inserted
		       }
		       if (mb.insert(2, ac::ACString::from_utf8("Z"))) {
			       return false;
		       }
		       if (!mb.insert(3, ac::ACString::from_utf8("Z"))) {
			       return false;
		       }
		       return mb.to_utf8() == "\xE4\xB8\xAD" "Z" "\xE6\x96\x87";
	       }()));

	AC_RUN(127, "erase rejects an end inside a sequence",
	       ([] {
		       // 6 bytes; boundaries at 0 / 3 / 6, so 2 is a continuation byte.
		       ac::ACString a = ac::ACString::from_utf8("\xE4\xB8\xAD\xE6\x96\x87");
		       if (a.erase(0, 2)) {
			       return false; // the end offset lands inside the first sequence
		       }
		       if (a.erase(2, 0)) {
			       return false; // an invalid position precedes the count == 0 early return
		       }
		       if (!a.erase(3, 0) || a.to_utf8() != "\xE4\xB8\xAD\xE6\x96\x87") {
			       return false; // boundary plus count 0 is a no-op, not a refusal
		       }
		       if (a.erase(ac::ACString::npos)) {
			       return false;
		       }
		       if (!a.erase(6)) {
			       return false; // pos == size() is the one past-the-end position
		       }
		       if (!a.erase(3)) {
			       return false;
		       }
		       return a.size() == 3 && a.to_utf8() == "\xE4\xB8\xAD" && !ac::detail::Peek::revealed(a);
	       }()));

	AC_RUN(128, "substr rejects a range ending inside a sequence",
	       ([] {
		       const ac::ACString u = ac::ACString::from_utf8("\xE4\xB8\xAD\xE6\x96\x87");
		       return u.substr(0, 2).empty()                 // the end offset 2 lands inside a sequence
		              && u.substr(ac::ACString::npos).empty() // pos > size()
		              && u.substr(0, 3).to_utf8() == "\xE4\xB8\xAD" && u.substr(3).to_utf8() == "\xE6\x96\x87"
		              && u.substr(3, 0).empty() && u.substr(6).empty();
	       }()));

	AC_RUN(129, "rejected operations leave the instance sealed",
	       ([] {
		       const std::string marker = "REJECTMARKER0123456789";
		       // 22 + 40 + 3 = 65 payload bytes: the trailing U+4E2D occupies 62/63/64, so 63 and
		       // 64 are the continuation bytes and 62 / 65 are boundaries.
		       ac::ACString s = ac::ACString::from_utf8(marker + repeat_char('q', 40) + "\xE4\xB8\xAD");
		       if (s.size() != 65) {
			       return false;
		       }
		       const std::string before = s.to_utf8();
		       if (s.insert(63, ac::ACString())) {
			       return false;
		       }
		       if (s.insert(66, ac::ACString::from_utf8("X"))) {
			       return false;
		       }
		       if (s.erase(63, 0)) {
			       return false;
		       }
		       if (s.erase(66)) {
			       return false;
		       }
		       if (!s.substr(0, 64).empty()) {
			       return false;
		       }
		       if (s.size() != 65 || s.to_utf8() != before) {
			       return false; // a refused call may not have touched the content
		       }
		       if (ac::detail::Peek::revealed(s) || ac::detail::Peek::key(s) == 0) {
			       return false; // no Edit may still be open, and the key is never 0
		       }
		       return no_plaintext_in(s, marker); // the whole decrypt-operate-reseal cycle sealed
	       }()));

	// --- self-aliasing operands (130-134) ---
	//
	// Every interface has a dedicated branch for "the argument names this instance", which
	// without it would open a second Edit on the same state: an assert in Debug, and doubly
	// decrypted content in Release.  Covered in both configurations.

	AC_RUN(130, "append self aliases",
	       ([] {
		       const std::string text = "ALIASMARKER0123456789" + repeat_char('p', 40); // 61 bytes
		       ac::ACString      s    = ac::ACString::from_utf8(text);
		       if (!buffer_is_inline(s)) {
			       return false;
		       }
		       if (!s.append(s) || s.size() != 2 * text.size() || s.to_utf8() != text + text
		           || buffer_is_inline(s)) {
			       return false;
		       }
		       if (!no_plaintext_in(s, "ALIASMARKER0123456789")) {
			       return false;
		       }
		       if (!s.append(s) || s.size() != 4 * text.size()) {
			       return false; // doubling again, this time from the pool block
		       }
		       return s.to_utf8() == text + text + text + text && !ac::detail::Peek::revealed(s);
	       }()));

	AC_RUN(131, "insert self aliases",
	       ([] {
		       ac::ACString s = ac::ACString::from_utf8("abcd");
		       if (!s.insert(2, s) || s.to_utf8() != "ababcdcd" || s.size() != 8) {
			       return false;
		       }
		       ac::ACString t = ac::ACString::from_utf8("xy");
		       if (!t.insert(0, t) || t.to_utf8() != "xyxy") {
			       return false;
		       }
		       return t.insert(t.size(), t) && t.to_utf8() == "xyxyxyxy" && t.size() == 8;
	       }()));

	AC_RUN(132, "replace with a self operand",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("abcd");
		       if (!a.replace(a, ac::ACString::from_utf8("Z")) || a.to_utf8() != "Z" || a.size() != 1) {
			       return false;
		       }
		       ac::ACString b = ac::ACString::from_utf8("ab");
		       if (!b.replace(ac::ACString::from_utf8("a"), b) || b.to_utf8() != "abb" || b.size() != 3) {
			       return false;
		       }
		       ac::ACString c = ac::ACString::from_utf8("selfswap0123456789");
		       if (!c.replace(c, c) || c.to_utf8() != "selfswap0123456789") {
			       return false; // both operands name this instance: the identity
		       }
		       ac::ACString d = ac::ACString::from_utf8("aaa");
		       if (!d.replace(d, ac::ACString::from_utf8("")) || !d.empty()) {
			       return false; // the needle is the whole string, so the result is empty
		       }
		       ac::ACString e = ac::ACString::from_utf8("XY");
		       if (!e.replace_first(e, ac::ACString::from_utf8("Q")) || e.to_utf8() != "Q") {
			       return false;
		       }
		       ac::ACString f = ac::ACString::from_utf8("abab");
		       return f.replace_first(ac::ACString::from_utf8("ab"), f) && f.to_utf8() == "ababab"
		              && f.size() == 6;
	       }()));
}


static __declspec(noinline) void run_cases_133_145(Tally& t_)
{
	AC_RUN(133, "find and compare with a self operand",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8("abcdef");
		       if (s.find(s) != 0 || s.find(s, 1) != ac::ACString::npos) {
			       return false; // 6 bytes from offset 1 do not fit in 6
		       }
		       if (s.rfind(s) != 0 || s.rfind(s, 3) != 0) {
			       return false;
		       }
		       if (!s.contains(s) || !s.starts_with(s) || !s.ends_with(s)) {
			       return false;
		       }
		       if (!s.equals(s) || !s.equals_ignore_case(s) || s.compare(s) != 0 || !(s == s) || (s != s)) {
			       return false;
		       }
		       if (s.to_utf8() != "abcdef" || ac::detail::Peek::revealed(s)) {
			       return false;
		       }

		       const ac::ACString e;
		       return e.find(e) == 0 && e.rfind(e) == 0 && e.contains(e) && e.starts_with(e) && e.ends_with(e)
		              && e.equals(e) && e.compare(e) == 0;
	       }()));

	AC_RUN(134, "self aliasing on an empty instance",
	       ([] {
		       ac::ACString e;
		       if (!e.append(e) || !e.empty()) {
			       return false;
		       }
		       if (!e.insert(0, e) || !e.empty()) {
			       return false;
		       }
		       if (!e.replace(e, e) || !e.empty()) {
			       return false;
		       }
		       if (!e.replace(e, ac::ACString::from_utf8("x")) || !e.empty()) {
			       return false; // an empty needle matches nothing, so the identity holds
		       }
		       if (!e.replace(ac::ACString::from_utf8("x"), e) || !e.empty()) {
			       return false; // a needle longer than the subject likewise
		       }
		       return ac::detail::Peek::byte_len(e) == 1 && ac::detail::Peek::key(e) != 0
		              && !ac::detail::Peek::revealed(e) && buffer_is_inline(e);
	       }()));

	// --- moved-from and empty holders (135-137) ---

	AC_RUN(135, "moved-from instance is fully usable",
	       ([] {
		       const std::string text = "MOVEMARKER0123456789" + repeat_char('v', 40); // 60 bytes
		       ac::ACString      a    = ac::ACString::from_utf8(text);
		       ac::ACString      b(std::move(a));
		       if (b.to_utf8() != text) {
			       return false;
		       }
		       if (!a.empty() || a.size() != 0 || !a.to_utf8().empty() || !a.to_utf16().empty()) {
			       return false;
		       }
		       // The move took the point at the block, whatever storage that was, and left the
		       // source on its inline array.
		       if (ac::detail::Peek::key(a) == 0 || ac::detail::Peek::byte_len(a) != 1 || !buffer_is_inline(a)) {
			       return false;
		       }
		       if (!a.append(ac::ACString::from_utf8("xy")) || a.to_utf8() != "xy") {
			       return false;
		       }
		       if (!a.insert(1, ac::ACString::from_utf8("Z")) || a.to_utf8() != "xZy") {
			       return false;
		       }
		       if (!a.replace(ac::ACString::from_utf8("Z"), ac::ACString::from_utf8("")) || a.to_utf8() != "xy") {
			       return false;
		       }
		       if (!a.erase(0, 1) || a.to_utf8() != "y") {
			       return false;
		       }
		       if (!a.insert(0, ac::ACString::from_utf8("  ")) || !a.trim() || a.to_utf8() != "y") {
			       return false;
		       }
		       if (!a.to_upper() || a.to_utf8() != "Y" || a.find(ac::ACString::from_utf8("Y")) != 0) {
			       return false;
		       }
		       if (a.to_utf16() != L"Y") {
			       return false;
		       }
		       ac::AnsiString aout;
		       if (!a.to_acp(aout) || aout.get().Length != 1 || aout.c_str()[0] != 'Y') {
			       return false;
		       }
		       ac::UnicodeString uout;
		       if (!a.to_unicode(uout) || uout.get().Length != 2 || uout.c_str()[0] != L'Y') {
			       return false;
		       }
		       {
			       const ac::ACString::Reveal r = a.reveal();
			       if (r.size() != 1 || r.bytes()[0] != 'Y') {
				       return false;
			       }
		       }
		       if (ac::detail::Peek::revealed(a)) {
			       return false;
		       }
		       a = std::move(b); // moving back into the same variable
		       if (a.to_utf8() != text) {
			       return false;
		       }
		       return b.empty() && ac::detail::Peek::key(b) != 0;
	       }()));

	AC_RUN(136, "chained moves leave every instance valid",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("chained-0123456789");
		       ac::ACString b(std::move(a));
		       ac::ACString c(std::move(b));
		       if (c.to_utf8() != "chained-0123456789") {
			       return false;
		       }
		       if (!a.empty() || !b.empty() || ac::detail::Peek::revealed(a) || ac::detail::Peek::revealed(b)) {
			       return false;
		       }
		       if (!a.append(ac::ACString::from_utf8("A")) || !b.append(ac::ACString::from_utf8("B"))) {
			       return false;
		       }
		       return a.to_utf8() == "A" && b.to_utf8() == "B" && c.to_utf8() == "chained-0123456789"
		              && ac::detail::Peek::key(a) != ac::detail::Peek::key(b);
	       }()));

	AC_RUN(137, "NT string wrappers without a payload",
	       ([] {
		       ac::AnsiString    a;
		       ac::UnicodeString u;
		       if (a.get().Buffer != nullptr || a.get().Length != 0 || a.get().MaximumLength != 0 || !a.empty()) {
			       return false;
		       }
		       if (a.c_str() == nullptr || a.c_str()[0] != '\0') {
			       return false; // a static empty string, never a null pointer
		       }
		       if (u.get().Buffer != nullptr || u.get().Length != 0 || !u.empty()) {
			       return false;
		       }
		       if (u.c_str() == nullptr || u.c_str()[0] != L'\0') {
			       return false;
		       }

		       // Self-move-assignment on a *populated* instance: it must not free the block it is
		       // about to take ownership of again.
		       if (!ac::ACString::from_utf8("hello").to_acp(a) || a.get().Length != 5) {
			       return false;
		       }
		       a = std::move(a);
		       if (a.c_str()[0] != 'h' || a.get().Length != 5 || a.empty()) {
			       return false;
		       }
		       if (!ac::ACString::from_utf8("hello").to_unicode(u) || u.get().Length != 10) {
			       return false;
		       }
		       u = std::move(u);
		       if (u.c_str()[0] != L'h' || u.get().Length != 10) {
			       return false;
		       }

		       ac::AnsiString taken(std::move(a));
		       if (taken.c_str()[0] != 'h' || taken.get().Length != 5) {
			       return false;
		       }
		       if (a.get().Buffer != nullptr || !a.empty() || a.c_str()[0] != '\0') {
			       return false;
		       }
		       ac::UnicodeString takenU(std::move(u));
		       return takenU.get().Length == 10 && u.get().Buffer == nullptr && u.empty() && u.c_str()[0] == L'\0';
	       }()));

	// --- malformed NT structures (138-139) ---

	AC_RUN(138, "from_unicode malformed shapes",
	       ([] {
		       wchar_t raw[3] = {L'a', L'b', L'\0'};

		       UNICODE_STRING bad{};
		       bad.Length        = 5; // a declared length with no buffer at all
		       bad.MaximumLength = 5;
		       bad.Buffer        = nullptr;
		       if (!ac::ACString::from_unicode(bad).empty()) {
			       return false;
		       }

		       UNICODE_STRING zero{};
		       zero.Length        = 0; // a buffer but no length
		       zero.MaximumLength = 6;
		       zero.Buffer        = raw;
		       if (!ac::ACString::from_unicode(zero).empty()) {
			       return false;
		       }

		       UNICODE_STRING odd{};
		       odd.Length        = 3; // Length is a byte count: 3 bytes is one whole character
		       odd.MaximumLength = 6;
		       odd.Buffer        = raw;
		       if (ac::ACString::from_unicode(odd).size() != 1 || ac::ACString::from_unicode(odd).to_utf8() != "a") {
			       return false;
		       }

		       UNICODE_STRING pad{};
		       pad.Length        = 4; // MaximumLength is capacity, not content: ignored
		       pad.MaximumLength = 8;
		       pad.Buffer        = raw;
		       return ac::ACString::from_unicode(pad).size() == 2 && ac::ACString::from_unicode(pad).to_utf8() == "ab";
	       }()));

	AC_RUN(139, "from_utf16 null and length",
	       ([] {
		       if (!ac::ACString::from_utf16(static_cast<const wchar_t*>(nullptr)).empty()) {
			       return false;
		       }
		       if (!ac::ACString::from_utf16(static_cast<const wchar_t*>(nullptr), 5).empty()) {
			       return false; // the null pointer wins over the explicit length
		       }
		       if (!ac::ACString::from_utf16(L"abc", 0).empty()) {
			       return false;
		       }
		       if (!ac::ACString::from_utf8(static_cast<const char*>(nullptr), 7).empty()) {
			       return false;
		       }
		       return ac::ACString::from_utf8(static_cast<const char*>(nullptr), 0).empty();
	       }()));

	// --- CP_ACP substitution and ragged DBCS (140-141) ---
	//
	// Both cases are written against the code page independent half of the contract, so
	// neither needs skip(): 140 accepts either a lossless round trip or a '?' substitution,
	// and 141 only asks that whatever the decode produced can be represented again.

	AC_RUN(140, "to_acp substitutes instead of failing",
	       ([] {
		       struct Row {
			       const wchar_t* w;
		       };
		       // L"\xD83D\xDE00" is U+1F600 written as its surrogate pair; a "\x1F600" escape does
		       // not fit a wchar_t.
		       static const Row kRows[] = {L"a", L"ab", L"\x4E2D", L"\xD83D\xDE00", L"\x00A0"};
		       for (const Row& row : kRows) {
			       const ac::ACString orig = ac::ACString::from_utf8(ac::ACString::from_utf16(row.w).to_utf8());
			       const std::wstring wide = orig.to_utf16();
			       ac::AnsiString     out;
			       if (!orig.to_acp(out)) {
				       return false; // unrepresentable input is substituted, never reported
			       }
			       if (out.get().Length < wide.size() || out.get().Length == 0) {
				       return false; // at least one ACP byte per UTF-16 unit
			       }
			       const ac::ACString back = ac::ACString::from_acp(out.c_str(), out.get().Length);
			       if (back.equals(orig)) {
				       continue; // this code page represents the sample losslessly
			       }

			       bool ascii_only = true;
			       for (const wchar_t c : wide) {
				       if (c > 0x7F) {
					       ascii_only = false;
				       }
			       }
			       if (ascii_only) {
				       return false; // ASCII survives every code page, so this is a real bug
			       }

			       // Substituted: the degradation is bounded by the source, and every substituted
			       // byte is the '?' the header documents.  Measured under CP936 (this machine's
			       // ACP): U+1F600 -> 3F 3F, U+00A0 -> 3F, U+4E2D -> D6 D0 losslessly.
			       const std::string replaced = back.to_utf8();
			       if (replaced.empty() || replaced.size() > wide.size()) {
				       return false;
			       }
			       for (std::size_t i = 0; i < replaced.size(); ++i) {
				       if (replaced[i] != '?') {
					       return false;
				       }
			       }
		       }
		       return true;
	       }()));

	AC_RUN(141, "truncated DBCS byte stays representable",
	       ([] {
		       // Orphan lead bytes and orphan trail bytes.  One input byte may not decode into
		       // more than one code point, the decode must be well-formed UTF-16, and what comes
		       // out has to survive the way back through the same code page: losslessly, or as
		       // the '?' substitution to_acp documents.
		       //
		       // The second outcome is not a weakening for the code page's benefit alone: Rtl's
		       // treatment of a lone DBCS byte is itself code page specific (measured under CP936,
		       // this machine's ACP: 0xC4/0x81/0xA1 decode to U+0000 and 0xFF to U+F8F5, all of
		       // which map back byte for byte).  A page that instead decodes to U+FFFD cannot
		       // represent U+FFFD, so demanding an exact round trip would pin Rtl's substitution
		       // policy per code page and fail on such a machine for a reason that is not about
		       // ACString.
		       static const char* const kRagged[] = {"\xC4", "\x81", "\xA1", "\xFF"};
		       for (const char* const bytes : kRagged) {
			       const ac::ACString r = ac::ACString::from_acp(bytes, 1);
			       if (r.size() > 4) {
				       return false; // one input byte decodes to at most one code point
			       }
			       const std::wstring w = r.to_utf16();
			       // Well-formed UTF-16: an unpaired surrogate would decode to U+FFFD and not come
			       // back unchanged.
			       if (ac::ACString::from_utf16(w).to_utf16() != w) {
				       return false;
			       }

			       ac::AnsiString out;
			       if (!r.to_acp(out)) {
				       return false;
			       }
			       const ac::ACString back = ac::ACString::from_acp(out.c_str(), out.get().Length);
			       if (back.equals(r)) {
				       continue; // this code page represents the decode losslessly
			       }
			       // Substituted: bounded by the number of UTF-16 units, and every byte of it is
			       // the documented '?'.
			       const std::string replaced = back.to_utf8();
			       if (replaced.empty() || replaced.size() > w.size()) {
				       return false;
			       }
			       for (std::size_t i = 0; i < replaced.size(); ++i) {
				       if (replaced[i] != '?') {
					       return false;
				       }
			       }
		       }
		       return true;
	       }()));

	// --- size and capacity boundaries (142-143) ---

	AC_RUN(142, "inline to pool boundary is exact",
	       ([] {
		       for (std::size_t n = 0; n <= 70; ++n) {
			       const ac::ACString s = ac::ACString::from_utf8(repeat_char('a', n));
			       if (s.size() != n || ac::detail::Peek::byte_len(s) != n + 1) {
				       return false;
			       }
			       if (ac::detail::Peek::capacity(s) < n + 1) {
				       return false;
			       }
			       // The inline array is 64 bytes, so it holds at most 63 payload bytes plus the NUL.
			       if (buffer_is_inline(s) != ((n + 1) <= ac::detail::EncBuffer::kInlineBytes)) {
				       return false;
			       }
		       }

		       ac::ACString      g     = ac::ACString::from_utf8(repeat_char('a', 40));
		       const std::size_t cap40 = ac::detail::Peek::capacity(g);
		       if (!g.append(ac::ACString::from_utf8(repeat_char('a', 23)))) {
			       return false; // 63 payload bytes: still inline, no relocation
		       }
		       if (!buffer_is_inline(g) || ac::detail::Peek::capacity(g) != cap40) {
			       return false;
		       }
		       if (!g.append(ac::ACString::from_utf8(repeat_char('a', 1)))) {
			       return false; // 64 payload bytes: one past the array, promotes to the pool
		       }
		       if (buffer_is_inline(g) || ac::detail::Peek::capacity(g) < 65) {
			       return false;
		       }
		       const std::size_t cap64 = ac::detail::Peek::capacity(g);
		       // Shrinking does not hand the block back: it stays until the instance is destroyed
		       // or moved from.
		       return g.erase(0, 63) && g.size() == 1 && !buffer_is_inline(g)
		              && ac::detail::Peek::capacity(g) == cap64;
	       }()));

	AC_RUN(143, "payload far beyond a USHORT",
	       ([] {
		       const std::string big = repeat_char('a', 70000);
		       ac::ACString      s   = ac::ACString::from_utf8(big);
		       if (s.size() != 70000 || s.to_utf8() != big || buffer_is_inline(s)) {
			       return false;
		       }
		       ac::UnicodeString over;
		       if (s.to_unicode(over) || !over.empty()) {
			       return false; // 70000 UTF-16 units do not fit a UNICODE_STRING's USHORT count
		       }
		       if (s.find(ac::ACString::from_utf8(repeat_char('a', 70000))) != 0) {
			       return false;
		       }
		       if (s.rfind(ac::ACString::from_utf8(repeat_char('a', 1000))) != 69000) {
			       return false;
		       }
		       if (!s.replace(ac::ACString::from_utf8(repeat_char('a', 1000)), ac::ACString::from_utf8("Z"))) {
			       return false;
		       }
		       if (s.size() != 70 || s.to_utf8() != repeat_char('Z', 70)) {
			       return false; // 70 non-overlapping matches: 70000 - 70 * 999
		       }
		       return no_plaintext_in(s, repeat_char('a', 1000));
	       }()));

	// --- ordering (144) ---

	AC_RUN(144, "compare orders by length after a common prefix",
	       ([] {
		       if (ac::ACString::from_utf8("ab").compare(ac::ACString::from_utf8("abc")) >= 0) {
			       return false;
		       }
		       if (ac::ACString::from_utf8("abc").compare(ac::ACString::from_utf8("ab")) <= 0) {
			       return false;
		       }
		       if (ac::ACString::from_utf8("ab").compare(ac::ACString::from_utf8("ab")) != 0) {
			       return false;
		       }
		       // NUL is an ordinary byte, not a terminator: the first differing byte decides.
		       const std::string c = std::string("ab\0c", 4);
		       const std::string d = std::string("ab\0d", 4);
		       if (ac::ACString::from_utf8(c).compare(ac::ACString::from_utf8(d)) >= 0) {
			       return false;
		       }
		       if (ac::ACString::from_utf8(c).compare(ac::ACString::from_utf8(c)) != 0) {
			       return false;
		       }
		       const ac::ACString empty;
		       return empty.compare(ac::ACString::from_utf8("a")) < 0;
	       }()));

	// --- seeded malformed sweep (145) ---

	AC_RUN(145, "seeded malformed sweep",
	       ([] {
		       // Deterministic: a fixed seed and no rand(), clock, thread or file input, so the
		       // kernel and the user-mode build sweep exactly the same 512 payloads.
		       std::uint32_t state = 0x9E3779B9u;
		       auto          next  = [&state]() {
			       state = state * 1664525u + 1013904223u;
			       return state >> 16;
		       };

		       for (int iter = 0; iter < 512; ++iter) {
			       std::string       raw;
			       const std::size_t n = 1 + (next() % 48);
			       for (std::size_t k = 0; k < n; ++k) {
				       const std::uint32_t pick = next() % 4;
				       // ASCII, an overlong/lead byte, a continuation byte, or a 3/4-byte lead.
				       const std::uint8_t b = (pick == 0)   ? static_cast<std::uint8_t>(next() % 0x80)
				                              : (pick == 1) ? static_cast<std::uint8_t>(0xC0u + next() % 0x40)
				                              : (pick == 2) ? static_cast<std::uint8_t>(0x80u + next() % 0x40)
				                                            : static_cast<std::uint8_t>(0xE0u + next() % 0x20);
				       raw.push_back(static_cast<char>(b));
			       }

			       const ac::ACString s = ac::ACString::from_utf8(raw);
			       if (s.size() != raw.size() || s.to_utf8() != raw) {
				       return false; // stored verbatim, embedded NULs included
			       }
			       if (ac::detail::Peek::byte_len(s) != raw.size() + 1) {
				       return false;
			       }

			       const std::wstring w = s.to_utf16();
			       if (w.size() > raw.size()) {
				       return false; // a malformed byte never widens the decode
			       }
			       // Well-formed UTF-16: an unpaired surrogate would decode to U+FFFD and not come
			       // back unchanged, and only a 4-byte sequence may produce a pair at all.
			       if (ac::ACString::from_utf16(w).to_utf16() != w) {
				       return false;
			       }

			       // A needle that starts with a continuation byte can never match: matching is
			       // aligned to code point boundaries, and utf8_match_at rejects such a first byte.
			       ac::ACString r = s;
			       if (!r.replace(ac::ACString::from_utf8("\x80", 1), ac::ACString::from_utf8(""))) {
				       return false;
			       }
			       if (r.to_utf8() != raw) {
				       return false;
			       }

			       // Folding and trimming are idempotent, never grow the payload, and never touch a
			       // non-ASCII byte.
			       ac::ACString l1 = s, l2 = s;
			       if (!l1.to_lower() || !l2.to_lower() || !l2.to_lower() || !l1.equals(l2)) {
				       return false;
			       }
			       ac::ACString u1 = s, u2 = s;
			       if (!u1.to_upper() || !u2.to_upper() || !u2.to_upper() || !u1.equals(u2)) {
				       return false;
			       }
			       ac::ACString t1 = s, t2 = s;
			       if (!t1.trim() || !t2.trim() || !t2.trim() || !t1.equals(t2)) {
				       return false;
			       }
			       if (t1.size() > raw.size()) {
				       return false;
			       }

			       // The self-aliasing family (130-134) holds for arbitrary malformed bytes too.
			       if (s.find(s) != 0 || s.rfind(s) != 0 || !s.contains(s) || !s.starts_with(s) || !s.ends_with(s)) {
				       return false;
			       }
			       if (!s.equals(s) || s.compare(s) != 0) {
				       return false;
			       }

			       // A payload whose first byte continues an earlier sequence has no valid offset 0
			       // at all (ACString.h: pos == size() || (byte & 0xC0) != 0x80), so both substr()
			       // and insert() refuse it - and neither may change the content when it refuses.
			       const bool         head_is_boundary = (static_cast<std::uint8_t>(raw[0]) & 0xC0u) != 0x80u;
			       const ac::ACString head             = s.substr(0, s.size());
			       if (head_is_boundary ? !head.equals(s) : !head.empty()) {
				       return false;
			       }

			       ac::ACString ins = s;
			       if (ins.insert(0, ins) != head_is_boundary) {
				       return false;
			       }
			       if (ins.to_utf8() != (head_is_boundary ? raw + raw : raw)) {
				       return false;
			       }
			       ac::ACString grew = s;
			       if (!grew.append(grew) || grew.to_utf8() != raw + raw) {
				       return false;
			       }

			       if (ac::detail::Peek::revealed(s) || ac::detail::Peek::revealed(ins)
			           || ac::detail::Peek::revealed(grew)) {
				       return false;
			       }
		       }
		       return true;
	       }()));

}

// --- pystring-style methods (146-181) ---

static __declspec(noinline) void run_cases_146_157(Tally& t_)
{
	AC_RUN(146, "count non-overlapping",
	       ([] {
		       return ac::ACString::from_utf8("aaa").count(ac::ACString::from_utf8("aa")) == 1
		              && ac::ACString::from_utf8("a,b,,c,").count(ac::ACString::from_utf8(",")) == 4
		              && ac::ACString::from_utf8("abc").count(ac::ACString::from_utf8("z")) == 0;
	       }()));

	AC_RUN(147, "count empty needle and from",
	       ([] {
		       const ac::ACString empty;
		       return ac::ACString::from_utf8("abc").count(empty) == 4
		              && ac::ACString::from_utf8("ab").count(empty, 1) == 2
		              && ac::ACString::from_utf8("abc").count(empty, 5) == 0
		              && ac::ACString::from_utf8("abc").count(ac::ACString::from_utf8("c"), 3) == 0;
	       }()));

	AC_RUN(148, "is alpha",
	       ([] {
		       return ac::ACString::from_utf8("abc").is_alpha() && !ac::ACString::from_utf8("abc1").is_alpha()
		              && !ac::ACString().is_alpha()
		              && !ac::ACString::from_utf8("\xE4\xB8\xAD").is_alpha();
	       }()));

	AC_RUN(149, "is digit and alnum",
	       ([] {
		       return ac::ACString::from_utf8("0123").is_digit() && ac::ACString::from_utf8("a9Z").is_alnum()
		              && !ac::ACString::from_utf8("12a").is_digit()
		              && !ac::ACString::from_utf8("a9 ").is_alnum() && !ac::ACString().is_alnum()
		              && !ac::ACString().is_digit();
	       }()));

	AC_RUN(150, "is space",
	       ([] {
		       return ac::ACString::from_utf8(" \t\r\n\v\f").is_space()
		              && !ac::ACString::from_utf8(" x").is_space() && !ac::ACString().is_space()
		              && !ac::ACString::from_utf8("\xE4", 1).is_space();
	       }()));

	AC_RUN(151, "is lower and is upper",
	       ([] {
		       const ac::ACString cjk = ac::ACString::from_utf8("\xE4\xB8\xAD");
		       return ac::ACString::from_utf8("abc1").is_lower() && !ac::ACString::from_utf8("abC").is_lower()
		              && !ac::ACString::from_utf8("123").is_lower()
		              && !ac::ACString::from_utf8("123").is_upper()
		              && ac::ACString::from_utf8("ABC").is_upper() && !cjk.is_lower() && !cjk.is_upper();
	       }()));

	AC_RUN(152, "is ascii and is title",
	       ([] {
		       return ac::ACString().is_ascii() && !ac::ACString::from_utf8("\x80", 1).is_ascii()
		              && ac::ACString::from_utf8("Hello World").is_title()
		              && !ac::ACString::from_utf8("It'S").is_title()
		              && ac::ACString::from_utf8("A1 B2").is_title()
		              && !ac::ACString::from_utf8("\xE4\xB8\xAD\xE6\x96\x87").is_title()
		              && !ac::ACString().is_title();
	       }()));

	AC_RUN(153, "capitalize",
	       ([] {
		       const ac::ACString non = ac::ACString::from_utf8("\xE4\xB8\xAD" "abc");
		       ac::ACString       a   = ac::ACString::from_utf8("hello");
		       ac::ACString       b   = ac::ACString::from_utf8("hELLO wORLD");
		       ac::ACString       c   = non;
		       ac::ACString       d;
		       return a.capitalize() && b.capitalize() && c.capitalize() && d.capitalize()
		              && a.to_utf8() == "Hello" && b.to_utf8() == "Hello world" && c.equals(non) && d.empty();
	       }()));

	AC_RUN(154, "swap case",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("aBc1\xE4");
		       ac::ACString b = ac::ACString::from_utf8("123");
		       return a.swap_case() && b.swap_case() && a.to_utf8() == "AbC1\xE4" && b.to_utf8() == "123";
	       }()));

	AC_RUN(155, "title whitespace words",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("hello world");
		       ac::ACString b = ac::ACString::from_utf8("IT'S A TEST");
		       ac::ACString c = ac::ACString::from_utf8("12ab cd");
		       ac::ACString d = ac::ACString::from_utf8("a1b");
		       return a.title() && b.title() && c.title() && d.title() && a.to_utf8() == "Hello World"
		              && b.to_utf8() == "It's A Test" && c.to_utf8() == "12Ab Cd" && d.to_utf8() == "A1b";
	       }()));

	AC_RUN(156, "title and is title agree",
	       ([] {
		       ac::ACString t = ac::ACString::from_utf8("Hello World");
		       ac::ACString s = ac::ACString::from_utf8("It'S");
		       ac::ACString u = ac::ACString::from_utf8("A1b");
		       ac::ACString v = ac::ACString::from_utf8("a'b");
		       return t.title() && t.is_title() && !s.is_title() && s.title() && s.to_utf8() == "It's"
		              && u.is_title() && v.title() && v.to_utf8() == "A'b";
	       }()));

	AC_RUN(157, "zfill",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("-42");
		       ac::ACString b = ac::ACString::from_utf8("+42");
		       ac::ACString c;
		       ac::ACString d = ac::ACString::from_utf8("ab");
		       ac::ACString e = ac::ACString::from_utf8("abc");
		       return a.zfill(6) && b.zfill(6) && c.zfill(3) && d.zfill(2) && e.zfill(6)
		              && a.to_utf8() == "-00042" && b.to_utf8() == "+00042" && c.to_utf8() == "000"
		              && d.to_utf8() == "ab" && e.to_utf8() == "000abc";
	       }()));
}

static __declspec(noinline) void run_cases_158_169(Tally& t_)
{
	AC_RUN(158, "ljust",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("ab");
		       ac::ACString b = ac::ACString::from_utf8("ab");
		       ac::ACString c;
		       return a.ljust(5) && b.ljust(2) && c.ljust(3) && a.to_utf8() == "ab   " && b.to_utf8() == "ab"
		              && c.to_utf8() == "   ";
	       }()));

	AC_RUN(159, "rjust",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("ab");
		       ac::ACString b;
		       return a.rjust(5) && b.rjust(3) && a.to_utf8() == "   ab" && b.to_utf8() == "   ";
	       }()));

	AC_RUN(160, "center pads right",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("ab");
		       ac::ACString b = ac::ACString::from_utf8("a");
		       ac::ACString c = ac::ACString::from_utf8("abc");
		       ac::ACString d = ac::ACString::from_utf8("abc");
		       return a.center(5) && b.center(4) && c.center(6) && d.center(1) && a.to_utf8() == " ab  "
		              && b.to_utf8() == " a  " && c.to_utf8() == " abc  " && d.to_utf8() == "abc";
	       }()));

	AC_RUN(161, "padding refuses a non-ascii pad",
	       ([] {
		       const char bad = static_cast<char>(0xAB);
		       ac::ACString a = ac::ACString::from_utf8("ab");
		       ac::ACString b = a;
		       ac::ACString c = a;
		       ac::ACString d = a;
		       const bool rejected = !a.ljust(5, bad) && !b.rjust(5, bad) && !c.center(5, bad);
		       return rejected && a.to_utf8() == "ab" && b.to_utf8() == "ab" && c.to_utf8() == "ab"
		              && d.ljust(5, '-') && d.to_utf8() == "ab---";
	       }()));

	AC_RUN(162, "trim cutset",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("xxabcxx");
		       ac::ACString b = ac::ACString::from_utf8("; a ;");
		       return a.trim(ac::ACString::from_utf8("x")) && b.trim(ac::ACString::from_utf8(" ;"))
		              && a.to_utf8() == "abc" && b.to_utf8() == "a";
	       }()));

	AC_RUN(163, "trim cutset keeps whole code points",
	       ([] {
		       const ac::ACString cjk = ac::ACString::from_utf8("\xE4\xB8\xAD");
		       ac::ACString       a   = ac::ACString::from_utf8("x" "\xE4\xB8\xAD" "x");
		       ac::ACString       b   = ac::ACString::from_utf8("\xE4\xB8\xAD" "a" "\xE4\xB8\xAD");
		       ac::ACString       c   = ac::ACString::from_utf8("\xC3\xA9x");
		       const ac::ACString untouched = c;
		       const bool ok = a.trim(ac::ACString::from_utf8("x")) && b.trim(cjk)
		                       && c.trim(ac::ACString::from_utf8("\xA9", 1));
		       if (!(ok && a.equals(cjk) && b.to_utf8() == "a" && c.equals(untouched))) {
			       return false;
		       }
		       // The three samples above also come out right under a byte-wise trim; the next two
		       // only hold when whole code points are matched, so they discriminate.
		       ac::ACString       d      = ac::ACString::from_utf8("x\xC3\xA9", 3);
		       ac::ACString       e      = ac::ACString::from_utf8("\xE4\xB8\xAD" "a");
		       const ac::ACString keep_d = d;
		       const ac::ACString keep_e = e;
		       const bool         ok_disc = d.trim(ac::ACString::from_utf8("\xA9", 1))
		                                    && e.trim(ac::ACString::from_utf8("\xE4", 1));
		       if (!(ok_disc && d.equals(keep_d) && e.equals(keep_e))) {
			       return false;
		       }
		       // Regression: a payload that is nothing but continuation bytes.  The right scan
		       // used to step to k - 1 with k == 0 and wrap to SIZE_MAX, then record that as the
		       // new length (and write the byte just before the payload).  size() is checked
		       // before to_utf8() so the wrapped value can never become a gigabyte std::string.
		       ac::ACString       m1      = ac::ACString::from_utf8("\x80", 1);
		       ac::ACString       m2      = ac::ACString::from_utf8("\x80\x81", 2);
		       const bool         ok_wrap = m1.trim_right(ac::ACString::from_utf8("x"))
		                                    && m2.trim(ac::ACString::from_utf8("\x80"));
		       return ok_wrap && m1.size() == 1 && m2.size() == 2 && m1.to_utf8() == "\x80"
		              && m2.to_utf8() == "\x80\x81";
	       }()));

	AC_RUN(164, "trim left and right cutset",
	       ([] {
		       const ac::ACString cut = ac::ACString::from_utf8("x");
		       ac::ACString       a   = ac::ACString::from_utf8("xxabc");
		       ac::ACString       b   = ac::ACString::from_utf8("abcxx");
		       ac::ACString       c   = ac::ACString::from_utf8("xabcx");
		       return a.trim_left(cut) && b.trim_right(cut) && c.trim_left(cut) && a.to_utf8() == "abc"
		              && b.to_utf8() == "abc" && c.to_utf8() == "abcx";
	       }()));

	AC_RUN(165, "trim cutset no-ops",
	       ([] {
		       const ac::ACString empty;
		       ac::ACString       a = ac::ACString::from_utf8("abc");
		       ac::ACString       b = a;
		       ac::ACString       c;
		       const bool ok = c.trim(empty) && a.trim(empty) && b.trim(ac::ACString::from_utf8("z"));
		       if (!(ok && c.empty() && a.to_utf8() == "abc" && a.size() == 3 && b.to_utf8() == "abc"
		             && b.size() == 3)) {
			       return false;
		       }
		       // cutset == *this takes the copy path: "aa" trims away against itself, "ab" loses
		       // its leading byte on the left only, and counting a string in itself is one hit.
		       ac::ACString       x = ac::ACString::from_utf8("aa");
		       ac::ACString       y = ac::ACString::from_utf8("ab");
		       ac::ACString       z = ac::ACString::from_utf8("aa");
		       const bool ok_alias = x.trim(x) && y.trim_left(y) && z.count(z) == 1;
		       return ok_alias && x.empty() && y.empty();
	       }()));

	AC_RUN(166, "remove prefix and suffix",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("hello");
		       ac::ACString b = a;
		       ac::ACString c = a;
		       ac::ACString d = ac::ACString::from_utf8("hi");
		       ac::ACString e = a;
		       ac::ACString f = ac::ACString::from_utf8("abc");
		       ac::ACString u = ac::ACString::from_utf8("abc");
		       // Absent, empty and over-long affixes are all "true, nothing changed"; f and u
		       // exercise the self-aliased operands, which must take the copy path.
		       const bool ok = a.remove_prefix(ac::ACString::from_utf8("he"))
		                       && b.remove_prefix(ac::ACString::from_utf8("zz")) && c.remove_prefix(ac::ACString())
		                       && d.remove_prefix(ac::ACString::from_utf8("hello!"))
		                       && e.remove_suffix(ac::ACString::from_utf8("lo")) && f.remove_prefix(f)
		                       && u.remove_suffix(u);
		       return ok && a.to_utf8() == "llo" && b.to_utf8() == "hello" && c.to_utf8() == "hello"
		              && d.to_utf8() == "hi" && e.to_utf8() == "hel" && f.empty() && u.empty();
	       }()));

	AC_RUN(167, "repeat",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("ab");
		       ac::ACString b = ac::ACString::from_utf8("ab");
		       ac::ACString c = ac::ACString::from_utf8("ab");
		       ac::ACString d = ac::ACString::from_utf8("\xE4\xB8\xAD");
		       const bool ok = a.repeat(3) && b.repeat(1) && c.repeat(0) && d.repeat(2);
		       return ok && a.to_utf8() == "ababab" && b.to_utf8() == "ab" && c.empty()
		              && d.to_utf8() == "\xE4\xB8\xAD\xE4\xB8\xAD";
	       }()));

	AC_RUN(168, "size edge cases: overflow and relocation",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("ab");
		       ac::ACString b = a;
		       ac::ACString c = a;
		       ac::ACString d = a;
		       ac::ACString e = a;
		       // npos would wrap `width + 1` to 0 inside the allocator and skip it altogether, so
		       // every one of these has to be refused *before* anything is written.
		       const bool ok = !a.repeat(ac::ACString::npos) && !a.repeat(ac::ACString::npos / 2 + 1)
		                       && !b.ljust(ac::ACString::npos) && !c.rjust(ac::ACString::npos)
		                       && !d.center(ac::ACString::npos) && !e.zfill(ac::ACString::npos);
		       if (!(ok && a.to_utf8() == "ab" && b.to_utf8() == "ab" && c.to_utf8() == "ab"
		             && d.to_utf8() == "ab" && e.to_utf8() == "ab")) {
			       return false;
		       }
		       // A 60-byte payload starts inline, so growing it past 64 bytes has to seal, relocate
		       // to the pool and decrypt again: the only path that exercises the re-read of
		       // e.plain() after reserve().  Padding through the stale pointer would leave the
		       // bytes in the abandoned inline array instead, so size *and* content are pinned.
		       const std::string sixty = repeat_char('a', 60);
		       ac::ACString      f     = ac::ACString::from_utf8(sixty);
		       ac::ACString      g     = f;
		       ac::ACString      h     = f;
		       ac::ACString      i     = f;
		       const bool        ok_reloc = f.ljust(200) && g.rjust(200) && h.zfill(200) && i.repeat(4);
		       return ok_reloc && !buffer_is_inline(f) && !buffer_is_inline(g) && !buffer_is_inline(h)
		              && !buffer_is_inline(i) && f.size() == 200 && g.size() == 200 && h.size() == 200
		              && i.size() == 240 && f.to_utf8() == sixty + repeat_char(' ', 140)
		              && g.to_utf8() == repeat_char(' ', 140) + sixty
		              && h.to_utf8() == repeat_char('0', 140) + sixty && i.to_utf8() == repeat_char('a', 240);
	       }()));

	AC_RUN(169, "repeat keeps embedded NUL",
	       ([] {
		       ac::ACString a = ac::ACString::from_utf8("a\0b", 3);
		       if (!a.repeat(2) || a.size() != 6) {
			       return false;
		       }
		       const std::string one("a\0b", 3);
		       return a.to_utf8() == one + one;
	       }()));
}

static __declspec(noinline) void run_cases_170_181(Tally& t_)
{
	AC_RUN(170, "split with separator",
	       ([] {
		       ac::ACString       f[8];
		       const ac::ACString s   = ac::ACString::from_utf8("a,b,,c,");
		       const ac::ACString sep = ac::ACString::from_utf8(",");
		       const std::size_t  n   = s.split(sep, f, 8);
		       return n == 5 && f[0].to_utf8() == "a" && f[1].to_utf8() == "b" && f[2].empty()
		              && f[3].to_utf8() == "c" && f[4].empty() && s.split(sep, nullptr, 0) == 5;
	       }()));

	AC_RUN(171, "split max split",
	       ([] {
		       const ac::ACString s   = ac::ACString::from_utf8("a,b,,c,");
		       const ac::ACString sep = ac::ACString::from_utf8(",");
		       ac::ACString       f[4];
		       const bool ok1 = s.split(sep, f, 4, 1) == 2 && f[0].to_utf8() == "a" && f[1].to_utf8() == "b,,c,";
		       ac::ACString       g[2];
		       return ok1 && s.split(sep, g, 2, 0) == 1 && g[0].equals(s);
	       }()));

	AC_RUN(172, "split whitespace mode",
	       ([] {
		       const ac::ACString ws  = ac::ACString::from_utf8("");
		       const ac::ACString s   = ac::ACString::from_utf8("  a  b  ");
		       ac::ACString       f[4];
		       const bool ok = s.split(ws, f, 4) == 2 && f[0].to_utf8() == "a" && f[1].to_utf8() == "b";
		       ac::ACString g[2];
		       return ok && ac::ACString().split(ws, g, 2) == 0 && ac::ACString::from_utf8("   ").split(ws, g, 2) == 0
		              && ac::ACString::from_utf8("a").split(ws, g, 2) == 1 && g[0].to_utf8() == "a";
	       }()));

	AC_RUN(173, "split whitespace max split",
	       ([] {
		       const ac::ACString ws = ac::ACString::from_utf8("");
		       const ac::ACString s  = ac::ACString::from_utf8("  a  b  ");
		       ac::ACString       f[4];
		       return s.split(ws, f, 4, 1) == 2 && f[0].to_utf8() == "a" && f[1].to_utf8() == "b  ";
	       }()));

	AC_RUN(174, "split miss and truncation",
	       ([] {
		       const ac::ACString sep = ac::ACString::from_utf8(",");
		       const ac::ACString s   = ac::ACString::from_utf8("abc");
		       ac::ACString       f[4];
		       const bool ok1 = s.split(sep, f, 4) == 1 && f[0].equals(s);
		       const ac::ACString t = ac::ACString::from_utf8("a,b,c");
		       // Sentinels: `fields < capacity` (not `<=`) is what keeps the third field, "c",
		       // out of f[2]; a swapped comparison would overwrite it.
		       f[2] = ac::ACString::from_utf8("S");
		       f[3] = ac::ACString::from_utf8("T");
		       const std::size_t  n = t.split(sep, f, 2);
		       return ok1 && n == 3 && f[0].to_utf8() == "a" && f[1].to_utf8() == "b"
		              && f[2].to_utf8() == "S" && f[3].to_utf8() == "T";
	       }()));

	AC_RUN(175, "rsplit with separator",
	       ([] {
		       const ac::ACString s   = ac::ACString::from_utf8("a,b,,c,");
		       const ac::ACString sep = ac::ACString::from_utf8(",");
		       ac::ACString       f[8];
		       const bool ok1 = s.rsplit(sep, f, 8, 1) == 2 && f[0].to_utf8() == "a,b,,c" && f[1].empty();
		       ac::ACString       g[8];
		       const bool ok2 = s.rsplit(sep, g, 8) == 5 && g[0].to_utf8() == "a" && g[1].to_utf8() == "b"
		                        && g[2].empty() && g[3].to_utf8() == "c" && g[4].empty();
		       ac::ACString       h[8];
		       const std::size_t  n3 = ac::ACString::from_utf8("aaa").rsplit(ac::ACString::from_utf8("aa"), h, 8);
		       if (!(ok1 && ok2 && n3 == 2 && h[0].to_utf8() == "a" && h[1].empty())) {
			       return false;
		       }
		       // The split() counterpart of the same needle: with a non-empty separator the two
		       // are not mirrors ("aaa".split("aa") is ["", "a"], "aaa".rsplit("aa") is ["a", ""]).
		       const std::size_t  n4 = ac::ACString::from_utf8("aaa").split(ac::ACString::from_utf8("aa"), f, 8);
		       // sep == *this takes the copy path and yields two empty fields from "aa".
		       ac::ACString       self = ac::ACString::from_utf8("aa");
		       const std::size_t  n5   = self.rsplit(self, h, 8);
		       return n4 == 2 && f[0].empty() && f[1].to_utf8() == "a" && n5 == 2 && h[0].empty()
		              && h[1].empty();
	       }()));

	AC_RUN(176, "rsplit whitespace mode",
	       ([] {
		       const ac::ACString ws = ac::ACString::from_utf8("");
		       ac::ACString       f[4];
		       const bool ok1 = ac::ACString::from_utf8("a b c").rsplit(ws, f, 4, 1) == 2 && f[0].to_utf8() == "a b"
		                        && f[1].to_utf8() == "c";
		       ac::ACString       g[4];
		       const bool ok2 = ac::ACString::from_utf8("a  b  c").rsplit(ws, g, 4, 1) == 2
		                        && g[0].to_utf8() == "a  b" && g[1].to_utf8() == "c";
		       ac::ACString h[4];
		       return ok1 && ok2 && ac::ACString::from_utf8("  a  b  ").rsplit(ws, h, 4) == 2 && h[0].to_utf8() == "a"
		              && h[1].to_utf8() == "b";
	       }()));

	AC_RUN(177, "split lines and keep ends",
	       ([] {
		       const ac::ACString s = ac::ACString::from_utf8("a\nb\r\nc\rd");
		       ac::ACString       f[8];
		       const bool ok = s.split_lines(f, 8) == 4 && f[0].to_utf8() == "a" && f[1].to_utf8() == "b"
		                       && f[2].to_utf8() == "c" && f[3].to_utf8() == "d";
		       ac::ACString       g[8];
		       return ok && s.split_lines(g, 8, true) == 4 && g[0].to_utf8() == "a\n" && g[1].to_utf8() == "b\r\n"
		              && g[2].to_utf8() == "c\r" && g[3].to_utf8() == "d";
	       }()));

	AC_RUN(178, "split lines edge cases",
	       ([] {
		       ac::ACString f[8];
		       const bool ok1 = ac::ACString::from_utf8("a\n").split_lines(f, 8) == 1 && f[0].to_utf8() == "a";
		       const bool ok2 = ac::ACString::from_utf8("\n").split_lines(f, 8) == 1 && f[0].empty();
		       const bool ok3 = ac::ACString().split_lines(f, 8) == 0;
		       const bool ok4 = ac::ACString::from_utf8("a\n\nb").split_lines(f, 8) == 3 && f[0].to_utf8() == "a"
		                        && f[1].empty() && f[2].to_utf8() == "b";
		       // \v is a trim byte but not a line terminator.
		       const bool ok5 = ac::ACString::from_utf8("a\vb").split_lines(f, 8) == 1 && f[0].to_utf8() == "a\vb";
		       return ok1 && ok2 && ok3 && ok4 && ok5;
	       }()));

	AC_RUN(179, "partition and rpartition",
	       ([] {
		       const ac::ACString s   = ac::ACString::from_utf8("a=b=c");
		       const ac::ACString eq  = ac::ACString::from_utf8("=");
		       const ac::ACString hit = ac::ACString::from_utf8("abc");
		       ac::ACString       h;
		       ac::ACString       t;
		       if (!s.partition(eq, h, t) || h.to_utf8() != "a" || t.to_utf8() != "b=c") {
			       return false;
		       }
		       if (!s.rpartition(eq, h, t) || h.to_utf8() != "a=b" || t.to_utf8() != "c") {
			       return false;
		       }
		       if (hit.partition(eq, h, t) || !h.equals(hit) || !t.empty()) {
			       return false;
		       }
		       if (hit.rpartition(ac::ACString(), h, t) || !h.equals(hit) || !t.empty()) {
			       return false;
		       }
		       // head may be the source itself: the writes happen after the Edits close.
		       ac::ACString self = ac::ACString::from_utf8("a=b");
		       if (!(self.partition(eq, self, t) && self.to_utf8() == "a" && t.to_utf8() == "b")) {
			       return false;
		       }
		       // sep may be *this as well: partition() copies first, and a string as its own
		       // separator matches at offset 0, so both halves come out empty.
		       ac::ACString zz = ac::ACString::from_utf8("a=b");
		       const bool    ok_self = zz.partition(zz, h, t);
		       return ok_self && h.empty() && t.empty();
	       }()));

	AC_RUN(180, "join",
	       ([] {
		       const ac::ACString sep = ac::ACString::from_utf8(",");
		       const ac::ACString parts[3] = {ac::ACString::from_utf8("a"), ac::ACString::from_utf8("b"),
		                                      ac::ACString::from_utf8("c")};
		       ac::ACString       out;
		       if (!ac::ACString::join(sep, parts, 3, out) || out.to_utf8() != "a,b,c") {
			       return false;
		       }
		       if (!ac::ACString::join(sep, parts, 0, out) || !out.empty()) {
			       return false;
		       }
		       if (!ac::ACString::join(sep, parts, 1, out) || out.to_utf8() != "a") {
			       return false;
		       }
		       if (!ac::ACString::join(sep, nullptr, 0, out) || !out.empty()) {
			       return false;
		       }
		       // Give out content first: "cleared on failure" has to be observable, and an out
		       // that is already empty makes the check vacuous.
		       out = ac::ACString::from_utf8("zz");
		       if (ac::ACString::join(sep, nullptr, 1, out) || !out.empty()) {
			       return false;
		       }
		       // out may be one of the parts: it is written only after the whole buffer is built.
		       ac::ACString aliased = ac::ACString::from_utf8("x");
		       return ac::ACString::join(ac::ACString::from_utf8("-"), &aliased, 1, aliased)
		              && aliased.to_utf8() == "x";
	       }()));

	AC_RUN(181, "path components",
	       ([] {
		       const ac::ACString p1 = ac::ACString::from_utf8("C:\\a\\b.txt");
		       const ac::ACString p2 = ac::ACString::from_utf8("C:\\a\\");
		       const ac::ACString p3 = ac::ACString::from_utf8("C:");
		       const ac::ACString p4 = ac::ACString::from_utf8("a/b");
		       const ac::ACString p5 = ac::ACString::from_utf8("a");
		       const ac::ACString p6 = ac::ACString::from_utf8("/a");
		       if (!p1.basename().equals(ac::ACString::from_utf8("b.txt")) || !p2.basename().empty()
		           || !p3.basename().empty() || !p4.basename().equals(ac::ACString::from_utf8("b"))) {
			       return false;
		       }
		       if (!p1.dirname().equals(ac::ACString::from_utf8("C:\\a"))
		           || !p2.dirname().equals(ac::ACString::from_utf8("C:\\a")) || !p3.dirname().equals(p3)
		           || !p6.dirname().equals(ac::ACString::from_utf8("/")) || !p5.dirname().empty()) {
			       return false;
		       }

		       const ac::ACString d1 = ac::ACString::from_utf8("C:\\a\\b.c.d");
		       const ac::ACString d2 = ac::ACString::from_utf8(".bashrc");
		       const ac::ACString d3 = ac::ACString::from_utf8(".");
		       const ac::ACString d4 = ac::ACString::from_utf8("..");
		       const ac::ACString d5 = ac::ACString::from_utf8("a.");
		       const ac::ACString d6 = ac::ACString::from_utf8("a..b");
		       const ac::ACString d7 = ac::ACString::from_utf8("C:\\a\\b");
		       const ac::ACString d8 = ac::ACString::from_utf8("x/.hidden.txt");
		       ac::ACString       root;
		       ac::ACString       ext;
		       d1.split_ext(root, ext);
		       const bool e1 = root.equals(ac::ACString::from_utf8("C:\\a\\b.c"))
		                       && ext.equals(ac::ACString::from_utf8(".d"));
		       d2.split_ext(root, ext);
		       const bool e2 = root.equals(d2) && ext.empty();
		       d3.split_ext(root, ext);
		       const bool e3 = root.equals(d3) && ext.empty();
		       d4.split_ext(root, ext);
		       const bool e4 = root.equals(d4) && ext.empty();
		       d5.split_ext(root, ext);
		       const bool e5 = root.equals(ac::ACString::from_utf8("a")) && ext.equals(ac::ACString::from_utf8("."));
		       d6.split_ext(root, ext);
		       const bool e6 = root.equals(ac::ACString::from_utf8("a.")) && ext.equals(ac::ACString::from_utf8(".b"));
		       d7.split_ext(root, ext);
		       const bool e7 = root.equals(d7) && ext.empty();
		       d8.split_ext(root, ext);
		       const bool e8 = root.equals(ac::ACString::from_utf8("x/.hidden"))
		                       && ext.equals(ac::ACString::from_utf8(".txt"));
		       // root == *this: both outputs are written only after the Edit closed, so this
		       // must not open a second Edit on st_ (that asserts in a debug build and destroys
		       // the payload in a release one).  The receiver keeps the extension-less part.
		       ac::ACString self = d1;
		       self.split_ext(self, ext);
		       const bool e9 = self.equals(ac::ACString::from_utf8("C:\\a\\b.c"))
		                       && ext.equals(ac::ACString::from_utf8(".d"));
		       return e1 && e2 && e3 && e4 && e5 && e6 && e7 && e8 && e9;
	       }()));
}

// --- fuzz hardening (182-193) ----------------------------------------------------------------

// Twelve cases in one group: thin expressions, with every sweep living in a noinline helper of
// its own so that this frame holds little more than the twelve ACSTR() temporaries.
static __declspec(noinline) void run_cases_182_193(Tally& t_)
{
	AC_RUN(182, "malformed payload method invariants", ([] { return fuzz_sweep_malformed(); }()));
	AC_RUN(183, "directed shapes classify and stay valid", ([] { return fuzz_directed_shapes(); }()));
	AC_RUN(184, "differential split rsplit count", ([] { return fuzz_diff_split(); }()));
	AC_RUN(185, "differential padding and repeat", ([] { return fuzz_diff_padding(); }()));
	AC_RUN(186, "differential affix and partition", ([] { return fuzz_diff_affix(); }()));
	AC_RUN(187, "split join round trip and trim algebra", ([] { return fuzz_algebra_split_join(); }()));
	AC_RUN(188, "padding algebra on malformed bytes", ([] { return fuzz_algebra_padding(); }()));
	AC_RUN(189, "partition and path algebra", ([] { return fuzz_algebra_partition_path(); }()));
	AC_RUN(190, "split lines algebra", ([] { return fuzz_algebra_lines(); }()));
	AC_RUN(191, "self aliasing battery", ([] { return fuzz_alias_battery(); }()));
	AC_RUN(192, "cipher discipline sweep", ([] { return fuzz_cipher_discipline(); }()));
	AC_RUN(193, "bounded widths and truncated sizing", ([] { return fuzz_bounded_widths(); }()));

	// Case 9: UTF-8 -> UTF-16 -> CP_ACP -> UTF-8 must be a round trip.
	//
	// RtlUnicodeStringToAnsiString never rejects an unrepresentable character - it substitutes
	// (measured: U+4E2D becomes one 0x3F byte under CP1252, U+1F600 becomes two under CP936,
	// both with status 0x00000000).  "This code page cannot represent the sample" therefore
	// arrives as a *lossy success*, not as a failure, so a guard keyed on the Rtl status can
	// never fire and the case would FAIL on a non-CJK machine instead of skipping.
	//
	// Environment is classified with a pure-Rtl control: the same string is pushed through
	// Rtl in both directions, with no ACString involved.  Only when Rtl itself preserves the
	// character does the ACString path have to match - which is what keeps this case able to
	// catch a decode bug on a code page that is lossless for the sample, instead of skipping
	// the very machine that would expose it.
	//
	// The sample is swept rather than fixed because a single CJK character makes the case
	// skip on every western machine, which is exactly where an ansi_to_utf8 decode bug would
	// otherwise go unnoticed.  The first sample this code page can represent losslessly is the
	// one asserted; SKIP now means "no candidate survives the control", not "not a CJK box".
	{
		// Only samples that decide at least one code page are listed, and each names the pages
		// it is the first survivor of.  Measured over 936/949/950/932/1252/1250/1251/866/1255/
		// 874/437/850/1256: every one of those keeps at least one of these five lossless, so
		// this case asserts on all of them instead of skipping.
		static const wchar_t* const kSamples[] = {
		    L"\x4E2D", // U+4E2D CJK ideograph : 936 / 949 / 950 / 932 (2 bytes there)
		    L"\x00E9", // U+00E9 e acute      : 1252 / 1250 / 437 / 850 / 1256
		    L"\x0416", // U+0416 Zhe          : 1251 / 866
		    L"\x05D0", // U+05D0 alef         : 1255
		    L"\x0E01", // U+0E01 Thai ko kai  : 874
		};

		int r9 = 0; // 0 = skip, 1 = pass, -1 = fail
		for (const wchar_t* const sample : kSamples) {
			const ac::ACString origin = ac::ACString::from_utf16(sample);
			ac::UnicodeString  us;
			ANSI_STRING        ansi{};
			UNICODE_STRING     rtl_back{};

			bool decided = false;
			if (!origin.to_unicode(us)) {
				r9      = -1; // our own export failed; nothing to do with the code page
				decided = true;
			} else if (!NT_SUCCESS(::RtlUnicodeStringToAnsiString(&ansi, &us.get(), TRUE))) {
				// This code page refuses the sample outright; try the next one.
			} else {
				const bool rtl_lossless =
				    NT_SUCCESS(::RtlAnsiStringToUnicodeString(&rtl_back, &ansi, TRUE))
				    && rtl_back.Length == us.get().Length
				    && memcmp(rtl_back.Buffer, us.get().Buffer, us.get().Length) == 0;
				if (rtl_lossless) {
					const ac::ACString back = ac::ACString::from_ansi(ansi);
					r9                      = back.equals(origin) ? 1 : -1;
					decided                 = true;
				}
			}

			ac::detail::rtl_free_unicode_scrubbed(rtl_back);
			ac::detail::rtl_free_ansi_scrubbed(ansi);
			if (decided) {
				break;
			}
		}
		const ac::ACString case9 = ACSTR("ctor ANSI_STRING CP_ACP");
		if (r9 == 0) {
			skip(9, case9);
			++t_.skipped;
		} else if (r9 > 0) {
			check(9, case9, true);
			++t_.passed;
		} else {
			// Route the failure through check() as well: incrementing the counter without
			// printing a line produced a summary that disagreed with the per-case log.
			check(9, case9, false);
			++t_.failed;
		}
	}
}


#undef AC_RUN


int run_all()
{
	Tally t_;

	run_cases_001_012(t_);
	run_cases_013_024(t_);
	run_cases_025_036(t_);
	run_cases_037_048(t_);
	run_cases_049_060(t_);
	run_cases_061_072(t_);
	run_cases_073_084(t_);
	run_cases_085_096(t_);
	run_cases_097_108(t_);
	run_cases_109_120(t_);
	run_cases_121_132(t_);
	run_cases_133_145(t_);
	run_cases_146_157(t_);
	run_cases_158_169(t_);
	run_cases_170_181(t_);
	run_cases_182_193(t_);

	// The counters are incremented by hand in three places (the macro, 57/58, and 9), so the
	// printed total is not evidence that every case ran.  Compare against the constant.
	const int total = t_.passed + t_.skipped + t_.failed;
	if (total != kExpectedCases) {
		AC_LOG("[ACString] FAIL id=0 name=case count counted=%d expected=%d\n", total, kExpectedCases);
		++t_.failed;
	}

	AC_LOG("[ACString] cases passed=%d skipped=%d failed=%d total=%d\n", t_.passed, t_.skipped, t_.failed,
	       t_.passed + t_.skipped + t_.failed);
	return t_.failed;
}

} // namespace ac::test
