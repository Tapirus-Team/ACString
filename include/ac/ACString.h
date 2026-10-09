// ACString - a string whose bytes are only ever in the clear inside an explicit scope.
//
// ---------------------------------------------------------------------------------------
// Representation
//   * The payload is always stored as *ciphertext*, under a per-instance key, in UTF-8.
//   * size() is the UTF-8 *byte* count, excluding the terminating NUL.  All offsets and
//     lengths in this interface are byte offsets, exactly like std::string.  A byte offset
//     that lands inside a multi-byte sequence is an invalid position: positions must satisfy
//     `pos == size()` or `(byte & 0xC0) != 0x80`.
//   * Both ends of a range are checked.  insert()/erase() reject a position (or, for erase
//     and substr, an end offset) that falls inside a sequence, and substr() returns an empty
//     string; replace() only matches where the needle sits between two code point boundaries.
//     Nothing here silently splits a sequence or silently deletes a different range than
//     asked for - the caller gets a definite refusal instead.  Note the class never *creates*
//     invalid UTF-8, but it also does not validate what it is given: bytes handed in through
//     the const char* entry points are stored verbatim.
//     That guarantee is conditional on well-formed *operands*.  The byte-pattern methods
//     (split/rsplit, partition/rpartition, remove_prefix/remove_suffix, count, find) compare
//     their operand byte for byte, and an operand that is itself not well-formed - a lone
//     continuation byte, a truncated sequence - can match off a code point boundary and leave
//     the result misaligned.  It cannot happen with a well-formed operand: a valid sequence
//     never begins with a continuation byte, so a byte-wise match is necessarily aligned.
//   * Source/consumer encodings - every boundary names its encoding, so `char` never has to
//     be guessed at:
//       from_utf8      UTF-8, stored verbatim (literals need the /utf-8 switch)
//       from_utf16     UTF-16, converted to UTF-8
//       from_acp       system ANSI code page bytes, decoded via UTF-16
//       from_ansi      CP_ACP taken from an ANSI_STRING, same decoding as from_acp
//       from_unicode   UTF-16 taken from a UNICODE_STRING
//       to_utf8        internal UTF-8 bytes, no conversion
//       to_utf16       UTF-8 -> UTF-16
//       to_acp         UTF-8 -> UTF-16 -> CP_ACP.  Lossy: characters the code page cannot
//                      represent become '?' rather than failing (measured: U+4E2D -> 0x3F
//                      under CP1252)
//       to_unicode     UTF-8 -> UTF-16
//
// Case folding (to_lower/to_upper/equals_ignore_case) is ASCII-only: A-Z <-> a-z.  Non-ASCII
// bytes are preserved unchanged.  Full Unicode folding would require a locale and a second
// encoding pass; it is deliberately out of scope.
//
// Classification and the pystring-style helpers
//   * Every is_*() predicate is ASCII-only: a byte >= 0x80 is neither a letter, nor a digit,
//     nor whitespace.  The empty string is false for all of them except is_ascii(), and
//     is_lower() / is_upper() / is_title() additionally require at least one ASCII letter.
//   * split() / rsplit() / split_lines() / join() write into caller-owned storage.  `out` must
//     not overlap *this or the separator (asserted in debug builds).  Each returns the number
//     of fields produced, so `split(sep, nullptr, 0)` sizes the array, and a return value above
//     `capacity` means only the first `capacity` fields were stored.
//   * No output slot may be the instance being operated on, the separator, or another output:
//     `&out[i] != this`, `&out[i] != &sep`, `&head != &tail`, `&root != &ext`.  These are debug
//     assertions, not run-time checks.  With NDEBUG off the assertion fires; with NDEBUG on -
//     and in a free kernel build - assert() compiles away and a violated precondition opens a
//     second Edit on a State whose Edit is still live, which re-encrypts it twice and leaves
//     the payload garbage.
//   * zfill() / ljust() / rjust() / center() return false and change nothing when `width` is
//     npos or the pad byte is >= 0x80: npos would wrap `width + 1` to zero inside the
//     allocator and skip it, and a pad byte that high is a UTF-8 continuation byte.
//   * count(needle, from): an empty needle matches at every offset, so the answer is
//     size() - from + 1 (zero once from > size()); a non-empty needle is matched
//     non-overlapping, left to right, on raw bytes, exactly like find().
//   * Deliberate divergences from CPython, all of them pinned by the self-test:
//       - every width is a byte count, not a character count;
//       - title() / is_title() take a "word" to be a whitespace-delimited run, so
//         "IT'S".title() is "It's" rather than CPython's "It'S";
//       - a non-letter inside a word neither opens nor ends it, so "a1b".title() is "A1b";
//       - center() puts the odd padding byte on the right;
//       - rsplit() with an empty separator also drops the string's leading whitespace from
//         the first field, so in that mode split(sep) and rsplit(sep) agree when max_split is
//         not given; with a non-empty separator the two differ ("aaa".rsplit("aa") is ["a",""]
//         while "aaa".split("aa") is ["","a"]);
//       - count() matches raw bytes exactly like find() (no code point boundary check);
//       - basename() / dirname() / split_ext() only recognise a "<letter>:" drive prefix,
//         so UNC and device paths are treated as ordinary text.
//
// Failure semantics
//   * Constructors cannot report an error, so a failed conversion or allocation yields an
//     *empty* string (never a half-built one).
//   * Mutators return false and leave the plaintext payload and the size unchanged.  Sealing is
//     deliberately not part of that promise: every Edit - including the one a const method such
//     as find() opens - installs a fresh per-instance key on the way out (detail/state.h), so
//     the ciphertext bytes and the key may differ after a call that changed nothing.
//   * to_acp / to_unicode return false and reset `out`.
//   * Invalid positions make insert/erase return false and substr return an empty string.
//   * partition()/rpartition() are the one exception to "a failed call leaves the out-parameters
//     alone": they write head = *this and clear tail both when sep is empty and when it is not
//     found, and return false in both cases.
//   * join() clears `out` when it fails - bad arguments or a failed allocation.
//   * If an allocation fails while a split/rsplit/split_lines field is being stored, that field
//     is left empty but is still counted in the returned total, so it cannot be told apart from
//     a genuinely empty field.
//
// Reveal
//   {
//       ac::ACString::Reveal v = s.reveal();   // decrypts in place
//       AC_LOG("value=%s\n", v.bytes());       // plaintext is visible only in this scope
//   }                                          // re-encrypts in place under a fresh key
//   There is no implicit `const char*` conversion, so a plaintext pointer cannot escape by
//   accident.  A Reveal must not outlive its ACString, and only one Reveal may be active on
//   an instance at a time - nesting one on the *same* object is a programming error and
//   asserted against (NT_ASSERT in kernel, assert in user mode).  Mixing a Reveal with a
//   mutator on the same object is likewise not allowed.
//
// Cleartext lifetime
//   Every buffer this library allocates internally is erased before it is returned to the
//   allocator (RtlSecureZeroMemory), so a recycled non-paged pool block never yields an
//   earlier string.  That covers the conversion scratch buffers and the AnsiString /
//   UnicodeString payloads as well as the ciphertext payload itself (which needs nothing -
//   it is encrypted by the time it is freed).  The one boundary is by design: strings
//   *exported* through to_utf8() / to_utf16() / to_acp() / to_unicode() belong to the
//   caller, who owns their lifetime and their cleartext.
//
// IRQL (kernel build)
//   The payload lives in NonPagedPool, so every method that only touches the payload is
//   callable at IRQL <= DISPATCH_LEVEL.  to_utf8()/to_utf16() return std::string /
//   std::wstring, which allocate through the Musa CRT (PagedPool): those two, and the
//   std::string / std::wstring overloads of from_utf8/from_utf16, require IRQL <= APC_LEVEL.
//   The pystring-style methods touch the payload only - even a large split/join result is
//   allocated through pool_alloc (NonPagedPool) - so they are all usable at <= DISPATCH_LEVEL.
//
// Threading
//   Not thread-safe, and not even reentrant within one thread: an instance must not be
//   touched from two CPUs at once, and a live Reveal must not overlap any other call on the
//   same instance.  The state is decrypted in place with no lock.  next_key()'s interlocked
//   counter exists only so that separate instances get distinct keys - it is not a claim of
//   thread safety for anything else.
#pragma once

#include "ac/detail/port.h"

#include "ac/detail/buffer.h"
#include "ac/detail/cipher.h"
#include "ac/detail/nt.h"
#include "ac/detail/state.h"

#include "ac/compat/xorstr.hpp"

// The vendored header ships two convenience macros that would otherwise leak into every
// translation unit that includes ACString.h.  ACSTR only needs jm::xor_string.
#undef xorstr
#undef xorstr_

namespace ac {

class ACString;

#if defined(AC_ENABLE_SELFTEST)

namespace detail {

// Read-only window over an instance's raw storage.  Only the self-test builds define
// AC_ENABLE_SELFTEST, so a normal consumer of this header cannot read the key or the
// ciphertext at all - it is absent from the API surface, not merely documented as
// unsupported.
struct Peek {
	static const std::uint8_t* bytes(const ACString& s) noexcept;
	static std::size_t         byte_len(const ACString& s) noexcept;
	static std::uint64_t       key(const ACString& s) noexcept;
	// Allocated bytes of the payload block.  The only bound a scan for leftover cleartext has:
	// byte_len() stops at the live payload, which is exactly the region a shrink re-encrypts
	// *past*.
	static std::size_t capacity(const ACString& s) noexcept;
	// True while an Edit is open on the instance.
	static bool revealed(const ACString& s) noexcept;
};

} // namespace detail

#endif // AC_ENABLE_SELFTEST

class ACString {
public:
	static constexpr std::size_t npos = static_cast<std::size_t>(-1);

	// Scoped plaintext view.  Move-only; the destructor re-seals the owner.
	class Reveal {
	public:
		Reveal(Reveal&&) noexcept;
		Reveal& operator=(Reveal&&) = delete;
		Reveal(const Reveal&)       = delete;
		Reveal& operator=(const Reveal&) = delete;
		~Reveal();

		// UTF-8, NUL terminated, valid only while this Reveal is alive.
		const char* bytes() const noexcept;
		std::size_t size() const noexcept;

	private:
		friend class ACString;
		explicit Reveal(const ACString& owner) noexcept;
		detail::Edit edit_;
	};

	// --- lifetime -----------------------------------------------------------------------
	ACString() noexcept;
	ACString(const ACString&);
	ACString(ACString&&) noexcept;
	ACString& operator=(const ACString&);
	ACString& operator=(ACString&&) noexcept;
	~ACString();

	// --- construction: the encoding is named at the call site ------------------------
	//
	// There is deliberately no implicit conversion from char* / wchar_t*.  On Windows a
	// narrow byte string is UTF-8 or the system ANSI code page depending on where it came
	// from (an INI file, fopen, GetProcAddress, a command line are all ACP), and the two
	// produce different results from identical bytes:
	//
	//     from_utf8("\xC4\xE3")   -> stored verbatim, 2 bytes
	//     from_acp ("\xC4\xE3")   -> decoded as CP_ACP, 3 bytes on CP936 ("你")
	//
	// so the call site has to say which it means.  bytes/chars == npos means "NUL terminated";
	// an explicit length may contain embedded NULs.  All of these yield an empty string on
	// failure - constructors cannot report an error.
	static ACString from_utf8(const char* s, std::size_t bytes = npos) noexcept;
	static ACString from_utf8(const std::string& s) noexcept;
	static ACString from_utf16(const wchar_t* s, std::size_t chars = npos) noexcept;
	static ACString from_utf16(const std::wstring& s) noexcept;
	static ACString from_acp(const char* s, std::size_t bytes = npos) noexcept; // CP_ACP bytes
	static ACString from_ansi(const ANSI_STRING& s) noexcept;                   // CP_ACP
	static ACString from_unicode(const UNICODE_STRING& s) noexcept;             // UTF-16

	// Sealed compile-time literal (see ACSTR).  The temporary xor_string is re-encrypted
	// before it is destroyed, so the plaintext never outlives this constructor.
	template <class CharT, std::size_t Size, class Keys, class Indices>
	ACString(::jm::xor_string<CharT, Size, Keys, Indices>&& sealed) noexcept;

	// --- export: likewise named, for the same reason ---------------------------------
	std::string  to_utf8() const;                    // internal UTF-8 bytes
	std::wstring to_utf16() const;                   // UTF-16
	bool         to_acp(AnsiString& out) const;      // CP_ACP
	bool         to_unicode(UnicodeString& out) const;

	// --- observation --------------------------------------------------------------------
	bool        empty() const noexcept;
	std::size_t size() const noexcept;   // UTF-8 bytes, excluding the NUL
	void        clear() noexcept;

	// --- comparison ---------------------------------------------------------------------
	bool equals(const ACString& rhs) const;
	bool equals_ignore_case(const ACString& rhs) const;  // ASCII-only
	int  compare(const ACString& rhs) const;             // <0 / 0 / >0, memcmp semantics

	bool operator==(const ACString& rhs) const { return equals(rhs); }
	bool operator!=(const ACString& rhs) const { return !equals(rhs); }

	// --- search (byte offsets) ----------------------------------------------------------
	std::size_t find(const ACString& needle, std::size_t from = 0) const;
	std::size_t rfind(const ACString& needle, std::size_t from = npos) const;
	bool        contains(const ACString& needle) const;
	bool        starts_with(const ACString& prefix) const;
	bool        ends_with(const ACString& suffix) const;

	// --- mutation -----------------------------------------------------------------------
	bool append(const ACString& rhs);
	bool insert(std::size_t pos, const ACString& rhs);
	bool erase(std::size_t pos, std::size_t count = npos);
	// Replaces every non-overlapping occurrence, matched right to left.  Returns true and
	// leaves the content untouched when `from` does not occur (unlike std::string::replace).
	bool replace(const ACString& from, const ACString& to);
	bool replace_first(const ACString& from, const ACString& to);
	bool to_lower();   // ASCII-only
	bool to_upper();   // ASCII-only
	bool trim();       // strips ASCII whitespace " \t\r\n\v\f" from both ends
	bool trim_left();
	bool trim_right();
	// Empty when `pos` is out of range or not on a UTF-8 code point boundary.
	ACString substr(std::size_t pos, std::size_t count = npos) const;

	// --- classification (ASCII-only) ----------------------------------------------------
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

	// --- plaintext scope ----------------------------------------------------------------
	Reveal reveal() const noexcept;

private:
	using State = detail::State;

	void init_state() noexcept;
	void assign_utf8(const char* s, std::size_t bytes) noexcept;
	void assign_utf16(const wchar_t* s, std::size_t chars) noexcept;

	mutable State st_;

#if defined(AC_ENABLE_SELFTEST)
	friend struct detail::Peek;
#endif
};

} // namespace ac

// Compile-time encrypted literal.  Only literals can be passed (xorstr needs the size at
// compile time); runtime data goes through the ordinary constructors.
#define ACSTR(lit)                                                                                              \
	::ac::ACString(::jm::xor_string([]() { return lit; },                                                       \
	                                std::integral_constant<std::size_t, sizeof(lit) / sizeof(*lit)>{},          \
	                                std::make_index_sequence<::jm::detail::_buffer_size<sizeof(lit)>()>{}))

#include "ac/ACString.inl"
