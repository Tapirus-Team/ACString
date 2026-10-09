// UTF conversions and NT string plumbing.
//
//   * UTF-8 is ACString's single internal representation (see ACString.h).
//   * The UTF-8 <-> UTF-16 codecs are self-contained: no CRT locale, no Rtl dependency,
//     identical behaviour in kernel and user mode.  Malformed input decodes to U+FFFD
//     instead of failing, so a constructor can never produce a half-built instance.
//   * CP_ACP conversion (ANSI_STRING) is the one place Rtl is used, because only the OS
//     knows the system code page.  Rtl-allocated intermediates are released with
//     RtlFree*String; the final buffer is ours and is released with pool_free.
#pragma once

#include "ac/detail/port.h"

namespace ac {

class AnsiString;
class UnicodeString;

} // namespace ac

namespace ac::detail {

// Declared before the string classes so they can befriend the CP_ACP boundary functions.
bool ansi_to_utf8(const ANSI_STRING& as, char*& out, std::size_t& bytes) noexcept;
bool utf8_to_ansi(const char* s, std::size_t bytes, AnsiString& out) noexcept;

} // namespace ac::detail

namespace ac::detail {

// --- UTF-8 <-> UTF-16 -------------------------------------------------------------------

inline bool is_utf8_continuation(std::uint8_t b) noexcept { return (b & 0xC0u) == 0x80u; }

// True when [pos, hn) is a valid place to start or end an edit: either the end of the
// payload, or a byte that does not continue an earlier sequence.
inline bool is_utf8_boundary(const std::uint8_t* h, std::size_t hn, std::size_t pos) noexcept
{
	return pos == hn || !is_utf8_continuation(h[pos]);
}

// Byte-wise match at `i` that is additionally aligned to code point boundaries on *both*
// sides, so rewriting the matched range cannot split a sequence.  The trailing check is what
// rejects needles that end mid-sequence (a truncated needle such as "\xE4\xB8" against
// "\xE4\xB8\xAD").  `hn` is the haystack length; `limit` may be smaller during a right-to-left
// rewrite, in which case only [0, limit) has been inspected and the boundary test reads the
// still-original prefix.
inline bool utf8_match_at(const std::uint8_t* h, std::size_t hn, std::size_t i, const std::uint8_t* n,
                          std::size_t nn) noexcept
{
	if (is_utf8_continuation(h[i]) || !is_utf8_boundary(h, hn, i + nn)) {
		return false;
	}
	return memcmp(h + i, n, nn) == 0;
}

// Decodes one UTF-8 sequence starting at s[i] (i < bytes) and advances i.
// Malformed input yields U+FFFD and advances by a single byte.
inline std::uint32_t utf8_next(const std::uint8_t* s, std::size_t bytes, std::size_t& i) noexcept
{
	const std::uint8_t b0 = s[i];
	if (b0 < 0x80u) {
		++i;
		return b0;
	}

	std::size_t   need = 0;
	std::uint32_t cp   = 0;
	std::uint8_t  lo   = 0x80u;
	std::uint8_t  hi   = 0xBFu;

	if (b0 >= 0xC2u && b0 <= 0xDFu) {
		need = 1;
		cp   = b0 & 0x1Fu;
	} else if (b0 >= 0xE0u && b0 <= 0xEFu) {
		need = 2;
		cp   = b0 & 0x0Fu;
		if (b0 == 0xE0u) {
			lo = 0xA0u; // reject overlong
		} else if (b0 == 0xEDu) {
			hi = 0x9Fu; // reject surrogates
		}
	} else if (b0 >= 0xF0u && b0 <= 0xF4u) {
		need = 3;
		cp   = b0 & 0x07u;
		if (b0 == 0xF0u) {
			lo = 0x90u; // reject overlong
		} else if (b0 == 0xF4u) {
			hi = 0x8Fu; // reject > U+10FFFF
		}
	} else {
		++i; // stray continuation, 0xC0/0xC1, or 0xF5..0xFF
		return 0xFFFDu;
	}

	if (bytes - i < need + 1) {
		++i;
		return 0xFFFDu;
	}
	for (std::size_t k = 1; k <= need; ++k) {
		const std::uint8_t bk = s[i + k];
		const std::uint8_t l  = (k == 1) ? lo : static_cast<std::uint8_t>(0x80u);
		const std::uint8_t h  = (k == 1) ? hi : static_cast<std::uint8_t>(0xBFu);
		if (bk < l || bk > h) {
			++i;
			return 0xFFFDu;
		}
		cp = (cp << 6) | (bk & 0x3Fu);
	}
	i += need + 1;
	return cp;
}

inline std::size_t utf8_to_utf16_len(const char* s, std::size_t bytes) noexcept
{
	const auto* p = reinterpret_cast<const std::uint8_t*>(s);
	std::size_t i = 0;
	std::size_t n = 0;
	while (i < bytes) {
		n += utf8_next(p, bytes, i) > 0xFFFFu ? 2u : 1u;
	}
	return n;
}

inline void utf8_to_utf16(const char* s, std::size_t bytes, wchar_t* out) noexcept
{
	const auto* p = reinterpret_cast<const std::uint8_t*>(s);
	std::size_t i = 0;
	std::size_t n = 0;
	while (i < bytes) {
		const std::uint32_t cp = utf8_next(p, bytes, i);
		if (cp > 0xFFFFu) {
			const std::uint32_t v = cp - 0x10000u;
			out[n++]              = static_cast<wchar_t>(0xD800u | (v >> 10));
			out[n++]              = static_cast<wchar_t>(0xDC00u | (v & 0x3FFu));
		} else {
			out[n++] = static_cast<wchar_t>(cp);
		}
	}
}

// Decodes one UTF-16 code unit (pair for surrogates); unpaired surrogates yield U+FFFD.
inline std::uint32_t utf16_next(const wchar_t* s, std::size_t chars, std::size_t& i) noexcept
{
	const std::uint32_t c = static_cast<std::uint32_t>(static_cast<std::uint16_t>(s[i]));
	if (c >= 0xD800u && c <= 0xDBFFu) {
		if (i + 1 < chars) {
			const std::uint32_t c2 = static_cast<std::uint32_t>(static_cast<std::uint16_t>(s[i + 1]));
			if (c2 >= 0xDC00u && c2 <= 0xDFFFu) {
				i += 2;
				return 0x10000u + ((c - 0xD800u) << 10) + (c2 - 0xDC00u);
			}
		}
		++i;
		return 0xFFFDu;
	}
	if (c >= 0xDC00u && c <= 0xDFFFu) {
		++i;
		return 0xFFFDu;
	}
	++i;
	return c;
}

inline std::size_t utf8_encoded_len(std::uint32_t cp) noexcept
{
	if (cp < 0x80u) {
		return 1;
	}
	if (cp < 0x800u) {
		return 2;
	}
	if (cp < 0x10000u) {
		return 3;
	}
	return 4;
}

inline std::size_t utf16_to_utf8_len(const wchar_t* s, std::size_t chars) noexcept
{
	std::size_t i = 0;
	std::size_t n = 0;
	while (i < chars) {
		n += utf8_encoded_len(utf16_next(s, chars, i));
	}
	return n;
}

inline void utf16_to_utf8(const wchar_t* s, std::size_t chars, char* out) noexcept
{
	auto*       o = reinterpret_cast<std::uint8_t*>(out);
	std::size_t i = 0;
	std::size_t n = 0;
	while (i < chars) {
		const std::uint32_t cp = utf16_next(s, chars, i);
		if (cp < 0x80u) {
			o[n++] = static_cast<std::uint8_t>(cp);
		} else if (cp < 0x800u) {
			o[n++] = static_cast<std::uint8_t>(0xC0u | (cp >> 6));
			o[n++] = static_cast<std::uint8_t>(0x80u | (cp & 0x3Fu));
		} else if (cp < 0x10000u) {
			o[n++] = static_cast<std::uint8_t>(0xE0u | (cp >> 12));
			o[n++] = static_cast<std::uint8_t>(0x80u | ((cp >> 6) & 0x3Fu));
			o[n++] = static_cast<std::uint8_t>(0x80u | (cp & 0x3Fu));
		} else {
			o[n++] = static_cast<std::uint8_t>(0xF0u | (cp >> 18));
			o[n++] = static_cast<std::uint8_t>(0x80u | ((cp >> 12) & 0x3Fu));
			o[n++] = static_cast<std::uint8_t>(0x80u | ((cp >> 6) & 0x3Fu));
			o[n++] = static_cast<std::uint8_t>(0x80u | (cp & 0x3Fu));
		}
	}
}

// NT_STRING lengths are USHORT counts of bytes.  `chars + 1` elements must fit, so that
// Length and MaximumLength can both be represented.
inline bool nt_len_ok(std::size_t chars, std::size_t elem_size) noexcept
{
	return (chars + 1) * elem_size <= 0xFFFEu;
}

} // namespace ac::detail

namespace ac {

// Owning ANSI_STRING.  Move-only: the buffer is pool-allocated and freed by reset().
class AnsiString {
public:
	AnsiString() noexcept = default;

	AnsiString(const AnsiString&)            = delete;
	AnsiString& operator=(const AnsiString&) = delete;

	AnsiString(AnsiString&& o) noexcept : value_(o.value_) { o.value_ = ANSI_STRING{}; }

	AnsiString& operator=(AnsiString&& o) noexcept
	{
		if (this != &o) {
			reset();
			value_   = o.value_;
			o.value_ = ANSI_STRING{};
		}
		return *this;
	}

	~AnsiString() { reset(); }

	const ANSI_STRING& get() const noexcept { return value_; }

	// Always NUL terminated; points at a static empty string when there is no buffer.
	const char* c_str() const noexcept { return value_.Buffer != nullptr ? value_.Buffer : ""; }

	bool empty() const noexcept { return value_.Length == 0; }

private:
	friend class ACString;
	friend bool detail::utf8_to_ansi(const char* s, std::size_t bytes, AnsiString& out) noexcept;

	void reset() noexcept
	{
		if (value_.Buffer != nullptr) {
			// These strings are plaintext by design (they are what gets exported), so erase
			// before returning the block; MaximumLength is its allocated size.
			detail::pool_free_scrubbed(value_.Buffer, value_.MaximumLength);
			value_.Buffer = nullptr;
		}
		value_.Length        = 0;
		value_.MaximumLength = 0;
	}

	// Takes ownership of a pool block holding `elements` characters plus a NUL.
	void adopt(char* buffer, std::size_t elements) noexcept
	{
		reset();
		value_.Buffer        = buffer;
		value_.Length        = static_cast<USHORT>(elements);
		value_.MaximumLength = static_cast<USHORT>(elements + 1);
	}

	ANSI_STRING value_{};
};

// Owning UNICODE_STRING; same contract as AnsiString, counted in wchar_t.
class UnicodeString {
public:
	UnicodeString() noexcept = default;

	UnicodeString(const UnicodeString&)            = delete;
	UnicodeString& operator=(const UnicodeString&) = delete;

	UnicodeString(UnicodeString&& o) noexcept : value_(o.value_) { o.value_ = UNICODE_STRING{}; }

	UnicodeString& operator=(UnicodeString&& o) noexcept
	{
		if (this != &o) {
			reset();
			value_   = o.value_;
			o.value_ = UNICODE_STRING{};
		}
		return *this;
	}

	~UnicodeString() { reset(); }

	const UNICODE_STRING& get() const noexcept { return value_; }

	const wchar_t* c_str() const noexcept { return value_.Buffer != nullptr ? value_.Buffer : L""; }

	bool empty() const noexcept { return value_.Length == 0; }

private:
	friend class ACString;

	void reset() noexcept
	{
		if (value_.Buffer != nullptr) {
			// See AnsiString::reset(); MaximumLength is a byte count for both types.
			detail::pool_free_scrubbed(value_.Buffer, value_.MaximumLength);
			value_.Buffer = nullptr;
		}
		value_.Length        = 0;
		value_.MaximumLength = 0;
	}

	void adopt(wchar_t* buffer, std::size_t chars) noexcept
	{
		reset();
		value_.Buffer        = buffer;
		value_.Length        = static_cast<USHORT>(chars * sizeof(wchar_t));
		value_.MaximumLength = static_cast<USHORT>((chars + 1) * sizeof(wchar_t));
	}

	UNICODE_STRING value_{};
};

} // namespace ac

namespace ac::detail {

// These take the Rtl-allocated conversion intermediates, which hold plaintext, so they are
// erased before being handed back to the Rtl heap.  MaximumLength is the allocated size.
inline void rtl_free_unicode_scrubbed(UNICODE_STRING& us) noexcept
{
	if (us.Buffer != nullptr) {
		RtlSecureZeroMemory(us.Buffer, us.MaximumLength);
	}
	::RtlFreeUnicodeString(&us);
}

inline void rtl_free_ansi_scrubbed(ANSI_STRING& as) noexcept
{
	if (as.Buffer != nullptr) {
		RtlSecureZeroMemory(as.Buffer, as.MaximumLength);
	}
	::RtlFreeAnsiString(&as);
}

// CP_ACP -> UTF-8.  On success sets `out` to a pool block of `bytes` bytes plus a NUL and
// `bytes` to the payload length; on failure both are cleared.
inline bool ansi_to_utf8(const ANSI_STRING& as, char*& out, std::size_t& bytes) noexcept
{
	out   = nullptr;
	bytes = 0;

	UNICODE_STRING us{};
	// The user-mode headers typedef PCANSI_STRING as a *non-const* pointer (the kernel
	// headers make it const), so a shallow copy is passed rather than a const_cast.
	ANSI_STRING source = as;
	if (!NT_SUCCESS(::RtlAnsiStringToUnicodeString(&us, &source, TRUE))) {
		return false;
	}

	const std::size_t chars = us.Length / sizeof(wchar_t);
	const std::size_t n     = utf16_to_utf8_len(us.Buffer, chars);
	if (n != 0) {
		char* p = static_cast<char*>(pool_alloc(n + 1));
		if (p == nullptr) {
			rtl_free_unicode_scrubbed(us);
			return false;
		}
		utf16_to_utf8(us.Buffer, chars, p);
		p[n] = '\0';
		out  = p;
		bytes = n;
	}
	rtl_free_unicode_scrubbed(us);
	return true;
}

// UTF-8 -> CP_ACP.  The result is a freshly allocated pool block that `out` owns.
inline bool utf8_to_ansi(const char* s, std::size_t bytes, AnsiString& out) noexcept
{
	out.reset();

	const std::size_t chars = utf8_to_utf16_len(s, bytes);
	if (!nt_len_ok(chars, sizeof(wchar_t))) {
		return false;
	}

	wchar_t* wide = nullptr;
	if (chars != 0) {
		wide = static_cast<wchar_t*>(pool_alloc((chars + 1) * sizeof(wchar_t)));
		if (wide == nullptr) {
			return false;
		}
		utf8_to_utf16(s, bytes, wide);
		wide[chars] = L'\0';
	}

	UNICODE_STRING us{};
	us.Buffer        = wide;
	us.Length        = static_cast<USHORT>(chars * sizeof(wchar_t));
	us.MaximumLength = static_cast<USHORT>((chars + 1) * sizeof(wchar_t));

	ANSI_STRING as{};
	const bool  converted = NT_SUCCESS(::RtlUnicodeStringToAnsiString(&as, &us, TRUE));

	if (wide != nullptr) {
		pool_free_scrubbed(wide, (chars + 1) * sizeof(wchar_t));
	}
	if (!converted) {
		// Defensive only: with CP_ACP substitution (measured - Rtl returns success and
		// writes "?" for unrepresentable characters) and with nt_len_ok bounding the input,
		// no input reaching here has been observed to fail.  Kept so that an allocation
		// failure inside Rtl cannot leak the intermediate or leave `out` populated.
		rtl_free_ansi_scrubbed(as);
		return false;
	}

	const std::size_t n   = as.Length;
	char*             buf = static_cast<char*>(pool_alloc(n + 1));
	if (buf == nullptr) {
		rtl_free_ansi_scrubbed(as);
		return false;
	}
	if (n != 0) {
		memcpy(buf, as.Buffer, n);
	}
	buf[n] = '\0';
	rtl_free_ansi_scrubbed(as);

	out.adopt(buf, n);
	return true;
}

} // namespace ac::detail
