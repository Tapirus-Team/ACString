// ACString implementation.  Header-only: every out-of-line definition is `inline` because
// each project compiles more than one translation unit that includes ACString.h.
#pragma once

#include "ac/ACString.h"

#include <utility>

namespace ac::detail {

// Largest index i with i + nn <= limit, h[i..i+nn) == n[..nn) and both ends on a code point
// boundary, or ACString::npos.
inline std::size_t find_last_utf8_bytes(const std::uint8_t* h, std::size_t hn, std::size_t limit,
                                        const std::uint8_t* n, std::size_t nn) noexcept
{
	if (nn == 0 || limit < nn) {
		return ACString::npos;
	}
	for (std::size_t i = limit - nn + 1; i-- > 0;) {
		if (utf8_match_at(h, hn, i, n, nn)) {
			return i;
		}
	}
	return ACString::npos;
}

inline std::uint8_t ascii_lower(std::uint8_t b) noexcept
{
	return (b >= 'A' && b <= 'Z') ? static_cast<std::uint8_t>(b + 32) : b;
}

inline std::uint8_t ascii_upper(std::uint8_t b) noexcept
{
	return (b >= 'a' && b <= 'z') ? static_cast<std::uint8_t>(b - 32) : b;
}

inline bool is_ascii_space(std::uint8_t b) noexcept
{
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f';
}

inline bool is_ascii_alpha(std::uint8_t b) noexcept
{
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');
}

inline bool is_ascii_digit(std::uint8_t b) noexcept { return b >= '0' && b <= '9'; }

// 256-bit membership set for a trim cutset.  Built once per call on the stack: the linear
// scan it replaces made every trim O(payload * cutset), which is seconds of DISPATCH_LEVEL
// CPU for two 64 KB strings.
class CutSet {
public:
	CutSet(const std::uint8_t* c, std::size_t cn) noexcept : bits_{}
	{
		for (std::size_t k = 0; k < cn; ++k) {
			bits_[c[k] >> 3] |= static_cast<std::uint8_t>(1u << (c[k] & 7u));
		}
	}
	bool has(std::uint8_t b) const noexcept
	{
		return (bits_[b >> 3] >> (b & 7u)) & 1u;
	}

private:
	std::uint8_t bits_[32];
};

// Largest index i >= from with i + nn <= hn and h[i..i+nn) == n[..nn), or ACString::npos.
// A pure memcmp scan: the split/join family matches exactly like find(), i.e. without the code
// point boundary test that the rewriting mutators need.
inline std::size_t mem_find(const std::uint8_t* h, std::size_t hn, std::size_t from, const std::uint8_t* n,
                            std::size_t nn) noexcept
{
	if (nn == 0) {
		return from <= hn ? from : ACString::npos;
	}
	if (from >= hn || nn > hn - from) {
		return ACString::npos;
	}
	for (std::size_t i = from; i + nn <= hn; ++i) {
		if (memcmp(h + i, n, nn) == 0) {
			return i;
		}
	}
	return ACString::npos;
}

// Largest index i with i + nn <= limit and h[i..i+nn) == n[..nn), or ACString::npos.
inline std::size_t mem_rfind(const std::uint8_t* h, std::size_t limit, const std::uint8_t* n,
                             std::size_t nn) noexcept
{
	// Unlike find(), an empty needle has no position here: return npos and let callers guard.
	// (mem_find() answers with `from`, the forward analogue has no such convention.)
	if (nn == 0 || nn > limit) {
		ac_assert(nn != 0);
		return ACString::npos;
	}
	for (std::size_t i = limit - nn + 1; i-- > 0;) {
		if (memcmp(h + i, n, nn) == 0) {
			return i;
		}
	}
	return ACString::npos;
}

// Splits an NT-shaped path around the last separator after the optional drive prefix:
//   drive_len is 2 for "<letter>:", 0 otherwise;
//   head_len covers the directory part *including* a trailing run of separators;
//   tail_len covers the final component and is 0 when the path ends in a separator.
// Both '/' and '\\' separate.  UNC ("\\\\server\\share") and device ("\\\\?\\C:") prefixes are
// deliberately not recognised - this is a byte-level split, not a path parser.
inline void split_path(const std::uint8_t* h, std::size_t hn, std::size_t& drive_len, std::size_t& head_len,
                       std::size_t& tail_len) noexcept
{
	drive_len = (hn >= 2 && is_ascii_alpha(h[0]) && h[1] == ':') ? 2u : 0u;
	const std::size_t pn = hn - drive_len;
	std::size_t       i  = pn;
	while (i != 0 && h[drive_len + i - 1] != '/' && h[drive_len + i - 1] != '\\') {
		--i;
	}
	head_len = i;
	tail_len = pn - i;
}

} // namespace ac::detail

namespace ac {

// --- state helpers ----------------------------------------------------------------------

inline void ACString::init_state() noexcept
{
	st_.key         = detail::next_key();
	std::uint8_t* p = st_.buf.data();
	p[0]            = 0;
	detail::xor_bytes(p, 1, st_.key);
	st_.len      = 0;
	st_.revealed = false;
}

inline void ACString::assign_utf8(const char* s, std::size_t bytes) noexcept
{
	detail::Edit e(st_);
	if (bytes != 0) {
		if (s == nullptr || !e.reserve(bytes)) {
			e.set_size(0);
			return;
		}
		memcpy(e.plain(), s, bytes);
	}
	e.set_size(bytes);
}

inline void ACString::assign_utf16(const wchar_t* s, std::size_t chars) noexcept
{
	const std::size_t bytes = (s == nullptr || chars == 0) ? 0 : detail::utf16_to_utf8_len(s, chars);
	detail::Edit      e(st_);
	if (bytes != 0) {
		if (!e.reserve(bytes)) {
			e.set_size(0);
			return;
		}
		detail::utf16_to_utf8(s, chars, reinterpret_cast<char*>(e.plain()));
	}
	e.set_size(bytes);
}

// --- lifetime ---------------------------------------------------------------------------

inline ACString::ACString() noexcept { init_state(); }

inline ACString::ACString(const ACString& other)
{
	init_state();
	const Reveal r(other);
	assign_utf8(r.bytes(), r.size());
}

inline ACString::ACString(ACString&& other) noexcept
{
	init_state();
	st_ = std::move(other.st_);
	other.init_state(); // the moved-from instance must still hold valid ciphertext
}

inline ACString& ACString::operator=(const ACString& rhs)
{
	if (this != &rhs) {
		const Reveal r(rhs);
		assign_utf8(r.bytes(), r.size());
	}
	return *this;
}

inline ACString& ACString::operator=(ACString&& rhs) noexcept
{
	if (this != &rhs) {
		st_ = std::move(rhs.st_);
		rhs.init_state();
	}
	return *this;
}

inline ACString::~ACString() = default;

// --- construction -----------------------------------------------------------------------

inline ACString ACString::from_utf8(const char* s, std::size_t bytes) noexcept
{
	ACString out;
	out.assign_utf8(s, (s == nullptr || bytes == npos) ? (s != nullptr ? strlen(s) : 0) : bytes);
	return out;
}

inline ACString ACString::from_utf8(const std::string& s) noexcept
{
	ACString out;
	out.assign_utf8(s.data(), s.size());
	return out;
}

inline ACString ACString::from_utf16(const wchar_t* s, std::size_t chars) noexcept
{
	ACString out;
	out.assign_utf16(s, (s == nullptr || chars == npos) ? (s != nullptr ? wcslen(s) : 0) : chars);
	return out;
}

inline ACString ACString::from_utf16(const std::wstring& s) noexcept
{
	ACString out;
	out.assign_utf16(s.data(), s.size());
	return out;
}

inline ACString ACString::from_acp(const char* s, std::size_t bytes) noexcept
{
	const std::size_t len = (s == nullptr || bytes == npos) ? (s != nullptr ? strlen(s) : 0) : bytes;
	// An ANSI_STRING counts its bytes in a USHORT, so a longer input would be truncated by
	// the cast and silently decoded as a prefix.  Same rounding as nt_len_ok, which is what
	// the export side already applies (see to_acp), so both directions refuse identical
	// inputs instead of the import side quietly returning a partial string.
	if (!detail::nt_len_ok(len, 1)) {
		return ACString();
	}

	ANSI_STRING as{};
	as.Buffer        = const_cast<char*>(s);
	as.Length        = static_cast<USHORT>(len);
	as.MaximumLength = as.Length;
	return from_ansi(as);
}

inline ACString ACString::from_ansi(const ANSI_STRING& s) noexcept
{
	ACString    out;
	char*       utf8  = nullptr;
	std::size_t bytes = 0;
	// A non-zero Length with a null Buffer is malformed and Rtl would read through it - the
	// same shape from_acp refuses to build in the first place.  Same test as from_unicode.
	if (s.Buffer != nullptr) {
		if (detail::ansi_to_utf8(s, utf8, bytes)) {
			out.assign_utf8(utf8, bytes);
		}
		// Scratch buffer holding the decoded cleartext; bytes == 0 leaves utf8 null and the
		// helper is a no-op.
		detail::pool_free_scrubbed(utf8, bytes + 1);
	}
	return out;
}

inline ACString ACString::from_unicode(const UNICODE_STRING& s) noexcept
{
	ACString out;
	if (s.Buffer != nullptr && s.Length != 0) {
		out.assign_utf16(s.Buffer, s.Length / sizeof(wchar_t));
	}
	return out;
}

template <class CharT, std::size_t Size, class Keys, class Indices>
inline ACString::ACString(::jm::xor_string<CharT, Size, Keys, Indices>&& sealed) noexcept
{
	init_state();
	CharT* const      p = sealed.crypt_get();
	const std::size_t n = sealed.size();
	if constexpr (sizeof(CharT) == sizeof(char)) {
		assign_utf8(reinterpret_cast<const char*>(p), n);
	} else {
		assign_utf16(reinterpret_cast<const wchar_t*>(p), n);
	}
	sealed.crypt(); // restore the ciphertext before the temporary is destroyed
}

// --- export -----------------------------------------------------------------------------

inline std::string ACString::to_utf8() const
{
	detail::Edit self(const_cast<State&>(st_));
	return std::string(reinterpret_cast<const char*>(self.plain()), self.size());
}

inline std::wstring ACString::to_utf16() const
{
	detail::Edit      self(const_cast<State&>(st_));
	const char*       p     = reinterpret_cast<const char*>(self.plain());
	const std::size_t n     = self.size();
	const std::size_t chars = detail::utf8_to_utf16_len(p, n);

	std::wstring out;
	out.resize(chars);
	if (chars != 0) {
		detail::utf8_to_utf16(p, n, &out[0]);
	}
	return out;
}

inline bool ACString::to_acp(AnsiString& out) const
{
	detail::Edit self(const_cast<State&>(st_));
	return detail::utf8_to_ansi(reinterpret_cast<const char*>(self.plain()), self.size(), out);
}

inline bool ACString::to_unicode(UnicodeString& out) const
{
	detail::Edit      self(const_cast<State&>(st_));
	const char*       p     = reinterpret_cast<const char*>(self.plain());
	const std::size_t n     = self.size();
	const std::size_t chars = detail::utf8_to_utf16_len(p, n);

	if (!detail::nt_len_ok(chars, sizeof(wchar_t))) {
		out.reset();
		return false;
	}
	wchar_t* buf = static_cast<wchar_t*>(detail::pool_alloc((chars + 1) * sizeof(wchar_t)));
	if (buf == nullptr) {
		out.reset();
		return false;
	}
	if (chars != 0) {
		detail::utf8_to_utf16(p, n, buf);
	}
	buf[chars] = L'\0';
	out.adopt(buf, chars);
	return true;
}

// --- observation ------------------------------------------------------------------------

inline bool ACString::empty() const noexcept { return st_.len == 0; }

inline std::size_t ACString::size() const noexcept { return st_.len; }

inline void ACString::clear() noexcept
{
	detail::Edit e(st_);
	e.set_size(0);
}

// --- comparison -------------------------------------------------------------------------

inline bool ACString::equals(const ACString& rhs) const
{
	if (&rhs == this) {
		return true;
	}
	detail::Edit      a(const_cast<State&>(st_));
	detail::Edit      b(const_cast<State&>(rhs.st_));
	const std::size_t n = a.size();
	return n == b.size() && (n == 0 || memcmp(a.plain(), b.plain(), n) == 0);
}

inline bool ACString::equals_ignore_case(const ACString& rhs) const
{
	if (&rhs == this) {
		return true;
	}
	detail::Edit      a(const_cast<State&>(st_));
	detail::Edit      b(const_cast<State&>(rhs.st_));
	const std::size_t n = a.size();
	if (n != b.size()) {
		return false;
	}
	const std::uint8_t* x = a.plain();
	const std::uint8_t* y = b.plain();
	for (std::size_t i = 0; i < n; ++i) {
		if (detail::ascii_lower(x[i]) != detail::ascii_lower(y[i])) {
			return false;
		}
	}
	return true;
}

inline int ACString::compare(const ACString& rhs) const
{
	if (&rhs == this) {
		return 0;
	}
	detail::Edit      a(const_cast<State&>(st_));
	detail::Edit      b(const_cast<State&>(rhs.st_));
	const std::size_t an = a.size();
	const std::size_t bn = b.size();
	const std::size_t n  = an < bn ? an : bn;
	const int         c  = (n == 0) ? 0 : memcmp(a.plain(), b.plain(), n);
	if (c != 0) {
		return c;
	}
	if (an == bn) {
		return 0;
	}
	return an < bn ? -1 : 1;
}

// --- search -----------------------------------------------------------------------------

inline std::size_t ACString::find(const ACString& needle, std::size_t from) const
{
	if (&needle == this) {
		// The only position at which a string can contain itself from `from` onward.
		const ACString copy(*this);
		return find(copy, from);
	}
	detail::Edit        hay(const_cast<State&>(st_));
	detail::Edit        pat(const_cast<State&>(needle.st_));
	const std::uint8_t* h  = hay.plain();
	const std::size_t   hn = hay.size();
	const std::uint8_t* n  = pat.plain();
	const std::size_t   nn = pat.size();

	if (from > hn) {
		return npos;
	}
	if (nn == 0) {
		return from;
	}
	if (nn > hn) {
		return npos;
	}
	for (std::size_t i = from; i + nn <= hn; ++i) {
		if (memcmp(h + i, n, nn) == 0) {
			return i;
		}
	}
	return npos;
}

inline std::size_t ACString::rfind(const ACString& needle, std::size_t from) const
{
	if (&needle == this) {
		const ACString copy(*this);
		return rfind(copy, from);
	}
	detail::Edit        hay(const_cast<State&>(st_));
	detail::Edit        pat(const_cast<State&>(needle.st_));
	const std::uint8_t* h  = hay.plain();
	const std::size_t   hn = hay.size();
	const std::uint8_t* n  = pat.plain();
	const std::size_t   nn = pat.size();

	if (nn > hn) {
		return npos;
	}
	const std::size_t last  = hn - nn;
	const std::size_t start = (from == npos || from > last) ? last : from;
	for (std::size_t i = start + 1; i-- > 0;) {
		if (memcmp(h + i, n, nn) == 0) {
			return i;
		}
	}
	return npos;
}

inline bool ACString::contains(const ACString& needle) const { return find(needle) != npos; }

inline bool ACString::starts_with(const ACString& prefix) const
{
	if (&prefix == this) {
		return true;
	}
	detail::Edit      self(const_cast<State&>(st_));
	detail::Edit      pre(const_cast<State&>(prefix.st_));
	const std::size_t pn = pre.size();
	return pn <= self.size() && (pn == 0 || memcmp(self.plain(), pre.plain(), pn) == 0);
}

inline bool ACString::ends_with(const ACString& suffix) const
{
	if (&suffix == this) {
		return true;
	}
	detail::Edit      self(const_cast<State&>(st_));
	detail::Edit      suf(const_cast<State&>(suffix.st_));
	const std::size_t sn = self.size();
	const std::size_t fn = suf.size();
	return fn <= sn && (fn == 0 || memcmp(self.plain() + (sn - fn), suf.plain(), fn) == 0);
}

// --- mutation ---------------------------------------------------------------------------

inline bool ACString::append(const ACString& rhs)
{
	if (&rhs == this) {
		const ACString copy(*this);
		return append(copy);
	}
	detail::Edit      self(const_cast<State&>(st_));
	detail::Edit      add(const_cast<State&>(rhs.st_));
	const std::size_t sn = self.size();
	const std::size_t rn = add.size();
	if (rn == 0) {
		return true;
	}
	if (!self.reserve(sn + rn)) {
		return false;
	}
	memcpy(self.plain() + sn, add.plain(), rn);
	self.set_size(sn + rn);
	return true;
}

inline bool ACString::insert(std::size_t pos, const ACString& rhs)
{
	if (&rhs == this) {
		const ACString copy(*this);
		return insert(pos, copy);
	}
	detail::Edit self(const_cast<State&>(st_));
	const std::size_t hn = self.size();
	if (pos > hn) {
		return false;
	}
	if (!detail::is_utf8_boundary(self.plain(), hn, pos)) {
		return false;
	}

	detail::Edit      add(const_cast<State&>(rhs.st_));
	const std::size_t rn = add.size();
	if (rn == 0) {
		return true;
	}
	if (!self.reserve(hn + rn)) {
		return false;
	}
	std::uint8_t* h = self.plain();
	memmove(h + pos + rn, h + pos, hn - pos);
	memcpy(h + pos, add.plain(), rn);
	self.set_size(hn + rn);
	return true;
}

inline bool ACString::erase(std::size_t pos, std::size_t count)
{
	detail::Edit      self(const_cast<State&>(st_));
	const std::size_t hn = self.size();
	if (pos > hn) {
		return false;
	}
	std::uint8_t* h = self.plain();
	if (!detail::is_utf8_boundary(h, hn, pos)) {
		return false;
	}
	if (pos == hn || count == 0) {
		return true;
	}
	const std::size_t del = (count == npos || count > hn - pos) ? (hn - pos) : count;
	// The end must be a boundary too, otherwise the tail would start with a stray
	// continuation byte and the instance would hold invalid UTF-8.
	if (!detail::is_utf8_boundary(h, hn, pos + del)) {
		return false;
	}
	memmove(h + pos, h + pos + del, hn - pos - del);
	self.set_size(hn - del);
	return true;
}

inline bool ACString::replace(const ACString& from, const ACString& to)
{
	// Replacing a pattern with itself is the identity.  Without this the two operands would
	// each open an Edit when they name the same instance, decrypting it twice.
	if (&from == &to) {
		return true;
	}
	if (&from == this || &to == this) {
		const ACString from_copy(from);
		const ACString to_copy(to);
		return replace(from_copy, to_copy);
	}
	detail::Edit self(const_cast<State&>(st_));
	detail::Edit pat(const_cast<State&>(from.st_));
	detail::Edit rep(const_cast<State&>(to.st_));

	const std::size_t hn = self.size();
	const std::size_t fn = pat.size();
	const std::size_t tn = rep.size();
	if (fn == 0 || fn > hn) {
		return true;
	}

	const std::uint8_t* n = pat.plain();
	std::uint8_t*       h = self.plain();

	// Occurrences are matched right to left without overlap.  The count comes first because the
	// payload has to be reserved for the result, and this pass only reads the original bytes.
	std::size_t count = 0;
	for (std::size_t limit = hn; limit >= fn;) {
		const std::size_t i = detail::find_last_utf8_bytes(h, hn, limit, n, fn);
		if (i == npos) {
			break;
		}
		++count;
		limit = i;
	}
	if (count == 0) {
		return true;
	}

	const std::size_t new_len = (tn >= fn) ? hn + count * (tn - fn) : hn - count * (fn - tn);
	if (!self.reserve(new_len)) {
		return false;
	}
	h = self.plain(); // reserve() may have moved the block

	if (tn > fn) {
		// Growing: every write lands strictly right of the read cursor, so the walk can find
		// each occurrence on the way and see only original bytes.  Overlapping moves are
		// single memmove calls, which handle overlap.
		std::size_t read  = hn;
		std::size_t write = new_len;
		while (read >= fn) {
			const std::size_t i = detail::find_last_utf8_bytes(h, hn, read, n, fn);
			if (i == npos) {
				break;
			}
			const std::size_t tail = read - (i + fn);
			if (tail != 0) {
				memmove(h + write - tail, h + i + fn, tail);
			}
			write -= tail;
			write -= tn;
			memcpy(h + write, rep.plain(), tn);
			read = i;
		}
		if (read != 0) {
			memmove(h + write - read, h, read);
		}
	} else {
		// Same length or shrinking: the write cursor ends up at or left of the read cursor, so
		// an in-place walk would write bytes it has not read yet - it can bury the needle of an
		// occurrence it has not searched for, or copy a segment an earlier move already
		// overwrote (two adjacent "aa" in "aaaa" collapsing to "Z" moves the second match into
		// bytes the first move just wrote).  Build the result in a scratch block instead: the
		// source stays read-only, so the walk sees exactly the occurrences the count did - and
		// the scratch holds plaintext, so it is erased before it is freed.
		std::uint8_t* out = static_cast<std::uint8_t*>(detail::pool_alloc(new_len + 1));
		if (out == nullptr) {
			return false;
		}
		std::size_t read = hn;
		std::size_t dst  = new_len;
		while (read >= fn) {
			const std::size_t i = detail::find_last_utf8_bytes(h, hn, read, n, fn);
			if (i == npos) {
				break;
			}
			const std::size_t tail = read - (i + fn);
			if (tail != 0) {
				memcpy(out + dst - tail, h + i + fn, tail);
			}
			dst -= tail;
			dst -= tn;
			if (tn != 0) {
				memcpy(out + dst, rep.plain(), tn);
			}
			read = i;
		}
		memcpy(out, h, read);
		memcpy(h, out, new_len);
		detail::pool_free_scrubbed(out, new_len + 1);
	}
	self.set_size(new_len);
	return true;
}

inline bool ACString::replace_first(const ACString& from, const ACString& to)
{
	// See replace(): same-operand aliasing must not open two Edits on one state.
	if (&from == &to) {
		return true;
	}
	if (&from == this || &to == this) {
		const ACString from_copy(from);
		const ACString to_copy(to);
		return replace_first(from_copy, to_copy);
	}
	detail::Edit self(const_cast<State&>(st_));
	detail::Edit pat(const_cast<State&>(from.st_));
	detail::Edit rep(const_cast<State&>(to.st_));

	const std::size_t hn = self.size();
	const std::size_t fn = pat.size();
	const std::size_t tn = rep.size();
	if (fn == 0 || fn > hn) {
		return true;
	}

	const std::uint8_t* n = pat.plain();
	std::uint8_t*       h = self.plain();
	std::size_t         i = npos;
	for (std::size_t k = 0; k + fn <= hn; ++k) {
		if (detail::utf8_match_at(h, hn, k, n, fn)) {
			i = k;
			break;
		}
	}
	if (i == npos) {
		return true;
	}

	if (tn != fn) {
		if (tn > fn && !self.reserve(hn + (tn - fn))) {
			return false;
		}
		h = self.plain();
		memmove(h + i + tn, h + i + fn, hn - (i + fn));
		self.set_size(hn + tn - fn);
	}
	memcpy(h + i, rep.plain(), tn);
	return true;
}

inline bool ACString::to_lower()
{
	detail::Edit  e(st_);
	std::uint8_t* h = e.plain();
	const std::size_t n = e.size();
	for (std::size_t i = 0; i < n; ++i) {
		h[i] = detail::ascii_lower(h[i]);
	}
	return true;
}

inline bool ACString::to_upper()
{
	detail::Edit  e(st_);
	std::uint8_t* h = e.plain();
	const std::size_t n = e.size();
	for (std::size_t i = 0; i < n; ++i) {
		h[i] = detail::ascii_upper(h[i]);
	}
	return true;
}

inline bool ACString::trim()
{
	detail::Edit      e(st_);
	std::uint8_t*     h = e.plain();
	const std::size_t n = e.size();

	std::size_t begin = 0;
	while (begin < n && detail::is_ascii_space(h[begin])) {
		++begin;
	}
	std::size_t end = n;
	while (end > begin && detail::is_ascii_space(h[end - 1])) {
		--end;
	}
	if (begin == end) {
		e.set_size(0);
		return true;
	}
	if (begin != 0) {
		memmove(h, h + begin, end - begin);
	}
	e.set_size(end - begin);
	return true;
}

inline bool ACString::trim_left()
{
	detail::Edit      e(st_);
	std::uint8_t*     h = e.plain();
	const std::size_t n = e.size();

	std::size_t begin = 0;
	while (begin < n && detail::is_ascii_space(h[begin])) {
		++begin;
	}
	if (begin == 0) {
		return true;
	}
	memmove(h, h + begin, n - begin);
	e.set_size(n - begin);
	return true;
}

inline bool ACString::trim_right()
{
	detail::Edit      e(st_);
	std::uint8_t*     h = e.plain();
	const std::size_t n = e.size();

	std::size_t end = n;
	while (end > 0 && detail::is_ascii_space(h[end - 1])) {
		--end;
	}
	if (end != n) {
		e.set_size(end);
	}
	return true;
}

inline ACString ACString::substr(std::size_t pos, std::size_t count) const
{
	ACString out;
	detail::Edit self(const_cast<State&>(st_));
	const std::size_t hn = self.size();
	if (pos > hn) {
		return out;
	}
	const std::uint8_t* h = self.plain();
	if (!detail::is_utf8_boundary(h, hn, pos)) {
		return out;
	}
	const std::size_t n = (count == npos || count > hn - pos) ? (hn - pos) : count;
	// Both ends must be boundaries; slicing mid-sequence would hand out invalid UTF-8.
	if (!detail::is_utf8_boundary(h, hn, pos + n)) {
		return out;
	}
	if (n != 0) {
		out.assign_utf8(reinterpret_cast<const char*>(h) + pos, n);
	}
	return out;
}

// --- classification (ASCII-only) ---------------------------------------------------------

inline bool ACString::is_alpha() const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h = self.plain();
	const std::size_t   n = self.size();
	if (n == 0) {
		return false;
	}
	for (std::size_t i = 0; i < n; ++i) {
		if (!detail::is_ascii_alpha(h[i])) {
			return false;
		}
	}
	return true;
}

inline bool ACString::is_digit() const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h = self.plain();
	const std::size_t   n = self.size();
	if (n == 0) {
		return false;
	}
	for (std::size_t i = 0; i < n; ++i) {
		if (!detail::is_ascii_digit(h[i])) {
			return false;
		}
	}
	return true;
}

inline bool ACString::is_alnum() const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h = self.plain();
	const std::size_t   n = self.size();
	if (n == 0) {
		return false;
	}
	for (std::size_t i = 0; i < n; ++i) {
		if (!detail::is_ascii_alpha(h[i]) && !detail::is_ascii_digit(h[i])) {
			return false;
		}
	}
	return true;
}

inline bool ACString::is_space() const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h = self.plain();
	const std::size_t   n = self.size();
	if (n == 0) {
		return false;
	}
	for (std::size_t i = 0; i < n; ++i) {
		if (!detail::is_ascii_space(h[i])) {
			return false;
		}
	}
	return true;
}

inline bool ACString::is_lower() const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h = self.plain();
	const std::size_t   n = self.size();
	bool                letter = false;
	for (std::size_t i = 0; i < n; ++i) {
		// ascii_lower(b) != b is exactly "b is an ASCII uppercase letter", the one thing a
		// lowercase string may not contain.  A byte >= 0x80 has no case and passes through.
		if (detail::ascii_lower(h[i]) != h[i]) {
			return false;
		}
		letter = letter || detail::is_ascii_alpha(h[i]);
	}
	return letter;
}

inline bool ACString::is_upper() const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h = self.plain();
	const std::size_t   n = self.size();
	bool                letter = false;
	for (std::size_t i = 0; i < n; ++i) {
		if (detail::ascii_upper(h[i]) != h[i]) {
			return false;
		}
		letter = letter || detail::is_ascii_alpha(h[i]);
	}
	return letter;
}

inline bool ACString::is_ascii() const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h = self.plain();
	const std::size_t   n = self.size();
	for (std::size_t i = 0; i < n; ++i) {
		if (h[i] >= 0x80u) {
			return false;
		}
	}
	return true; // the empty string is trivially ASCII
}

inline bool ACString::is_title() const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h = self.plain();
	const std::size_t   n = self.size();
	bool                letter      = false;
	bool                seen_letter = false; // an ASCII letter already seen in this word
	for (std::size_t i = 0; i < n; ++i) {
		const std::uint8_t b = h[i];
		if (detail::is_ascii_space(b)) {
			seen_letter = false;
			continue;
		}
		if (!detail::is_ascii_alpha(b)) {
			continue; // no case: it opens no letter run and does not end one
		}
		letter = true;
		if (!seen_letter) {
			if (detail::ascii_upper(b) != b) {
				return false; // the first letter of a word must be uppercase
			}
			seen_letter = true;
		} else if (detail::ascii_lower(b) != b) {
			return false; // every later letter must be lowercase
		}
	}
	return letter;
}

// --- case, padding, repetition -----------------------------------------------------------

inline bool ACString::capitalize()
{
	detail::Edit      e(st_);
	std::uint8_t*     h = e.plain();
	const std::size_t n = e.size();
	if (n == 0) {
		return true;
	}
	h[0] = detail::ascii_upper(h[0]);
	for (std::size_t i = 1; i < n; ++i) {
		h[i] = detail::ascii_lower(h[i]);
	}
	return true;
}

inline bool ACString::swap_case()
{
	detail::Edit      e(st_);
	std::uint8_t*     h = e.plain();
	const std::size_t n = e.size();
	for (std::size_t i = 0; i < n; ++i) {
		const std::uint8_t b = h[i];
		const std::uint8_t l = detail::ascii_lower(b);
		h[i]                 = (l != b) ? l : detail::ascii_upper(b);
	}
	return true;
}

inline bool ACString::title()
{
	detail::Edit      e(st_);
	std::uint8_t*     h = e.plain();
	const std::size_t n = e.size();
	bool              in_word = false;
	for (std::size_t i = 0; i < n; ++i) {
		const std::uint8_t b = h[i];
		if (detail::is_ascii_space(b)) {
			in_word = false;
			continue;
		}
		if (!detail::is_ascii_alpha(b)) {
			continue; // neither starts nor continues a letter run
		}
		h[i]    = in_word ? detail::ascii_lower(b) : detail::ascii_upper(b);
		in_word = true;
	}
	return true;
}

inline bool ACString::zfill(std::size_t width)
{
	if (width == npos) {
		return false; // width + 1 would wrap to 0 inside the allocator and skip it
	}
	detail::Edit      e(st_);
	const std::size_t n = e.size();
	if (width <= n) {
		return true;
	}
	std::uint8_t*     h    = e.plain();
	const std::size_t sign = (n != 0 && (h[0] == '+' || h[0] == '-')) ? 1u : 0u;
	const std::size_t pad  = width - n;
	if (!e.reserve(width)) {
		return false;
	}
	h = e.plain(); // reserve() may have moved the block
	memmove(h + sign + pad, h + sign, n - sign);
	memset(h + sign, '0', pad);
	e.set_size(width);
	return true;
}

inline bool ACString::ljust(std::size_t width, char pad)
{
	const std::uint8_t p = static_cast<std::uint8_t>(pad);
	// A pad byte >= 0x80 would be a continuation byte and make the payload invalid UTF-8;
	// npos would wrap width + 1 to 0 inside the allocator and skip the allocation entirely.
	if (p >= 0x80u || width == npos) {
		return false;
	}
	detail::Edit      e(st_);
	std::uint8_t*     h = e.plain();
	const std::size_t n = e.size();
	if (width <= n) {
		return true;
	}
	if (!e.reserve(width)) {
		return false;
	}
	h = e.plain();
	memset(h + n, p, width - n);
	e.set_size(width);
	return true;
}

inline bool ACString::rjust(std::size_t width, char pad)
{
	const std::uint8_t p = static_cast<std::uint8_t>(pad);
	// A pad byte >= 0x80 would be a continuation byte and make the payload invalid UTF-8;
	// npos would wrap width + 1 to 0 inside the allocator and skip the allocation entirely.
	if (p >= 0x80u || width == npos) {
		return false;
	}
	detail::Edit      e(st_);
	std::uint8_t*     h = e.plain();
	const std::size_t n = e.size();
	if (width <= n) {
		return true;
	}
	if (!e.reserve(width)) {
		return false;
	}
	h = e.plain();
	memmove(h + (width - n), h, n);
	memset(h, p, width - n);
	e.set_size(width);
	return true;
}

inline bool ACString::center(std::size_t width, char pad)
{
	const std::uint8_t p = static_cast<std::uint8_t>(pad);
	// A pad byte >= 0x80 would be a continuation byte and make the payload invalid UTF-8;
	// npos would wrap width + 1 to 0 inside the allocator and skip the allocation entirely.
	if (p >= 0x80u || width == npos) {
		return false;
	}
	detail::Edit      e(st_);
	std::uint8_t*     h = e.plain();
	const std::size_t n = e.size();
	if (width <= n) {
		return true;
	}
	const std::size_t marg = width - n;
	const std::size_t left = marg / 2; // the odd byte, if any, goes right
	if (!e.reserve(width)) {
		return false;
	}
	h = e.plain();
	memmove(h + left, h, n);
	memset(h, p, left);
	memset(h + left + n, p, marg - left);
	e.set_size(width);
	return true;
}

inline bool ACString::repeat(std::size_t n)
{
	detail::Edit      e(st_);
	const std::size_t hn = e.size();
	if (n == 0) {
		e.set_size(0);
		return true;
	}
	if (n == 1 || hn == 0) {
		return true;
	}
	// Reject before allocating: hn * n + 1 must stay representable.
	if (hn > (npos - 1) / n) {
		return false;
	}
	const std::size_t total = hn * n;
	if (!e.reserve(total)) {
		return false;
	}
	std::uint8_t* h = e.plain();
	for (std::size_t i = 1; i < n; ++i) {
		memcpy(h + i * hn, h, hn);
	}
	e.set_size(total);
	return true;
}

// --- trimming against a byte set ---------------------------------------------------------

inline bool ACString::trim(const ACString& cutset)
{
	if (&cutset == this) {
		const ACString copy(*this);
		return trim(copy);
	}
	detail::Edit self(const_cast<State&>(st_));
	detail::Edit cut(const_cast<State&>(cutset.st_));
	const std::size_t cn = cut.size();
	if (cn == 0) {
		return true;
	}
	const detail::CutSet cut_set(cut.plain(), cn);
	std::uint8_t*        h  = self.plain();
	const std::size_t    hn = self.size();

	// Code point granularity: a byte in the cutset does not authorise cutting into a sequence,
	// so "x\xE4\xB8\xADx" trims to the ideograph and not to a stray continuation byte.
	std::size_t i = 0;
	while (i < hn) {
		std::size_t len = 1;
		while (i + len < hn && detail::is_utf8_continuation(h[i + len])) {
			++len;
		}
		bool drop = true;
		for (std::size_t k = 0; k < len; ++k) {
			if (!cut_set.has(h[i + k])) {
				drop = false;
				break;
			}
		}
		if (!drop) {
			break;
		}
		i += len;
	}
	std::size_t j = hn;
	while (j > i) {
		std::size_t k = j;
		while (k > i && detail::is_utf8_continuation(h[k - 1])) {
			--k;
		}
		// k == i means every byte of [i, j) is a continuation byte, i.e. by the length rule in
		// the left scan above the whole run is one code point starting at i.  Stepping to k - 1
		// here would wrap to SIZE_MAX and walk outside the payload.
		const std::size_t start = (k > i) ? (k - 1) : i;
		bool              drop  = true;
		for (std::size_t q = start; q < j; ++q) {
			if (!cut_set.has(h[q])) {
				drop = false;
				break;
			}
		}
		if (!drop) {
			break;
		}
		j = start;
	}
	if (i != 0) {
		memmove(h, h + i, j - i);
	}
	self.set_size(j - i);
	return true;
}

inline bool ACString::trim_left(const ACString& cutset)
{
	if (&cutset == this) {
		const ACString copy(*this);
		return trim_left(copy);
	}
	detail::Edit self(const_cast<State&>(st_));
	detail::Edit cut(const_cast<State&>(cutset.st_));
	const std::size_t cn = cut.size();
	if (cn == 0) {
		return true;
	}
	const detail::CutSet cut_set(cut.plain(), cn);
	std::uint8_t*        h  = self.plain();
	const std::size_t    hn = self.size();

	std::size_t i = 0;
	while (i < hn) {
		std::size_t len = 1;
		while (i + len < hn && detail::is_utf8_continuation(h[i + len])) {
			++len;
		}
		bool drop = true;
		for (std::size_t k = 0; k < len; ++k) {
			if (!cut_set.has(h[i + k])) {
				drop = false;
				break;
			}
		}
		if (!drop) {
			break;
		}
		i += len;
	}
	if (i != 0) {
		memmove(h, h + i, hn - i);
		self.set_size(hn - i);
	}
	return true;
}

inline bool ACString::trim_right(const ACString& cutset)
{
	if (&cutset == this) {
		const ACString copy(*this);
		return trim_right(copy);
	}
	detail::Edit self(const_cast<State&>(st_));
	detail::Edit cut(const_cast<State&>(cutset.st_));
	const std::size_t cn = cut.size();
	if (cn == 0) {
		return true;
	}
	const detail::CutSet cut_set(cut.plain(), cn);
	std::uint8_t*        h  = self.plain();
	const std::size_t    hn = self.size();

	std::size_t j = hn;
	while (j > 0) {
		std::size_t k = j;
		while (k > 0 && detail::is_utf8_continuation(h[k - 1])) {
			--k;
		}
		// k == 0 means every byte of [0, j) is a continuation byte: one code point starting at
		// 0, so the run can only be dropped whole.  Stepping to k - 1 would wrap to SIZE_MAX.
		const std::size_t start = (k > 0) ? (k - 1) : 0;
		bool              drop  = true;
		for (std::size_t q = start; q < j; ++q) {
			if (!cut_set.has(h[q])) {
				drop = false;
				break;
			}
		}
		if (!drop) {
			break;
		}
		j = start;
	}
	if (j != hn) {
		self.set_size(j);
	}
	return true;
}

// --- affix removal -----------------------------------------------------------------------

inline bool ACString::remove_prefix(const ACString& prefix)
{
	if (&prefix == this) {
		const ACString copy(*this);
		return remove_prefix(copy);
	}
	detail::Edit self(const_cast<State&>(st_));
	detail::Edit pre(const_cast<State&>(prefix.st_));
	const std::size_t hn = self.size();
	const std::size_t pn = pre.size();
	if (pn == 0 || pn > hn) {
		return true; // absent is not an error, exactly like replace()
	}
	std::uint8_t* h = self.plain();
	if (memcmp(h, pre.plain(), pn) != 0) {
		return true;
	}
	memmove(h, h + pn, hn - pn);
	self.set_size(hn - pn);
	return true;
}

inline bool ACString::remove_suffix(const ACString& suffix)
{
	if (&suffix == this) {
		const ACString copy(*this);
		return remove_suffix(copy);
	}
	detail::Edit self(const_cast<State&>(st_));
	detail::Edit suf(const_cast<State&>(suffix.st_));
	const std::size_t hn = self.size();
	const std::size_t sn = suf.size();
	if (sn == 0 || sn > hn) {
		return true;
	}
	std::uint8_t* h = self.plain();
	if (memcmp(h + (hn - sn), suf.plain(), sn) != 0) {
		return true;
	}
	self.set_size(hn - sn);
	return true;
}

// --- occurrence counting -----------------------------------------------------------------

inline std::size_t ACString::count(const ACString& needle, std::size_t from) const
{
	if (&needle == this) {
		const ACString copy(*this);
		return count(copy, from);
	}
	detail::Edit self(const_cast<State&>(st_));
	detail::Edit pat(const_cast<State&>(needle.st_));
	const std::size_t hn = self.size();
	const std::size_t nn = pat.size();
	if (from > hn) {
		return 0;
	}
	if (nn == 0) {
		return hn - from + 1; // CPython: the empty needle matches at every offset
	}
	const std::uint8_t* h = self.plain();
	const std::uint8_t* n = pat.plain();
	std::size_t         occurrences = 0;
	for (std::size_t i = from;;) {
		const std::size_t j = detail::mem_find(h, hn, i, n, nn);
		if (j == npos) {
			break;
		}
		++occurrences;
		i = j + nn; // non-overlapping, left to right
	}
	return occurrences;
}

// --- splitting and joining ---------------------------------------------------------------
//
// `out` belongs to the caller; the return value is the number of fields produced, so
// `split(sep, nullptr, 0)` is a sizing call and a return above `capacity` means the array only
// received the first `capacity` fields.

inline std::size_t ACString::split(const ACString& sep, ACString* out, std::size_t capacity,
                                   std::size_t max_split) const
{
	if (&sep == this) {
		const ACString copy(*this);
		return split(copy, out, capacity, max_split);
	}
	detail::Edit        self(const_cast<State&>(st_));
	detail::Edit        sep_e(const_cast<State&>(sep.st_));
	const std::uint8_t* h  = self.plain();
	const std::size_t   hn = self.size();
	const std::uint8_t* n  = sep_e.plain();
	const std::size_t   nn = sep_e.size();

	std::size_t fields = 0;
	std::size_t splits = 0;
	auto        emit   = [&](std::size_t begin, std::size_t end) {
		if (out != nullptr && fields < capacity) {
			detail::ac_assert(static_cast<const void*>(&out[fields]) != static_cast<const void*>(this));
			detail::ac_assert(static_cast<const void*>(&out[fields]) != static_cast<const void*>(&sep));
			out[fields].assign_utf8(reinterpret_cast<const char*>(h) + begin, end - begin);
		}
		++fields;
	};

	if (nn != 0) {
		std::size_t pos = 0;
		while (splits != max_split) {
			const std::size_t j = detail::mem_find(h, hn, pos, n, nn);
			if (j == npos) {
				break;
			}
			emit(pos, j);
			++splits;
			pos = j + nn;
		}
		emit(pos, hn); // a trailing separator leaves a trailing empty field, as in CPython
	} else {
		// Whitespace mode: runs of ASCII whitespace separate fields, and they never produce an
		// empty field of their own.
		std::size_t i = 0;
		for (;;) {
			while (i < hn && detail::is_ascii_space(h[i])) {
				++i;
			}
			if (i == hn) {
				break;
			}
			if (splits == max_split) {
				emit(i, hn); // the last field keeps whatever whitespace follows it
				break;
			}
			std::size_t j = i;
			while (j < hn && !detail::is_ascii_space(h[j])) {
				++j;
			}
			emit(i, j);
			++splits;
			i = j;
		}
	}
	return fields;
}

inline std::size_t ACString::rsplit(const ACString& sep, ACString* out, std::size_t capacity,
                                    std::size_t max_split) const
{
	if (&sep == this) {
		const ACString copy(*this);
		return rsplit(copy, out, capacity, max_split);
	}
	detail::Edit        self(const_cast<State&>(st_));
	detail::Edit        sep_e(const_cast<State&>(sep.st_));
	const std::uint8_t* h  = self.plain();
	const std::size_t   hn = self.size();
	const std::uint8_t* n  = sep_e.plain();
	const std::size_t   nn = sep_e.size();

	std::size_t fields = 0;
	auto        emit   = [&](std::size_t begin, std::size_t end) {
		if (out != nullptr && fields < capacity) {
			detail::ac_assert(static_cast<const void*>(&out[fields]) != static_cast<const void*>(this));
			detail::ac_assert(static_cast<const void*>(&out[fields]) != static_cast<const void*>(&sep));
			out[fields].assign_utf8(reinterpret_cast<const char*>(h) + begin, end - begin);
		}
		++fields;
	};
	// Same contract as emit(), but for a field whose index the caller already knows.
	auto store = [&](std::size_t index, std::size_t begin, std::size_t end) {
		if (out != nullptr && index < capacity) {
			detail::ac_assert(static_cast<const void*>(&out[index]) != static_cast<const void*>(this));
			detail::ac_assert(static_cast<const void*>(&out[index]) != static_cast<const void*>(&sep));
			out[index].assign_utf8(reinterpret_cast<const char*>(h) + begin, end - begin);
		}
	};

	if (nn != 0) {
		// Split points are matched right to left and non-overlapping, which is *not* the set
		// split() finds: "aaa".rsplit("aa") is ["a", ""] while "aaa".split("aa") is ["", "a"].
		// The count comes first because the fields have to be stored left to right while the
		// matches can only be walked from the right, so the walk fills out[k] first and out[0]
		// last.
		std::size_t k = 0;
		for (std::size_t end = hn; k != max_split;) {
			const std::size_t j = detail::mem_rfind(h, end, n, nn);
			if (j == npos) {
				break;
			}
			++k;
			end = j;
		}
		std::size_t end = hn;
		std::size_t idx = k;
		for (std::size_t i = 0; i < k; ++i) {
			const std::size_t j = detail::mem_rfind(h, end, n, nn);
			store(idx, j + nn, end);
			end = j;
			--idx;
		}
		store(0, 0, end); // everything left of the leftmost split point kept
		fields = k + 1;
	} else {
		// Whitespace mode: skip the trailing run, then step back over the last
		// min(max_split, words - 1) word/whitespace pairs; first_end stays the end of the last
		// word the first field keeps.
		std::size_t end = hn;
		while (end > 0 && detail::is_ascii_space(h[end - 1])) {
			--end;
		}
		std::size_t first_end = end;
		std::size_t steps     = 0;
		while (steps < max_split) {
			std::size_t k = first_end;
			while (k > 0 && !detail::is_ascii_space(h[k - 1])) {
				--k;
			}
			std::size_t w = k;
			while (w > 0 && detail::is_ascii_space(h[w - 1])) {
				--w;
			}
			if (w == 0) {
				break; // that was the first word; there is nothing left to split off
			}
			first_end = w;
			++steps;
		}
		std::size_t i = 0;
		while (i < hn && detail::is_ascii_space(h[i])) {
			++i;
		}
		if (i >= first_end) {
			return fields; // no word at all
		}
		emit(i, first_end);
		std::size_t pos = first_end;
		for (;;) {
			while (pos < hn && detail::is_ascii_space(h[pos])) {
				++pos;
			}
			if (pos == hn) {
				break;
			}
			std::size_t j = pos;
			while (j < hn && !detail::is_ascii_space(h[j])) {
				++j;
			}
			emit(pos, j);
			pos = j;
		}
	}
	return fields;
}

inline std::size_t ACString::split_lines(ACString* out, std::size_t capacity, bool keep_ends) const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h  = self.plain();
	const std::size_t   hn = self.size();

	std::size_t fields = 0;
	auto        emit   = [&](std::size_t begin, std::size_t end) {
		if (out != nullptr && fields < capacity) {
			detail::ac_assert(static_cast<const void*>(&out[fields]) != static_cast<const void*>(this));
			out[fields].assign_utf8(reinterpret_cast<const char*>(h) + begin, end - begin);
		}
		++fields;
	};

	// Only \r\n, \r and \n end a line.  \v and \f are *not* terminators here (unlike the trim
	// cutset): this is bytes.splitlines(), not str.splitlines(), which would also break on
	// \v, \f, \x1c-\x1e, \x85 and the Unicode line separators.  A separator at the very end
	// adds no trailing empty field.
	std::size_t start = 0;
	std::size_t i     = 0;
	while (i < hn) {
		const std::uint8_t b = h[i];
		if (b != '\n' && b != '\r') {
			++i;
			continue;
		}
		const std::size_t term = (b == '\r' && i + 1 < hn && h[i + 1] == '\n') ? 2u : 1u;
		emit(start, keep_ends ? i + term : i);
		i += term;
		start = i;
	}
	if (start < hn) {
		emit(start, hn);
	}
	return fields;
}

inline bool ACString::partition(const ACString& sep, ACString& head, ACString& tail) const
{
	detail::ac_assert(&head != &tail);
	if (&sep == this) {
		const ACString copy(*this);
		return partition(copy, head, tail);
	}
	ACString head_local;
	ACString tail_local;
	bool     found = false;
	{
		detail::Edit        self(const_cast<State&>(st_));
		detail::Edit        sep_e(const_cast<State&>(sep.st_));
		const std::uint8_t* h  = self.plain();
		const std::size_t   hn = self.size();
		const std::size_t   nn = sep_e.size();
		if (nn != 0) {
			const std::size_t j = detail::mem_find(h, hn, 0, sep_e.plain(), nn);
			if (j != npos) {
				head_local.assign_utf8(reinterpret_cast<const char*>(h), j);
				tail_local.assign_utf8(reinterpret_cast<const char*>(h) + j + nn, hn - j - nn);
				found = true;
			}
		}
		if (!found) {
			head_local.assign_utf8(reinterpret_cast<const char*>(h), hn);
		}
	}
	// Both writes happen after every Edit closed, so head/tail may alias *this or sep.
	head = head_local;
	tail = tail_local;
	return found;
}

inline bool ACString::rpartition(const ACString& sep, ACString& head, ACString& tail) const
{
	detail::ac_assert(&head != &tail);
	if (&sep == this) {
		const ACString copy(*this);
		return rpartition(copy, head, tail);
	}
	ACString head_local;
	ACString tail_local;
	bool     found = false;
	{
		detail::Edit        self(const_cast<State&>(st_));
		detail::Edit        sep_e(const_cast<State&>(sep.st_));
		const std::uint8_t* h  = self.plain();
		const std::size_t   hn = self.size();
		const std::size_t   nn = sep_e.size();
		if (nn != 0) {
			const std::size_t j = detail::mem_rfind(h, hn, sep_e.plain(), nn);
			if (j != npos) {
				head_local.assign_utf8(reinterpret_cast<const char*>(h), j);
				tail_local.assign_utf8(reinterpret_cast<const char*>(h) + j + nn, hn - j - nn);
				found = true;
			}
		}
		if (!found) {
			head_local.assign_utf8(reinterpret_cast<const char*>(h), hn);
		}
	}
	head = head_local;
	tail = tail_local;
	return found;
}

inline bool ACString::join(const ACString& sep, const ACString* parts, std::size_t count, ACString& out)
{
	if (count != 0 && parts == nullptr) {
		out.clear();
		return false;
	}
	// A part may be the separator itself; the copy keeps every Edit in the loop below on a
	// distinct State, and lets the separator be decrypted once for the whole join.
	for (std::size_t i = 0; i < count; ++i) {
		if (&parts[i] == &sep) {
			const ACString sep_copy(sep);
			return join(sep_copy, parts, count, out);
		}
	}

	// One pass to size the result, one to fill it: appending element by element would reallocate
	// on every part.  The size pass reads len only (never plaintext).
	std::size_t total = 0;
	for (std::size_t i = 0; i < count; ++i) {
		const std::size_t n = parts[i].size();
		if (n > npos - 1 - total) {
			out.clear();
			return false;
		}
		total += n;
	}
	if (count > 1) {
		const std::size_t sn  = sep.size();
		const std::size_t rep = count - 1;
		if (sn != 0 && rep > (npos - 1 - total) / sn) {
			out.clear();
			return false;
		}
		total += sn * rep;
	}

	// An empty join is not an allocation: it must not be able to fail.
	if (total == 0) {
		out.assign_utf8(nullptr, 0);
		return true;
	}

	char* buf = static_cast<char*>(detail::pool_alloc(total + 1));
	if (buf == nullptr) {
		out.clear();
		return false;
	}
	std::size_t at = 0;
	{
		detail::Edit      se(sep.st_);
		const std::size_t sn = se.size();
		for (std::size_t i = 0; i < count; ++i) {
			if (i != 0 && sn != 0) {
				memcpy(buf + at, se.plain(), sn);
				at += sn;
			}
			const std::size_t n = parts[i].size();
			if (n != 0) {
				detail::Edit part(parts[i].st_);
				memcpy(buf + at, part.plain(), n);
				at += n;
			}
		}
	}
	// out is written only now, so a part - or the separator - may be out itself.
	out.assign_utf8(buf, total);
	detail::pool_free_scrubbed(buf, total + 1);
	return true;
}

// --- path components ---------------------------------------------------------------------

inline ACString ACString::basename() const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h  = self.plain();
	const std::size_t   hn = self.size();
	std::size_t         drive_len = 0;
	std::size_t         head_len  = 0;
	std::size_t         tail_len  = 0;
	detail::split_path(h, hn, drive_len, head_len, tail_len);
	ACString out;
	out.assign_utf8(reinterpret_cast<const char*>(h) + drive_len + head_len, tail_len);
	return out;
}

inline ACString ACString::dirname() const
{
	detail::Edit        self(const_cast<State&>(st_));
	const std::uint8_t* h  = self.plain();
	const std::size_t   hn = self.size();
	std::size_t         drive_len = 0;
	std::size_t         head_len  = 0;
	std::size_t         tail_len  = 0;
	detail::split_path(h, hn, drive_len, head_len, tail_len);

	// Drop the trailing run of separators, but keep a head that is nothing but separators:
	// dirname("/a") is "/", while dirname("C:\\a\\") is "C:\\a".
	std::size_t end = drive_len + head_len;
	std::size_t k   = end;
	while (k > drive_len && (h[k - 1] == '/' || h[k - 1] == '\\')) {
		--k;
	}
	if (k != drive_len) {
		end = k;
	}
	ACString out;
	out.assign_utf8(reinterpret_cast<const char*>(h), end);
	return out;
}

inline void ACString::split_ext(ACString& root, ACString& ext) const
{
	detail::ac_assert(&root != &ext);
	ACString root_local;
	ACString ext_local;
	{
		detail::Edit        self(const_cast<State&>(st_));
		const std::uint8_t* h  = self.plain();
		const std::size_t   hn = self.size();
		std::size_t         drive_len = 0;
		std::size_t         head_len  = 0;
		std::size_t         tail_len  = 0;
		detail::split_path(h, hn, drive_len, head_len, tail_len);

		// The extension is searched for inside the final component only, and a leading run of
		// dots is not one: ".bashrc", "." and ".." have no extension.
		const std::size_t begin = drive_len + head_len;
		std::size_t       first = begin;
		while (first < hn && h[first] == '.') {
			++first;
		}
		std::size_t dot = npos;
		for (std::size_t i = hn; i > first; --i) {
			if (h[i - 1] == '.') {
				dot = i - 1;
				break;
			}
		}

		if (dot == npos) {
			root_local.assign_utf8(reinterpret_cast<const char*>(h), hn);
		} else {
			root_local.assign_utf8(reinterpret_cast<const char*>(h), dot);
			ext_local.assign_utf8(reinterpret_cast<const char*>(h) + dot, hn - dot);
		}
	}
	// Written after the Edit closed, so root/ext may alias *this.
	root = root_local;
	ext  = ext_local;
}

// --- plaintext scope --------------------------------------------------------------------

inline ACString::Reveal ACString::reveal() const noexcept { return Reveal(*this); }

inline ACString::Reveal::Reveal(const ACString& owner) noexcept : edit_(const_cast<State&>(owner.st_)) {}

inline ACString::Reveal::Reveal(Reveal&& o) noexcept : edit_(std::move(o.edit_)) {}

inline ACString::Reveal::~Reveal() = default;

inline const char* ACString::Reveal::bytes() const noexcept
{
	return reinterpret_cast<const char*>(edit_.plain());
}

inline std::size_t ACString::Reveal::size() const noexcept { return edit_.size(); }

} // namespace ac

#if defined(AC_ENABLE_SELFTEST)

namespace ac::detail {

inline const std::uint8_t* Peek::bytes(const ACString& s) noexcept { return s.st_.buf.data(); }

inline std::size_t Peek::byte_len(const ACString& s) noexcept { return s.st_.len + 1; }

inline std::uint64_t Peek::key(const ACString& s) noexcept { return s.st_.key; }

inline std::size_t Peek::capacity(const ACString& s) noexcept { return s.st_.buf.capacity(); }

inline bool Peek::revealed(const ACString& s) noexcept { return s.st_.revealed; }

} // namespace ac::detail

#endif // AC_ENABLE_SELFTEST
