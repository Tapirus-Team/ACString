// Ciphertext-backed string state, and the RAII scope that briefly turns it back into
// plaintext.
//
// Invariants (Edit is the only code allowed to touch them):
//   1. While an Edit exists, st.key is unchanged; the buffer holds `len + 1` plaintext
//      bytes (the trailing NUL is encrypted too).
//   2. When the last Edit is destroyed, st.key is a *fresh* non-zero key and the buffer
//      holds `len + 1` ciphertext bytes.  Re-encrypting with a new key is what erases the
//      plaintext - no memset is needed.
//   3. Shrinking is handled by re-encrypting the larger of the two spans, so bytes that
//      were decrypted but are no longer part of the payload cannot be left in the clear.
//   4. st.key is never 0.
#pragma once

#include "ac/detail/buffer.h"
#include "ac/detail/cipher.h"

namespace ac::detail {

struct State {
	EncBuffer     buf;
	std::uint64_t key      = 0;
	std::size_t   len      = 0;
	bool          revealed = false;
};

class Edit {
public:
	explicit Edit(State& st) noexcept : st_(&st), span_(st.len + 1)
	{
		ac_assert(!st.revealed);
		st.revealed = true;
		xor_bytes(st.buf.data(), span_, st.key);
	}

	// Move-only; a moved-from Edit no longer seals (the destination owns the scope).
	Edit(Edit&& o) noexcept : st_(o.st_), span_(o.span_) { o.st_ = nullptr; }
	Edit& operator=(Edit&&) = delete;
	Edit(const Edit&)       = delete;
	Edit& operator=(const Edit&) = delete;

	~Edit()
	{
		if (st_ == nullptr) {
			return;
		}
		const std::uint64_t k = next_key();
		st_->key              = k;
		const std::size_t span = (st_->len + 1) > span_ ? (st_->len + 1) : span_;
		xor_bytes(st_->buf.data(), span, k);
		st_->revealed = false;
	}

	std::uint8_t* plain() const noexcept { return st_->buf.data(); }
	std::size_t   size() const noexcept { return st_->len; }

	// Grows the buffer so that `bytes` payload bytes plus the trailing NUL fit.
	//
	// The buffer is plaintext while this Edit is open, and EncBuffer relocates by copying
	// `len + 1` bytes into fresh storage.  That is only safe once the bytes are sealed:
	// otherwise the storage left behind - the object's own inline array, or a block handed
	// back to the pool - keeps whatever was still in the clear.  So: seal, relocate, re-open.
	bool reserve(std::size_t bytes) noexcept
	{
		// bytes + 1 would wrap to zero below and the capacity test would then "succeed"
		// without allocating anything.  No current caller can pass npos (each guards its own
		// width/repetition argument first), so this is defence in depth for the next one.
		if (bytes == static_cast<std::size_t>(-1)) {
			ac_assert(false);
			return false;
		}
		const std::size_t want = bytes + 1;
		if (want <= st_->buf.capacity()) {
			return true;
		}
		xor_bytes(st_->buf.data(), span_, st_->key);
		const bool ok = st_->buf.reserve(st_->len + 1, want);
		// Only [0, len + 1) was copied, so that is the region in the clear from now on.
		span_ = st_->len + 1;
		xor_bytes(st_->buf.data(), span_, st_->key);
		return ok;
	}

	// Declares the new payload length; the caller must already have written those bytes
	// into plain().
	void set_size(std::size_t bytes) noexcept
	{
		st_->buf.data()[bytes] = 0;
		st_->len               = bytes;
	}

private:
	State*      st_;
	std::size_t span_;
};

} // namespace ac::detail
