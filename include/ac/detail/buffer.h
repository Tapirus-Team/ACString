// Storage for one ACString payload: a 64-byte inline array with a pool-block fallback.
//
// The buffer is key-agnostic on purpose - it only knows how to move bytes.  Encryption
// happens exactly once, at the boundaries of an Edit scope (state.h).
#pragma once

#include "ac/detail/port.h"

namespace ac::detail {

class EncBuffer {
public:
	static constexpr std::size_t kInlineBytes = 64;

	EncBuffer() noexcept : inline_{}, data_(inline_), cap_(kInlineBytes) {}

	~EncBuffer() { release(); }

	EncBuffer(const EncBuffer&)            = delete;
	EncBuffer& operator=(const EncBuffer&) = delete;

	EncBuffer(EncBuffer&& o) noexcept
	{
		if (o.data_ == o.inline_) {
			memcpy(inline_, o.inline_, kInlineBytes);
			data_ = inline_;
			cap_  = kInlineBytes;
		} else {
			data_ = o.data_;
			cap_  = o.cap_;
		}
		o.data_ = o.inline_;
		o.cap_  = kInlineBytes;
	}

	EncBuffer& operator=(EncBuffer&& o) noexcept
	{
		if (this == &o) {
			return *this;
		}
		release();
		if (o.data_ == o.inline_) {
			memcpy(inline_, o.inline_, kInlineBytes);
			data_ = inline_;
			cap_  = kInlineBytes;
		} else {
			data_ = o.data_;
			cap_  = o.cap_;
		}
		o.data_ = o.inline_;
		o.cap_  = kInlineBytes;
		return *this;
	}

	std::uint8_t* data() const noexcept { return data_; }
	std::size_t   capacity() const noexcept { return cap_; }

	// Ensures room for `want` bytes, preserving the first `used` of them.
	// Returns false on allocation failure; the buffer then still holds its old contents.
	//
	// Exactly one caller: Edit::reserve, which seals the payload *before* calling this, so the
	// storage abandoned here - the inline array, or the block pool_realloc hands back - never
	// holds cleartext.  Adding a second caller would silently undo that.
	bool reserve(std::size_t used, std::size_t want) noexcept
	{
		if (want <= cap_) {
			return true;
		}
		if (data_ == inline_) {
			void* np = pool_alloc(want);
			if (np == nullptr) {
				return false;
			}
			if (used != 0) {
				memcpy(np, inline_, used);
			}
			data_ = static_cast<std::uint8_t*>(np);
			cap_  = want;
			return true;
		}
		void* np = pool_realloc(data_, cap_, want);
		if (np == nullptr) {
			return false;
		}
		data_ = static_cast<std::uint8_t*>(np);
		cap_  = want;
		return true;
	}

	// Drops the pool block (if any) and returns to inline storage.
	void release() noexcept
	{
		if (data_ != inline_) {
			pool_free(data_);
			data_ = inline_;
		}
		cap_ = kInlineBytes;
	}

private:
	alignas(16) std::uint8_t inline_[kInlineBytes];
	std::uint8_t*            data_;
	std::size_t              cap_;
};

} // namespace ac::detail
