// Runtime cipher for ACString's storage buffer.
//
// The compile-time xorstr layer only protects literals; every ACString instance keeps its
// bytes under a per-instance runtime key that is rotated on every re-seal (see state.h).
// The block cipher here is deliberately the same shape as xorstr's SSE2 branch: XOR the
// buffer with a constant keystream derived from the key, 16 bytes at a time.
#pragma once

#include "ac/detail/port.h"

namespace ac::detail {

// Monotonic counter mixed with the cycle counter - unique per call without needing any
// runtime state beyond one integer.  Never returns 0, so "key == 0 means plaintext" cannot
// be reached.
inline std::uint64_t next_key() noexcept
{
	static volatile long long s_counter = 0;
	const std::uint64_t       c = static_cast<std::uint64_t>(::_InterlockedIncrement64(&s_counter));
	std::uint64_t             h = static_cast<std::uint64_t>(::__rdtsc()) ^ (c * 0x9E3779B97F4A7C15ull);
	h ^= h >> 33;
	h *= 0xFF51AFD7ED558CCDull;
	h ^= h >> 33;
	return h != 0 ? h : 0xA5A5A5A5A5A5A5A5ull;
}

// In-place XOR of `bytes` bytes; self-inverse, so encryption and decryption are one call.
// Unaligned SSE2 loads/stores are used unconditionally: the buffer may be an inline array,
// a pool block (16-byte aligned by the allocator, but not by contract), or a shifted
// pointer inside such a block.
inline void xor_bytes(void* data, std::size_t bytes, std::uint64_t key) noexcept
{
	auto* const         p  = static_cast<std::uint8_t*>(data);
	// Arbitrary fixed domain separators; they only have to be non-zero so that a non-zero
	// key always yields a non-zero keystream.
	const std::uint64_t k0 = key ^ 0x4D4F53544552494Bull;
	const std::uint64_t k1 = key ^ 0x414320537472696Eu;
	const __m128i       k  = _mm_set_epi64x(static_cast<long long>(k1), static_cast<long long>(k0));

	std::size_t i = 0;
	for (; i + 16 <= bytes; i += 16) {
		_mm_storeu_si128(reinterpret_cast<__m128i*>(p + i),
		                 _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i)), k));
	}
	for (; i < bytes; ++i) {
		const std::uint64_t w = ((i & 15) < 8) ? k0 : k1;
		p[i] ^= static_cast<std::uint8_t>(w >> ((i & 7) * 8));
	}
}

} // namespace ac::detail
