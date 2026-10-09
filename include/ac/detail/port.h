// Platform layer for ACString.
//
// Two build flavours:
//   AC_BUILD_KERNEL  - WDM driver built on Musa.Runtime (kernel-mode MSVC runtime).
//   (default)        - user-mode console build, used as the executable proof of behaviour.
//
// Both flavours share every other header verbatim; only allocation and the logging
// sink differ.  AC_BUILD_KERNEL also selects the kernel headers (ntddk.h + Musa kmalloc.h).
#pragma once

#if defined(AC_BUILD_KERNEL)

#  include <ntddk.h>
#  include "kmalloc.h" // Musa.Runtime package (Musa_Runtime_Include is on IncludePath)

// Log lines carry their own "[ACString] " prefix in the format string so the macro
// needs no __VA_ARGS__ trickery.
#  define AC_LOG(...) ::DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, __VA_ARGS__)
#  define AC_ASSERT(expr) NT_ASSERT(expr)

#else // !AC_BUILD_KERNEL

#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <winternl.h>
#  include <cassert>
#  include <cstdio>
#  include <cstring>
#  define AC_LOG(...) std::printf(__VA_ARGS__)
#  define AC_ASSERT(expr) assert(expr)

#endif // AC_BUILD_KERNEL

#include <intrin.h>
#include <immintrin.h>

#include <cstddef>
#include <cstdint>
#include <string>

namespace ac::detail {

// Non-paged allocations tagged 'ACSb' (tag byte order in a pool dump reads "bSCA").
// ExAllocatePool2 is the non-deprecated API and also zero-initialises the block.
inline void* pool_alloc(std::size_t bytes) noexcept
{
#if defined(AC_BUILD_KERNEL)
	return ::ExAllocatePool2(POOL_FLAG_NON_PAGED, bytes, 'ACSb');
#else
	return ::HeapAlloc(::GetProcessHeap(), 0, bytes);
#endif
}

inline void pool_free(void* p) noexcept
{
	if (p == nullptr) {
		return;
	}
#if defined(AC_BUILD_KERNEL)
	::ExFreePoolWithTag(p, 'ACSb');
#else
	::HeapFree(::GetProcessHeap(), 0, p);
#endif
}

// Frees a block that currently holds plaintext, erasing it first.  A plain memset would be
// removable by the optimiser; RtlSecureZeroMemory is not.  Payload buffers never need this -
// they are ciphertext by the time they are freed - but conversion scratch buffers and the
// exported NT strings do, otherwise a kernel caller can recover the cleartext from a
// recycled non-paged pool block.
inline void pool_free_scrubbed(void* p, std::size_t bytes) noexcept
{
	if (p == nullptr) {
		return;
	}
	RtlSecureZeroMemory(p, bytes);
	pool_free(p);
}

// Grow/shrink copy.  User mode deliberately uses alloc+copy+free instead of HeapReAlloc:
// HeapReAlloc makes no promise about shrinking in place, and the kernel-side krealloc this
// mirrors always copies.
inline void* pool_realloc(void* p, std::size_t old_bytes, std::size_t new_bytes) noexcept
{
#if defined(AC_BUILD_KERNEL)
	return ::krealloc(p, old_bytes, new_bytes, NonPagedPool, 'ACSb');
#else
	void* np = pool_alloc(new_bytes);
	if (np == nullptr) {
		return nullptr;
	}
	if (p != nullptr) {
		memcpy(np, p, old_bytes < new_bytes ? old_bytes : new_bytes);
		pool_free(p);
	}
	return np;
#endif
}

inline void ac_assert(bool ok) noexcept
{
	AC_ASSERT(ok);
#if defined(AC_BUILD_KERNEL)
	UNREFERENCED_PARAMETER(ok);
#else
	(void)ok;
#endif
}

} // namespace ac::detail
