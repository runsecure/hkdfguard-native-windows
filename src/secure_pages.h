#pragma once

// Protected pages for key material that outlives a call: an encrypt/decrypt
// session's DEK, K_chacha, its staging region and its CNG key objects
// (docs/specs/aead-sessions-v1.md section 7.2). One allocation is:
//
//   [PAGE_NOACCESS guard] [committed PAGE_READWRITE pages] [PAGE_NOACCESS guard]
//
// The inner pages are VirtualLock'ed into the working set, so they are
// never paged out (hibernation can still write them to disk), and registered with WerRegisterExcludedMemoryBlock, so Windows
// Error Reporting leaves them out of the dumps it collects. A dump taken by
// another tool (MiniDumpWriteDump, a debugger) is not covered:
// hkdfguard_harden_process's DACL is what keeps other accounts from taking
// one. Release is SecureZeroMemory, then VirtualUnlock,
// WerUnregisterExcludedMemoryBlock and VirtualFree.
//
// This never raises the process's working-set limits
// (SetProcessWorkingSetSize): that is the host's decision (spec 7.2). A
// VirtualLock that fails because the minimum working set is too small
// follows `require_locked`.

#include <cstddef>
#include <cstdint>
#include <span>

namespace hkdfguard {
    // Event 1008's memory_protection bits (spec section 10). 0x04 (no-fork)
    // has no Windows meaning, and 0x08 (isolated: a VBS enclave) is
    // milestone 2; neither is ever set here.
    constexpr uint32_t kMemProtLocked = 0x01;
    constexpr uint32_t kMemProtNoDump = 0x02;
    constexpr uint32_t kMemProtGuardPages = 0x10;

    class SecurePages {
    public:
        SecurePages() noexcept = default;

        // Reserves and commits at least `bytes` (rounded up to whole pages)
        // between two guard pages, zeroed. Throws
        // HkdfGuardError(HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED) if the pages
        // can't be locked and `require_locked` is true; with it false they
        // are kept unlocked and protection() lacks kMemProtLocked. Throws
        // HKDFGUARD_ERR_INTERNAL_ERROR if the memory can't be had at all. A
        // failed dump exclusion only clears kMemProtNoDump: the spec makes
        // it a SHOULD on Windows.
        static SecurePages Allocate(size_t bytes, bool require_locked);

        ~SecurePages() { Release(); }
        SecurePages(const SecurePages &) = delete;
        SecurePages &operator=(const SecurePages &) = delete;
        SecurePages(SecurePages &&other) noexcept;
        SecurePages &operator=(SecurePages &&other) noexcept;

        // The usable (inner) pages; empty for a default-constructed object.
        [[nodiscard]] std::span<uint8_t> bytes() const noexcept { return {inner_, inner_len_}; }

        // The kMemProt* bits this allocation actually got.
        [[nodiscard]] uint32_t protection() const noexcept { return protection_; }

        // GetLastError from the VirtualLock that failed, for event 1012; 0
        // when the pages are locked.
        [[nodiscard]] unsigned long lock_error() const noexcept { return lock_error_; }

        // Whether [address, address + length) lies wholly inside the inner
        // pages.
        [[nodiscard]] bool Contains(const void *address, size_t length) const noexcept;

        // Wipes and frees the pages now; the object is left empty.
        void Release() noexcept;

    private:
        uint8_t *reservation_ = nullptr; // start of the leading guard page
        uint8_t *inner_ = nullptr;
        size_t inner_len_ = 0;
        uint32_t protection_ = 0;
        unsigned long lock_error_ = 0;
    };

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seam (spec section 11.3), compiled only with
    // HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE, never into HkdfGuard.dll: while
    // set, VirtualLock is treated as having failed, as it does when the
    // process's minimum working set is too small. Process-wide.
    void SetTestVirtualLockFault(bool fail);
#endif
} // namespace hkdfguard
