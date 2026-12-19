#include "secure_pages.h"
#include "hkdf_errors.h"

#include <windows.h>
#include <werapi.h> // WerRegisterExcludedMemoryBlock

#include <atomic>
#include <utility> // std::exchange

namespace hkdfguard {
    namespace {
        size_t PageSize() noexcept {
            SYSTEM_INFO info{};
            GetSystemInfo(&info);
            return info.dwPageSize;
        }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::atomic<bool> g_test_virtual_lock_fault{false};
#endif

        bool LockPages(void *address, size_t length) noexcept {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
            if (g_test_virtual_lock_fault.load()) {
                SetLastError(ERROR_WORKING_SET_QUOTA);
                return false;
            }
#endif
            return VirtualLock(address, length) != FALSE;
        }
    } // namespace

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestVirtualLockFault(bool fail) {
        g_test_virtual_lock_fault.store(fail);
    }
#endif

    SecurePages SecurePages::Allocate(size_t bytes, bool require_locked) {
        const size_t page = PageSize();
        if (bytes == 0 || bytes > (SIZE_MAX / 2) - 2 * page) {
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "protected allocation size out of range");
        }
        const size_t inner_len = (bytes + page - 1) / page * page;

        SecurePages pages;
        // Reserve the whole range, guard pages included, with no access:
        // only the inner pages are then committed, so the guard pages stay
        // reserved-but-uncommitted and any touch of them faults. An overrun
        // off either end of the region stops there instead of reaching
        // whatever the heap put next to it.
        pages.reservation_ =
            static_cast<uint8_t *>(VirtualAlloc(nullptr, inner_len + 2 * page, MEM_RESERVE, PAGE_NOACCESS));
        if (pages.reservation_ == nullptr) {
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "VirtualAlloc(MEM_RESERVE) failed");
        }
        pages.inner_ = static_cast<uint8_t *>(
            VirtualAlloc(pages.reservation_ + page, inner_len, MEM_COMMIT, PAGE_READWRITE));
        if (pages.inner_ == nullptr) {
            // Release() frees the reservation.
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "VirtualAlloc(MEM_COMMIT) failed");
        }
        pages.inner_len_ = inner_len;
        pages.protection_ = kMemProtGuardPages;

        // Locked into the working set: never paged out. VirtualLock counts
        // against the process's minimum working set, which is small by
        // default; raising it is the host's decision (docs/admin-guide.md),
        // never this library's.
        if (LockPages(pages.inner_, inner_len)) {
            pages.protection_ |= kMemProtLocked;
        } else {
            pages.lock_error_ = GetLastError();
            if (require_locked) {
                throw HkdfGuardError(HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED, "VirtualLock failed");
            }
        }

        // Kept out of the dumps Windows Error Reporting collects.
        if (SUCCEEDED(WerRegisterExcludedMemoryBlock(pages.inner_, static_cast<DWORD>(inner_len)))) {
            pages.protection_ |= kMemProtNoDump;
        }
        return pages;
    }

    SecurePages::SecurePages(SecurePages &&other) noexcept
        : reservation_(std::exchange(other.reservation_, nullptr)),
          inner_(std::exchange(other.inner_, nullptr)),
          inner_len_(std::exchange(other.inner_len_, 0)),
          protection_(std::exchange(other.protection_, 0)),
          lock_error_(std::exchange(other.lock_error_, 0)) {}

    SecurePages &SecurePages::operator=(SecurePages &&other) noexcept {
        if (this != &other) {
            Release();
            reservation_ = std::exchange(other.reservation_, nullptr);
            inner_ = std::exchange(other.inner_, nullptr);
            inner_len_ = std::exchange(other.inner_len_, 0);
            protection_ = std::exchange(other.protection_, 0);
            lock_error_ = std::exchange(other.lock_error_, 0);
        }
        return *this;
    }

    bool SecurePages::Contains(const void *address, size_t length) const noexcept {
        const auto begin = reinterpret_cast<uintptr_t>(inner_);
        const auto p = reinterpret_cast<uintptr_t>(address);
        return inner_ != nullptr && p >= begin && length <= inner_len_ && p - begin <= inner_len_ - length;
    }

    void SecurePages::Release() noexcept {
        if (inner_ != nullptr) {
            // Wiped while still committed and locked, so the zeroing is what
            // the pages last hold, then unlocked and released.
            SecureZeroMemory(inner_, inner_len_);
            if ((protection_ & kMemProtLocked) != 0) {
                VirtualUnlock(inner_, inner_len_);
            }
            if ((protection_ & kMemProtNoDump) != 0) {
                WerUnregisterExcludedMemoryBlock(inner_);
            }
        }
        if (reservation_ != nullptr) {
            VirtualFree(reservation_, 0, MEM_RELEASE);
        }
        reservation_ = nullptr;
        inner_ = nullptr;
        inner_len_ = 0;
        protection_ = 0;
        lock_error_ = 0;
    }
} // namespace hkdfguard

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(secure_pages)
#endif
