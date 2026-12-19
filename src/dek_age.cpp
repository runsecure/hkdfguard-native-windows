#include "dek_age.h"

#include "../include/hkdfguard.h"
#include "hkdf_errors.h"

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstring>
#include <set>

namespace hkdfguard {
    namespace {
        // (SHA-256 of the payload, limit): the 2014s already written. Bounded:
        // past kMaxNotes distinct payloads a process stops writing new ones
        // rather than grow without end.
        using NoteKey = std::array<uint8_t, 33>;
        constexpr size_t kMaxNotes = 65536;

        // An SRWLOCK has no destructor: nothing runs at DLL detach.
        SRWLOCK g_notes_lock = SRWLOCK_INIT;

        class NotesGuard {
        public:
            NotesGuard() noexcept { AcquireSRWLockExclusive(&g_notes_lock); }
            ~NotesGuard() { ReleaseSRWLockExclusive(&g_notes_lock); }
            NotesGuard(const NotesGuard &) = delete;
            NotesGuard &operator=(const NotesGuard &) = delete;
            NotesGuard(NotesGuard &&) = delete;
            NotesGuard &operator=(NotesGuard &&) = delete;
        };

        std::set<NoteKey> &Notes() {
            static auto *notes = new std::set<NoteKey>();
            return *notes;
        }

        bool PayloadHash(const uint8_t *payload, size_t len, uint8_t (&digest)[32]) noexcept {
            return BCRYPT_SUCCESS(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(payload),
                                             static_cast<ULONG>(len), digest, sizeof(digest)));
        }

        std::wstring HexOf(const uint8_t *bytes, size_t len) {
            static const wchar_t kDigits[] = L"0123456789abcdef";
            std::wstring out;
            out.reserve(len * 2);
            for (size_t i = 0; i < len; ++i) {
                out.push_back(kDigits[bytes[i] >> 4]);
                out.push_back(kDigits[bytes[i] & 0x0F]);
            }
            return out;
        }

        uint64_t SaturatingAdd(uint64_t a, uint64_t b) noexcept {
            return a > kNoDeadline - b ? kNoDeadline : a + b;
        }
    } // namespace

    DekDeadlines ComputeDeadlines(const PayloadAgePolicy &policy, uint64_t dek_created_at) noexcept {
        DekDeadlines deadlines;
        if (policy.encrypt_max_age_seconds.has_value()) {
            deadlines.encrypt = SaturatingAdd(dek_created_at, *policy.encrypt_max_age_seconds);
        }
        if (policy.max_age_seconds.has_value()) {
            deadlines.use = SaturatingAdd(dek_created_at, *policy.max_age_seconds);
        }
        return deadlines;
    }

    void NoteAgeLimit(const AgeSubject &subject, uint64_t dek_created_at, AgeLimit limit, bool future) noexcept {
        try {
            uint8_t digest[32] = {};
            if (subject.payload == nullptr || !PayloadHash(subject.payload, subject.payload_len, digest)) {
                return;
            }
            NoteKey key{};
            std::memcpy(key.data(), digest, sizeof(digest));
            key[32] = limit == AgeLimit::Encrypt ? 0 : 1;
            {
                const NotesGuard lock;
                if (Notes().contains(key) || Notes().size() >= kMaxNotes) {
                    return;
                }
                Notes().insert(key);
            }
            const std::wstring fields = subject.source_fields.empty()
                                            ? L"payload_sha256=" + HexOf(digest, sizeof(digest))
                                            : std::wstring(subject.source_fields);
            LogDekAgeLimit(subject.op, std::string(subject.service), fields, dek_created_at,
                           limit == AgeLimit::Encrypt ? L"encrypt" : L"max", future);
        } catch (...) {
            // best-effort, as every audit record
        }
    }

    void EnforceMaxAge(const PayloadAgePolicy &policy, uint64_t dek_created_at, uint64_t now,
                       const AgeSubject &subject) {
        if (!policy.any()) {
            return; // recorded and reported, never checked
        }
        if (dek_created_at > SaturatingAdd(now, kFutureToleranceSeconds)) {
            NoteAgeLimit(subject, dek_created_at, AgeLimit::Max, true);
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_EXPIRED,
                                 "the payload's dek_created_at is more than 300 seconds in the future");
        }
        if (now > ComputeDeadlines(policy, dek_created_at).use) {
            NoteAgeLimit(subject, dek_created_at, AgeLimit::Max, false);
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_EXPIRED, "the DEK is older than PayloadMaxAgeSeconds");
        }
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void TestResetAgeLimitNotes() noexcept {
        const NotesGuard lock;
        Notes().clear();
    }
#endif
} // namespace hkdfguard

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(dek_age)
#endif
