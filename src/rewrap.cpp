#include "rewrap.h"

#include "../include/hkdfguard.h"
#include "dek_age.h"        // EnforceMaxAge
#include "event_log.h"      // LogDekRewrapped
#include "hkdf_errors.h"
#include "policy.h"         // LoadPayloadAgePolicy, LoadSessionPolicy
#include "reveal_core.h"    // UnwrapCore, RequirePayloadVersion
#include "reveal_staging.h" // Staging, kRevealStagingBytes
#include "secure_pages.h"   // SecurePages
#include "wall_clock.h"     // WallClockNow

#include <climits>
#include <cstring>
#include <optional>

namespace hkdfguard {
    RewrapResult RewrapCore(const std::string &normalized_service, std::span<const uint8_t> payload,
                            std::span<uint8_t, kTotalLen> out, const std::wstring *key_file) {
        // 4. Structure, before any policy read or provider: the checks
        // hkdfguard_unwrap_dek's parse makes, with its codes.
        if (payload.size() > static_cast<size_t>(INT_MAX)) {
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_MALFORMED, "payload too long");
        }
        (void)ParseWrappedDek(payload.data(), static_cast<int32_t>(payload.size()));

        // 5. The policy: the age limits, and whether the DEK's pages must be
        // locked (SessionRequireLockedMemory, as for a session's keys).
        const std::optional<PayloadAgePolicy> age = LoadPayloadAgePolicy();
        const std::optional<SessionPolicy> session = LoadSessionPolicy();
        if (!age.has_value() || !session.has_value()) {
            throw HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID, "policy invalid");
        }

        // 6. The unwrap, on the protected reveal path (spec 7.4): the DEK
        // and every transient secret in locked, dump-excluded pages between
        // guard pages, wiped and freed when `pages` goes out of scope.
        SecurePages pages = SecurePages::Allocate(HKDFGUARD_DEK_LEN + kRevealStagingBytes,
                                                  session->require_locked_memory);
        const std::span<uint8_t> memory = pages.bytes();
        const std::span<uint8_t, HKDFGUARD_DEK_LEN> dek(memory.data(), HKDFGUARD_DEK_LEN);
        RewrapResult result;
        uint64_t dek_created_at = 0;
        {
            Staging staging(memory.subspan(HKDFGUARD_DEK_LEN, kRevealStagingBytes));
            const ParsedWrappedDek parsed = UnwrapCore(normalized_service, payload, staging, dek);
            dek_created_at = parsed.dek_created_at; // authenticated: read only after the tag check
            std::memcpy(result.old_fingerprint, parsed.fingerprint, kFingerprintLen);
        } // the staging is wiped here

        // 7. The age: PayloadMaxAgeSeconds and the future-date rule. The
        // encrypt limit doesn't apply: re-wrapping isn't encrypting.
        EnforceMaxAge(*age, dek_created_at, WallClockNow(),
                      AgeSubject{AuditOp::Rewrap, normalized_service, payload.data(), payload.size(), {}});

        // 8. The wrap, under the current KEK, with the original's time.
        result.wrapped = WrapPayload(RequirePayloadVersion(), normalized_service,
                                     std::span<const uint8_t, HKDFGUARD_DEK_LEN>(dek), dek_created_at, out);
        pages.Release(); // 9. the DEK is wiped before anything else happens

        LogDekRewrapped(normalized_service, payload.data(), payload.size(), out.data(), out.size(),
                        result.old_fingerprint, result.wrapped.fingerprint, result.wrapped.provider_type,
                        dek_created_at, key_file);
        return result;
    }
} // namespace hkdfguard
