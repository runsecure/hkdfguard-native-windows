// The boundary between the public C ABI (hkdfguard.h) and the internal C++
// implementation: validates arguments, calls the internal helpers in the
// required order, and translates exceptions into the ABI's integer status
// codes. No cryptography is implemented directly here.
#include "../include/hkdfguard.h"

#include "aes_gcm.h"
#include "ecdh_hkdf.h"
#include "hkdf_errors.h"
#include "event_log.h"
#include "policy.h" // LoadAuditUnwrapSuccess, LoadPayloadVersionPolicy, SecurityModel
#include "process_hardening.h" // HardenProcess - hkdfguard_harden_process's implementation
#include "kek_store.h" // the version 1 KEK
#include "kek_v2.h"    // the version 2 KEK
#include "aead.h"     // EncryptImpl, DecryptImpl - hkdfguard_encrypt / hkdfguard_decrypt
#include "key_file.h" // ReadWrappedKeyFile - hkdfguard_open_file's implementation
#include "reveal_core.h"    // UnwrapCore, RequirePayloadVersion - shared with encrypt/decrypt sessions
#include "reveal_staging.h" // StackStaging, kRevealStagingBytes
#include "secure_buffer.h"
#include "secure_pages.h"   // SecurePages - hkdfguard_generate_and_wrap_dek's DEK
#include "service_name.h"   // NormalizeService, RequireSecretName, ServiceToWide
#include "wire_format.h"
#include "wrap_core.h"      // WrapPayload, WrapSecretBlock - shared with hkdfguard.exe's envelope path
#include "dek_age.h"        // EnforceMaxAge - hkdfguard_unwrap_dek's age limit
#include "rewrap.h"         // RewrapCore - hkdfguard_rewrap_dek, shared with hkdfguard.exe rewrap
#include "wall_clock.h"     // FirstWrapTime, WallClockNow
#include "stack_scrub.h"    // WithStackScrubbed - after wrap and unwrap, as delivery

// bcrypt.h: BCryptGenRandom for hkdfguard_generate_and_wrap_dek's new DEK.
#include <windows.h>
#include <bcrypt.h>
#include <sddl.h> // ConvertStringSidToSidA - hkdfguard_key_file_principal_trusted
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility> // std::forward

using namespace hkdfguard;

static_assert(HKDFGUARD_SECRET_MAX_LEN == kSecretMaxLen && HKDFGUARD_SECRET_NAME_MAX_LEN == kMaxSecretNameLen &&
              HKDFGUARD_SECRET_WRAPPED_MAX_LEN == kSecretTotalLen);

namespace {
    // Serializes every setup call (hkdfguard_create_kek,
    // hkdfguard_kek_exists) so that, with the floor in GatedSetup, their
    // combined rate is capped at one per LoadSetupMinDelayMs() however many
    // threads call in.
    std::mutex g_setup_gate;

    // How many setup calls this process has made. They're meant to happen
    // once per application startup, so a count well beyond that is the
    // signature of a caller looping on them.
    std::atomic<unsigned long> g_setup_calls{0};

    // Setup-call count past which event 2007 is logged (once). Generous
    // enough for a multi-service application's genuine startup, small
    // enough that a hot loop trips it within seconds.
    constexpr unsigned long kSetupCallsWarnAt = 10;

    // Runs `f` - the provider-touching part of a setup call - serialized
    // against every other setup call, and doesn't return (or let `f`'s
    // exception out) until at least LoadSetupMinDelayMs() has passed since
    // it was entered, whatever `f` did and however fast. Callers validate
    // their arguments first, so a bad pointer or service name still fails
    // at once; only calls that would reach a provider pay the floor.
    //
    // Why: create_kek and kek_exists each open a fresh key storage provider
    // handle (and on the TPM, a PCP session), so a buggy or hot-looping
    // caller could otherwise drive the TPM as fast as it can call. The
    // floor is about load, not secrecy: hkdfguard_wrap_dek, the hot path,
    // is not slowed, and answers KEK_NOT_FOUND at once for a service with
    // no KEK.
    template <typename F>
    void GatedSetup(F &&f) {
        std::scoped_lock serialized(g_setup_gate);
        const auto entered = std::chrono::steady_clock::now();
        const unsigned long floor_ms = LoadSetupMinDelayMs();

        // Waits out the rest of the floor on every way out of this
        // function, a throw from `f` included.
        struct Floor {
            explicit Floor(std::chrono::steady_clock::time_point u) : until(u) {}
            Floor(const Floor &) = delete;
            Floor &operator=(const Floor &) = delete;
            Floor(Floor &&) = delete;
            Floor &operator=(Floor &&) = delete;
            std::chrono::steady_clock::time_point until;
            ~Floor() {
                for (auto now = std::chrono::steady_clock::now(); now < until;
                     now = std::chrono::steady_clock::now()) {
                    auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(until - now).count();
                    Sleep(static_cast<DWORD>(remaining > 0 ? remaining : 1));
                }
            }
        } floor{entered + std::chrono::milliseconds(floor_ms)};

        const unsigned long count = g_setup_calls.fetch_add(1) + 1;
        if (count == kSetupCallsWarnAt + 1) {
            LogSetupCallsExceeded(kSetupCallsWarnAt, floor_ms);
        }

        std::forward<F>(f)();
    }


    // The caller's service, copied once at the ABI boundary: every later
    // read - the call's own and its audit event's - is of this copy, so a
    // caller changing its buffer meanwhile can't make the event name
    // another service than the one used. At most kMaxServiceLen + 1
    // characters are copied, so a name too long stays too long. A null
    // service stays null. Never throws.
    class ServiceArg {
    public:
        explicit ServiceArg(const char *service) noexcept : null_(service == nullptr) {
            if (!null_) {
                const size_t len = strnlen(service, kMaxServiceLen + 1);
                std::memcpy(copy_, service, len);
                copy_[len] = '\0';
            }
        }
        ServiceArg(const ServiceArg &) = delete;
        ServiceArg &operator=(const ServiceArg &) = delete;
        ServiceArg(ServiceArg &&) = delete;
        ServiceArg &operator=(ServiceArg &&) = delete;
        ~ServiceArg() = default;
        [[nodiscard]] const char *get() const noexcept { return null_ ? nullptr : copy_; }

    private:
        bool null_;
        char copy_[kMaxServiceLen + 2] = {};
    };

    // Records a failed call in the event log (see event_log.h for which codes
    // produce an event) and hands `code` straight back, so every ABI entry
    // point can write `return Audit(op, service, code);` on its failure
    // paths without the logging ever changing what the caller receives.
    // The service is logged in its normalized form; a service argument that
    // doesn't even validate is logged as "(invalid service name)" rather
    // than echoed, so nothing but the restricted charset reaches the log.
    int32_t Audit(AuditOp op, const char *service, int32_t code) noexcept {
        std::string loggable;
        try {
            loggable = NormalizeService(service);
        } catch (...) {
            loggable.clear();
        }
        LogOperationFailure(op, loggable, code);
        return code;
    }

    // Convenience wrapper for callers (hkdfguard_kek_exists, hkdfguard_create_kek)
    // that only need the normalized wide key-name form, not the normalized
    // narrow form WrapDekCore/hkdfguard_unwrap_dek also need for HKDF's info.
    std::wstring ValidateAndConvertService(const char *service) {
        return ServiceToWide(NormalizeService(service));
    }

    // The wrap sequence shared by hkdfguard_wrap_dek (caller-supplied DEK)
    // and hkdfguard_generate_and_wrap_dek (freshly generated DEK). Returns
    // argument/buffer status codes directly and throws HkdfGuardError for
    // everything else; callers catch. `op` only labels the success audit
    // event (Wrap vs GenerateAndWrap).
    int32_t WrapDekCore(
        AuditOp op, const char *service, const uint8_t *dek, int32_t dek_len, uint8_t *out, int32_t *out_len) {
        // Argument checks follow the Linux build's order, so the same mistake
        // gets the same code on both. `out` is checked later: it may be NULL
        // for a size probe.
        if (dek == nullptr || out_len == nullptr) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT;
        }
        if (dek_len != HKDFGUARD_DEK_LEN) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT;
        }
        // In: the caller's buffer capacity (see hkdfguard.h's in/out note).
        const int32_t capacity = *out_len;
        if (capacity < 0) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT; // a negative capacity makes no sense
        }

        std::string normalized_service = NormalizeService(service);

        // Buffer checks, before any provider work: a size probe (NULL `out`,
        // capacity 0) or a buffer that could never hold the result costs no
        // TPM round trip. The required size is reported back through
        // *out_len, so a caller can allocate exactly that and retry (the
        // CLI's WrapDek does).
        if (out == nullptr && capacity > 0) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT; // a declared capacity with nowhere to write
        }
        if (capacity < HKDFGUARD_WRAPPED_MAX_LEN) {
            *out_len = HKDFGUARD_WRAPPED_MAX_LEN;
            return HKDFGUARD_ERR_BUFFER_TOO_SMALL;
        }

        // The payload version this host writes (ClassicalMode), then the wrap
        // itself (wrap_core.h) - the same code hkdfguard.exe's envelope path
        // runs - straight into the caller's buffer.
        // A first wrap: stamped with the wall clock, which must be set.
        // Into a buffer of this call's own, hashed for the event, then copied
        // out: the event hashes exactly the payload this call produced,
        // whatever the caller does to `out` meanwhile.
        // The stack CNG used below this frame is scrubbed afterwards, as
        // delivery does (stack_scrub.h), on success and failure alike.
        std::array<uint8_t, kTotalLen> payload{};
        const WrapResult wrapped = delivery::WithStackScrubbed([&] {
            return WrapPayload(RequirePayloadVersion(), normalized_service,
                               std::span<const uint8_t, 32>(dek, HKDFGUARD_DEK_LEN), FirstWrapTime(),
                               std::span<uint8_t, kTotalLen>(payload));
        });

        // Audit: who wrapped, for which service, in which version, under
        // which KEK, and a hash of the exact payload produced (public bytes
        // only - see event_log.h).
        LogDekOperation(op, normalized_service, wrapped.provider_type, wrapped.version, wrapped.fingerprint,
                        payload.data(), payload.size());
        std::memcpy(out, payload.data(), payload.size());
        *out_len = static_cast<int32_t>(kTotalLen);
        return HKDFGUARD_OK;
    }

    // hkdfguard_wrap_secret, as WrapDekCore is hkdfguard_wrap_dek: the same
    // checks in the same order, with the secret's name after the service.
    int32_t WrapSecretCore(const char *service, const char *secret_name, const uint8_t *secret, int32_t secret_len,
                           uint8_t *out, int32_t *out_len) {
        if (secret == nullptr || out_len == nullptr) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT;
        }
        if (secret_len < 1 || secret_len > HKDFGUARD_SECRET_MAX_LEN) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT;
        }
        const int32_t capacity = *out_len;
        if (capacity < 0) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT;
        }
        const std::string normalized_service = NormalizeService(service);
        const std::string name = RequireSecretName(secret_name);
        if (out == nullptr && capacity > 0) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT;
        }
        if (capacity < HKDFGUARD_SECRET_WRAPPED_MAX_LEN) {
            *out_len = HKDFGUARD_SECRET_WRAPPED_MAX_LEN;
            return HKDFGUARD_ERR_BUFFER_TOO_SMALL;
        }

        const uint8_t version = RequirePayloadVersion();
        WrapResult wrapped;
        std::array<uint8_t, kSecretTotalLen> payload{}; // as WrapDekCore: hashed, then copied out
        {
            // The padded block: the one copy of the secret made here, wiped
            // as soon as it is wrapped, or if wrapping it throws.
            SecureBuffer<kSecretBlockLen> block;
            FillSecretBlock(std::span(secret, static_cast<size_t>(secret_len)), block.span());
            wrapped = delivery::WithStackScrubbed([&] {
                return WrapSecretBlock(version, normalized_service, name, block.span(), FirstWrapTime(),
                                       std::span<uint8_t, kSecretTotalLen>(payload));
            });
        }
        LogSecretOperation(AuditOp::WrapSecret, normalized_service, name, wrapped.provider_type, wrapped.version,
                           wrapped.fingerprint, payload.data(), payload.size());
        std::memcpy(out, payload.data(), payload.size());
        *out_len = HKDFGUARD_SECRET_WRAPPED_MAX_LEN;
        return HKDFGUARD_OK;
    }

    // A key file refused for a reason that points at tampering (FILE_UNTRUSTED,
    // FILE_MALFORMED, FILE_TOO_SHORT, FILE_TOO_LONG): 2003, for either open
    // call (remediation KEY-10). Never throws, as AuditOutsideRoots.
    void AuditKeyFileRefused(AuditOp op, const char *path, int32_t code) noexcept {
        try {
            std::wstring loggable;
            try {
                loggable = KeyFilePathToWide(path); // already succeeded once to get this far
            } catch (const HkdfGuardError &) {
                loggable = L"(unprintable path)";
            }
            LogKeyFileRefused(op, loggable, code);
        } catch (...) {
            // best-effort, as every audit record: the refusal stands either way
        }
    }

    // A key file outside every root (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS): 2003,
    // for either open call. Never throws: building a string can throw
    // bad_alloc, and an event that can't be built is not written.
    void AuditOutsideRoots(AuditOp op, const char *path) noexcept {
        try {
            std::wstring loggable;
            try {
                loggable = KeyFilePathToWide(path); // already succeeded once to get this far
            } catch (const HkdfGuardError &) {
                loggable = L"(unprintable path)";
            }
            std::wstring roots;
            for (const std::wstring &root : LoadKeyFileRootsPolicy().value_or(std::vector<std::wstring>{})) {
                roots += (roots.empty() ? L"" : L"; ") + root;
            }
            LogKeyFileOutsideRoots(op, loggable, roots);
        } catch (...) {
            // best-effort, as every audit record: the refusal stands either way
        }
    }

} // namespace

// Exported entry points. HKDFGUARD_API is __declspec(dllexport) here because
// CMakeLists.txt defines HKDFGUARD_EXPORTS only for this DLL's sources (see
// hkdfguard.h). Each one catches every exception and returns a status code:
// no C++ exception crosses the ABI.
extern "C" HKDFGUARD_API int hkdfguard_wrap_dek(
    const char *service_arg,
    const uint8_t *dek, int dek_len,
    uint8_t *out, int *out_len) {
    const ServiceArg service_copy(service_arg);
    const char *const service = service_copy.get();
    try {
        return WrapDekCore(AuditOp::Wrap, service, dek, dek_len, out, out_len);
    } catch (const HkdfGuardError &e) {
        // A specific status code from an internal helper: audited if it's
        // one worth logging, then returned to the caller.
        return Audit(AuditOp::Wrap, service, e.code());
    } catch (...) {
        // Anything else (e.g. std::bad_alloc) is INTERNAL_ERROR.
        return Audit(AuditOp::Wrap, service, HKDFGUARD_ERR_INTERNAL_ERROR);
    }
}

extern "C" HKDFGUARD_API int hkdfguard_kek_exists(
    const char *service_arg,
    int *out_exists) {
    const ServiceArg service_copy(service_arg);
    const char *const service = service_copy.get();
    if (out_exists == nullptr) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }

    try {
        std::wstring service_name =
                ValidateAndConvertService(service);

        // Slow on purpose - see GatedSetup. "Exists" and "doesn't exist"
        // take the same time.
        GatedSetup([&] {
            const bool exists = RequirePayloadVersion() == kFormatVersion2 ? V2KekExists(service_name)
                                                                           : KekExists(service_name);
            *out_exists = exists ? 1 : 0;
        });

        return HKDFGUARD_OK;
    } catch (const HkdfGuardError &e) {
        return Audit(AuditOp::KekExists, service, e.code());
    } catch (...) {
        return Audit(AuditOp::KekExists, service, HKDFGUARD_ERR_INTERNAL_ERROR);
    }
}

extern "C" HKDFGUARD_API int hkdfguard_kek_fingerprint(
    const char *service_arg,
    uint8_t *out, int *out_len) {
    const ServiceArg service_copy(service_arg);
    const char *const service = service_copy.get();
    // The same argument order as hkdfguard_wrap_dek: out_len, capacity, the
    // service name, then the buffer - so a size probe touches no provider.
    if (out_len == nullptr) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }
    const int32_t capacity = *out_len;
    if (capacity < 0) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }

    try {
        std::string normalized_service = NormalizeService(service);
        if (out == nullptr && capacity > 0) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT; // a declared capacity with nowhere to write
        }
        if (std::cmp_less(capacity, kFingerprintLen)) {
            *out_len = static_cast<int32_t>(kFingerprintLen);
            return HKDFGUARD_ERR_BUFFER_TOO_SMALL;
        }

        // Exactly the KEK a wrap would use, verified the same way - so the
        // value printed after provisioning is the one stamped into every
        // payload. Not gated: like wrap, it only opens an existing key.
        if (RequirePayloadVersion() == kFormatVersion2) {
            OpenV2KekForWrap(ServiceToWide(normalized_service))->Fingerprint(out);
        } else {
            ResolvedKek kek = OpenKekForWrap(ServiceToWide(normalized_service));
            ComputeKekFingerprint(kek.key.get(), out);
        }
        *out_len = static_cast<int32_t>(kFingerprintLen);
        return HKDFGUARD_OK;
    } catch (const HkdfGuardError &e) {
        return Audit(AuditOp::KekFingerprint, service, e.code());
    } catch (...) {
        return Audit(AuditOp::KekFingerprint, service, HKDFGUARD_ERR_INTERNAL_ERROR);
    }
}

extern "C" HKDFGUARD_API int hkdfguard_create_kek(
    const char *service_arg) {
    const ServiceArg service_copy(service_arg);
    const char *const service = service_copy.get();
    try {
        std::wstring service_name =
                ValidateAndConvertService(service);

        // Who may use the resulting KEK comes from machine policy (see
        // hkdfguard.h and policy.h's LoadKeyUseGroupsPolicy), read and
        // validated inside CreateKek - nothing about access is caller-chosen.
        // The KEK provisioned is the one for this host's payload version.
        // Slow on purpose - see GatedSetup.
        GatedSetup([&] {
            if (RequirePayloadVersion() == kFormatVersion2) {
                CreateV2Kek(service_name);
            } else {
                CreateKek(service_name);
            }
        });

        return HKDFGUARD_OK;
    } catch (const HkdfGuardError &e) {
        return Audit(AuditOp::CreateKek, service, e.code());
    } catch (...) {
        return Audit(AuditOp::CreateKek, service, HKDFGUARD_ERR_INTERNAL_ERROR);
    }
}

extern "C" HKDFGUARD_API int hkdfguard_generate_and_wrap_dek(
    const char *service_arg,
    uint8_t *out, int *out_len) {
    const ServiceArg service_copy(service_arg);
    const char *const service = service_copy.get();
    try {
        // The only copy of the generated plaintext DEK: never returned to
        // the caller (see hkdfguard.h), in locked (where Windows allows),
        // dump-excluded pages between guard pages, as RewrapCore keeps the
        // DEK it re-wraps, and wiped and freed on every exit path, including
        // an exception from WrapDekCore. Locking is best effort here: a
        // first wrap held the DEK in the caller's memory anyway.
        SecurePages pages = SecurePages::Allocate(HKDFGUARD_DEK_LEN, /*require_locked=*/false);
        const std::span<uint8_t, HKDFGUARD_DEK_LEN> dek(pages.bytes().data(), HKDFGUARD_DEK_LEN);

        // The OS CSPRNG, the same source AesGcmEncrypt uses for nonces
        // (see aes_gcm.cpp).
        NTSTATUS status = BCryptGenRandom(
            nullptr, dek.data(), static_cast<ULONG>(HKDFGUARD_DEK_LEN), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!BCRYPT_SUCCESS(status)) {
            return Audit(AuditOp::GenerateAndWrap, service, HKDFGUARD_ERR_CRYPTO_ERROR);
        }

        return WrapDekCore(AuditOp::GenerateAndWrap, service, dek.data(), HKDFGUARD_DEK_LEN, out, out_len);
    } catch (const HkdfGuardError &e) {
        return Audit(AuditOp::GenerateAndWrap, service, e.code());
    } catch (...) {
        return Audit(AuditOp::GenerateAndWrap, service, HKDFGUARD_ERR_INTERNAL_ERROR);
    }
}

extern "C" HKDFGUARD_API int hkdfguard_unwrap_dek(
    const char *service_arg,
    const uint8_t *wrapped, int wrapped_len,
    uint8_t *out, int *out_len) {
    const ServiceArg service_copy(service_arg);
    const char *const service = service_copy.get();
    // Checked first: everything below, including `fail`, reads *out_len.
    if (out_len == nullptr) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }

    // The caller's declared size of `out`, captured before *out_len can be
    // overwritten; `fail` zeroes exactly this many bytes.
    const int32_t capacity = *out_len;
    // On any failure, zero the caller's whole declared buffer and return
    // `code`: AES-GCM decryption can write unauthenticated plaintext into
    // `out` before detecting a tag mismatch, and no stale plaintext may
    // remain.
    auto fail = [&](int32_t code) {
        if (out != nullptr && capacity > 0) {
            SecureZero(out, static_cast<size_t>(capacity));
        }
        return code;
    };

    try {
        // Check order matches the Linux build (arguments, service name,
        // buffer), so the same mistake gets the same code on both.
        if (wrapped == nullptr) {
            return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
        }
        if (wrapped_len < 0 || capacity < 0) {
            return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
        }

        std::string normalized_service = NormalizeService(service);

        // The DEK is always HKDFGUARD_DEK_LEN bytes, so whether it fits is
        // known before the payload is even parsed. Checked before `out`, so
        // a size probe (NULL `out`, capacity 0) gets the required size.
        if (capacity < HKDFGUARD_DEK_LEN) {
            *out_len = HKDFGUARD_DEK_LEN;
            return fail(HKDFGUARD_ERR_BUFFER_TOO_SMALL);
        }
        if (out == nullptr) {
            return fail(HKDFGUARD_ERR_INVALID_ARGUMENT); // a declared capacity with nowhere to write
        }
        // `out` may not overlap `wrapped` (remediation ABI-2): the DEK would
        // be written over the payload it came from. Refused before anything
        // is parsed, with `out` zeroed like every other failure. Windows
        // only: Linux copies the payload and lets such a call succeed.
        // Only a payload of the one valid length is compared: any other
        // length is PAYLOAD_MALFORMED from the length alone, before `out`
        // is written, and a lying length (INT32_MAX) must not turn that
        // into INVALID_ARGUMENT by spanning some unrelated `out`.
        if (wrapped_len == HKDFGUARD_WRAPPED_MAX_LEN) {
            const auto po = reinterpret_cast<uintptr_t>(out);
            const auto pw = reinterpret_cast<uintptr_t>(wrapped);
            if (po < pw + static_cast<size_t>(wrapped_len) && pw < po + static_cast<size_t>(capacity)) {
                return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
            }
        }

        // Everything after the argument checks - parse, the version rule,
        // the KEK and its fingerprint, the wrapping key, the decryption - is
        // the reveal encrypt/decrypt sessions share (reveal_core.h), so both
        // run every check in the same order with the same codes. Its
        // transient secrets go in a staging area on this stack frame, wiped
        // when it returns or throws; the DEK is decrypted straight into the
        // caller's buffer, with no intermediate plaintext copy.
        // The age limits (docs/specs/aead-sessions-v1.md section 17.4) are
        // read first, so an unusable value fails before any provider work.
        const std::optional<PayloadAgePolicy> age = LoadPayloadAgePolicy();
        if (!age.has_value()) {
            return Audit(AuditOp::Unwrap, service, fail(HKDFGUARD_ERR_POLICY_INVALID));
        }

        // The payload as UnwrapCore read and authenticated it: the age check
        // and the audit use its copy, never `wrapped` again (remediation
        // ABI-1, ABI-2).
        // The stack CNG used below this frame is scrubbed afterwards, as
        // delivery does (stack_scrub.h), on success and failure alike.
        RevealedPayload revealed = delivery::WithStackScrubbed([&] {
            StackStaging<kRevealStagingBytes> staging;
            return UnwrapCore(normalized_service, std::span(wrapped, static_cast<size_t>(wrapped_len)), staging.get(),
                              std::span<uint8_t, HKDFGUARD_DEK_LEN>(out, HKDFGUARD_DEK_LEN));
        }); // staging is wiped as the lambda returns, then the stack below it

        // The payload has authenticated, so its dek_created_at is the one
        // it was wrapped with: past PayloadMaxAgeSeconds, or dated ahead
        // while a limit is set, the DEK is refused and `out` zeroed (by
        // `fail`, below). The encrypt limit can't apply here: the library
        // doesn't know what the caller does with the DEK.
        EnforceMaxAge(*age, revealed.dek_created_at, WallClockNow(),
                      AgeSubject{AuditOp::Unwrap, normalized_service, revealed.bytes.data(), revealed.bytes.size(), {}});

        // `out` holds the only copy of the recovered plaintext DEK.
        *out_len = HKDFGUARD_DEK_LEN;

        // Audit: who unwrapped, for which service, under which KEK, and a hash
        // of the exact payload presented - matching the hash its wrap event
        // recorded. Hashes the copy that authenticated, never `out` or the
        // caller's buffer, and names the opened KEK's fingerprint.
        // An administrator can turn this one event off via the
        // AuditUnwrapSuccess policy value (see policy.h), e.g. for a caller
        // that legitimately unwraps often. Unwrap *failures* are logged
        // regardless, in the catch blocks below.
        if (LoadAuditUnwrapSuccess()) {
            LogDekOperation(
                AuditOp::Unwrap, normalized_service, revealed.provider_type, revealed.version,
                revealed.fingerprint.data(), revealed.bytes.data(), revealed.bytes.size());
        }
        return HKDFGUARD_OK;
    } catch (const HkdfGuardError &e) {
        // Includes a tag mismatch (PAYLOAD_AUTH_FAILED from AesGcmDecrypt),
        // after which `out` may hold unauthenticated bytes written by
        // BCryptDecrypt (see aes_gcm.cpp). `fail` zeroes them first, then
        // the event is logged, so the buffer never holds them while the
        // event is written.
        return Audit(AuditOp::Unwrap, service, fail(e.code()));
    } catch (...) {
        return Audit(AuditOp::Unwrap, service, fail(HKDFGUARD_ERR_INTERNAL_ERROR));
    }
}

extern "C" HKDFGUARD_API int hkdfguard_wrap_secret(
    const char *service_arg,
    const char *secret_name,
    const uint8_t *secret, int secret_len,
    uint8_t *out, int *out_len) {
    const ServiceArg service_copy(service_arg);
    const char *const service = service_copy.get();
    try {
        return WrapSecretCore(service, secret_name, secret, secret_len, out, out_len);
    } catch (const HkdfGuardError &e) {
        return Audit(AuditOp::WrapSecret, service, e.code());
    } catch (...) {
        return Audit(AuditOp::WrapSecret, service, HKDFGUARD_ERR_INTERNAL_ERROR);
    }
}

extern "C" HKDFGUARD_API int hkdfguard_unwrap_secret(
    const char *service_arg,
    const char *secret_name,
    const uint8_t *wrapped, int wrapped_len,
    uint8_t *out, int *out_len) {
    const ServiceArg service_copy(service_arg);
    const char *const service = service_copy.get();
    if (out_len == nullptr) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }
    // As hkdfguard_unwrap_dek: on any failure the whole declared capacity of
    // `out` is zeroed, whatever it held.
    const int32_t capacity = *out_len;
    auto fail = [&](int32_t code) {
        if (out != nullptr && capacity > 0) {
            SecureZero(out, static_cast<size_t>(capacity));
        }
        return code;
    };

    try {
        if (wrapped == nullptr || wrapped_len < 0 || capacity < 0) {
            return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
        }
        const std::string normalized_service = NormalizeService(service);
        const std::string name = RequireSecretName(secret_name);
        // The longest secret must fit: how long this one is isn't known
        // until it is decrypted.
        if (capacity < HKDFGUARD_SECRET_MAX_LEN) {
            *out_len = HKDFGUARD_SECRET_MAX_LEN;
            return fail(HKDFGUARD_ERR_BUFFER_TOO_SMALL);
        }
        if (out == nullptr) {
            return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
        }

        // Decrypted into this frame's block, which is wiped on every way
        // out, and copied to the caller only once it has authenticated and
        // is a padded secret. The payload was read once, into `revealed`,
        // before anything is written to `out`, so the two may be the same
        // buffer. No age limit: PayloadMaxAgeSeconds is for DEKs.
        SecureBuffer<kSecretBlockLen> block;
        RevealedSecret revealed;
        {
            StackStaging<kRevealStagingBytes> staging;
            revealed = UnwrapSecretCore(normalized_service, name,
                                        std::span(wrapped, static_cast<size_t>(wrapped_len)), staging.get(),
                                        block.span());
        } // staging is wiped here.
        std::memcpy(out, block.data() + 2, revealed.secret_len);
        *out_len = static_cast<int>(revealed.secret_len);

        if (LoadAuditUnwrapSuccess()) {
            LogSecretOperation(AuditOp::UnwrapSecret, normalized_service, name, revealed.provider_type,
                               revealed.version, revealed.fingerprint.data(), revealed.bytes.data(),
                               revealed.bytes.size());
        }
        return HKDFGUARD_OK;
    } catch (const HkdfGuardError &e) {
        return Audit(AuditOp::UnwrapSecret, service, fail(e.code()));
    } catch (...) {
        return Audit(AuditOp::UnwrapSecret, service, fail(HKDFGUARD_ERR_INTERNAL_ERROR));
    }
}

extern "C" HKDFGUARD_API int hkdfguard_open_file(
    const char *path,
    uint8_t *out, int *out_len) {
    if (out_len == nullptr) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }

    // Same shape as hkdfguard_unwrap_dek: remember the caller's capacity,
    // and on any failure zero that much of `out`, so a rejected file never
    // leaves partial or malformed bytes behind. *out_len is left as the
    // caller set it, as wrap and unwrap do; only BUFFER_TOO_SMALL (the
    // required size) and success (the bytes read) write to it.
    const int32_t capacity = *out_len;
    auto fail = [&](int32_t code) {
        if (out != nullptr && capacity > 0) {
            SecureZero(out, static_cast<size_t>(capacity));
        }
        return code;
    };

    // Audited, as on Linux, are the refusals an administrator needs to hear
    // about: a file that looks like an unwrapped DEK
    // (HKDFGUARD_ERR_FILE_PLAINTEXT_KEY, 2006) - a possible key exposure - and
    // those that point at tampering, 2003: a file outside every key file
    // root, an untrusted file or path, and a file that isn't a well-formed
    // payload (remediation KEY-10). A missing or unreadable file is a setup
    // mistake, reported to the caller alone.
    try {
        // Check order matches the Linux build: capacity, then the path (null, empty,
        // too long or not UTF-8), then the buffer - all before anything is
        // opened, so a size probe (NULL `out`, capacity 0) touches no file.
        if (capacity < 0) {
            return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
        }
        if (path == nullptr) {
            return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
        }
        KeyFilePathToWide(path); // throws HKDFGUARD_ERR_INVALID_ARGUMENT
        if (capacity < HKDFGUARD_WRAPPED_MAX_LEN) {
            *out_len = HKDFGUARD_WRAPPED_MAX_LEN;
            return fail(HKDFGUARD_ERR_BUFFER_TOO_SMALL);
        }
        if (out == nullptr) {
            return fail(HKDFGUARD_ERR_INVALID_ARGUMENT); // a declared capacity with nowhere to write
        }

        ReadWrappedKeyFile(path, out);
        *out_len = HKDFGUARD_WRAPPED_MAX_LEN;
        return HKDFGUARD_OK;
    } catch (const HkdfGuardError &e) {
        // Zero first, log second, as hkdfguard_unwrap_dek does.
        const int32_t code = fail(e.code());
        if (code == HKDFGUARD_ERR_FILE_PLAINTEXT_KEY) {
            // Its own try: building either string can throw bad_alloc, and
            // nothing may leave this extern "C" function (remediation
            // ABI-3). An event that can't be built is not written; the
            // code is still returned.
            try {
                std::wstring loggable;
                try {
                    loggable = KeyFilePathToWide(path); // already succeeded once to get this far
                } catch (const HkdfGuardError &) {
                    loggable = L"(unprintable path)";
                }
                LogPlaintextKeyFile(loggable);
            } catch (...) {
                // best-effort, as every audit record: the refusal stands either way
            }
        } else if (code == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS) {
            AuditOutsideRoots(AuditOp::OpenFile, path);
        } else {
            AuditKeyFileRefused(AuditOp::OpenFile, path, code); // writes only for the tampering codes
        }
        return code;
    } catch (...) {
        return fail(HKDFGUARD_ERR_INTERNAL_ERROR);
    }
}

extern "C" HKDFGUARD_API int hkdfguard_open_secret_file(
    const char *path,
    uint8_t *out, int *out_len) {
    if (out_len == nullptr) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }
    // hkdfguard_open_file's shape and order of checks, throughout.
    const int32_t capacity = *out_len;
    auto fail = [&](int32_t code) {
        if (out != nullptr && capacity > 0) {
            SecureZero(out, static_cast<size_t>(capacity));
        }
        return code;
    };
    try {
        if (capacity < 0 || path == nullptr) {
            return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
        }
        KeyFilePathToWide(path); // throws HKDFGUARD_ERR_INVALID_ARGUMENT
        if (capacity < HKDFGUARD_SECRET_WRAPPED_MAX_LEN) {
            *out_len = HKDFGUARD_SECRET_WRAPPED_MAX_LEN;
            return fail(HKDFGUARD_ERR_BUFFER_TOO_SMALL);
        }
        if (out == nullptr) {
            return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
        }
        ReadWrappedSecretFile(path, out);
        *out_len = HKDFGUARD_SECRET_WRAPPED_MAX_LEN;
        return HKDFGUARD_OK;
    } catch (const HkdfGuardError &e) {
        const int32_t code = fail(e.code());
        if (code == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS) {
            AuditOutsideRoots(AuditOp::OpenSecretFile, path);
        } else {
            AuditKeyFileRefused(AuditOp::OpenSecretFile, path, code); // writes only for the tampering codes
        }
        return code;
    } catch (...) {
        return fail(HKDFGUARD_ERR_INTERNAL_ERROR);
    }
}

extern "C" HKDFGUARD_API int hkdfguard_security_model(
    int *out_model,
    int *out_may_write_key_files) {
    if (out_model == nullptr || out_may_write_key_files == nullptr) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }
    // Not audited: it reads policy and changes nothing.
    try {
        bool may_write = false;
        const SecurityModel model = CallerMayWriteKeyFiles(may_write);
        *out_model = model == SecurityModel::Developer ? HKDFGUARD_SECURITY_MODEL_DEVELOPER
                                                       : HKDFGUARD_SECURITY_MODEL_PRODUCTION;
        *out_may_write_key_files = may_write ? 1 : 0;
        return HKDFGUARD_OK;
    } catch (const HkdfGuardError &e) {
        return e.code();
    } catch (...) {
        return HKDFGUARD_ERR_INTERNAL_ERROR;
    }
}

extern "C" HKDFGUARD_API int hkdfguard_key_file_principal_trusted(
    const char *sid,
    int *out_trusted) {
    if (sid == nullptr || out_trusted == nullptr) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }
    PSID parsed = nullptr;
    // Only the "S-1-..." form: ConvertStringSidToSid also takes SDDL
    // aliases ("BA", "SY"), which name a SID without spelling it.
    if (strnlen(sid, 256) >= 256 || (sid[0] != 'S' && sid[0] != 's') || sid[1] != '-' ||
        !ConvertStringSidToSidA(sid, &parsed)) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }
    // Not audited: it reads policy and changes nothing.
    int32_t rc = HKDFGUARD_OK;
    try {
        switch (KeyFilePrincipalTrustOf(parsed)) {
            case KeyFilePrincipalTrust::Trusted:
                *out_trusted = HKDFGUARD_KEY_FILE_PRINCIPAL_TRUSTED;
                break;
            case KeyFilePrincipalTrust::CreateInFolders:
                *out_trusted = HKDFGUARD_KEY_FILE_PRINCIPAL_CREATE_ONLY;
                break;
            default:
                *out_trusted = HKDFGUARD_KEY_FILE_PRINCIPAL_UNTRUSTED;
                break;
        }
    } catch (const HkdfGuardError &e) {
        rc = e.code();
    } catch (...) {
        rc = HKDFGUARD_ERR_INTERNAL_ERROR;
    }
    LocalFree(parsed);
    return rc;
}

extern "C" HKDFGUARD_API int hkdfguard_harden_process(void) {
    return hkdfguard_harden_process_with_flags(0);
}

extern "C" HKDFGUARD_API int hkdfguard_harden_process_with_flags(unsigned int flags) {
    // Every HKDFGUARD_HARDEN_* flag this build knows. Any other bit is
    // refused before anything is changed, so a flag this DLL doesn't know
    // is never silently ignored.
    constexpr unsigned int kKnownFlags = HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE;
    if ((flags & ~kKnownFlags) != 0) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }
    // Not audited: no service is involved. Anything that escapes
    // HardenProcess - even an allocation failure while building a DACL -
    // still means the process was left less hardened than asked, so every
    // failure maps to the one documented code.
    try {
        HardenProcess((flags & HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE) != 0);
        return HKDFGUARD_OK;
    } catch (...) {
        return HKDFGUARD_ERR_PROCESS_HARDENING_FAILED;
    }
}

// hkdfguard_encrypt and hkdfguard_decrypt (docs/specs/aead-sessions-v1.md
// section 4.4). The checks, the session, the cipher and the audit are in
// aead.cpp, which catches everything and zeroes `out` on failure as
// hkdfguard_unwrap_dek does. The catch here only guarantees that nothing
// crosses the ABI should that ever change.
extern "C" HKDFGUARD_API int hkdfguard_encrypt(
    const char *service,
    const char *key_file_path,
    int algorithm,
    const uint8_t *aad, int aad_len,
    const uint8_t *plaintext, int plaintext_len,
    char *out, int *out_len) {
    try {
        return aead::EncryptImpl(service, key_file_path, algorithm, aad, aad_len, plaintext, plaintext_len, out,
                                 out_len);
    } catch (...) {
        if (out_len != nullptr && out != nullptr && *out_len > 0) {
            SecureZero(out, static_cast<size_t>(*out_len));
        }
        return HKDFGUARD_ERR_INTERNAL_ERROR;
    }
}

extern "C" HKDFGUARD_API int hkdfguard_decrypt(
    const char *service,
    const char *key_file_path,
    int algorithm,
    const uint8_t *aad, int aad_len,
    const char *value, int value_len,
    uint8_t *out, int *out_len) {
    try {
        return aead::DecryptImpl(service, key_file_path, algorithm, aad, aad_len, value, value_len, out, out_len);
    } catch (...) {
        if (out_len != nullptr && out != nullptr && *out_len > 0) {
            SecureZero(out, static_cast<size_t>(*out_len));
        }
        return HKDFGUARD_ERR_INTERNAL_ERROR;
    }
}

// Wrapped-key sessions (docs/specs/aead-sessions-v1.md section 16;
// ADR-0005), in aead.cpp with the key-file sessions, under the same rule.
extern "C" HKDFGUARD_API int hkdfguard_encrypt_wrapped(
    const char *service,
    const uint8_t *payload, int payload_len,
    int algorithm,
    const uint8_t *aad, int aad_len,
    const uint8_t *plaintext, int plaintext_len,
    char *out, int *out_len) {
    try {
        return aead::EncryptWrappedImpl(service, payload, payload_len, algorithm, aad, aad_len, plaintext,
                                        plaintext_len, out, out_len);
    } catch (...) {
        if (out_len != nullptr && out != nullptr && *out_len > 0) {
            SecureZero(out, static_cast<size_t>(*out_len));
        }
        return HKDFGUARD_ERR_INTERNAL_ERROR;
    }
}

extern "C" HKDFGUARD_API int hkdfguard_decrypt_wrapped(
    const char *service,
    const uint8_t *payload, int payload_len,
    int algorithm,
    const uint8_t *aad, int aad_len,
    const char *value, int value_len,
    uint8_t *out, int *out_len) {
    try {
        return aead::DecryptWrappedImpl(service, payload, payload_len, algorithm, aad, aad_len, value, value_len,
                                        out, out_len);
    } catch (...) {
        if (out_len != nullptr && out != nullptr && *out_len > 0) {
            SecureZero(out, static_cast<size_t>(*out_len));
        }
        return HKDFGUARD_ERR_INTERNAL_ERROR;
    }
}

extern "C" HKDFGUARD_API int hkdfguard_wrapped_key_release(
    const char *service,
    const uint8_t *payload, int payload_len) {
    try {
        return aead::WrappedKeyReleaseImpl(service, payload, payload_len);
    } catch (...) {
        return HKDFGUARD_ERR_INTERNAL_ERROR;
    }
}

// The re-wrap (docs/specs/aead-sessions-v1.md section 17.5): arguments,
// service and capacity here, in the normative order; the rest in
// rewrap.cpp, which hkdfguard.exe's rewrap command shares.
extern "C" HKDFGUARD_API int hkdfguard_rewrap_dek(
    const char *service,
    const uint8_t *payload, int payload_len,
    uint8_t *out, int *out_len) {
    // 1. Arguments. Nothing is written for any of them.
    if (payload == nullptr || payload_len < 1 || out_len == nullptr) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }
    const int32_t capacity = *out_len;
    if (capacity < 0 || (out == nullptr && capacity > 0)) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }
    // Overlap is compared only for a payload of the one valid length, as
    // unwrap does: any other length is PAYLOAD_MALFORMED, and a lying
    // length (INT_MAX) must not turn that into INVALID_ARGUMENT by spanning
    // some unrelated `out`.
    if (out != nullptr && capacity > 0 && payload_len == HKDFGUARD_WRAPPED_MAX_LEN) {
        const auto po = reinterpret_cast<uintptr_t>(out);
        const auto pp = reinterpret_cast<uintptr_t>(payload);
        if (po < pp + static_cast<size_t>(payload_len) && pp < po + static_cast<size_t>(capacity)) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT;
        }
    }
    auto fail = [&](int32_t code) {
        if (out != nullptr && capacity > 0) {
            SecureZero(out, static_cast<size_t>(capacity));
        }
        return code;
    };

    std::string normalized_service;
    try {
        // 2. The service.
        normalized_service = NormalizeService(service);
    } catch (const HkdfGuardError &e) {
        return e.code(); // a caller mistake: not audited, nothing written
    } catch (...) {
        return HKDFGUARD_ERR_INTERNAL_ERROR;
    }

    // 3. Capacity: answered at once, nothing parsed, no provider.
    if (capacity < HKDFGUARD_WRAPPED_MAX_LEN) {
        *out_len = HKDFGUARD_WRAPPED_MAX_LEN;
        return HKDFGUARD_ERR_BUFFER_TOO_SMALL;
    }

    try {
        // As WrapDekCore: into this call's own buffer, hashed, then copied out.
        std::array<uint8_t, kTotalLen> fresh{};
        const RewrapResult result = RewrapCore(normalized_service, std::span(payload, static_cast<size_t>(payload_len)),
                                               std::span<uint8_t, kTotalLen>(fresh));
        // Through the C ABI, 1016 is written at once: the library can't know
        // what the caller does with the payload (spec 17.6).
        LogRewrap(normalized_service, result, std::span<const uint8_t, kTotalLen>(fresh), nullptr);
        std::memcpy(out, fresh.data(), fresh.size());
        *out_len = static_cast<int>(kTotalLen);
        return HKDFGUARD_OK;
    } catch (const HkdfGuardError &e) {
        // Zeroed before the event, as unwrap does; audited as the matching
        // unwrap or wrap failure, with op=hkdfguard_rewrap_dek.
        const int32_t code = fail(e.code());
        LogOperationFailure(AuditOp::Rewrap, normalized_service, code);
        return code;
    } catch (...) {
        const int32_t code = fail(HKDFGUARD_ERR_INTERNAL_ERROR);
        LogOperationFailure(AuditOp::Rewrap, normalized_service, code);
        return code;
    }
}
