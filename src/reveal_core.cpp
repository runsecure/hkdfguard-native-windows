#include "reveal_core.h"

#include "aes_gcm.h"        // AesGcmDecrypt (staging overload)
#include "ecdh_hkdf.h"      // DeriveWrappingKey, ComputeKekFingerprint - version 1
#include "event_log.h"      // LogLowerProviderPayload
#include "hkdf_errors.h"
#include "kek_store.h"      // OpenKekForUnwrap, TpmKekExists - the version 1 KEK
#include "kek_v2.h"         // OpenV2KekForUnwrap, V2TpmKekExists - the version 2 KEK
#include "policy.h"         // LoadPayloadVersionPolicy, LoadEffectivePolicy
#include "reveal_staging.h" // Staging, HKDFGUARD_REVEAL_PROBE
#include "service_name.h"   // ServiceToWide

#include <algorithm> // std::min
#include <atomic>
#include <climits>   // INT32_MAX
#include <cstring>   // memcmp
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <type_traits>
#include <utility>
#include <vector>

namespace hkdfguard {
    namespace {
        // The version 1 KEK that UnwrapCore opened. It is opened exactly
        // when the payload version is not 2, so it is always present where
        // this is called; should that ever not hold, this fails the call
        // instead of reading an empty optional.
        const ResolvedKek &OpenedV1Kek(const std::optional<ResolvedKek> &kek) {
            if (!kek.has_value()) {
                throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "no version 1 KEK is open");
            }
            return *kek;
        }
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::function<void()> g_test_after_kek_open;
#endif

        // The lower-provider warning (docs/specs/aead-sessions-v1-windows.md
        // section 7; spec 17.7): PreferTpm accepts a Software KSP payload
        // for a service whose KEK has since moved to the TPM, so services
        // keep working while their key files are re-wrapped. The first such
        // payload this process opens is reported once (event 1018). Finding
        // out costs a TPM open, so each service is probed at most once per
        // process, and only the first kMaxLowerProviderProbes services are.
        constexpr size_t kMaxLowerProviderProbes = 256;
        std::atomic<bool> g_lower_provider_warned{false};
        std::mutex g_lower_provider_mutex;
        // Guarded by g_lower_provider_mutex. Built on first use, so a failed
        // allocation is an exception there, not at DLL load.
        std::set<std::string> &LowerProviderProbed() {
            static std::set<std::string> probed;
            return probed;
        }

        void NoteLowerProviderPayload(const std::string &normalized_service, uint8_t version,
                                      uint8_t provider_type) noexcept {
            if (provider_type != kProviderTypeSoftware || g_lower_provider_warned.load()) {
                return;
            }
            try {
                if (LoadEffectivePolicy() != KeyStoragePolicy::PreferTpm) {
                    return; // SoftwareOnly has no TPM KEK to move to; RequireTpm never opens such a payload
                }
                {
                    const std::scoped_lock lock(g_lower_provider_mutex);
                    std::set<std::string> &probed = LowerProviderProbed();
                    if (probed.size() >= kMaxLowerProviderProbes || !probed.insert(normalized_service).second) {
                        return;
                    }
                }
                const std::wstring service_name = ServiceToWide(normalized_service);
                const bool tpm_kek =
                    version == kFormatVersion2 ? V2TpmKekExists(service_name) : TpmKekExists(service_name);
                if (tpm_kek && !g_lower_provider_warned.exchange(true)) {
                    LogLowerProviderPayload(normalized_service);
                }
            } catch (...) {
                // best-effort: a TPM that can't answer (access denied, busy)
                // leaves the warning unwritten, never the unwrap failed.
            }
        }
    } // namespace

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestUnwrapAfterKekOpenHook(std::function<void()> hook) {
        g_test_after_kek_open = std::move(hook);
    }

    void TestResetLowerProviderWarning() {
        const std::scoped_lock lock(g_lower_provider_mutex);
        LowerProviderProbed().clear();
        g_lower_provider_warned.store(false);
    }
#endif

    uint8_t RequirePayloadVersion() {
        switch (LoadPayloadVersionPolicy()) {
            case PayloadVersionPolicy::Version2:
                return kFormatVersion2;
            case PayloadVersionPolicy::Version1:
                return kFormatVersion1;
            default:
                throw HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID, "invalid ClassicalMode policy");
        }
    }

    // UnwrapCore's and UnwrapSecretCore's work, before the lower-provider
    // note: its own frame holds the wrapping key's staging, released when it
    // returns. `Revealed` is RevealedPayload or RevealedSecret; `parse` its
    // format's parser, `label` what the wrapping key is derived under, `out`
    // as long as the ciphertext.
    namespace {
    template <typename Revealed>
    Revealed UnwrapAndAuthenticate(
        const std::string &normalized_service,
        std::string_view label,
        ParsedWrappedDek (*parse)(const uint8_t *, int32_t),
        std::span<const uint8_t> payload,
        Staging &staging,
        std::span<uint8_t> out) {
        std::wstring service_name = ServiceToWide(normalized_service);

        // The caller's bytes, read once (remediation ABI-1): every field
        // below - the routing fields that pick the KEK, the header the
        // wrapping key and the AAD are built from, dek_created_at - comes
        // from this copy, so the bytes that authenticate are the bytes
        // whose fields are returned. A payload of any other length is
        // refused by the parse, as before, with nothing copied. A span too
        // long for an int is clamped, which is still the wrong length.
        Revealed revealed;
        if (payload.size() != revealed.bytes.size()) {
            (void)parse(payload.data(), static_cast<int32_t>((std::min<size_t>)(payload.size(), INT32_MAX)));
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_MALFORMED, "payload has the wrong length"); // the parse threw
        }
        std::memcpy(revealed.bytes.data(), payload.data(), revealed.bytes.size());

        // Validates the copy's shape/version and hands back pointers into
        // it for each field (see wire_format.h/.cpp) - throws
        // HKDFGUARD_ERR_PAYLOAD_MALFORMED on anything that doesn't look like
        // a genuine payload of either version.
        const ParsedWrappedDek parsed = parse(revealed.bytes.data(), static_cast<int32_t>(revealed.bytes.size()));

        // The one version this host accepts (ClassicalMode), checked before
        // any key is opened: a payload of the other version is refused
        // outright, never tried. The version byte is also bound into each
        // version's key derivation and AAD, so rewriting it gains nothing.
        const uint8_t version = RequirePayloadVersion();
        if (parsed.version != version) {
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED,
                                 "payload version is not the one this host's ClassicalMode policy uses");
        }

        // Open (never create) the KEK the payload's routing fields select,
        // of this version.
        std::optional<ResolvedKek> v1_kek;
        std::unique_ptr<V2Kek> v2_kek;
        if (version == kFormatVersion2) {
            v2_kek = OpenV2KekForUnwrap(service_name, parsed.provider_type, parsed.key_id);
        } else {
            v1_kek.emplace(OpenKekForUnwrap(service_name, parsed.provider_type, parsed.key_id));
        }
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_test_after_kek_open) {
            g_test_after_kek_open();
        }
#endif

        // Is that actually the KEK this payload was wrapped under? Compared
        // before deriving the wrapping key so a payload for a different or
        // rotated KEK fails precisely (HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH),
        // rather than surfacing later as an authentication failure that
        // looks identical to tampering. (Version 1 spends no TPM operation on
        // it; version 2's fingerprint is itself a PRF output, computed in the
        // same TPM session as the wrapping key.) Not constant-time, and
        // needn't be: both fingerprints are public. This is a check on the
        // key the routing fields chose, never a search for a key that
        // matches - see wire_format.h.
        uint8_t expected_fingerprint[kFingerprintLen];
        if (version == kFormatVersion2) {
            v2_kek->Fingerprint(expected_fingerprint);
        } else {
            ComputeKekFingerprint(OpenedV1Kek(v1_kek).key.get(), expected_fingerprint);
        }
        if (std::memcmp(expected_fingerprint, parsed.fingerprint, kFingerprintLen) != 0) {
            throw HkdfGuardError(HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH, "payload was not wrapped under this KEK");
        }

        // Same authenticated bytes as wrap: the header exactly as received ||
        // the payload's (now verified) fingerprint. Taken from the received
        // bytes, not re-serialized from the parsed fields, so the key and the
        // tag check cover what was actually presented - and copied once,
        // here, so the salt DeriveWrappingKey reads from them is the salt the
        // AAD covers. Public, so an ordinary vector.
        std::vector<uint8_t> authenticated = BuildWrappedDekAuthenticated(parsed.header, parsed.fingerprint);

        // The wrapping key lives in staging, and its scope wipes it as soon
        // as AesGcmDecrypt is done, on every path.
        const Staging::Scope wrapping_key_scope(staging);
        const std::span<uint8_t, 32> wrapping_key = staging.Take<32>();
        // The same 32-byte wrapping key derived at wrap time, from the header
        // as received: version 2's PRF over the SP 800-108 block, or version
        // 1's ECDH(KEK private key, H(salt)) + HKDF-SHA512 - either possibly
        // inside a TPM/vTPM. Each writes it straight into staging.
        if (version == kFormatVersion2) {
            v2_kek->LabeledKey(label, normalized_service, parsed.header, wrapping_key);
        } else {
            const ResolvedKek &kek = OpenedV1Kek(v1_kek);
            DeriveWrappingKey(kek.provider.get(), kek.key.get(), normalized_service, authenticated, staging,
                              wrapping_key, label);
        }

        // Decrypt directly into `out` - no intermediate plaintext buffer
        // - with CNG's AES key object in staging too. The AAD must match
        // what AesGcmEncrypt used at wrap time, and the key binds the
        // normalized service name, as in wrap. ParsedWrappedDek holds raw
        // pointers into the copy; the fixed extents restate the sizes
        // `parse` checked.
        AesGcmDecrypt(
            wrapping_key,
            std::span<const uint8_t, kNonceLen>(parsed.nonce, kNonceLen),
            std::span(parsed.ciphertext, parsed.ciphertext_len),
            authenticated,
            std::span<const uint8_t, kTagLen>(parsed.tag, kTagLen),
            out,
            staging);

        revealed.version = parsed.version;
        revealed.provider_type = parsed.provider_type;
        revealed.key_id = parsed.key_id;
        if constexpr (std::is_same_v<Revealed, RevealedSecret>) {
            revealed.created_at = parsed.dek_created_at;
        } else {
            revealed.dek_created_at = parsed.dek_created_at;
        }
        std::memcpy(revealed.fingerprint.data(), expected_fingerprint, kFingerprintLen);
        return revealed;
    } // wrapping_key is wiped here, after the AES key object.
    } // namespace

    RevealedPayload UnwrapCore(
        const std::string &normalized_service,
        std::span<const uint8_t> payload,
        Staging &staging,
        std::span<uint8_t, HKDFGUARD_DEK_LEN> out_dek) {
        HKDFGUARD_REVEAL_PROBE(out_dek.data(), out_dek.size(), "DEK");
        RevealedPayload revealed = UnwrapAndAuthenticate<RevealedPayload>(normalized_service, kWrapLabel,
                                                                          ParseWrappedDek, payload, staging, out_dek);
        // After the transient secrets are gone: a TPM probe can be slow.
        NoteLowerProviderPayload(normalized_service, revealed.version, revealed.provider_type);
        return revealed;
    }

    RevealedSecret UnwrapSecretCore(
        const std::string &normalized_service,
        std::string_view secret_name,
        std::span<const uint8_t> payload,
        Staging &staging,
        std::span<uint8_t, kSecretBlockLen> out_block) {
        HKDFGUARD_REVEAL_PROBE(out_block.data(), out_block.size(), "secret block");
        RevealedSecret revealed = UnwrapAndAuthenticate<RevealedSecret>(
            normalized_service, SecretWrapLabel(secret_name), ParseWrappedSecret, payload, staging, out_block);
        const std::optional<size_t> secret_len = SecretLengthOfBlock(out_block);
        if (!secret_len.has_value()) {
            // It authenticated, so whoever wrapped it had the KEK, and wrote
            // a block this library never does. Says nothing of the block.
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_MALFORMED, "the payload does not hold a padded secret");
        }
        revealed.secret_len = *secret_len;
        NoteLowerProviderPayload(normalized_service, revealed.version, revealed.provider_type);
        return revealed;
    }
} // namespace hkdfguard

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(reveal_core)
#endif
