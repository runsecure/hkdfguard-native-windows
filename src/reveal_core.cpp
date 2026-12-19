#include "reveal_core.h"

#include "aes_gcm.h"        // AesGcmDecrypt (staging overload)
#include "ecdh_hkdf.h"      // DeriveWrappingKey, ComputeKekFingerprint - version 1
#include "hkdf_errors.h"
#include "kek_store.h"      // OpenKekForUnwrap - the version 1 KEK
#include "kek_v2.h"         // OpenV2KekForUnwrap - the version 2 KEK
#include "policy.h"         // LoadPayloadVersionPolicy
#include "reveal_staging.h" // Staging, HKDFGUARD_REVEAL_PROBE
#include "service_name.h"   // ServiceToWide

#include <algorithm> // std::min
#include <climits>   // INT32_MAX
#include <cstring>   // memcmp
#include <memory>
#include <optional>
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
    } // namespace

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestUnwrapAfterKekOpenHook(std::function<void()> hook) {
        g_test_after_kek_open = std::move(hook);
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

    RevealedPayload UnwrapCore(
        const std::string &normalized_service,
        std::span<const uint8_t> payload,
        Staging &staging,
        std::span<uint8_t, HKDFGUARD_DEK_LEN> out_dek) {
        HKDFGUARD_REVEAL_PROBE(out_dek.data(), out_dek.size(), "DEK");

        std::wstring service_name = ServiceToWide(normalized_service);

        // The caller's bytes, read once (remediation ABI-1): every field
        // below - the routing fields that pick the KEK, the header the
        // wrapping key and the AAD are built from, dek_created_at - comes
        // from this copy, so the bytes that authenticate are the bytes
        // whose fields are returned. A payload of any other length is
        // refused by the parse, as before, with nothing copied. A span too
        // long for an int is clamped, which is still the wrong length.
        RevealedPayload revealed;
        if (payload.size() != kTotalLen) {
            (void)ParseWrappedDek(payload.data(), static_cast<int32_t>((std::min<size_t>)(payload.size(), INT32_MAX)));
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_MALFORMED, "payload is not kTotalLen bytes"); // the parse threw
        }
        std::memcpy(revealed.bytes.data(), payload.data(), kTotalLen);

        // Validates the copy's shape/version and hands back pointers into
        // it for each field (see wire_format.h/.cpp) - throws
        // HKDFGUARD_ERR_PAYLOAD_MALFORMED on anything that doesn't look like
        // a genuine payload of either version.
        const ParsedWrappedDek parsed = ParseWrappedDek(revealed.bytes.data(), static_cast<int32_t>(kTotalLen));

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
            v2_kek->WrappingKey(normalized_service, parsed.header, wrapping_key);
        } else {
            const ResolvedKek &kek = OpenedV1Kek(v1_kek);
            DeriveWrappingKey(kek.provider.get(), kek.key.get(), normalized_service, authenticated, staging,
                              wrapping_key);
        }

        // Decrypt directly into `out_dek` - no intermediate plaintext buffer
        // - with CNG's AES key object in staging too. The AAD must match
        // what AesGcmEncrypt used at wrap time, and the key binds the
        // normalized service name, as in wrap. ParsedWrappedDek holds raw
        // pointers into the copy; the fixed extents restate the sizes
        // ParseWrappedDek checked.
        AesGcmDecrypt(
            wrapping_key,
            std::span<const uint8_t, kNonceLen>(parsed.nonce, kNonceLen),
            std::span(parsed.ciphertext, kCiphertextLen),
            authenticated,
            std::span<const uint8_t, kTagLen>(parsed.tag, kTagLen),
            out_dek,
            staging);

        revealed.version = parsed.version;
        revealed.provider_type = parsed.provider_type;
        revealed.key_id = parsed.key_id;
        revealed.dek_created_at = parsed.dek_created_at;
        std::memcpy(revealed.fingerprint.data(), expected_fingerprint, kFingerprintLen);
        return revealed;
    } // wrapping_key is wiped here, after the AES key object.
} // namespace hkdfguard

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(reveal_core)
#endif
