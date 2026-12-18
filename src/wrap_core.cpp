#include "wrap_core.h"

#include "aes_gcm.h"     // AesGcmEncrypt
#include "ecdh_hkdf.h"   // DeriveWrappingKey - version 1
#include "hkdf_errors.h"
#include "kek_store.h"   // the version 1 KEK
#include "kek_v2.h"      // the version 2 KEK
#include "secure_buffer.h"
#include "service_name.h" // ServiceToWide

#include <windows.h>
#include <bcrypt.h> // BCryptGenRandom

#include <memory>
#include <optional>

namespace hkdfguard {
    WrapResult WrapPayload(uint8_t version, const std::string &normalized_service, std::span<const uint8_t, 32> dek,
                           uint64_t dek_created_at, std::span<uint8_t, kTotalLen> out) {
        if (version != kFormatVersion1 && version != kFormatVersion2) {
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "unknown payload version");
        }
        const std::wstring service_name = ServiceToWide(normalized_service);
        WrapResult result;
        result.version = version;
        result.dek_created_at = dek_created_at;

        // Which KEK: version 2's (kek_v2.h) or version 1's (kek_store.h).
        // Either is opened per KeyStoragePolicy, the TPM preferred, and never
        // created - hkdfguard_create_kek must have already provisioned it -
        // so this fails with HKDFGUARD_ERR_KEK_NOT_FOUND if the service has
        // no KEK of this version yet.
        std::optional<ResolvedKek> v1_kek;
        std::unique_ptr<V2Kek> v2_kek;
        uint32_t key_id = 0;

        // Fingerprint of the KEK this payload is being wrapped under: stamped
        // into the payload and bound into the key and the AAD below, so unwrap
        // can both check it explicitly (before any key derivation) and
        // authenticate it (see wire_format.h's layout comment).
        if (version == kFormatVersion2) {
            v2_kek = OpenV2KekForWrap(service_name);
            v2_kek->Fingerprint(result.fingerprint);
            result.provider_type = v2_kek->provider_type();
            key_id = v2_kek->key_id();
        } else {
            v1_kek.emplace(OpenKekForWrap(service_name));
            ComputeKekFingerprint(v1_kek->key.get(), result.fingerprint);
            result.provider_type = v1_kek->provider_type;
            key_id = v1_kek->key_id;
        }

        // A fresh random salt for this payload: in version 1 it selects the
        // point H(salt) the KEK's private key is combined with and is HKDF's
        // salt; in both it makes every payload's header, and so its wrapping
        // key, its own. Generated before the AAD, because the salt is part of
        // the header the AAD authenticates.
        uint8_t salt[kSaltLen];
        const NTSTATUS salt_status =
            BCryptGenRandom(nullptr, salt, static_cast<ULONG>(kSaltLen), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!BCRYPT_SUCCESS(salt_status)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptGenRandom(salt) failed");
        }

        // The authenticated bytes = header || KEK fingerprint (see
        // wire_format.h): the AES-GCM AAD, and with the normalized service
        // name, HKDF's info. The header is built here exactly as
        // SerializeWrappedDek will write it below - both go through
        // SerializeWrappedDekHeader - so the version, provider type and KeyId
        // the payload carries are the ones bound into the key and the tag.
        // None of it is secret; unwrap rebuilds it from the received bytes.
        uint8_t header[kHeaderLen];
        SerializeWrappedDekHeader(version, result.provider_type, key_id, salt, dek_created_at, header);
        const std::vector<uint8_t> authenticated = BuildWrappedDekAuthenticated(header, result.fingerprint);
        uint8_t nonce[kNonceLen];
        uint8_t ciphertext[kCiphertextLen];
        uint8_t tag[kTagLen];
        {
            // Scoped to this block so the wrapping key is wiped (SecureBuffer,
            // see secure_buffer.h) as soon as AesGcmEncrypt is done with it.
            SecureBuffer<32> wrapping_key;
            // The same derivation unwrap runs, and in both versions one that
            // needs the KEK itself (inside the TPM for a TPM-backed KEK), so
            // nobody without access to it can forge a payload:
            //   version 2: PRF(KEK, the SP 800-108 block over the service
            //     name and the header) - sp800_108.h;
            //   version 1: ECDH(KEK private key, H(salt)) + HKDF-SHA512 -
            //     ecdh_hkdf.h.
            // Both bind the normalized service name, so the key is tied to
            // the case-insensitive service name and wrap/unwrap agree
            // regardless of casing (see NormalizeService).
            if (version == kFormatVersion2) {
                v2_kek->WrappingKey(normalized_service, header, wrapping_key.span());
            } else {
                if (!v1_kek.has_value()) {
                    throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "no version 1 KEK is open");
                }
                DeriveWrappingKey(v1_kek->provider.get(), v1_kek->key.get(), normalized_service, authenticated,
                                  wrapping_key);
            }

            // AES-256-GCM directly from the caller's DEK - no intermediate
            // plaintext copy. The AAD is the authenticated bytes: the
            // fingerprint binds the ciphertext to the specific KEK, and the
            // header the routing fields (provider type, KeyId) and the
            // version, so neither the service (through the key) nor the
            // routing nor the format can be swapped undetected.
            AesGcmEncrypt(wrapping_key.span(), dek, authenticated, nonce, ciphertext, tag);
        } // wrapping_key is zeroed here.

        SerializeWrappedDek(version, result.provider_type, key_id, salt, dek_created_at, nonce, ciphertext, tag,
                            result.fingerprint, out.data());
        return result;
    }
} // namespace hkdfguard
