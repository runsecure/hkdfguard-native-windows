#include "ecdh_hkdf.h"
#include "hkdf_errors.h"
#include "hash_to_curve.h" // PayloadEcdhPoint - H(salt)
#include "ct_classify.h"   // CtAllZero
#include "reveal_staging.h" // Staging, StackStaging, HKDFGUARD_REVEAL_PROBE
#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <algorithm> // std::ranges::reverse_copy
#include <cstring>   // memcpy
#include <vector>

#ifndef BCRYPT_KDF_RAW_SECRET
#define BCRYPT_KDF_RAW_SECRET L"TRUNCATE"
#endif

// The wrapping key is derived from Z = ECDH(KEK private key, H(salt)), where
// H(salt) is the payload's salt hashed to a P-256 point (hash_to_curve.h).
// Wrap and unwrap run the same code (DeriveWrappingKey below) with the same
// salt, so they derive the same key, and both need the KEK's private key:
// knowing only the KEK's public key does not let anyone build a payload
// that unwraps.
//
// The ECDH runs as NCryptSecretAgreement on the KEK's own provider - inside
// the TPM for a Platform Crypto Provider KEK - and the shared secret is
// taken out raw via BCRYPT_KDF_RAW_SECRET ("TRUNCATE"), then fed to the
// HKDF-SHA512 (RFC 5869) implementation below, since NCryptDeriveKey has no
// HKDF of its own. BCRYPT_KDF_RAW_SECRET returns the shared point's X
// coordinate little-endian; it is reversed to the conventional big-endian
// form before HKDF.
//
// Every secret along the way - Z both ways round, the HKDF PRK and T(1),
// and the HMAC hash objects CNG keeps its keyed state in - is placed in the
// caller's Staging (reveal_staging.h), and the wrapping key is written
// straight into the caller's output, so a session's reveal keeps all of
// them in its locked slab.

namespace hkdfguard {
    namespace {
        // Fixed prefix of the HKDF "info" parameter, for domain separation:
        // it ties the derived wrapping key to this protocol, so the
        // derivation cannot collide with an unrelated use of the same ECDH
        // inputs. Its "v1" is the wrap protocol's version, matching the
        // payload's version byte. Cryptographic input: changing it changes
        // every wrapping key, and the golden-payload test
        // (tests/test_roundtrip.cpp section 29) fails. A DEK's is
        // "hkdfguard-wrap-v1:"; a secret's "hkdfguard-secret-v1/<name>:". ':'
        // is in no label, so the label's end is unambiguous.
        constexpr char kHkdfLabelEnd = ':';
        constexpr size_t kSharedSecretLen = 32; // P-256 ECDH shared secret (X-coordinate)

        // HKDF info = label || ":" || u16le(len(service)) || service ||
        // authenticated (header || KEK fingerprint; see ecdh_hkdf.h). The
        // length prefix keeps the concatenation unambiguous. All of it is
        // public, so a plain vector rather than a SecureBuffer.
        std::vector<uint8_t> BuildHkdfInfo(std::string_view label, const std::string &service,
                                           const std::vector<uint8_t> &authenticated) {
            if (service.size() > 0xFFFF) {
                throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "service name too long for the HKDF info");
            }
            std::vector<uint8_t> info;
            info.reserve(label.size() + 1 + 2 + service.size() + authenticated.size());
            info.insert(info.end(), label.begin(), label.end());
            info.push_back(static_cast<uint8_t>(kHkdfLabelEnd));
            info.push_back(static_cast<uint8_t>(service.size() & 0xFF));
            info.push_back(static_cast<uint8_t>((service.size() >> 8) & 0xFF));
            info.insert(info.end(), service.begin(), service.end());
            info.insert(info.end(), authenticated.begin(), authenticated.end());
            return info;
        }

        // Exports the public part of an ECDH P-256 key held by NCrypt (exporting the
        // public key is always permitted, independent of the key's export policy)
        // as raw X||Y bytes.
        void ExportNCryptEccPublicKey(NCRYPT_KEY_HANDLE key, uint8_t out[kPublicPointLen]) {
            // Size query: a null output buffer makes NCryptExportKey report
            // the required size in `cb`.
            DWORD cb = 0;
            SECURITY_STATUS status = NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, nullptr, 0, &cb, 0);
            // A size that can't even hold the BCRYPT_ECCKEY_BLOB header is
            // already wrong.
            if (status != ERROR_SUCCESS || cb <= sizeof(BCRYPT_ECCKEY_BLOB)) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "NCryptExportKey (size query) failed");
            }

            std::vector<uint8_t> blob(cb);
            status = NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, blob.data(), cb, &cb, 0);
            if (status != ERROR_SUCCESS) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "NCryptExportKey failed");
            }

            // A BCRYPT_ECCPUBLIC_BLOB is a BCRYPT_ECCKEY_BLOB header (curve
            // magic, coordinate size in bytes) followed by X || Y.
            const auto *header = reinterpret_cast<const BCRYPT_ECCKEY_BLOB *>(blob.data());
            // Require a P-256 ECDH key (the P-256 magic, not the generic magic
            // another 256-bit curve would export with, and 32-byte
            // coordinates) and enough bytes written (`cb`) for the header plus
            // X || Y before trusting the layout - and `cb` no larger than the
            // buffer actually is, whatever the provider reports (remediation
            // ABI-4). kek_store.cpp's VerifyCurve applies the same rule when
            // the KEK is opened.
            if (cb > blob.size() || blob.size() < sizeof(BCRYPT_ECCKEY_BLOB) + kPublicPointLen ||
                header->dwMagic != BCRYPT_ECDH_PUBLIC_P256_MAGIC || header->cbKey != 32 ||
                cb < sizeof(BCRYPT_ECCKEY_BLOB) + kPublicPointLen) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "unexpected ECC public key blob format");
            }
            memcpy(out, blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), kPublicPointLen);
        }


        // Imports raw P-256 public key bytes (X||Y) as a software BCrypt key -
        // used only as a point validator (see IsValidP256Point).
        ScopedBCryptKey ImportBCryptEccPublicKey(BCRYPT_ALG_HANDLE ecdh_alg, const uint8_t pub[kPublicPointLen]) {
            std::vector<uint8_t> blob(sizeof(BCRYPT_ECCKEY_BLOB) + kPublicPointLen);
            auto *header = reinterpret_cast<BCRYPT_ECCKEY_BLOB *>(blob.data());
            header->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
            header->cbKey = 32; // bytes per coordinate
            memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), pub, kPublicPointLen);

            ScopedBCryptKey key;
            NTSTATUS status = BCryptImportKeyPair(
                ecdh_alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, key.put(),
                blob.data(), static_cast<ULONG>(blob.size()), 0);
            if (!BCRYPT_SUCCESS(status)) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptImportKeyPair failed");
            }
            return key;
        }

        // Extracts the *raw* ECDH shared secret (no KDF applied) from a
        // secret-agreement handle produced by NCryptSecretAgreement.
        // BCRYPT_KDF_RAW_SECRET (the string "TRUNCATE") means "don't derive
        // anything, hand back the shared secret itself" - little-endian X.
        // dwFlags must be 0: NCryptDeriveKey accepts only
        // KDF_USE_SECRET_AS_HMAC_KEY_FLAG, and fails every KDF with
        // NTE_INVALID_PARAMETER if passed NCRYPT_SILENT_FLAG.
        void ExtractRawSecretFromNCrypt(NCRYPT_SECRET_HANDLE secret, std::span<uint8_t, kSharedSecretLen> out) {
            HKDFGUARD_REVEAL_PROBE(out.data(), out.size(), "Z (little-endian)");
            DWORD result_len = 0;
            SECURITY_STATUS status = NCryptDeriveKey(
                secret, BCRYPT_KDF_RAW_SECRET, nullptr,
                out.data(), static_cast<DWORD>(out.size()), &result_len, 0);
            if (status != ERROR_SUCCESS || result_len != out.size()) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "NCryptDeriveKey(raw secret) failed");
            }
            // At most two points of P-256 have an x-coordinate of zero, so a
            // genuine Z is zero with negligible chance: a zero Z is a provider
            // that reported success without writing - and a key derived from
            // it would be computable from the payload alone (remediation
            // KEK-10).
            if (ct::CtAllZero(out.data(), out.size())) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "NCryptDeriveKey(raw secret) returned no output");
            }
        }

        // Computes HMAC-SHA512(key, data) -> a 64-byte output. `key`/`key_len` may
        // be null/0 (HMAC with an empty key). CNG's hash object is placed in
        // `staging` and wiped before this returns.
        void HmacSha512(Staging &staging, const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                        std::span<uint8_t, 64> out) {
            // BCRYPT_ALG_HANDLE_HMAC_FLAG makes the SHA-512 provider compute
            // keyed HMAC-SHA512.
            ScopedBCryptAlg alg;
            NTSTATUS status = BCryptOpenAlgorithmProvider(
                alg.put(), BCRYPT_SHA512_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
            if (!BCRYPT_SUCCESS(status)) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "open HMAC-SHA512 provider failed");
            }

            // CNG needs a caller-supplied "hash object" buffer for the HMAC's
            // working state; BCRYPT_OBJECT_LENGTH gives its size.
            DWORD hash_object_len = 0, cb_result = 0;
            status = BCryptGetProperty(
                alg.get(), BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&hash_object_len), sizeof(hash_object_len), &cb_result, 0);
            if (!BCRYPT_SUCCESS(status)) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "query HMAC object length failed");
            }

            // `key`/`key_len` (CNG's pbSecret/cbSecret) is the HMAC key; a
            // null/0 key gives HMAC with an empty key.
            //
            // CNG keeps the HMAC's state - derived from `key`, which is the ECDH
            // secret or the PRK - in the hash object, taken from staging. The
            // scope wipes it on every way out of this function, a failed CNG
            // call's exception included. Declared before `hash`, so it runs
            // after BCryptDestroyHash has released the object.
            const Staging::Scope hash_object_scope(staging);
            const std::span<uint8_t> hash_object = staging.Take(hash_object_len);
            HKDFGUARD_REVEAL_PROBE(hash_object.data(), hash_object.size(), "HMAC-SHA-512 hash object");
            ScopedBCryptHash hash;
            status = BCryptCreateHash(
                alg.get(), hash.put(), hash_object.data(), hash_object_len,
                const_cast<PUCHAR>(key), static_cast<ULONG>(key_len), 0);
            if (!BCRYPT_SUCCESS(status)) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptCreateHash(HMAC) failed");
            }

            // All input is available at once, so a single HashData call.
            status = BCryptHashData(hash.get(), const_cast<PUCHAR>(data), static_cast<ULONG>(data_len), 0);
            if (!BCRYPT_SUCCESS(status)) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptHashData failed");
            }

            status = BCryptFinishHash(hash.get(), out.data(), static_cast<ULONG>(out.size()), 0);
            if (!BCRYPT_SUCCESS(status)) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptFinishHash failed");
            }
            // On return - or on any throw above - `hash` is destroyed, then
            // `hash_object_scope` wipes CNG's scratch buffer, then `alg` is
            // released, in reverse order of declaration.
        }

        // HKDF-SHA512 (RFC 5869), specialized for a 32-byte output: since the
        // requested OKM length (32) is less than the hash length (64),
        // HKDF-Expand needs exactly one round, T(1) = HMAC-SHA512(PRK, info ||
        // 0x01), truncated to its first 32 bytes. `salt` is HKDF-Extract's
        // salt - here, the payload's salt.
        void HkdfSha512(Staging &staging, const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                        const std::vector<uint8_t> &info, std::span<uint8_t, 32> okm_out) {
            std::vector<uint8_t> t1_input(info.size() + 1);
            memcpy(t1_input.data(), info.data(), info.size());
            t1_input[info.size()] = 0x01;

            // `prk` and `t1` (key material derived from the ECDH shared
            // secret) are taken from staging inside this block, whose scope
            // wipes them as soon as the output is copied out.
            {
                const Staging::Scope scope(staging);
                // HKDF-Extract: PRK = HMAC-SHA512(salt, IKM).
                const std::span<uint8_t, 64> prk = staging.Take<64>();
                HKDFGUARD_REVEAL_PROBE(prk.data(), prk.size(), "HKDF PRK");
                HmacSha512(staging, salt, salt_len, ikm, ikm_len, prk);
                // HKDF-Expand's one round, truncated to 32 bytes.
                const std::span<uint8_t, 64> t1 = staging.Take<64>();
                HKDFGUARD_REVEAL_PROBE(t1.data(), t1.size(), "HKDF T(1)");
                HmacSha512(staging, prk.data(), prk.size(), t1_input.data(), t1_input.size(), t1);
                memcpy(okm_out.data(), t1.data(), okm_out.size());
            } // prk and t1 wiped here

            // Public bytes plus a counter: wiped only as defense in depth.
            SecureZero(t1_input.data(), t1_input.size());
        }
    } // namespace

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    namespace {
        // See SetTestEcdhProviderFault in ecdh_hkdf.h. Off by default, so a
        // test binary that never sets it behaves exactly like the DLL.
        bool g_testEcdhProviderFault = false;
    }

    void SetTestEcdhProviderFault(bool failOpen) {
        g_testEcdhProviderFault = failOpen;
    }
#endif

    bool IsValidP256Point(const uint8_t pub[kPublicPointLen]) {
        ScopedBCryptAlg ecdh_alg;
        NTSTATUS status = BCryptOpenAlgorithmProvider(ecdh_alg.put(), BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0);
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_testEcdhProviderFault) {
            // As if the open had failed. The real handle (if any) is
            // released by ecdh_alg's destructor as usual.
            status = static_cast<NTSTATUS>(0xC0000225L); // STATUS_NOT_FOUND
        }
#endif
        if (!BCRYPT_SUCCESS(status)) {
            // Infrastructure failure (can't even open the software provider),
            // not a verdict on the point.
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "open ECDH provider failed");
        }
        try {
            // The import itself is the validation: the software provider
            // rejects any X||Y that isn't a point on P-256 (see
            // SecurityAssumptions.md for the fuzzing that established this).
            // The key object is discarded - only the verdict is wanted.
            ImportBCryptEccPublicKey(ecdh_alg.get(), pub);
            return true;
        } catch (const HkdfGuardError &) {
            return false;
        }
    }
    void ComputeKekFingerprint(NCRYPT_KEY_HANDLE kek_key, uint8_t out[kFingerprintLen]) {
        uint8_t kek_pub[kPublicPointLen];
        ExportNCryptEccPublicKey(kek_key, kek_pub);

        // Plain SHA-256: the same sequence as HmacSha512, without the HMAC
        // flag and key.
        ScopedBCryptAlg alg;
        NTSTATUS status = BCryptOpenAlgorithmProvider(alg.put(), BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        if (!BCRYPT_SUCCESS(status)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "open SHA-256 provider failed");
        }

        DWORD hash_object_len = 0, cb_result = 0;
        status = BCryptGetProperty(
            alg.get(), BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&hash_object_len), sizeof(hash_object_len), &cb_result, 0);
        if (!BCRYPT_SUCCESS(status)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "query SHA-256 object length failed");
        }

        std::vector<uint8_t> hash_object(hash_object_len);
        ScopedBCryptHash hash;
        status = BCryptCreateHash(alg.get(), hash.put(), hash_object.data(), hash_object_len, nullptr, 0, 0);
        if (!BCRYPT_SUCCESS(status)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptCreateHash(SHA-256) failed");
        }

        status = BCryptHashData(hash.get(), kek_pub, static_cast<ULONG>(kPublicPointLen), 0);
        if (!BCRYPT_SUCCESS(status)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptHashData(SHA-256) failed");
        }

        status = BCryptFinishHash(hash.get(), out, static_cast<ULONG>(kFingerprintLen), 0);
        if (!BCRYPT_SUCCESS(status)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptFinishHash(SHA-256) failed");
        }
        // Nothing here is secret (a public key and its hash), so no zeroing.
    }

    void DeriveWrappingKey(
        NCRYPT_PROV_HANDLE provider,
        NCRYPT_KEY_HANDLE kek_key,
        const std::string &service,
        const std::vector<uint8_t> &authenticated,
        SecureBuffer<32> &wrapping_key_out,
        std::string_view label) {
        StackStaging<kRevealStagingBytes> staging;
        DeriveWrappingKey(provider, kek_key, service, authenticated, staging.get(), wrapping_key_out.span(), label);
    }

    void DeriveWrappingKey(
        NCRYPT_PROV_HANDLE provider,
        NCRYPT_KEY_HANDLE kek_key,
        const std::string &service,
        const std::vector<uint8_t> &authenticated,
        Staging &staging,
        std::span<uint8_t, 32> wrapping_key_out,
        std::string_view label) {
        HKDFGUARD_REVEAL_PROBE(wrapping_key_out.data(), wrapping_key_out.size(), "K_wrap");
        if (authenticated.size() != kAuthenticatedLen) {
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "authenticated bytes have the wrong length");
        }
        // The salt is the header's, read from `authenticated` - the caller's
        // own copy, built once from the payload - so the point, HKDF's salt
        // and HKDF's info are all derived from the same bytes, whatever
        // another thread does to the caller's payload buffer meanwhile.
        const uint8_t *salt_copy = authenticated.data() + kSaltOffset;

        // H(salt): a P-256 point nobody knows the discrete log of. It is
        // computed here, not taken from the payload, so no attacker-chosen
        // point ever reaches the KEK. It is still checked through the
        // fuzzed BCrypt import before any KSP sees it: a point that failed
        // would mean a bug in hash_to_curve.cpp, and fails closed.
        uint8_t point[kPublicPointLen];
        PayloadEcdhPoint(salt_copy, point);
        if (!IsValidP256Point(point)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "hash-to-curve produced a point not on P-256");
        }

        // Import H(salt) on the KEK's own provider, to pair with the KEK's
        // private key. NCRYPT_SILENT_FLAG on both calls: a key with a
        // UI-requiring protection policy must fail, not prompt or block,
        // inside a non-interactive service.
        std::vector<uint8_t> point_blob(sizeof(BCRYPT_ECCKEY_BLOB) + kPublicPointLen);
        auto *header = reinterpret_cast<BCRYPT_ECCKEY_BLOB *>(point_blob.data());
        header->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
        header->cbKey = 32;
        memcpy(point_blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), point, kPublicPointLen);

        ScopedNCryptKey point_key;
        SECURITY_STATUS status = NCryptImportKey(
            provider, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, point_key.put(),
            point_blob.data(), static_cast<DWORD>(point_blob.size()), NCRYPT_SILENT_FLAG);
        if (status != ERROR_SUCCESS) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "NCryptImportKey(H(salt)) failed");
        }

        // Z = ECDH(KEK private key, H(salt)) - the step that runs inside the
        // TPM for a Platform Crypto Provider KEK. This is a use of the KEK's
        // private key, so it needs the same permission as unwrap: an account
        // the KEK's ACL doesn't admit is refused when it opens the key.
        ScopedNCryptSecret secret;
        status = NCryptSecretAgreement(kek_key, point_key.get(), secret.put(), NCRYPT_SILENT_FLAG);
        point_key.reset();
        if (status != ERROR_SUCCESS) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "NCryptSecretAgreement failed");
        }

        // Raw Z, little-endian from CNG, reversed into big-endian X - both
        // in staging, wiped by `z_scope` on every way out.
        const Staging::Scope z_scope(staging);
        const std::span<uint8_t, kSharedSecretLen> z_little_endian = staging.Take<kSharedSecretLen>();
        ExtractRawSecretFromNCrypt(secret.get(), z_little_endian);
        secret.reset(); // release the shared secret as soon as it is extracted
        const std::span<uint8_t, kSharedSecretLen> z = staging.Take<kSharedSecretLen>();
        HKDFGUARD_REVEAL_PROBE(z.data(), z.size(), "Z");
        std::ranges::reverse_copy(z_little_endian, z.begin());

        // HKDF-SHA512(salt = the payload's salt, IKM = Z, info = label ||
        // service || authenticated) -> the 32-byte AES-256-GCM wrapping key,
        // written straight into the caller's buffer.
        std::vector<uint8_t> info = BuildHkdfInfo(label, service, authenticated);
        HkdfSha512(staging, salt_copy, kSaltLen, z.data(), z.size(), info, wrapping_key_out);
    }
} // namespace hkdfguard

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(ecdh_hkdf)
#endif
