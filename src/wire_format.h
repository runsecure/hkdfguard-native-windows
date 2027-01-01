#pragma once

#include <cstddef> // size_t
#include <cstdint> // uint8_t, uint32_t
#include <optional>
#include <span>
#include <vector> // std::vector (BuildWrappedDekAuthenticated's result)

namespace hkdfguard {
    // Wrapped payload layout, shared by both versions (all integers
    // little-endian; total 140 bytes, identical regardless of which KEK
    // provider produced it):
    //
    //   offset  size  field
    //   0       1     Version            (kFormatVersion1 or kFormatVersion2)
    //   1       1     ProviderType       (1 = Platform Crypto Provider, 2 = Software KSP)
    //   2       2     Reserved           (must be 0; rejected otherwise)
    //   4       4     KeyId              (little-endian; = 1 for this format version)
    //   8       32    Salt               (random per payload; see below)
    //   40      8     DekCreatedAt       (u64, seconds since the Unix epoch, UTC: when the
    //                                     DEK was first wrapped - see below)
    //   48      12    Nonce              (AES-GCM IV)
    //   60      32    Ciphertext         (AES-256-GCM ciphertext of the 32-byte DEK)
    //   92      16    Tag                (AES-GCM authentication tag)
    //   108     32    KekFingerprint     (version 1: SHA-256 of the KEK's public key, raw X || Y;
    //                                     version 2: a fixed PRF output of the KEK - see kek_v2.h)
    //
    // DekCreatedAt (ADR-0005 decision 11; docs/specs/aead-sessions-v1.md
    // section 17.1) records when the DEK inside was first wrapped. The
    // library sets it from the wall clock (wall_clock.h) on a first wrap and
    // copies it unchanged on a re-wrap; no caller ever supplies it. It is in
    // the header, so it is bound into the wrapping key and authenticated as
    // AAD: it can't be altered without the KEK. It is only as true as the
    // host's clock was then - an authenticated claim from the host, not a
    // trusted timestamp. The field was added in place, before release:
    // payloads in the earlier 132-byte layout no longer parse.
    //
    // The two versions differ only in how the wrapping key and the
    // fingerprint are derived. Version 2 (the default; see policy.h's
    // LoadPayloadVersionPolicy) derives both with the KEK as a symmetric PRF
    // key (sp800_108.h), so there is no public key for a quantum computer to
    // work on. Version 1 is described here. Which one a host writes and
    // accepts is policy alone: a host uses exactly one, and the version byte
    // - authenticated like every header field - is checked against it.
    //
    // In version 1, the wrapping key is Z = ECDH(KEK private key, H(Salt)), where H hashes
    // the salt to a P-256 point (hash_to_curve.h). Nobody knows the discrete
    // log of H(Salt), so computing Z needs the KEK's *private* key: only an
    // account authorized to use the KEK can create a payload, and knowing
    // the KEK's public key is not enough to forge one. The salt is also
    // HKDF's salt, and is otherwise unstructured - any 32 bytes are a
    // well-formed salt.
    //
    // The payload's *authenticated bytes* are header || KekFingerprint (see
    // BuildWrappedDekAuthenticated) - every byte except the Nonce,
    // Ciphertext and Tag - and they are used twice: as the AES-GCM AAD, and
    // inside HKDF's info, after the normalized
    // service name (see ecdh_hkdf.h). So every field is bound into the
    // wrapping key itself, not only checked by the tag. The header is bytes
    // 0..47 - Version, ProviderType, Reserved, KeyId, Salt and DekCreatedAt - so every
    // field a parser reads or routes on is authenticated: a payload whose
    // version, provider type or KeyId was rewritten fails even when the
    // rewritten value would itself parse, so a future format version cannot
    // relabel a payload as this one. The service name is bound through the key (HKDF info), not the
    // AAD: unwrapped under the wrong service, the key is wrong and the tag
    // fails. The Nonce is not authenticated bytes: AesGcmEncrypt generates
    // it, so it does not exist yet when they are fixed, and GCM
    // authenticates it inherently (a different nonce changes both the
    // keystream and the tag). The Ciphertext and Tag are what everything
    // else is authenticated *with*.
    //
    // KekFingerprint identifies which KEK produced the payload. It is both
    // (a) authenticated - it is part of the authenticated bytes, alongside
    // the header - and (b) checked explicitly on unwrap, before any ECDH
    // or decryption: the KEK selected by (service, ProviderType, KeyId) is
    // opened, its public key fingerprinted the same way, and a mismatch is
    // rejected as HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH. That turns "wrong key" into a
    // precise, cheap failure (no TPM operation spent on it) instead of an
    // authentication failure indistinguishable from tampering. It is a
    // check, never a lookup: key selection is always by the routing fields,
    // and the fingerprint is compared against the result - searching keys
    // for a matching fingerprint would let an attacker-controlled field
    // steer key selection.
    //
    // The input hashed is the raw 64-byte X || Y, with no 0x04 prefix. Other
    // platforms hash the SEC1 encoding (0x04 || X || Y), so a fingerprint is
    // only meaningful on the platform that produced it; payloads are only
    // opened on the host that wrapped them.
    //
    // Serialized field-by-field rather than via a packed C struct, so the
    // wire format has no dependency on compiler struct-packing rules.

    constexpr uint8_t kFormatVersion1 = 1; // ECDH P-256 + HKDF-SHA512 (ecdh_hkdf.h)
    constexpr uint8_t kFormatVersion2 = 2; // SP 800-108 KDF keyed by a symmetric KEK (kek_v2.h)

    // The only KeyId value this format version ever produces or accepts.
    // HkdfGuard has no key-rotation mechanism by design: a KEK is meant to
    // be long-lived, and a new KEK is obtained by versioning the *service
    // name* (e.g. "myapp.v2" gets its own, independent KEK), not by rotating
    // KeyId. ParseWrappedDek therefore rejects any other KeyId as malformed
    // rather than letting kek_store.cpp's KeyName look for a persisted key
    // that cannot exist.
    constexpr uint32_t kCurrentKeyId = 1;

    constexpr uint8_t kProviderTypeTpm = 1; // Microsoft Platform Crypto Provider
    constexpr uint8_t kProviderTypeSoftware = 2; // Microsoft Software Key Storage Provider

    constexpr size_t kSaltLen = 32;
    // A raw P-256 public point, X || Y - the KEK's public key and H(Salt).
    // Not part of the payload.
    constexpr size_t kPublicPointLen = 64;
    constexpr size_t kNonceLen = 12;
    constexpr size_t kCiphertextLen = 32; // == HKDFGUARD_DEK_LEN
    constexpr size_t kTagLen = 16;
    constexpr size_t kFingerprintLen = 32; // SHA-256 output

    constexpr size_t kDekCreatedAtLen = 8; // u64 seconds since the Unix epoch

    // Byte offsets of each field within the 140-byte payload.
    constexpr size_t kVersionOffset = 0;
    constexpr size_t kProviderTypeOffset = 1;
    constexpr size_t kReservedOffset = 2;
    constexpr size_t kKeyIdOffset = 4;
    constexpr size_t kSaltOffset = 8;
    constexpr size_t kDekCreatedAtOffset = kSaltOffset + kSaltLen; // 40
    constexpr size_t kNonceOffset = kDekCreatedAtOffset + kDekCreatedAtLen; // 48
    constexpr size_t kCiphertextOffset = kNonceOffset + kNonceLen; // 60
    constexpr size_t kTagOffset = kCiphertextOffset + kCiphertextLen; // 92
    constexpr size_t kFingerprintOffset = kTagOffset + kTagLen; // 108
    constexpr size_t kTotalLen = kFingerprintOffset + kFingerprintLen; // 140

    // The authenticated header: every byte before the Nonce (Version through
    // DekCreatedAt). It is a prefix of the payload, so on unwrap the AAD is
    // built from the received bytes themselves, never from a
    // re-serialization of what was parsed out of them.
    constexpr size_t kHeaderLen = kNonceOffset; // 48

    // header || KekFingerprint: the AES-GCM AAD, and the tail of HKDF's info.
    constexpr size_t kAuthenticatedLen = kHeaderLen + kFingerprintLen; // 80

    // A wrapped secret (hkdfguard_wrap_secret): the same layout, with the
    // 258-byte block in place of the 32-byte DEK, so 366 bytes, whatever the
    // secret's length:
    //
    //   header (48) | Nonce (12) | Ciphertext (258) | Tag (16) | KekFingerprint (32)
    //
    // The header's DekCreatedAt is when the secret was wrapped. No other
    // field differs, and neither does what is authenticated; the wrapping
    // key does: it is derived under "hkdfguard-secret-v1/" and the secret's
    // name instead of the DEK's label (sp800_108.h, ecdh_hkdf.h). So a
    // secret never opens as a DEK, nor under another name; the lengths alone
    // already tell the two apart. The name is not stored in the payload.
    //
    // The block: the secret's length (u16, little-endian, 1 to 256), the
    // secret, then zeros. The length is encrypted with the secret, so a
    // payload says nothing of it.
    constexpr size_t kSecretMaxLen = 256;
    constexpr size_t kSecretBlockLen = 2 + kSecretMaxLen; // 258
    constexpr size_t kSecretTotalLen = kTotalLen - kCiphertextLen + kSecretBlockLen;
    static_assert(kSecretTotalLen == 366);

    // The length of the secret `block` holds, or empty if it isn't a block
    // this library makes: a length outside 1 to 256, or a byte after the
    // secret that isn't zero. The block is secret; it is read whole whatever
    // it holds.
    std::optional<size_t> SecretLengthOfBlock(std::span<const uint8_t, kSecretBlockLen> block) noexcept;

    // Writes the block for `secret` (1 to 256 bytes) into `block`.
    void FillSecretBlock(std::span<const uint8_t> secret, std::span<uint8_t, kSecretBlockLen> block) noexcept;

    // The parsed-out fields of a wrapped payload, returned by
    // ParseWrappedDek and ParseWrappedSecret. Nothing here is secret (metadata, the salt, and the
    // ciphertext/tag), so no wiping is needed.
    //
    // The pointer fields do not own memory: they point into the `wrapped`
    // buffer they were parsed from and are valid only as long as it is.
    // UnwrapCore (reveal_core.cpp) parses its own copy of a payload, never
    // a buffer a caller of the C ABI still holds (remediation ABI-1, ABI-2).
    struct ParsedWrappedDek {
        uint8_t version; // kFormatVersion1 or kFormatVersion2
        uint8_t provider_type;
        uint32_t key_id;
        // When the DEK was first wrapped. Read from the header as received:
        // trust it only once the payload has authenticated (UnwrapCore's
        // result), never from a parse alone.
        uint64_t dek_created_at;
        const uint8_t *header; // kHeaderLen bytes, as received - the AAD's first part
        const uint8_t *salt; // kSaltLen bytes
        const uint8_t *nonce; // kNonceLen bytes
        const uint8_t *ciphertext; // kCiphertextLen bytes; a secret's kSecretBlockLen
        size_t ciphertext_len;
        const uint8_t *tag; // kTagLen bytes
        const uint8_t *fingerprint; // kFingerprintLen bytes
    };

    // Writes a kTotalLen-byte payload of format `version` into out.
    // Array-parameter sizes document the expected byte counts; they are not
    // enforced.
    void SerializeWrappedDek(
        uint8_t version,
        uint8_t provider_type,
        uint32_t key_id,
        const uint8_t salt[kSaltLen],
        uint64_t dek_created_at,
        const uint8_t nonce[kNonceLen],
        const uint8_t ciphertext[kCiphertextLen],
        const uint8_t tag[kTagLen],
        const uint8_t fingerprint[kFingerprintLen],
        uint8_t out[kTotalLen]);

    // SerializeWrappedDek for a wrapped secret: `ciphertext` is the encrypted
    // block, and `out` kSecretTotalLen bytes.
    void SerializeWrappedSecret(
        uint8_t version,
        uint8_t provider_type,
        uint32_t key_id,
        const uint8_t salt[kSaltLen],
        uint64_t dek_created_at,
        const uint8_t nonce[kNonceLen],
        const uint8_t ciphertext[kSecretBlockLen],
        const uint8_t tag[kTagLen],
        const uint8_t fingerprint[kFingerprintLen],
        uint8_t out[kSecretTotalLen]);

    // Writes just the kHeaderLen-byte header (Version through DekCreatedAt) into
    // out - exactly the first kHeaderLen bytes SerializeWrappedDek writes,
    // since that function writes its header through this one. Wrap needs the
    // header before the payload exists, to build the AAD it encrypts under.
    void SerializeWrappedDekHeader(
        uint8_t version,
        uint8_t provider_type,
        uint32_t key_id,
        const uint8_t salt[kSaltLen],
        uint64_t dek_created_at,
        uint8_t out[kHeaderLen]);

    // The payload's authenticated bytes: header || fingerprint
    // (kAuthenticatedLen bytes; see the layout comment above). Used as the
    // AES-GCM AAD and passed to DeriveWrappingKey for HKDF's info. Wrap
    // passes the header it is about to serialize; unwrap passes
    // ParsedWrappedDek::header, the received bytes. None of it is secret.
    std::vector<uint8_t> BuildWrappedDekAuthenticated(
        const uint8_t header[kHeaderLen],
        const uint8_t fingerprint[kFingerprintLen]);

    // Validates and parses a wrapped payload of either version - whether the
    // host's policy accepts that version is hkdfguard.cpp's check, not this
    // one's. Throws HkdfGuardError with
    // HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED if the version is not recognized,
    // and with HKDFGUARD_ERR_PAYLOAD_MALFORMED if wrapped_len != kTotalLen,
    // the reserved bytes are not zero, the provider type is not
    // recognized, or KeyId is not kCurrentKeyId (see that constant). The
    // fingerprint is *not* checked here - that needs the KEK opened, which
    // is hkdfguard.cpp's job.
    ParsedWrappedDek ParseWrappedDek(const uint8_t *wrapped, int32_t wrapped_len);

    // The same for a wrapped secret, which is kSecretTotalLen bytes.
    ParsedWrappedDek ParseWrappedSecret(const uint8_t *wrapped, int32_t wrapped_len);
} // namespace hkdfguard
