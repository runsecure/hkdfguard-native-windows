#include "wire_format.h"
#include "hkdf_errors.h"
#include <cstring> // memcpy
#include <utility> // std::cmp_*

namespace hkdfguard {
    // Writes the authenticated header - Version through DekCreatedAt - at the
    // fields' offsets. Nothing in this file handles a secret, so nothing
    // here is wiped.
    void SerializeWrappedDekHeader(
        uint8_t version,
        uint8_t provider_type,
        uint32_t key_id,
        const uint8_t salt[kSaltLen],
        uint64_t dek_created_at,
        uint8_t out[kHeaderLen]) {
        out[kVersionOffset] = version;
        out[kProviderTypeOffset] = provider_type;
        // Reserved bytes are written as zero so the format is deterministic
        // and ParseWrappedDek can require zero.
        out[kReservedOffset] = 0;
        out[kReservedOffset + 1] = 0;

        // KeyId, little-endian, byte by byte so the encoding does not depend
        // on the host's endianness.
        out[kKeyIdOffset + 0] = static_cast<uint8_t>(key_id & 0xFF);
        out[kKeyIdOffset + 1] = static_cast<uint8_t>((key_id >> 8) & 0xFF);
        out[kKeyIdOffset + 2] = static_cast<uint8_t>((key_id >> 16) & 0xFF);
        out[kKeyIdOffset + 3] = static_cast<uint8_t>((key_id >> 24) & 0xFF);

        memcpy(out + kSaltOffset, salt, kSaltLen);

        // DekCreatedAt, little-endian, as KeyId is.
        for (size_t i = 0; i < kDekCreatedAtLen; ++i) {
            out[kDekCreatedAtOffset + i] = static_cast<uint8_t>((dek_created_at >> (8 * i)) & 0xFF);
        }
    }

    std::optional<size_t> SecretLengthOfBlock(std::span<const uint8_t, kSecretBlockLen> block) noexcept {
        const size_t len = static_cast<size_t>(block[0]) | (static_cast<size_t>(block[1]) << 8);
        // Every byte is read, and those after the secret are collected
        // without a branch on any of them.
        uint8_t padding = 0;
        for (size_t i = 0; i < kSecretMaxLen; ++i) {
            const auto after = static_cast<uint8_t>(0 - static_cast<unsigned>(i >= len));
            padding = static_cast<uint8_t>(padding | (block[2 + i] & after));
        }
        if (len < 1 || len > kSecretMaxLen || padding != 0) {
            return std::nullopt;
        }
        return len;
    }

    void FillSecretBlock(std::span<const uint8_t> secret, std::span<uint8_t, kSecretBlockLen> block) noexcept {
        memset(block.data(), 0, block.size());
        block[0] = static_cast<uint8_t>(secret.size() & 0xFF);
        block[1] = static_cast<uint8_t>((secret.size() >> 8) & 0xFF);
        memcpy(block.data() + 2, secret.data(), secret.size());
    }

    namespace {
        // Builds the wire payload: the header first, through the same
        // function wrap used to build its AAD, so the bytes authenticated and
        // the bytes stored cannot drift apart; then the remaining fields in
        // order.
        void Serialize(
            uint8_t version, uint8_t provider_type, uint32_t key_id, const uint8_t *salt, uint64_t dek_created_at,
            const uint8_t *nonce, std::span<const uint8_t> ciphertext, const uint8_t *tag, const uint8_t *fingerprint,
            uint8_t *out) {
            SerializeWrappedDekHeader(version, provider_type, key_id, salt, dek_created_at, out);
            memcpy(out + kNonceOffset, nonce, kNonceLen);
            memcpy(out + kCiphertextOffset, ciphertext.data(), ciphertext.size());
            uint8_t *const after = out + kCiphertextOffset + ciphertext.size();
            memcpy(after, tag, kTagLen);
            memcpy(after + kTagLen, fingerprint, kFingerprintLen);
        }
    } // namespace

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
        uint8_t out[kTotalLen]) {
        Serialize(version, provider_type, key_id, salt, dek_created_at, nonce,
                  std::span(ciphertext, kCiphertextLen), tag, fingerprint, out);
    }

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
        uint8_t out[kSecretTotalLen]) {
        Serialize(version, provider_type, key_id, salt, dek_created_at, nonce,
                  std::span(ciphertext, kSecretBlockLen), tag, fingerprint, out);
    }

    // header || fingerprint: both fixed-length, so the encoding is
    // unambiguous as it stands.
    std::vector<uint8_t> BuildWrappedDekAuthenticated(
        const uint8_t header[kHeaderLen],
        const uint8_t fingerprint[kFingerprintLen]) {
        std::vector<uint8_t> authenticated;
        authenticated.reserve(kAuthenticatedLen);
        authenticated.insert(authenticated.end(), header, header + kHeaderLen);
        authenticated.insert(authenticated.end(), fingerprint, fingerprint + kFingerprintLen);
        return authenticated;
    }

    namespace {
    // Validates a caller-supplied buffer really is a well-formed payload of
    // either version, holding `ciphertext_len` bytes of ciphertext, then
    // returns a ParsedWrappedDek whose pointer fields alias into that same
    // buffer (see wire_format.h's comment on ParsedWrappedDek).
    ParsedWrappedDek Parse(const uint8_t *wrapped, int32_t wrapped_len, size_t ciphertext_len) {
        // The negative check comes first so the cast to size_t cannot wrap.
        if (wrapped == nullptr || wrapped_len < 0 ||
            std::cmp_not_equal(wrapped_len, kTotalLen - kCiphertextLen + ciphertext_len)) {
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_MALFORMED, "wrapped payload has wrong length");
        }

        // Reject anything other than the two versions this build
        // understands. A different version byte may be a newer format rather
        // than a broken payload, so it gets its own code,
        // HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED, distinct from the structural
        // HKDFGUARD_ERR_PAYLOAD_MALFORMED failures around it.
        const uint8_t version = wrapped[kVersionOffset];
        if (version != kFormatVersion1 && version != kFormatVersion2) {
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED, "unrecognized wrapped payload version");
        }

        // The reserved bytes carry no meaning, and are required to be zero
        // so that any meaning later assigned to them cannot be flipped
        // undetected in an existing payload.
        if (wrapped[kReservedOffset] != 0 || wrapped[kReservedOffset + 1] != 0) {
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_MALFORMED, "reserved bytes must be zero");
        }

        uint8_t provider_type = wrapped[kProviderTypeOffset];
        if (provider_type != kProviderTypeTpm && provider_type != kProviderTypeSoftware) {
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_MALFORMED, "unrecognized provider type");
        }

        // Little-endian KeyId, the mirror of SerializeWrappedDekHeader.
        uint32_t key_id =
                static_cast<uint32_t>(wrapped[kKeyIdOffset + 0]) |
                (static_cast<uint32_t>(wrapped[kKeyIdOffset + 1]) << 8) |
                (static_cast<uint32_t>(wrapped[kKeyIdOffset + 2]) << 16) |
                (static_cast<uint32_t>(wrapped[kKeyIdOffset + 3]) << 24);

        // Exactly one KeyId is legitimate (see kCurrentKeyId). Rejecting any
        // other here gives a precise HKDFGUARD_ERR_PAYLOAD_MALFORMED instead
        // of a less specific key-open failure in kek_store.cpp.
        if (key_id != kCurrentKeyId) {
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_MALFORMED, "unrecognized key id");
        }

        // DekCreatedAt carries no structure to check: any value parses, and
        // only authentication makes it trustworthy.
        uint64_t dek_created_at = 0;
        for (size_t i = 0; i < kDekCreatedAtLen; ++i) {
            dek_created_at |= static_cast<uint64_t>(wrapped[kDekCreatedAtOffset + i]) << (8 * i);
        }

        // The pointer fields alias the caller's buffer; nothing is copied.
        ParsedWrappedDek parsed{};
        parsed.version = version;
        parsed.provider_type = provider_type;
        parsed.key_id = key_id;
        parsed.dek_created_at = dek_created_at;
        parsed.header = wrapped; // the header is the payload's first kHeaderLen bytes
        parsed.salt = wrapped + kSaltOffset;
        parsed.nonce = wrapped + kNonceOffset;
        parsed.ciphertext = wrapped + kCiphertextOffset;
        parsed.ciphertext_len = ciphertext_len;
        parsed.tag = parsed.ciphertext + ciphertext_len;
        parsed.fingerprint = parsed.tag + kTagLen;
        return parsed;
    }
    } // namespace

    ParsedWrappedDek ParseWrappedDek(const uint8_t *wrapped, int32_t wrapped_len) {
        return Parse(wrapped, wrapped_len, kCiphertextLen);
    }

    ParsedWrappedDek ParseWrappedSecret(const uint8_t *wrapped, int32_t wrapped_len) {
        return Parse(wrapped, wrapped_len, kSecretBlockLen);
    }
} // namespace hkdfguard
