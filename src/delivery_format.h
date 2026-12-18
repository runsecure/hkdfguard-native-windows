#pragma once

// Envelope delivery's formats (docs/specs/dek-delivery-v1.md): the
// delivery envelope, version 1, suite 1 (section 4), and the two files a
// host keeps per service, the delivery key file (section 5.2) and the
// replay state file (section 5.3), with the replay rule itself.
//
// Pure: no file, policy, clock, key or provider - the fuzz targets
// fuzz_delivery_envelope and fuzz_delivery_files feed these parsers
// arbitrary bytes. An Envelope is a view of the bytes it was parsed from,
// and until its signature has been verified (section 7.1 step 5) all of it
// is untrusted.
//
// The envelope is the shared contract: byte for byte the Linux library's
// (src/delivery/format.rs), pinned by docs/specs/dek-delivery-v1-vectors.json.
// The two host files have the Linux layouts; only what the delivery key
// file's wrapped seed holds is Windows' own (see kWrappedSeedLen).

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace hkdfguard::delivery {
    // ---- The envelope (section 4.1) -------------------------------------

    inline constexpr std::array<uint8_t, 4> kEnvelopeMagic = {'H', 'K', 'D', 'E'};
    inline constexpr uint8_t kEnvelopeVersion = 1;
    // ML-KEM-1024, SP 800-108 HMAC-SHA-256, AES-256-GCM, ML-DSA-87.
    inline constexpr uint8_t kEnvelopeSuite = 1;

    inline constexpr size_t kEkLen = 1568;            // ML-KEM-1024 encapsulation key
    inline constexpr size_t kKemSeedLen = 64;         // FIPS 203 seed d || z
    inline constexpr size_t kSharedSecretLen = 32;    // ML-KEM shared secret
    inline constexpr size_t kKemCiphertextLen = 1568; // ML-KEM-1024 ciphertext
    inline constexpr size_t kFingerprintLen = 32;     // SHA-256: delivery key ID, signer fingerprint
    inline constexpr size_t kSignerPubkeyLen = 2592;  // ML-DSA-87 public key
    inline constexpr size_t kSignerSeedLen = 32;      // FIPS 204 key generation seed
    inline constexpr size_t kSignatureLen = 4627;     // ML-DSA-87 signature
    inline constexpr size_t kEnvelopeIdLen = 16;
    inline constexpr size_t kEnvelopeNonceLen = 12;
    inline constexpr size_t kDekLen = 32;
    inline constexpr size_t kGcmTagLen = 16;
    inline constexpr size_t kEncryptedDekLen = kDekLen + kGcmTagLen;
    inline constexpr size_t kMuLen = 64;
    inline constexpr size_t kMaxServiceLen = 128;

    // magic, version, suite, service_len.
    inline constexpr size_t kEnvelopePrefixLen = 4 + 1 + 1 + 2;
    // An unsigned envelope apart from its service name.
    inline constexpr size_t kUnsignedFixedLen = kEnvelopePrefixLen + kFingerprintLen + kSignerPubkeyLen +
                                                kEnvelopeIdLen + 8 + 8 + kKemCiphertextLen + kEnvelopeNonceLen +
                                                kEncryptedDekLen;
    // A signed envelope apart from its service name.
    inline constexpr size_t kEnvelopeFixedLen = kUnsignedFixedLen + kSignatureLen;
    inline constexpr size_t kMinEnvelopeLen = kEnvelopeFixedLen + 1;
    inline constexpr size_t kMaxEnvelopeLen = kEnvelopeFixedLen + kMaxServiceLen;
    inline constexpr size_t kMaxUnsignedLen = kUnsignedFixedLen + kMaxServiceLen;
    static_assert(kUnsignedFixedLen == 4292 && kEnvelopeFixedLen == 8919, "spec section 4.1");
    static_assert(kMinEnvelopeLen == 8920 && kMaxEnvelopeLen == 9047, "spec section 4.1");

    // M begins with the 25-byte label and a zero byte (section 4.3). The
    // FIPS 204 context string is empty, always.
    inline constexpr std::string_view kSignLabel{"hkdfguard-dek-delivery-v1\0", 26};
    // The SP 800-108 label of K, the key that encrypts the DEK (section 4.2).
    inline constexpr std::string_view kEnvelopeKdfLabel = "hkdfguard-delivery-v1";

    // A parsed envelope, signed or not: a view of the bytes it was parsed
    // from, which passed every rule of section 4.4. Every accessor returns
    // a view into those bytes; they must outlive the Envelope.
    class Envelope {
    public:
        // The normalized service name the envelope was sealed for.
        [[nodiscard]] std::string_view service() const;
        // SHA-256(ek) of the delivery key it was sealed to.
        [[nodiscard]] std::span<const uint8_t, kFingerprintLen> delivery_key_id() const;
        [[nodiscard]] std::span<const uint8_t, kSignerPubkeyLen> signer_pubkey() const;
        [[nodiscard]] std::span<const uint8_t, kEnvelopeIdLen> envelope_id() const;
        [[nodiscard]] uint64_t created_at() const; // Unix seconds
        [[nodiscard]] uint64_t expires_at() const; // Unix seconds
        [[nodiscard]] std::span<const uint8_t, kKemCiphertextLen> kem_ciphertext() const;
        // Every byte from magic through kem_ciphertext: what K is bound to.
        [[nodiscard]] std::span<const uint8_t> header() const;
        [[nodiscard]] std::span<const uint8_t, kEnvelopeNonceLen> nonce() const;
        // Every byte from magic through nonce: the AES-GCM AAD.
        [[nodiscard]] std::span<const uint8_t> aad() const;
        // The AES-256-GCM ciphertext of the DEK, then the tag.
        [[nodiscard]] std::span<const uint8_t, kEncryptedDekLen> encrypted_dek() const;
        // Every byte from magic through encrypted_dek: the unsigned
        // envelope, which M is the label followed by.
        [[nodiscard]] std::span<const uint8_t> unsigned_bytes() const;
        // The signature; empty for an unsigned envelope.
        [[nodiscard]] std::span<const uint8_t> signature() const;
        [[nodiscard]] bool is_signed() const { return signed_; }

    private:
        friend std::optional<Envelope> ParseEnvelopeAs(std::span<const uint8_t>, bool, std::string &);
        Envelope(std::span<const uint8_t> bytes, size_t service_len, bool is_signed)
            : bytes_(bytes), service_len_(service_len), signed_(is_signed) {}
        [[nodiscard]] size_t after_service(size_t offset) const { return kEnvelopePrefixLen + service_len_ + offset; }
        [[nodiscard]] size_t header_len() const;

        std::span<const uint8_t> bytes_;
        size_t service_len_;
        bool signed_;
    };

    // Section 4.4, in its order: the length; magic, version, suite; the
    // service length and the exact total it implies; a valid service name
    // already in normalized form; the two times (each at most INT64_MAX,
    // expires_at > created_at). Reads no field it has not bounded. Empty
    // on refusal, with `why` set to the sentence of the ENVELOPE_MALFORMED
    // message - lengths and numbers, never the envelope's bytes.
    std::optional<Envelope> ParseEnvelope(std::span<const uint8_t> bytes, std::string &why);
    // The same for an unsigned envelope: the bytes without `signature`.
    std::optional<Envelope> ParseUnsignedEnvelope(std::span<const uint8_t> bytes, std::string &why);
    std::optional<Envelope> ParseEnvelopeAs(std::span<const uint8_t> bytes, bool is_signed, std::string &why);

    // M (section 4.3): the label, then the unsigned envelope. Public bytes.
    std::vector<uint8_t> BuildMessage(std::span<const uint8_t> unsigned_envelope);

    // The fields of a header, for WriteHeader.
    struct HeaderFields {
        std::string_view service; // valid and normalized: the caller checked
        std::span<const uint8_t, kFingerprintLen> delivery_key_id;
        std::span<const uint8_t, kSignerPubkeyLen> signer_pubkey;
        std::span<const uint8_t, kEnvelopeIdLen> envelope_id;
        uint64_t created_at;
        uint64_t expires_at;
        std::span<const uint8_t, kKemCiphertextLen> kem_ciphertext;
    };

    // `header` (section 4.2): every byte from magic through
    // kem_ciphertext, with room reserved for the rest of the envelope.
    std::vector<uint8_t> WriteHeader(const HeaderFields &fields);

    // The SP 800-108 block K is the HMAC-SHA-256 of under the shared
    // secret (section 4.2): [1]_32 || "hkdfguard-delivery-v1" || 0x00 ||
    // header_hash || [256]_32. `header_hash` is SHA-256(header).
    std::vector<uint8_t> EnvelopeKdfInput(std::span<const uint8_t, 32> header_hash);

    // ---- Signer public keys (section 8.5) -------------------------------

    // The fixed 22-byte prefix of an ML-DSA-87 SubjectPublicKeyInfo (RFC
    // 9881, id-ml-dsa-87, 2.16.840.1.101.3.4.3.19), confirmed against the
    // vectors' OpenSSL 3.5 key.
    inline constexpr std::array<uint8_t, 22> kMlDsa87SpkiPrefix = {
        0x30, 0x82, 0x0A, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
        0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0A, 0x21, 0x00};

    // A signer's public key as read from a file: 2592 raw bytes, or the
    // 2614-byte DER SubjectPublicKeyInfo. Anything else is empty.
    std::optional<std::array<uint8_t, kSignerPubkeyLen>> SignerPubkeyFromFile(std::span<const uint8_t> bytes);

    // ---- Hex ------------------------------------------------------------

    std::string Hex(std::span<const uint8_t> bytes);
    // Exactly 2 * N hex characters, either case; nothing else.
    template <size_t N>
    std::optional<std::array<uint8_t, N>> ParseHex(std::string_view text);
    std::optional<std::vector<uint8_t>> ParseHexAny(std::string_view text, size_t len);

    template <size_t N>
    std::optional<std::array<uint8_t, N>> ParseHex(std::string_view text) {
        std::optional<std::vector<uint8_t>> bytes = ParseHexAny(text, N);
        if (!bytes) return std::nullopt;
        std::array<uint8_t, N> out{};
        for (size_t i = 0; i < N; ++i) out[i] = (*bytes)[i];
        return out;
    }

    // ---- The delivery key file (section 5.2) ----------------------------

    inline constexpr std::array<uint8_t, 4> kKeyFileMagic = {'H', 'K', 'D', 'K'};
    inline constexpr uint8_t kKeyFileVersion = 1;
    inline constexpr uint8_t kKeyFileSuite = 1;
    // magic, version, suite, created_at, ek, wrapped_len.
    inline constexpr size_t kKeyFileFixedLen = 4 + 1 + 1 + 8 + kEkLen + 2;
    static_assert(kKeyFileFixedLen == 1584, "spec section 5.2");

    // What the wrapped seed is on Windows: the 64-byte seed sealed under
    // the service's payload version 2 KEK exactly as a wrapped DEK is
    // (wire_format.h's layout, with a 64-byte ciphertext), but under the
    // SP 800-108 label "hkdfguard-delivery-key-v1" (sp800_108.h's
    // kDeliveryKeyLabel) instead of the wrap label, so a seed never opens
    // as a DEK and a DEK never opens as a seed:
    //
    //   Version (2) | ProviderType | Reserved (0, 0) | KeyId (1, LE)
    //   | Salt (32) | DekCreatedAt (8, LE: when the seed was sealed)
    //   | Nonce (12) | Ciphertext (64) | Tag (16) | KekFingerprint (32)
    inline constexpr size_t kWrappedSeedHeaderLen = 48; // == wire_format.h's kHeaderLen
    inline constexpr size_t kWrappedSeedLen = kWrappedSeedHeaderLen + 12 + kKemSeedLen + 16 + 32;
    static_assert(kWrappedSeedLen == 172);
    inline constexpr size_t kKeyFileLen = kKeyFileFixedLen + kWrappedSeedLen;

    struct DeliveryKeyFile {
        uint64_t created_at = 0;
        std::array<uint8_t, kEkLen> ek{};
        std::array<uint8_t, kWrappedSeedLen> wrapped_seed{};
    };

    std::vector<uint8_t> SerializeKeyFile(const DeliveryKeyFile &file);
    // Empty on refusal, `why` the sentence of the FILE_MALFORMED message:
    // the magic, version and suite, and the exact length its wrapped_len
    // implies, which must be kWrappedSeedLen, whose own version, reserved
    // bytes and KeyId must be those this library writes. Whether `ek` is a
    // valid ML-KEM-1024 key is the caller's check (delivery_crypto.h).
    std::optional<DeliveryKeyFile> ParseKeyFile(std::span<const uint8_t> bytes, std::string &why);

    // ---- The replay state file (section 5.3) ----------------------------

    inline constexpr std::array<uint8_t, 4> kStateFileMagic = {'H', 'K', 'D', 'S'};
    inline constexpr uint8_t kStateFileVersion = 1;
    inline constexpr size_t kMaxStateEntries = 255;
    inline constexpr size_t kStateFixedLen = 4 + 1 + 2 + 8;
    inline constexpr size_t kStateEntryLen = 8 + kEnvelopeIdLen;
    inline constexpr size_t kMaxStateFileLen = kStateFixedLen + kMaxStateEntries * kStateEntryLen;

    struct StateEntry {
        uint64_t created_at = 0;
        std::array<uint8_t, kEnvelopeIdLen> envelope_id{};
        bool operator==(const StateEntry &) const = default;
    };

    // What a host remembers of the envelopes it accepted for one service.
    // `floor`: no envelope created before it is accepted any more - the
    // latest, over every accepted envelope, of the earlier of its
    // created_at and the host's clock when it was accepted. `entries`:
    // 1 to 255 accepted envelopes, each with created_at >= floor.
    struct ReplayState {
        uint64_t floor = 0;
        std::vector<StateEntry> entries;
        bool operator==(const ReplayState &) const = default;
    };

    std::vector<uint8_t> SerializeState(const ReplayState &state);
    // Empty on refusal, `why` the sentence of the FILE_MALFORMED message.
    std::optional<ReplayState> ParseState(std::span<const uint8_t> bytes, std::string &why);

    // Why the replay check refused an envelope. BeforeANewerOne: it was
    // created before the newest envelope accepted (the latest created_at
    // in `entries`), so accepting it would replace that envelope's DEK
    // with an older one.
    enum class ReplayRefusal { None, AlreadyAccepted, BeforeTheFloor, BeforeANewerOne, Full };

    // The replay check of section 5.3 and the state after it. Accepted
    // when the ID is not remembered, created_at >= floor, and created_at
    // is not earlier than the newest created_at in `entries` (equal is
    // allowed). Accepting raises the floor to min(created_at, now) if that
    // is later, forgets entries the new floor refuses by itself, and adds
    // this one - more than 255 entries is Full. `state` empty means
    // nothing was accepted.
    //
    // The floor stops at `now` so that an envelope sealed by a clock
    // running ahead doesn't raise it into the future; the newest-envelope
    // rule still keeps an older envelope, held back and dated between the
    // floor and that one, from replacing its DEK. The newest accepted
    // envelope stays in `entries` until the floor passes it. The cost:
    // after a fast-dated envelope, correctly dated ones are refused until
    // the host's clock reaches its time, at most the skew allowed.
    ReplayRefusal AcceptEnvelope(const std::optional<ReplayState> &state, uint64_t created_at,
                                 std::span<const uint8_t, kEnvelopeIdLen> envelope_id, uint64_t now,
                                 ReplayState &next);
} // namespace hkdfguard::delivery
