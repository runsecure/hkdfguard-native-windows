#include "delivery_format.h"

#include "hkdf_errors.h"  // HkdfGuardError, from NormalizeService
#include "service_name.h" // NormalizeService

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>

namespace hkdfguard::delivery {
    namespace {
        uint64_t ReadU64Le(const uint8_t *p) {
            uint64_t v = 0;
            for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
            return v;
        }

        void AppendU64Le(std::vector<uint8_t> &out, uint64_t v) {
            for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
        }

        void AppendU16Le(std::vector<uint8_t> &out, size_t v) {
            out.push_back(static_cast<uint8_t>(v & 0xFF));
            out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
        }

        void AppendU32Be(std::vector<uint8_t> &out, uint32_t v) {
            for (int i = 3; i >= 0; --i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
        }

        template <size_t N>
        void Append(std::vector<uint8_t> &out, std::span<const uint8_t, N> bytes) {
            out.insert(out.end(), bytes.begin(), bytes.end());
        }

        // Whether `name` is a valid service name already in its normalized
        // (lower-case) form: NormalizeService accepts it and returns it
        // unchanged.
        bool IsNormalizedServiceName(std::string_view name) {
            if (name.empty() || name.size() > kMaxServiceLen || name.find('\0') != std::string_view::npos) {
                return false;
            }
            try {
                const std::string terminated(name);
                return NormalizeService(terminated.c_str()) == terminated;
            } catch (const HkdfGuardError &) {
                return false;
            }
        }
    } // namespace

    // ---- Envelope accessors ---------------------------------------------

    std::string_view Envelope::service() const {
        return {reinterpret_cast<const char *>(bytes_.data() + kEnvelopePrefixLen), service_len_};
    }

    std::span<const uint8_t, kFingerprintLen> Envelope::delivery_key_id() const {
        return bytes_.subspan(after_service(0)).first<kFingerprintLen>();
    }

    std::span<const uint8_t, kSignerPubkeyLen> Envelope::signer_pubkey() const {
        return bytes_.subspan(after_service(kFingerprintLen)).first<kSignerPubkeyLen>();
    }

    std::span<const uint8_t, kEnvelopeIdLen> Envelope::envelope_id() const {
        return bytes_.subspan(after_service(kFingerprintLen + kSignerPubkeyLen)).first<kEnvelopeIdLen>();
    }

    uint64_t Envelope::created_at() const {
        return ReadU64Le(bytes_.data() + after_service(kFingerprintLen + kSignerPubkeyLen + kEnvelopeIdLen));
    }

    uint64_t Envelope::expires_at() const {
        return ReadU64Le(bytes_.data() + after_service(kFingerprintLen + kSignerPubkeyLen + kEnvelopeIdLen + 8));
    }

    std::span<const uint8_t, kKemCiphertextLen> Envelope::kem_ciphertext() const {
        return bytes_.subspan(after_service(kFingerprintLen + kSignerPubkeyLen + kEnvelopeIdLen + 16))
            .first<kKemCiphertextLen>();
    }

    size_t Envelope::header_len() const {
        return after_service(kFingerprintLen + kSignerPubkeyLen + kEnvelopeIdLen + 16 + kKemCiphertextLen);
    }

    std::span<const uint8_t> Envelope::header() const { return bytes_.first(header_len()); }

    std::span<const uint8_t, kEnvelopeNonceLen> Envelope::nonce() const {
        return bytes_.subspan(header_len()).first<kEnvelopeNonceLen>();
    }

    std::span<const uint8_t> Envelope::aad() const { return bytes_.first(header_len() + kEnvelopeNonceLen); }

    std::span<const uint8_t, kEncryptedDekLen> Envelope::encrypted_dek() const {
        return bytes_.subspan(header_len() + kEnvelopeNonceLen).first<kEncryptedDekLen>();
    }

    std::span<const uint8_t> Envelope::unsigned_bytes() const {
        return bytes_.first(kUnsignedFixedLen + service_len_);
    }

    std::span<const uint8_t> Envelope::signature() const {
        if (!signed_) return {};
        return bytes_.subspan(kUnsignedFixedLen + service_len_);
    }

    // ---- Parsing (section 4.4) ------------------------------------------

    std::optional<Envelope> ParseEnvelopeAs(std::span<const uint8_t> bytes, bool is_signed, std::string &why) {
        const size_t fixed = is_signed ? kEnvelopeFixedLen : kUnsignedFixedLen;
        const char *what = is_signed ? "an envelope" : "an unsigned envelope";

        // 1. The length: nothing below reads a field it has not bounded.
        if (bytes.size() < fixed + 1 || bytes.size() > fixed + kMaxServiceLen) {
            why = "it is " + std::to_string(bytes.size()) + " bytes, and " + what + " is " +
                  std::to_string(fixed + 1) + " to " + std::to_string(fixed + kMaxServiceLen) + " bytes";
            return std::nullopt;
        }
        // 2. Magic, version, suite.
        if (!std::equal(kEnvelopeMagic.begin(), kEnvelopeMagic.end(), bytes.begin())) {
            why = "it does not start with \"HKDE\"";
            return std::nullopt;
        }
        if (bytes[4] != kEnvelopeVersion) {
            why = "its version is " + std::to_string(bytes[4]) + ", and this library understands version " +
                  std::to_string(kEnvelopeVersion);
            return std::nullopt;
        }
        if (bytes[5] != kEnvelopeSuite) {
            why = "its suite is " + std::to_string(bytes[5]) + ", and this library understands suite " +
                  std::to_string(kEnvelopeSuite);
            return std::nullopt;
        }
        // 3. service_len, and the exact total it implies.
        const size_t service_len = static_cast<size_t>(bytes[6]) | (static_cast<size_t>(bytes[7]) << 8);
        if (service_len < 1 || service_len > kMaxServiceLen) {
            why = "its service name length is " + std::to_string(service_len) + ", outside 1..=" +
                  std::to_string(kMaxServiceLen);
            return std::nullopt;
        }
        if (bytes.size() != fixed + service_len) {
            why = "it is " + std::to_string(bytes.size()) + " bytes, and " + what + " with a " +
                  std::to_string(service_len) + "-byte service name is exactly " +
                  std::to_string(fixed + service_len) + " bytes";
            return std::nullopt;
        }
        Envelope envelope(bytes, service_len, is_signed);
        // 4. A valid service name, already in normalized form.
        if (!IsNormalizedServiceName(envelope.service())) {
            why = "its service name is not a valid service name in normalized (lower-case) form";
            return std::nullopt;
        }
        // 5. The times.
        constexpr uint64_t kInt64Max = static_cast<uint64_t>((std::numeric_limits<int64_t>::max)());
        if (envelope.created_at() > kInt64Max || envelope.expires_at() > kInt64Max) {
            why = "one of its times is not a Unix time";
            return std::nullopt;
        }
        if (envelope.expires_at() <= envelope.created_at()) {
            why = "it expires no later than it was created";
            return std::nullopt;
        }
        return envelope;
    }

    std::optional<Envelope> ParseEnvelope(std::span<const uint8_t> bytes, std::string &why) {
        return ParseEnvelopeAs(bytes, true, why);
    }

    std::optional<Envelope> ParseUnsignedEnvelope(std::span<const uint8_t> bytes, std::string &why) {
        return ParseEnvelopeAs(bytes, false, why);
    }

    std::vector<uint8_t> BuildMessage(std::span<const uint8_t> unsigned_envelope) {
        std::vector<uint8_t> m;
        m.reserve(kSignLabel.size() + unsigned_envelope.size());
        m.insert(m.end(), kSignLabel.begin(), kSignLabel.end());
        m.insert(m.end(), unsigned_envelope.begin(), unsigned_envelope.end());
        return m;
    }

    std::vector<uint8_t> WriteHeader(const HeaderFields &f) {
        std::vector<uint8_t> out;
        out.reserve(kEnvelopeFixedLen + f.service.size());
        out.insert(out.end(), kEnvelopeMagic.begin(), kEnvelopeMagic.end());
        out.push_back(kEnvelopeVersion);
        out.push_back(kEnvelopeSuite);
        AppendU16Le(out, f.service.size());
        out.insert(out.end(), f.service.begin(), f.service.end());
        Append(out, f.delivery_key_id);
        Append(out, f.signer_pubkey);
        Append(out, f.envelope_id);
        AppendU64Le(out, f.created_at);
        AppendU64Le(out, f.expires_at);
        Append(out, f.kem_ciphertext);
        return out;
    }

    std::vector<uint8_t> EnvelopeKdfInput(std::span<const uint8_t, 32> header_hash) {
        // SP 800-108 counter mode, one block: [1]_32 || Label || 0x00 ||
        // Context || [256]_32, integers big-endian - as sp800_108.h builds
        // the wrapping suite's blocks.
        std::vector<uint8_t> block;
        block.reserve(4 + kEnvelopeKdfLabel.size() + 1 + header_hash.size() + 4);
        AppendU32Be(block, 1);
        block.insert(block.end(), kEnvelopeKdfLabel.begin(), kEnvelopeKdfLabel.end());
        block.push_back(0x00);
        block.insert(block.end(), header_hash.begin(), header_hash.end());
        AppendU32Be(block, 256);
        return block;
    }

    std::optional<std::array<uint8_t, kSignerPubkeyLen>> SignerPubkeyFromFile(std::span<const uint8_t> bytes) {
        std::span<const uint8_t> key;
        if (bytes.size() == kSignerPubkeyLen) {
            key = bytes;
        } else if (bytes.size() == kMlDsa87SpkiPrefix.size() + kSignerPubkeyLen &&
                   std::equal(kMlDsa87SpkiPrefix.begin(), kMlDsa87SpkiPrefix.end(), bytes.begin())) {
            key = bytes.subspan(kMlDsa87SpkiPrefix.size());
        } else {
            return std::nullopt;
        }
        std::array<uint8_t, kSignerPubkeyLen> out{};
        std::copy(key.begin(), key.end(), out.begin());
        return out;
    }

    std::string Hex(std::span<const uint8_t> bytes) {
        static constexpr char kDigits[] = "0123456789abcdef";
        std::string out;
        out.reserve(bytes.size() * 2);
        for (uint8_t b : bytes) {
            out.push_back(kDigits[b >> 4]);
            out.push_back(kDigits[b & 0x0F]);
        }
        return out;
    }

    std::optional<std::vector<uint8_t>> ParseHexAny(std::string_view text, size_t len) {
        if (text.size() != len * 2) return std::nullopt;
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        std::vector<uint8_t> out(len);
        for (size_t i = 0; i < len; ++i) {
            const int hi = nibble(text[2 * i]);
            const int lo = nibble(text[2 * i + 1]);
            if (hi < 0 || lo < 0) return std::nullopt;
            out[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        return out;
    }

    // ---- The delivery key file ------------------------------------------

    std::vector<uint8_t> SerializeKeyFile(const DeliveryKeyFile &file) {
        std::vector<uint8_t> out;
        out.reserve(kKeyFileLen);
        out.insert(out.end(), kKeyFileMagic.begin(), kKeyFileMagic.end());
        out.push_back(kKeyFileVersion);
        out.push_back(kKeyFileSuite);
        AppendU64Le(out, file.created_at);
        out.insert(out.end(), file.ek.begin(), file.ek.end());
        AppendU16Le(out, file.wrapped_seed.size());
        out.insert(out.end(), file.wrapped_seed.begin(), file.wrapped_seed.end());
        return out;
    }

    std::optional<DeliveryKeyFile> ParseKeyFile(std::span<const uint8_t> bytes, std::string &why) {
        if (bytes.size() < kKeyFileFixedLen) {
            why = "it is shorter than a delivery key file";
            return std::nullopt;
        }
        if (!std::equal(kKeyFileMagic.begin(), kKeyFileMagic.end(), bytes.begin())) {
            why = "it does not start with \"HKDK\"";
            return std::nullopt;
        }
        if (bytes[4] != kKeyFileVersion) {
            why = "its version is not one this library understands";
            return std::nullopt;
        }
        if (bytes[5] != kKeyFileSuite) {
            why = "its suite is not one this library understands";
            return std::nullopt;
        }
        const size_t wrapped_len =
            static_cast<size_t>(bytes[kKeyFileFixedLen - 2]) | (static_cast<size_t>(bytes[kKeyFileFixedLen - 1]) << 8);
        if (bytes.size() != kKeyFileFixedLen + wrapped_len) {
            why = "its length is not the one its header declares";
            return std::nullopt;
        }
        if (wrapped_len != kWrappedSeedLen) {
            why = "its wrapped seed is not one this library produces";
            return std::nullopt;
        }
        const std::span<const uint8_t> wrapped = bytes.subspan(kKeyFileFixedLen);
        // The wrapped seed's own header: payload version 2, a known
        // provider type, zero reserved bytes, KeyId 1 - what SealSeed
        // writes (delivery_keys.cpp), and what UnsealSeed routes on.
        const uint32_t key_id = static_cast<uint32_t>(wrapped[4]) | (static_cast<uint32_t>(wrapped[5]) << 8) |
                                (static_cast<uint32_t>(wrapped[6]) << 16) | (static_cast<uint32_t>(wrapped[7]) << 24);
        if (wrapped[0] != 2 || (wrapped[1] != 1 && wrapped[1] != 2) || wrapped[2] != 0 || wrapped[3] != 0 ||
            key_id != 1) {
            why = "its wrapped seed is not one this library produces";
            return std::nullopt;
        }
        DeliveryKeyFile file;
        file.created_at = ReadU64Le(bytes.data() + 6);
        std::copy_n(bytes.begin() + 14, kEkLen, file.ek.begin());
        std::copy(wrapped.begin(), wrapped.end(), file.wrapped_seed.begin());
        return file;
    }

    // ---- The replay state file ------------------------------------------

    std::vector<uint8_t> SerializeState(const ReplayState &state) {
        std::vector<uint8_t> out;
        out.reserve(kStateFixedLen + state.entries.size() * kStateEntryLen);
        out.insert(out.end(), kStateFileMagic.begin(), kStateFileMagic.end());
        out.push_back(kStateFileVersion);
        AppendU16Le(out, state.entries.size());
        AppendU64Le(out, state.floor);
        for (const StateEntry &e : state.entries) {
            AppendU64Le(out, e.created_at);
            out.insert(out.end(), e.envelope_id.begin(), e.envelope_id.end());
        }
        return out;
    }

    std::optional<ReplayState> ParseState(std::span<const uint8_t> bytes, std::string &why) {
        if (bytes.size() < kStateFixedLen) {
            why = "it is shorter than a replay state file";
            return std::nullopt;
        }
        if (!std::equal(kStateFileMagic.begin(), kStateFileMagic.end(), bytes.begin())) {
            why = "it does not start with \"HKDS\"";
            return std::nullopt;
        }
        if (bytes[4] != kStateFileVersion) {
            why = "its version is not one this library understands";
            return std::nullopt;
        }
        const size_t count = static_cast<size_t>(bytes[5]) | (static_cast<size_t>(bytes[6]) << 8);
        if (count < 1 || count > kMaxStateEntries) {
            why = "its count of envelopes is outside 1..=255";
            return std::nullopt;
        }
        if (bytes.size() != kStateFixedLen + count * kStateEntryLen) {
            why = "its length is not the one its count declares";
            return std::nullopt;
        }
        ReplayState state;
        state.floor = ReadU64Le(bytes.data() + 7);
        state.entries.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            const uint8_t *e = bytes.data() + kStateFixedLen + i * kStateEntryLen;
            StateEntry entry;
            entry.created_at = ReadU64Le(e);
            std::copy_n(e + 8, kEnvelopeIdLen, entry.envelope_id.begin());
            if (entry.created_at < state.floor) {
                why = "it remembers an envelope created before its own floor, which this library never writes";
                return std::nullopt;
            }
            state.entries.push_back(entry);
        }
        return state;
    }

    ReplayRefusal AcceptEnvelope(const std::optional<ReplayState> &state, uint64_t created_at,
                                 std::span<const uint8_t, kEnvelopeIdLen> envelope_id, uint64_t now,
                                 ReplayState &next) {
        uint64_t floor = 0;
        std::vector<StateEntry> entries;
        if (state) {
            for (const StateEntry &e : state->entries) {
                if (std::equal(e.envelope_id.begin(), e.envelope_id.end(), envelope_id.begin())) {
                    return ReplayRefusal::AlreadyAccepted;
                }
            }
            if (created_at < state->floor) {
                return ReplayRefusal::BeforeTheFloor;
            }
            for (const StateEntry &e : state->entries) {
                if (created_at < e.created_at) {
                    return ReplayRefusal::BeforeANewerOne;
                }
            }
            floor = state->floor;
            entries = state->entries;
        }
        floor = (std::max)(floor, (std::min)(created_at, now));
        std::erase_if(entries, [floor](const StateEntry &e) { return e.created_at < floor; });
        StateEntry added;
        added.created_at = created_at;
        std::copy(envelope_id.begin(), envelope_id.end(), added.envelope_id.begin());
        entries.push_back(added);
        if (entries.size() > kMaxStateEntries) {
            return ReplayRefusal::Full;
        }
        next.floor = floor;
        next.entries = std::move(entries);
        return ReplayRefusal::None;
    }
} // namespace hkdfguard::delivery
