// libFuzzer target for envelope delivery's parsers
// (docs/specs/dek-delivery-v1.md sections 4.4, 5.2, 5.3 and 8.5):
// src/delivery_format.cpp - the envelope, signed and unsigned, the delivery
// key file, the replay state file, a signer's public key file - and replay
// acceptance. Every byte of these comes from a file or a pipe an attacker
// may write: the parsers run before any signature is checked. Built only
// with -DHKDFGUARD_BUILD_FUZZERS=ON, with AddressSanitizer.
//
// The first input byte picks the parser (modulo 5); the rest is its input.
//
// Properties:
//   - Envelope: a parsed envelope's fields tile it exactly - from magic to
//     the signature, no gap, no overlap - its service is valid and already
//     normalized, expires_at > created_at, both at most INT64_MAX; M is the
//     label then the unsigned bytes; and those bytes parse again as an
//     unsigned envelope with the same fields.
//   - Key file and state file: whatever parses serializes back to exactly
//     the input bytes (the format has one encoding).
//   - Replay acceptance on a parsed state never grows the state past 255
//     entries, never lowers its floor, and never raises it past the clock.
//   - A signer key file is accepted only at 2592 or 2614 bytes.
//
// Seeds: tests/fuzz/corpus/fuzz_delivery_formats (tests/gen_delivery_vectors.py).
#include "fuzz_common.h"
#include "delivery_format.h"
#include "hkdf_errors.h"
#include "service_name.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <vector>

using namespace hkdfguard::delivery;

namespace {
    constexpr uint64_t kInt64Max = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());

    template <typename Span>
    size_t OffsetIn(std::span<const uint8_t> whole, const Span &part) {
        return static_cast<size_t>(part.data() - whole.data());
    }

    void FuzzEnvelope(std::span<const uint8_t> bytes, bool is_signed) {
        std::string why;
        const std::optional<Envelope> parsed = ParseEnvelopeAs(bytes, is_signed, why);
        if (!parsed) {
            FUZZ_REQUIRE(!why.empty(), "a refusal says why");
            return;
        }
        const Envelope &e = *parsed;
        FUZZ_REQUIRE(e.is_signed() == is_signed, "signedness as asked");
        FUZZ_REQUIRE(e.created_at() < e.expires_at() && e.expires_at() <= kInt64Max, "the times are ordered and bounded");

        const std::string service(e.service());
        FUZZ_REQUIRE(!service.empty() && service.size() <= kMaxServiceLen, "the service's length");
        std::string normalized;
        try {
            normalized = hkdfguard::NormalizeService(service.c_str());
        } catch (const hkdfguard::HkdfGuardError &) {
            FUZZ_REQUIRE(false, "a parsed service is a valid service name");
        }
        FUZZ_REQUIRE(normalized == service, "a parsed service is already normalized");

        // The fields tile the envelope.
        size_t at = kEnvelopePrefixLen + service.size();
        FUZZ_REQUIRE(OffsetIn(bytes, e.delivery_key_id()) == at, "delivery_key_id follows the service");
        at += kFingerprintLen;
        FUZZ_REQUIRE(OffsetIn(bytes, e.signer_pubkey()) == at, "signer_pubkey follows");
        at += kSignerPubkeyLen;
        FUZZ_REQUIRE(OffsetIn(bytes, e.envelope_id()) == at, "envelope_id follows");
        at += kEnvelopeIdLen + 8 + 8;
        FUZZ_REQUIRE(OffsetIn(bytes, e.kem_ciphertext()) == at, "kem_ciphertext follows the times");
        at += kKemCiphertextLen;
        FUZZ_REQUIRE(e.header().data() == bytes.data() && e.header().size() == at, "the header ends with kem_ciphertext");
        FUZZ_REQUIRE(OffsetIn(bytes, e.nonce()) == at, "nonce follows");
        at += kEnvelopeNonceLen;
        FUZZ_REQUIRE(e.aad().data() == bytes.data() && e.aad().size() == at, "the AAD ends with the nonce");
        FUZZ_REQUIRE(OffsetIn(bytes, e.encrypted_dek()) == at, "encrypted_dek follows");
        at += kEncryptedDekLen;
        FUZZ_REQUIRE(e.unsigned_bytes().data() == bytes.data() && e.unsigned_bytes().size() == at,
                     "the unsigned bytes end with encrypted_dek");
        FUZZ_REQUIRE(e.signature().size() == (is_signed ? kSignatureLen : 0), "the signature's length");
        if (is_signed) {
            FUZZ_REQUIRE(OffsetIn(bytes, e.signature()) == at, "the signature follows");
        }
        FUZZ_REQUIRE(at + e.signature().size() == bytes.size(), "nothing after the last field");

        const std::vector<uint8_t> message = BuildMessage(e.unsigned_bytes());
        FUZZ_REQUIRE(message.size() == kSignLabel.size() + e.unsigned_bytes().size() &&
                         std::memcmp(message.data(), kSignLabel.data(), kSignLabel.size()) == 0 &&
                         std::equal(e.unsigned_bytes().begin(), e.unsigned_bytes().end(),
                                    message.begin() + static_cast<std::ptrdiff_t>(kSignLabel.size())),
                     "M is the label, then the unsigned envelope");

        if (is_signed) {
            const std::optional<Envelope> inner = ParseUnsignedEnvelope(e.unsigned_bytes(), why);
            FUZZ_REQUIRE(inner.has_value() && inner->service() == e.service() &&
                             inner->created_at() == e.created_at() && inner->expires_at() == e.expires_at(),
                         "a signed envelope's unsigned bytes parse as the same unsigned envelope");
        }
    }

    void FuzzKeyFile(std::span<const uint8_t> bytes) {
        std::string why;
        const std::optional<DeliveryKeyFile> parsed = ParseKeyFile(bytes, why);
        if (!parsed) return;
        const std::vector<uint8_t> again = SerializeKeyFile(*parsed);
        FUZZ_REQUIRE(again.size() == bytes.size() && std::equal(again.begin(), again.end(), bytes.begin()),
                     "a key file round-trips exactly");
    }

    void FuzzState(std::span<const uint8_t> bytes) {
        if (bytes.size() < 8 + 8 + kEnvelopeIdLen) return;
        // The clock, a created_at and an envelope_id first; the state after.
        uint64_t now = 0;
        uint64_t created_at = 0;
        std::memcpy(&now, bytes.data(), 8);
        std::memcpy(&created_at, bytes.data() + 8, 8);
        std::array<uint8_t, kEnvelopeIdLen> id{};
        std::memcpy(id.data(), bytes.data() + 16, kEnvelopeIdLen);
        const std::span<const uint8_t> file = bytes.subspan(16 + kEnvelopeIdLen);

        std::string why;
        const std::optional<ReplayState> state = ParseState(file, why);
        if (state) {
            const std::vector<uint8_t> again = SerializeState(*state);
            FUZZ_REQUIRE(again.size() == file.size() && std::equal(again.begin(), again.end(), file.begin()),
                         "a state file round-trips exactly");
        }
        ReplayState next;
        const ReplayRefusal refusal = AcceptEnvelope(state, created_at, id, now, next);
        if (refusal == ReplayRefusal::None) {
            FUZZ_REQUIRE(next.entries.size() <= kMaxStateEntries, "the state never holds more than 255 entries");
            FUZZ_REQUIRE(!state || next.floor >= state->floor, "the floor never falls");
            FUZZ_REQUIRE(next.floor <= std::max(now, state ? state->floor : 0), "the floor never passes the clock");
            FUZZ_REQUIRE(std::ranges::any_of(next.entries, [&](const StateEntry &e) { return e.envelope_id == id; }),
                         "the accepted envelope is recorded");
            FUZZ_REQUIRE(!state || std::ranges::all_of(state->entries,
                                                       [&](const StateEntry &e) { return e.created_at <= created_at; }),
                         "no envelope older than one remembered is accepted");
            FUZZ_REQUIRE(std::ranges::all_of(next.entries, [&](const StateEntry &e) { return e.created_at <= created_at; }),
                         "the accepted envelope is the newest remembered");
            const std::vector<uint8_t> written = SerializeState(next);
            const std::optional<ReplayState> back = ParseState(written, why);
            FUZZ_REQUIRE(back && *back == next, "the next state is one ParseState reads back");
        }
    }

    void FuzzSignerKey(std::span<const uint8_t> bytes) {
        const auto key = SignerPubkeyFromFile(bytes);
        if (key) {
            FUZZ_REQUIRE(bytes.size() == kSignerPubkeyLen || bytes.size() == kSignerPubkeyLen + kMlDsa87SpkiPrefix.size(),
                         "a signer key file is 2592 or 2614 bytes");
        }
    }
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    const std::span<const uint8_t> rest(data + 1, size - 1);
    switch (data[0] % 5) {
        case 0: FuzzEnvelope(rest, true); break;
        case 1: FuzzEnvelope(rest, false); break;
        case 2: FuzzKeyFile(rest); break;
        case 3: FuzzState(rest); break;
        default: FuzzSignerKey(rest); break;
    }
    return 0;
}
