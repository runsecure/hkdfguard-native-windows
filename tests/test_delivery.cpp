// test_delivery: envelope delivery of DEKs (docs/adr/0004-signed-ml-kem-dek-delivery.md,
// docs/specs/dek-delivery-v1.md, docs/specs/dek-delivery-v1-windows.md).
//
// Compiles the library's own delivery sources with the test seams, as
// hkdfguard.exe compiles them without. Needs CNG's ML-KEM-1024 and
// ML-DSA-87 (Windows 11 24H2, Windows Server 2025): on an older host it
// says so and checks only what needs neither. Needs no elevation and no
// real KEK: the host procedure runs against a fake version 2 KEK
// (SetTestV2KekOpener) in a folder under %TEMP%, under the developer
// security model. Sections:
//
//   1. The vectors (spec section 12.2): every valid envelope parses to its
//      fields; header, AAD, M, mu, the KDF input and K are reproduced; the
//      signature verifies, and not under a non-empty context; seal-dek
//      reproduces the unsigned envelope byte for byte (with the vectors'
//      encapsulation and random bytes substituted), and attach-signature
//      the envelope; the delivery key's seed derives its ek and
//      decapsulates the shared secret; the signer's seed, raw and DER
//      public keys and fingerprint agree. Every invalid envelope that the
//      parser must refuse is refused.
//   2. Pure rules: the delivery policy's validation, and replay acceptance.
//   3. The host procedure (section 7.1) against each vector: every refusal
//      is the vector's reason code, writes one 2012 record, and - before
//      step 8 - never touches the KEK; every valid envelope wraps a payload
//      that unwraps to the DEK, is recorded on Commit (1015), and is
//      REPLAYED the second time; an uncommitted delivery records nothing;
//      step 8's secrets mapping is gone afterwards.
//   4. The delivery key's lifecycle: create (idempotent), show, rotate (and
//      the second rotate refused), retire (the current key refused), and
//      the clean-up retire does.
//   5. The plaintext refusals (RequireSignedDelivery,
//      DeliveryRequireSignedSecrets, event 2013), and DELIVERY_UNSUPPORTED.
//   Sealed secrets (docs/specs/secret-delivery-v1.md) are checked in the
//   same sections: the vectors (tests/secret_vectors.h), the time rule, the
//   policy value, the host procedure with its replay state per secret, and
//   the clean-up.
//   6. setup-delivery-dirs (INST-1): what the descriptors grant deployers;
//      unelevated, refused with nothing created. Elevated (the rest needs
//      Administrators as an owner): both folders and the sentinel created
//      with exactly their descriptors; a FILE_WRITE_DATA handle can't make
//      the state folder a junction; a repair resets both folders' whole
//      descriptors and nothing inside them; a sentinel setup didn't make is
//      refused; a state folder, delivery directory or folder above it that
//      is a junction is refused, and the folder it points to is untouched.

#include "../include/hkdfguard.h"
#include "delivery_crypto.h"
#include "delivery_format.h"
#include "delivery_host.h"
#include "delivery_policy.h"
#include "delivery_seal.h"
#include "delivery_setup.h"
#include "delivery_store.h"
#include "event_log.h"
#include "hkdf_errors.h"
#include "kek_v2.h"
#include "key_acl.h"
#include "policy.h"
#include "reveal_core.h"
#include "reveal_staging.h"
#include "sp800_108.h"
#include "wire_format.h"

#include "delivery_vectors.h"
#include "secret_vectors.h"
#include "test_support.h"

#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <winioctl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace {
    namespace d = hkdfguard::delivery;
    namespace v = delivery_vectors;
    namespace sv = secret_vectors;

    int g_failures = 0;
    // Set by --simulate-unsupported; what the capability checks restore.
    std::optional<std::string> g_simulated_unsupported;

    void Check(bool condition, const std::string &what) {
        if (condition) {
            std::printf("  ok    %s\n", what.c_str());
        } else {
            std::printf("  FAIL  %s\n", what.c_str());
            ++g_failures;
        }
    }

    std::vector<uint8_t> Hex(const char *text) {
        const size_t len = std::string_view(text).size();
        std::optional<std::vector<uint8_t>> bytes = d::ParseHexAny(std::string_view(text, len), len / 2);
        if (!bytes) throw std::runtime_error(std::string("bad hex in the vectors: ") + std::string(text, 16));
        return *bytes;
    }

    template <size_t N>
    std::array<uint8_t, N> HexArray(const char *text) {
        const std::vector<uint8_t> bytes = Hex(text);
        if (bytes.size() != N) throw std::runtime_error("a vector field has the wrong length");
        std::array<uint8_t, N> out{};
        std::copy(bytes.begin(), bytes.end(), out.begin());
        return out;
    }

    template <typename A, typename B>
    bool Same(const A &a, const B &b) {
        return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
    }

    std::string Code(int code) {
        return " (got " + std::to_string(code) + ")";
    }

    // The reason code a vector names, without the HKDFGUARD_ERR_ prefix.
    int ReasonCode(const std::string &name) {
        static const std::map<std::string, int> kCodes = {
            {"DELIVERY_UNSUPPORTED", HKDFGUARD_ERR_DELIVERY_UNSUPPORTED},
            {"DELIVERY_KEY_NOT_FOUND", HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND},
            {"ENVELOPE_MALFORMED", HKDFGUARD_ERR_ENVELOPE_MALFORMED},
            {"ENVELOPE_WRONG_SERVICE", HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE},
            {"ENVELOPE_WRONG_DELIVERY_KEY", HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY},
            {"ENVELOPE_SIGNER_UNTRUSTED", HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED},
            {"ENVELOPE_SIGNATURE_INVALID", HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID},
            {"ENVELOPE_EXPIRED", HKDFGUARD_ERR_ENVELOPE_EXPIRED},
            {"ENVELOPE_REPLAYED", HKDFGUARD_ERR_ENVELOPE_REPLAYED},
            {"ENVELOPE_AUTH_FAILED", HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED},
            {"ENVELOPE_WRONG_SECRET", HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET},
        };
        const auto it = kCodes.find(name);
        if (it == kCodes.end()) throw std::runtime_error("unknown reason in the vectors: " + name);
        return it->second;
    }

    // Runs `body`, returning the HkdfGuardError code it throws, or OK.
    template <typename F>
    int CodeOf(F &&body) {
        try {
            std::forward<F>(body)();
            return HKDFGUARD_OK;
        } catch (const hkdfguard::HkdfGuardError &e) {
            return e.code();
        }
    }

    // A Staging on the heap: the CNG key blobs ML-KEM and ML-DSA stage are
    // too large for this test's stack frames.
    class HeapStaging {
    public:
        explicit HeapStaging(size_t size) : memory_(size), staging_(std::span<uint8_t>(memory_)) {}
        hkdfguard::Staging &get() { return staging_; }

    private:
        std::vector<uint8_t> memory_;
        hkdfguard::Staging staging_;
    };

    // ---- A fake version 2 KEK -------------------------------------------

    // HMAC-SHA-256 under a fixed key over the SP 800-108 block the real
    // providers' PRF takes - enough to tell labels, services and headers
    // apart, and to count how often the "provider" was asked.
    std::atomic<int> g_kek_calls{0};
    std::atomic<int> g_kek_opens{0};

    void HmacSha256(std::span<const uint8_t> key, std::span<const uint8_t> data, uint8_t out[32]) {
        if (!BCRYPT_SUCCESS(BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, const_cast<PUCHAR>(key.data()),
                                       static_cast<ULONG>(key.size()), const_cast<PUCHAR>(data.data()),
                                       static_cast<ULONG>(data.size()), out, 32))) {
            throw std::runtime_error("BCryptHash(HMAC-SHA-256) failed");
        }
    }

    class FakeKek final : public hkdfguard::V2Kek {
    public:
        explicit FakeKek(uint8_t key_byte)
            : V2Kek(hkdfguard::kProviderTypeSoftware, hkdfguard::kCurrentKeyId) {
            key_.fill(key_byte);
        }

        void Fingerprint(uint8_t out[hkdfguard::kFingerprintLen]) override {
            const char label[] = "fake kek fingerprint";
            HmacSha256(key_, std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(label), sizeof(label)), out);
        }

        void LabeledKey(std::string_view label, const std::string &service, const uint8_t header[hkdfguard::kHeaderLen],
                        std::span<uint8_t, 32> out) override {
            ++g_kek_calls;
            std::vector<uint8_t> block(label.begin(), label.end());
            block.push_back(0);
            block.insert(block.end(), service.begin(), service.end());
            block.push_back(0);
            block.insert(block.end(), header, header + hkdfguard::kHeaderLen);
            HmacSha256(key_, block, out.data());
        }

    private:
        std::array<uint8_t, 32> key_{};
    };

    void UseFakeKek(uint8_t key_byte = 0x5A) {
        hkdfguard::SetTestV2KekOpener([key_byte](const std::wstring &) {
            ++g_kek_opens;
            return std::make_unique<FakeKek>(key_byte);
        });
    }

    // ---- Files ----------------------------------------------------------

    std::wstring TestDirectory(const wchar_t *tag) {
        wchar_t temp[MAX_PATH + 1] = {};
        GetTempPathW(MAX_PATH + 1, temp);
        wchar_t temp_long[MAX_PATH + 1] = {};
        const DWORD long_len = GetLongPathNameW(temp, temp_long, MAX_PATH + 1);
        std::wstring dir = std::wstring(long_len > 0 && long_len <= MAX_PATH ? temp_long : temp) + tag +
                           std::to_wstring(GetCurrentProcessId());
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir;
    }

    void RemoveTree(const std::wstring &dir) { // NOLINT(misc-no-recursion): the test's own scratch tree, a few levels deep
        WIN32_FIND_DATAW found{};
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &found);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                const std::wstring name = found.cFileName;
                if (name == L"." || name == L"..") continue;
                const std::wstring full = dir + L"\\" + name;
                if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    RemoveTree(full);
                } else {
                    SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                    DeleteFileW(full.c_str());
                }
            } while (FindNextFileW(h, &found));
            FindClose(h);
        }
        RemoveDirectoryW(dir.c_str());
    }

    bool WriteBytes(const std::wstring &path, std::span<const uint8_t> bytes) {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        DWORD written = 0;
        const bool ok = WriteFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
                        written == bytes.size();
        CloseHandle(h);
        return ok;
    }

    std::optional<std::vector<uint8_t>> ReadBytes(const std::wstring &path) {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) return std::nullopt;
        std::vector<uint8_t> bytes(1 << 16);
        DWORD got = 0;
        const bool ok = ReadFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr);
        CloseHandle(h);
        if (!ok) return std::nullopt;
        bytes.resize(got);
        return bytes;
    }

    bool Exists(const std::wstring &path) {
        return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
    }

    std::wstring Wide(const std::string &s) {
        return {s.begin(), s.end()}; // service names are ASCII
    }

    // ---- Events ---------------------------------------------------------

    std::vector<hkdfguard::CapturedEvent> TakeEvents() {
        std::vector<hkdfguard::CapturedEvent> events = hkdfguard::TestCapturedEvents();
        hkdfguard::SetTestEventCapture(true);
        return events;
    }

    size_t CountId(const std::vector<hkdfguard::CapturedEvent> &events, unsigned long id) {
        size_t n = 0;
        for (const auto &e : events) n += (e.id & 0xFFFF) == id ? 1 : 0;
        return n;
    }

    const hkdfguard::CapturedEvent *FindId(const std::vector<hkdfguard::CapturedEvent> &events, unsigned long id) {
        for (const auto &e : events) {
            if ((e.id & 0xFFFF) == id) return &e;
        }
        return nullptr;
    }

    bool Contains(const std::wstring &text, const std::string &needle) {
        return text.find(Wide(needle)) != std::wstring::npos;
    }

    // ==== 1. The vectors =================================================

    void ValidVectorChecks(const v::Valid &vec, bool supported) {
        const auto ek = HexArray<d::kEkLen>(v::kDeliveryEkHex);
        const auto signer_pub = HexArray<d::kSignerPubkeyLen>(v::kSignerPublicKeyHex);
        const std::string n = std::string("[") + vec.name + "] ";
        const std::vector<uint8_t> envelope = Hex(vec.envelope_hex);
        const std::vector<uint8_t> unsigned_envelope = Hex(vec.unsigned_envelope_hex);
        std::string why;
        const std::optional<d::Envelope> parsed = d::ParseEnvelope(envelope, why);
        Check(parsed.has_value(), n + "the envelope parses" + (why.empty() ? "" : ": " + why));
        if (!parsed) return;
        Check(parsed->service() == vec.service, n + "service");
        Check(Same(parsed->envelope_id(), Hex(vec.envelope_id_hex)), n + "envelope_id");
        Check(parsed->created_at() == vec.created_at && parsed->expires_at() == vec.expires_at, n + "the times");
        Check(Same(parsed->delivery_key_id(), Hex(v::kDeliveryKeyIdHex)), n + "delivery_key_id");
        Check(Same(parsed->signer_pubkey(), signer_pub), n + "signer_pubkey");
        Check(Same(parsed->nonce(), Hex(vec.nonce_hex)), n + "nonce");
        Check(Same(parsed->header(), Hex(vec.header_hex)), n + "header");
        Check(Same(parsed->aad(), Hex(vec.aad_hex)), n + "AAD");
        Check(Same(parsed->unsigned_bytes(), unsigned_envelope), n + "the unsigned envelope");
        Check(Same(parsed->signature(), Hex(vec.signature_hex)), n + "signature");
        const std::optional<d::Envelope> parsed_unsigned = d::ParseUnsignedEnvelope(unsigned_envelope, why);
        Check(parsed_unsigned.has_value() && !parsed_unsigned->is_signed(), n + "the unsigned envelope parses unsigned");
        Check(!d::ParseUnsignedEnvelope(envelope, why), n + "the signed envelope is not an unsigned one");

        const std::vector<uint8_t> message = d::BuildMessage(unsigned_envelope);
        Check(Same(message, Hex(vec.message_hex)), n + "M");
        Check(Same(d::MessageOf(unsigned_envelope), message), n + "MessageOf is M");
        const std::array<uint8_t, 32> header_hash = d::Sha256(parsed->header());
        Check(Same(d::EnvelopeKdfInput(d::Kind::Dek, header_hash), Hex(vec.kdf_input_hex)), n + "the KDF input");

        // Past here every step needs the delivery CNG: mu is SHAKE256, which
        // CNG has only alongside ML-KEM and ML-DSA, and K's HMAC is opened
        // with them.
        if (!supported) return;
        HeapStaging staging(1024);
        std::array<uint8_t, 32> key{};
        const auto ss = HexArray<d::kSharedSecretLen>(vec.shared_secret_hex);
        d::DeriveEnvelopeKey(ss, parsed->header(), staging.get(), key);
        Check(Same(key, Hex(vec.key_hex)), n + "K");
        Check(Same(d::ComputeMu(signer_pub, message), Hex(vec.mu_hex)), n + "mu");
        Check(Same(d::MuOf(unsigned_envelope), Hex(vec.mu_hex)), n + "MuOf is mu");
        Check(d::VerifySignature(signer_pub, message, parsed->signature()), n + "the signature verifies over M");
        const uint8_t context[] = {'x'};
        Check(!d::VerifySignatureWithContext(signer_pub, message, context, parsed->signature()),
              n + "and not with a non-empty context");

        // seal-dek, with the vectors' encapsulation and random bytes.
        const std::span<const uint8_t> header = parsed->header();
        d::TestEncapsulation fixed{};
        std::copy(header.end() - d::kKemCiphertextLen, header.end(), fixed.ciphertext.begin());
        fixed.shared_secret = ss;
        d::SetTestEncapsulation(fixed);
        d::TestSealRandom random{};
        random.envelope_id = HexArray<d::kEnvelopeIdLen>(vec.envelope_id_hex);
        random.nonce = HexArray<d::kEnvelopeNonceLen>(vec.nonce_hex);
        d::SetTestSealRandom(random);
        d::SealRequest request;
        request.service = vec.service;
        request.encapsulation_key = ek;
        request.signer_pubkey = signer_pub;
        request.created_at = vec.created_at;
        request.expires_at = vec.expires_at;
        const auto dek = HexArray<d::kDekLen>(v::kDekHex);
        const std::vector<uint8_t> sealed = d::SealUnsigned(request, dek);
        d::SetTestEncapsulation(std::nullopt);
        d::SetTestSealRandom(std::nullopt);
        Check(Same(sealed, unsigned_envelope), n + "seal-dek reproduces the unsigned envelope byte for byte");

        const std::vector<uint8_t> attached = d::AttachSignature(unsigned_envelope, Hex(vec.signature_hex));
        Check(Same(attached, envelope), n + "attach-signature reproduces the envelope");
        std::vector<uint8_t> bad_signature = Hex(vec.signature_hex);
        bad_signature[0] ^= 1;
        Check(CodeOf([&] { d::AttachSignature(unsigned_envelope, bad_signature); }) ==
                  HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID,
              n + "attach-signature refuses a signature that does not verify");

        const auto seed = HexArray<d::kSignerSeedLen>(v::kSignerSeedHex);
        const std::vector<uint8_t> signed_here = d::SignEnvelope(unsigned_envelope, seed);
        const std::optional<d::Envelope> reparsed = d::ParseEnvelope(signed_here, why);
        Check(reparsed && Same(reparsed->unsigned_bytes(), unsigned_envelope) &&
                  d::VerifySignature(signer_pub, message, reparsed->signature()),
              n + "SignEnvelope signs M with the signer's seed");
        const auto other_seed = HexArray<d::kSignerSeedLen>(v::kOtherSignerSeedHex);
        Check(CodeOf([&] { d::SignEnvelope(unsigned_envelope, other_seed); }) == HKDFGUARD_ERR_INVALID_ARGUMENT,
              n + "SignEnvelope refuses a seed that is not the envelope's signer");
    }

    // The same for a sealed secret's vector, as far as this host goes: it
    // opens sealed secrets, and never makes one.
    void ValidSecretVectorChecks(const sv::Valid &vec, bool supported) {
        const auto signer_pub = HexArray<d::kSignerPubkeyLen>(v::kSignerPublicKeyHex);
        const std::string n = std::string("[secret ") + vec.name + "] ";
        const std::vector<uint8_t> sealed = Hex(vec.envelope_hex);
        const std::vector<uint8_t> unsigned_sealed = Hex(vec.unsigned_envelope_hex);
        std::string why;
        const std::optional<d::Envelope> parsed = d::ParseSealedSecret(sealed, why);
        Check(parsed.has_value(), n + "the sealed secret parses" + (why.empty() ? "" : ": " + why));
        if (!parsed) return;
        Check(parsed->kind() == d::Kind::Secret && parsed->service() == vec.service &&
                  parsed->secret_name() == vec.secret_name,
              n + "service and secret name");
        Check(Same(parsed->envelope_id(), Hex(vec.envelope_id_hex)), n + "envelope_id");
        Check(parsed->created_at() == vec.created_at && parsed->expires_at() == vec.expires_at, n + "the times");
        Check(Same(parsed->delivery_key_id(), Hex(v::kDeliveryKeyIdHex)) && Same(parsed->signer_pubkey(), signer_pub),
              n + "delivery_key_id and signer_pubkey");
        Check(Same(parsed->nonce(), Hex(vec.nonce_hex)) && Same(parsed->header(), Hex(vec.header_hex)) &&
                  Same(parsed->aad(), Hex(vec.aad_hex)),
              n + "nonce, header and AAD");
        Check(Same(parsed->unsigned_bytes(), unsigned_sealed) && Same(parsed->signature(), Hex(vec.signature_hex)),
              n + "the unsigned bytes and the signature");
        Check(parsed->ciphertext().size() == d::kSecretBlockLen && parsed->tag().size() == d::kGcmTagLen,
              n + "the ciphertext is one block, whatever the secret's length");
        Check(d::ParseUnsignedSealedSecret(unsigned_sealed, why).has_value() &&
                  !d::ParseUnsignedSealedSecret(sealed, why) && !d::ParseSealedSecret(unsigned_sealed, why),
              n + "signed and unsigned are told apart");
        Check(!d::ParseEnvelope(sealed, why) && why.find("protect") != std::string::npos,
              n + "it is no DEK envelope, and the refusal names protect");

        const std::vector<uint8_t> message = d::BuildMessage(unsigned_sealed);
        Check(Same(message, Hex(vec.message_hex)), n + "M");
        Check(Same(d::EnvelopeKdfInput(d::Kind::Secret, d::Sha256(parsed->header())), Hex(vec.kdf_input_hex)),
              n + "the KDF input");

        std::array<uint8_t, hkdfguard::kSecretBlockLen> block{};
        const std::vector<uint8_t> secret = Hex(vec.secret_hex);
        hkdfguard::FillSecretBlock(secret, block);
        Check(Same(block, Hex(vec.block_hex)) && hkdfguard::SecretLengthOfBlock(block) == secret.size(), n + "the block");

        if (!supported) return;
        HeapStaging staging(1024);
        std::array<uint8_t, 32> key{};
        d::DeriveEnvelopeKey(HexArray<d::kSharedSecretLen>(vec.shared_secret_hex), parsed->header(), staging.get(), key);
        Check(Same(key, Hex(vec.key_hex)), n + "K");
        Check(Same(d::ComputeMu(signer_pub, message), Hex(vec.mu_hex)), n + "mu");
        Check(d::VerifySignature(signer_pub, message, parsed->signature()), n + "the signature verifies over M");
    }

    void KeyChecks() {
        const auto ek = HexArray<d::kEkLen>(v::kDeliveryEkHex);
        const auto signer_pub = HexArray<d::kSignerPubkeyLen>(v::kSignerPublicKeyHex);
        const auto seed = HexArray<d::kSignerSeedLen>(v::kSignerSeedHex);
        Check(Same(d::SignerPubkeyOf(seed), signer_pub), "the signer's seed derives its public key");
        const auto kem_seed = HexArray<d::kKemSeedLen>(v::kDeliverySeedHex);
        HeapStaging staging(16384);
        std::array<uint8_t, d::kEkLen> derived{};
        d::EkFromSeed(kem_seed, staging.get(), derived);
        Check(Same(derived, ek), "the delivery key's seed derives its ek");
        Check(d::EncapsulationKeyIsValid(ek), "the vectors' ek passes the encapsulation key check");
        std::array<uint8_t, d::kEkLen> bad_ek = ek;
        std::fill(bad_ek.begin(), bad_ek.begin() + 384, 0xFF);
        Check(!d::EncapsulationKeyIsValid(bad_ek), "an ek with out-of-range coefficients fails it");
        const v::Valid &first = v::kValid[0];
        const std::vector<uint8_t> header = Hex(first.header_hex);
        std::array<uint8_t, d::kKemCiphertextLen> ct{};
        std::copy(header.end() - d::kKemCiphertextLen, header.end(), ct.begin());
        std::array<uint8_t, d::kSharedSecretLen> ss{};
        const bool decapsulated = d::DecapsulateWithSeed(kem_seed, ek, ct, staging.get(), ss);
        Check(decapsulated && Same(ss, Hex(first.shared_secret_hex)), "the seed decapsulates the vectors' shared secret");
        std::array<uint8_t, d::kEkLen> other_ek = ek;
        other_ek[d::kEkLen - 1] ^= 1;
        Check(!d::DecapsulateWithSeed(kem_seed, other_ek, ct, staging.get(), ss),
              "decapsulation refuses a seed whose ek is not the one expected");

        std::array<uint8_t, d::kSignerSeedLen> made{};
        std::array<uint8_t, d::kSignerPubkeyLen> made_pub{};
        d::MakeSignerKey(made, made_pub);
        Check(Same(d::SignerPubkeyOf(made), made_pub), "signer-key create: the seed derives the public key written");
    }

    void VectorChecks(bool supported) {
        std::printf("1. The vectors\n");
        const auto ek = HexArray<d::kEkLen>(v::kDeliveryEkHex);
        const auto signer_pub = HexArray<d::kSignerPubkeyLen>(v::kSignerPublicKeyHex);

        Check(Same(d::Sha256(ek), Hex(v::kDeliveryKeyIdHex)), "the delivery key's ID is SHA-256 of its ek");
        Check(Same(d::Sha256(signer_pub), Hex(v::kSignerFingerprintHex)), "the signer's fingerprint is SHA-256 of its key");
        const std::optional<std::array<uint8_t, d::kSignerPubkeyLen>> from_der =
            d::SignerPubkeyFromFile(Hex(v::kSignerPublicKeyDerHex));
        Check(from_der && Same(*from_der, signer_pub), "a DER SubjectPublicKeyInfo signer key reads as the raw key");
        Check(d::SignerPubkeyFromFile(signer_pub).has_value(), "a raw signer key reads as itself");
        std::vector<uint8_t> bad_der = Hex(v::kSignerPublicKeyDerHex);
        bad_der[8] ^= 1;
        Check(!d::SignerPubkeyFromFile(bad_der), "a DER key with another algorithm's prefix is refused");
        bad_der.pop_back();
        Check(!d::SignerPubkeyFromFile(bad_der), "a signer key of any other length is refused");

        for (const v::Valid &vec : v::kValid) {
            ValidVectorChecks(vec, supported);
        }

        if (supported) {
            KeyChecks();
        }

        size_t malformed = 0;
        size_t refused = 0;
        for (const v::Invalid &vec : v::kInvalid) {
            if (std::string(vec.reason) != "ENVELOPE_MALFORMED") continue;
            ++malformed;
            std::string why;
            const std::vector<uint8_t> envelope = Hex(vec.envelope_hex);
            if (!d::ParseEnvelope(envelope, why)) {
                ++refused;
            } else {
                Check(false, std::string("[") + vec.name + "] the parser refuses it");
            }
        }
        Check(malformed > 0 && refused == malformed,
              "the parser refuses all " + std::to_string(malformed) + " malformed envelopes");

        for (const sv::Valid &vec : sv::kValid) {
            ValidSecretVectorChecks(vec, supported);
        }
        size_t secrets = 0;
        size_t as_expected = 0;
        for (const sv::Invalid &vec : sv::kInvalid) {
            ++secrets;
            const bool parser_refuses = std::string(vec.reason) == "ENVELOPE_MALFORMED" && !vec.after_decryption;
            std::string why;
            if (d::ParseSealedSecret(Hex(vec.envelope_hex), why).has_value() != parser_refuses) {
                ++as_expected;
            } else {
                Check(false, std::string("[secret ") + vec.name + "] the parser " +
                                 (parser_refuses ? "refuses it" : "takes it, for a later step to refuse"));
            }
        }
        Check(secrets > 0 && as_expected == secrets,
              "the sealed-secret parser refuses exactly the malformed ones of " + std::to_string(secrets));
        // Each command names the other for the other's format.
        std::string why;
        d::ParseSealedSecret(Hex(v::kValid[0].envelope_hex), why);
        Check(why.find("wrap --dek-envelope-file") != std::string::npos,
              "a DEK envelope is no sealed secret, and the refusal names wrap --dek-envelope-file");
    }

    // ==== 2. Pure rules ==================================================

    void PolicyChecks() {
        std::printf("2. The delivery policy and replay acceptance\n");
        using RV = d::RegistryValue;
        const d::DeliveryCapability can{};
        const d::DeliveryCapability cannot{false, "no ML-KEM here"};
        const std::wstring def = L"C:\\Program Files\\HkdfGuard\\Delivery";
        auto code = [&](const d::DeliveryPolicyValues &values, const d::DeliveryCapability &cap = d::DeliveryCapability{}) {
            return CodeOf([&] { d::ValidateDeliveryPolicy(values, cap, def); });
        };

        d::DeliveryPolicyValues values;
        const d::DeliveryPolicy defaults = d::ValidateDeliveryPolicy(values, can, def);
        Check(defaults.key_dir == def && defaults.max_envelope_lifetime_seconds == 3600 &&
                  defaults.clock_skew_seconds == 300 && !defaults.RequiresSignedDelivery("svc") &&
                  defaults.PinnedSigners("svc").empty(),
              "no policy: the defaults, and nothing required or pinned");
        Check(code(values, cannot) == HKDFGUARD_OK, "no policy is valid on a host that can't deliver envelopes");

        auto with = [&](auto set) {
            d::DeliveryPolicyValues changed;
            set(changed);
            return code(changed);
        };
        Check(with([](auto &x) { x.max_envelope_lifetime_seconds = RV::Dword(59); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "DeliveryMaxEnvelopeLifetimeSeconds 59 is invalid");
        Check(with([](auto &x) { x.max_envelope_lifetime_seconds = RV::Dword(86401); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "DeliveryMaxEnvelopeLifetimeSeconds 86401 is invalid");
        Check(with([](auto &x) { x.max_envelope_lifetime_seconds = RV::Dword(60); }) == HKDFGUARD_OK,
              "DeliveryMaxEnvelopeLifetimeSeconds 60 is valid");
        Check(with([](auto &x) { x.max_envelope_lifetime_seconds = RV::String(L"600"); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "a lifetime that is not a REG_DWORD is invalid");
        Check(with([](auto &x) { x.clock_skew_seconds = RV::Dword(3601); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "DeliveryClockSkewSeconds 3601 is invalid");
        Check(with([](auto &x) { x.clock_skew_seconds = RV::Dword(0); }) == HKDFGUARD_OK,
              "DeliveryClockSkewSeconds 0 is valid");
        Check(with([](auto &x) { x.key_dir = RV::String(L"relative\\dir"); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "a relative DeliveryKeyDir is invalid");
        Check(with([](auto &x) { x.key_dir = RV::String(L"\\\\server\\share\\dir"); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "a UNC DeliveryKeyDir is invalid");
        Check(with([](auto &x) { x.key_dir = RV::String(L"D:\\Keys\\..\\Delivery"); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "a DeliveryKeyDir that is not in canonical form is invalid");
        Check(with([](auto &x) { x.key_dir = RV::String(L"D:\\Keys\\Delivery"); }) == HKDFGUARD_OK,
              "an absolute DeliveryKeyDir is valid");
        Check(with([](auto &x) { x.policy_key_unreadable = true; }) == HKDFGUARD_ERR_POLICY_INVALID,
              "a policy key that can't be read is invalid");

        // Rule 1: a name nothing reads. The key is shared with the settings
        // policy.h reads, which are known names too.
        using Names = std::vector<std::wstring>;
        Check(d::UnknownPolicyNames(
                  {L"DeliveryKeyDir", L"DeliveryMaxEnvelopeLifetimeSeconds", L"DeliveryClockSkewSeconds",
                   L"RequireSignedDelivery", L"DeliveryRequireSignedSecrets", L"KeyStoragePolicy", L"KeyUseGroups",
                   L"AuditUnwrapSuccess", L"SetupMinDelayMs", L"SecurityModel", L"ClassicalMode", L"DeployerGroups",
                   L"SessionRefreshSeconds", L"SessionMaxRefreshFailures", L"SessionAllowFailOpen",
                   L"SessionIdleSeconds", L"SessionMaxSessions", L"SessionRequireLockedMemory",
                   L"SessionUseVbsEnclave", L"SessionMaxWrappedSessions", L"PayloadEncryptMaxAgeSeconds",
                   L"PayloadMaxAgeSeconds", L"KeyRootPaths"},
                  {L"PinnedSigners"})
                  .empty(),
              "every setting the documentation names is known");
        Check(d::UnknownPolicyNames({L"requiresigneddelivery", L"CLASSICALMODE"}, {L"pinnedsigners"}).empty(),
              "names compare ignoring case, as the registry's do");
        Check(d::UnknownPolicyNames({L"RequireSignedSecrets", L"DeliveryRequireSigned", L"ClassicalMode ", L""},
                                    {L"PinnedSigner"}) ==
                  Names{L"RequireSignedSecrets", L"DeliveryRequireSigned", L"ClassicalMode ", L"(Default)",
                        L"PinnedSigner\\"},
              "a misspelled value or subkey, and the key's unnamed value, are unknown");
        Check(with([](auto &x) { x.unknown_names = {L"RequireSignedSecrets"}; }) == HKDFGUARD_ERR_POLICY_INVALID,
              "an unknown name makes the policy invalid");

        Check(with([](auto &x) { x.require_signed_delivery = RV::Dword(2); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "RequireSignedDelivery 2 is invalid");
        const std::wstring fp = Wide(v::kSignerFingerprintHex);
        const std::wstring other = Wide(v::kOtherSignerFingerprintHex);
        d::DeliveryPolicyValues all;
        all.require_signed_delivery = RV::Dword(1);
        Check(code(all) == HKDFGUARD_ERR_POLICY_INVALID,
              "RequireSignedDelivery 1 with no signer pinned anywhere is invalid: no DEK could arrive");
        all.pinned_signers.emplace_back(L"svc", RV::MultiString({fp}));
        const d::DeliveryPolicy all_policy = d::ValidateDeliveryPolicy(all, can, def);
        Check(all_policy.RequiresSignedDelivery("any.service"), "RequireSignedDelivery 1 covers every service");
        Check(code(all, cannot) == HKDFGUARD_ERR_POLICY_INVALID,
              "RequireSignedDelivery on a host that can't deliver envelopes is invalid (rule 6)");
        d::DeliveryPolicyValues some;
        some.require_signed_delivery = RV::MultiString({L"Com.Company.Orders", L"b"});
        some.pinned_signers.emplace_back(L"com.company.orders", RV::MultiString({fp}));
        Check(code(some) == HKDFGUARD_ERR_POLICY_INVALID,
              "RequireSignedDelivery listing a service with no pinned signer is invalid");
        some.pinned_signers.emplace_back(L"b", RV::MultiString({other}));
        const d::DeliveryPolicy some_policy = d::ValidateDeliveryPolicy(some, can, def);
        Check(some_policy.RequiresSignedDelivery("com.company.orders") && some_policy.RequiresSignedDelivery("b") &&
                  !some_policy.RequiresSignedDelivery("c"),
              "RequireSignedDelivery as a list covers its services, normalized, and no other");
        Check(with([](auto &x) { x.require_signed_delivery = RV::MultiString({L"bad..name"}); }) ==
                  HKDFGUARD_ERR_POLICY_INVALID,
              "RequireSignedDelivery listing an invalid service name is invalid");

        d::DeliveryPolicyValues pinned;
        pinned.pinned_signers.emplace_back(L"Com.Company.Orders", RV::MultiString({fp, other}));
        const d::DeliveryPolicy pinned_policy = d::ValidateDeliveryPolicy(pinned, can, def);
        Check(pinned_policy.PinnedSigners("com.company.orders").size() == 2 &&
                  pinned_policy.PinnedSigners("other").empty(),
              "PinnedSigners: two fingerprints for the service, by its normalized name");
        Check(with([&](auto &x) { x.pinned_signers.emplace_back(L"svc", RV::MultiString({fp.substr(1)})); }) ==
                  HKDFGUARD_ERR_POLICY_INVALID,
              "a pinned fingerprint of 63 hex characters is invalid");
        Check(with([&](auto &x) { x.pinned_signers.emplace_back(L"svc", RV::String(fp)); }) ==
                  HKDFGUARD_ERR_POLICY_INVALID,
              "pinned signers that are not a REG_MULTI_SZ are invalid");
        Check(with([&](auto &x) {
                  x.pinned_signers.emplace_back(L"svc", RV::MultiString(std::vector<std::wstring>(17, fp)));
              }) == HKDFGUARD_ERR_POLICY_INVALID,
              "17 pinned signers for one service are invalid");
        Check(with([&](auto &x) { x.pinned_signers.emplace_back(L"svc", RV::MultiString({})); }) ==
                  HKDFGUARD_ERR_POLICY_INVALID,
              "no pinned signers in a service's value is invalid");
        Check(with([&](auto &x) { x.pinned_signers.emplace_back(L".svc", RV::MultiString({fp})); }) ==
                  HKDFGUARD_ERR_POLICY_INVALID,
              "pinned signers under an invalid service name are invalid");
        Check(with([&](auto &x) { x.pinned_signers_unreadable = true; }) == HKDFGUARD_ERR_POLICY_INVALID,
              "a PinnedSigners key that can't be read is invalid");

        // DeliveryRequireSignedSecrets: RequireSignedDelivery's rules, for
        // `protect`, and nothing to do with it otherwise.
        Check(!defaults.RequiresSignedSecrets("svc"), "no DeliveryRequireSignedSecrets: no service requires sealed secrets");
        Check(with([](auto &x) { x.require_signed_secrets = RV::Dword(0); }) == HKDFGUARD_OK,
              "DeliveryRequireSignedSecrets 0 is valid");
        Check(with([](auto &x) { x.require_signed_secrets = RV::Dword(2); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "DeliveryRequireSignedSecrets 2 is invalid");
        Check(with([](auto &x) { x.require_signed_secrets = RV::String(L"svc"); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "DeliveryRequireSignedSecrets as a REG_SZ is invalid");
        Check(with([](auto &x) { x.require_signed_secrets = RV::Dword(1); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "DeliveryRequireSignedSecrets 1 with no signer pinned anywhere is invalid");
        Check(with([](auto &x) { x.require_signed_secrets = RV::MultiString({L"bad..name"}); }) ==
                  HKDFGUARD_ERR_POLICY_INVALID,
              "DeliveryRequireSignedSecrets listing an invalid service name is invalid");
        d::DeliveryPolicyValues secrets;
        secrets.require_signed_secrets = RV::MultiString({L"Com.Company.Orders"});
        Check(code(secrets) == HKDFGUARD_ERR_POLICY_INVALID,
              "DeliveryRequireSignedSecrets listing a service with no pinned signer is invalid");
        secrets.pinned_signers.emplace_back(L"com.company.orders", RV::MultiString({fp}));
        const d::DeliveryPolicy secrets_policy = d::ValidateDeliveryPolicy(secrets, can, def);
        Check(secrets_policy.RequiresSignedSecrets("com.company.orders") && !secrets_policy.RequiresSignedSecrets("b") &&
                  !secrets_policy.RequiresSignedDelivery("com.company.orders"),
              "DeliveryRequireSignedSecrets as a list covers its services' secrets, and no DEK");
        Check(!some_policy.RequiresSignedSecrets("com.company.orders"), "RequireSignedDelivery covers no secret");
        Check(code(secrets, cannot) == HKDFGUARD_ERR_POLICY_INVALID,
              "DeliveryRequireSignedSecrets on a host that can't open sealed secrets is invalid");
        secrets.require_signed_secrets = RV::Dword(1);
        Check(d::ValidateDeliveryPolicy(secrets, can, def).RequiresSignedSecrets("any.service"),
              "DeliveryRequireSignedSecrets 1 covers every service");

        // The time rule (secret spec 6.1): now 10000, skew 300, T 3600, each
        // condition at its boundary, for both formats alike.
        for (const d::Kind kind : {d::Kind::Dek, d::Kind::Secret}) {
            const std::string n = kind == d::Kind::Dek ? "time (DEK): " : "time (secret): ";
            const auto why = [&](uint64_t created, uint64_t expires, uint64_t now = 10000, uint64_t skew = 300,
                                 uint64_t max_age = 3600) {
                return d::TimeProblem(kind, created, expires, now, skew, max_age).value_or("");
            };
            const auto names = [&](const std::string &text, const char *part) { return text.find(part) != std::string::npos; };
            Check(why(10300, 20000).empty() && names(why(10301, 20000), "DeliveryClockSkewSeconds"),
                  n + "created_at may be the skew ahead, and no more");
            Check(why(9000, 10001).empty() && names(why(9000, 10000), "--expires-in"),
                  n + "refused from expires_at on, naming the sender's setting");
            Check(why(6401, 20000).empty() && names(why(6400, 20000), "DeliveryMaxEnvelopeLifetimeSeconds"),
                  n + "refused from created_at + T on, naming the host's");
            Check(why(9990, 9990 + 86400).empty(), n + "a lifetime longer than T is no reason to refuse");
            Check(names(why(10301, 10302, 10000, 300, 60), "DeliveryClockSkewSeconds") &&
                      names(why(100, 200), "--expires-in"),
                  n + "the first condition that fails is the one named");
            constexpr uint64_t kMax = static_cast<uint64_t>(INT64_MAX);
            Check(why(kMax - 1, kMax, kMax - 1).empty() && !why(kMax - 1, kMax).empty() &&
                      why(UINT64_MAX - 1, UINT64_MAX, UINT64_MAX - 1, UINT64_MAX, UINT64_MAX).empty(),
                  n + "the additions never wrap around");
        }

        // Whose replay state a file is.
        Check(d::StateItem("svc") == "svc" && d::StateItem("svc", "db.password") == "svc@db.password",
              "state: a secret's item is <service>@<name>");
        Check(d::IsStateFileOf("svc", "svc.state") && d::IsStateFileOf("svc", "svc@db.password.state"),
              "state: a service's files are its DEK's and its secrets'");
        bool others = false;
        for (const char *file : {"svc2.state", "svc2@a.state", "svc.b.state", "svc.b@a.state", "a.svc@b.state", "svc.lock",
                                 "svc@a.state.tmp", "svc@.state", "svc@A.state", "svc@a@b.state", "svc@a", ".state", ""}) {
            others = d::IsStateFileOf("svc", file) || others;
        }
        Check(!others, "state: and no file of another service, or that is not a state file");

        // Replay acceptance (section 6).
        std::array<uint8_t, d::kEnvelopeIdLen> id1{};
        id1.fill(1);
        std::array<uint8_t, d::kEnvelopeIdLen> id2{};
        id2.fill(2);
        d::ReplayState next;
        Check(d::AcceptEnvelope(std::nullopt, 1000, id1, 1100, next) == d::ReplayRefusal::None && next.floor == 1000 &&
                  next.entries.size() == 1,
              "replay: the first envelope is accepted, and the floor rises to its created_at");
        const d::ReplayState first = next;
        Check(d::AcceptEnvelope(first, 1000, id1, 1100, next) == d::ReplayRefusal::AlreadyAccepted,
              "replay: the same envelope again is AlreadyAccepted");
        Check(d::AcceptEnvelope(first, 999, id2, 1100, next) == d::ReplayRefusal::BeforeTheFloor,
              "replay: an envelope older than the floor is BeforeTheFloor");
        Check(d::AcceptEnvelope(first, 1000, id2, 1100, next) == d::ReplayRefusal::None && next.entries.size() == 2,
              "replay: another envelope at the floor is accepted");
        Check(d::AcceptEnvelope(std::nullopt, 5000, id1, 1100, next) == d::ReplayRefusal::None && next.floor == 1100,
              "replay: a created_at ahead of the clock raises the floor only to now");
        {
            // DEL-1 (amended section 5.3): an envelope dated before one
            // already accepted is refused, even above the floor. The
            // pipeline seals E_old (1200) then E_new (1300) with a clock
            // ahead of the host's; E_old is held back, E_new accepted at
            // now = 1100, so the floor stops at 1100.
            std::array<uint8_t, d::kEnvelopeIdLen> id_old{};
            id_old.fill(0x0D);
            std::array<uint8_t, d::kEnvelopeIdLen> id_new{};
            id_new.fill(0x0E);
            std::array<uint8_t, d::kEnvelopeIdLen> id3{};
            id3.fill(3);
            d::ReplayState b;
            Check(d::AcceptEnvelope(std::nullopt, 1300, id_new, 1100, b) == d::ReplayRefusal::None && b.floor == 1100,
                  "replay: E_new, dated ahead of the clock, is accepted; the floor stops at now");
            Check(d::AcceptEnvelope(b, 1200, id_old, 1100, next) == d::ReplayRefusal::BeforeANewerOne,
                  "replay: E_old, above the floor but older than E_new, is BeforeANewerOne (no rollback)");
            Check(d::AcceptEnvelope(b, 1299, id_old, 1250, next) == d::ReplayRefusal::BeforeANewerOne,
                  "replay: one second older than E_new is still BeforeANewerOne");
            Check(d::AcceptEnvelope(b, 1000, id_old, 1100, next) == d::ReplayRefusal::BeforeTheFloor,
                  "replay: older than the floor is still BeforeTheFloor");
            Check(d::AcceptEnvelope(b, 1300, id3, 1100, next) == d::ReplayRefusal::None,
                  "replay: dated with E_new (equal times) is accepted");
            Check(d::AcceptEnvelope(b, 1301, id3, 1100, next) == d::ReplayRefusal::None,
                  "replay: dated after E_new is accepted");
            Check(d::AcceptEnvelope(b, 1300, id_new, 1400, next) == d::ReplayRefusal::AlreadyAccepted,
                  "replay: E_new itself again is AlreadyAccepted");

            // A correctly dated envelope after a fast one: refused until the
            // host's clock reaches the fast one's created_at, then accepted.
            bool refused_until = true;
            for (const uint64_t at : {1100ULL, 1150ULL, 1299ULL}) {
                refused_until = d::AcceptEnvelope(b, at, id3, at, next) == d::ReplayRefusal::BeforeANewerOne && refused_until;
            }
            Check(refused_until, "replay: a correctly dated envelope is refused until the clock passes the fast one");
            d::ReplayState after;
            Check(d::AcceptEnvelope(b, 1300, id3, 1300, after) == d::ReplayRefusal::None && after.floor == 1300,
                  "replay: once the clock reaches it, a correctly dated envelope is accepted");
            Check(d::AcceptEnvelope(after, 1301, id1, 1301, next) == d::ReplayRefusal::None,
                  "replay: and so are those after it");
        }
        d::ReplayState full;
        for (size_t i = 0; i < d::kMaxStateEntries; ++i) {
            d::StateEntry e;
            e.created_at = 2000;
            e.envelope_id.fill(0);
            e.envelope_id[0] = static_cast<uint8_t>(i);
            e.envelope_id[1] = 0xEE;
            full.entries.push_back(e);
        }
        full.floor = 2000;
        Check(d::AcceptEnvelope(full, 2000, id1, 2100, next) == d::ReplayRefusal::Full,
              "replay: a 256th envelope at the floor is Full");
        Check(d::AcceptEnvelope(full, 2001, id1, 2100, next) == d::ReplayRefusal::None && next.entries.size() <= 255,
              "replay: a newer envelope prunes the entries below the new floor");

        std::string why;
        const std::vector<uint8_t> state_bytes = d::SerializeState(first);
        const std::optional<d::ReplayState> state_back = d::ParseState(state_bytes, why);
        Check(state_back && *state_back == first, "the state file round-trips");
        std::vector<uint8_t> bad_state = state_bytes;
        bad_state.push_back(0);
        Check(!d::ParseState(bad_state, why), "a state file with a trailing byte is malformed");
    }

    // ==== 3. The host procedure ==========================================

    struct HostFixture {
        std::wstring dir;

        HostFixture() {
            dir = TestDirectory(L"hkdfguard-delivery-");
            CreateDirectoryW((dir + L"\\state").c_str(), nullptr);
            hkdfguard::SetTestSecurityModelOverride(hkdfguard::SecurityModel::Developer);
            hkdfguard::SetTestPayloadVersionOverride(hkdfguard::PayloadVersionPolicy::Version2);
            hkdfguard::SetTestSetupMinDelayMsOverride(0);
            d::SetTestLockWait(std::chrono::milliseconds(2000));
            d::SetTestNow(v::kHostNow);
            UseFakeKek();
            Policy();
        }
        ~HostFixture() {
            try {
                hkdfguard::SetTestV2KekOpener(nullptr);
                d::SetTestNow(std::nullopt);
                d::SetTestDeliveryPolicyValues(std::nullopt);
                d::SetTestLockWait(std::nullopt);
                hkdfguard::SetTestSetupMinDelayMsOverride(std::nullopt);
                hkdfguard::SetTestPayloadVersionOverride(std::nullopt);
                hkdfguard::SetTestSecurityModelOverride(std::nullopt);
                RemoveTree(L"\\\\?\\" + dir); // the longest names' state is over MAX_PATH
            } catch (...) {
                // Only a failed allocation could get here. Count it, so a
                // run that leaves overrides or scratch files behind fails.
                ++g_failures;
            }
        }
        HostFixture(const HostFixture &) = delete;
        HostFixture &operator=(const HostFixture &) = delete;
        HostFixture(HostFixture &&) = delete;
        HostFixture &operator=(HostFixture &&) = delete;

        // The vectors' host: their lifetime and skew, the signer pinned
        // for each of their services; plus whatever `extra` adds.
        void Policy(const std::function<void(d::DeliveryPolicyValues &)> &extra = {}) const {
            using RV = d::RegistryValue;
            d::DeliveryPolicyValues values;
            values.key_dir = RV::String(dir);
            values.max_envelope_lifetime_seconds = RV::Dword(v::kHostMaxLifetimeSeconds);
            values.clock_skew_seconds = RV::Dword(v::kHostClockSkewSeconds);
            const std::wstring fp = Wide(v::kSignerFingerprintHex);
            for (const v::Valid &vec : v::kValid) {
                values.pinned_signers.emplace_back(Wide(vec.service), RV::MultiString({fp}));
            }
            for (const sv::Valid &vec : sv::kValid) {
                const std::wstring service = Wide(vec.service);
                if (std::ranges::none_of(values.pinned_signers, [&](const auto &entry) { return entry.first == service; })) {
                    values.pinned_signers.emplace_back(service, RV::MultiString({fp}));
                }
            }
            values.pinned_signers.emplace_back(L"life.svc", RV::MultiString({fp}));
            if (extra) extra(values);
            d::SetTestDeliveryPolicyValues(values);
        }

        [[nodiscard]] std::wstring KeyFile(const std::string &service, bool previous = false) const {
            return dir + L"\\" + Wide(service) + (previous ? L".dk-prev" : L".dk");
        }

        // The vectors' delivery key, installed for `service`: its seed
        // sealed under the (fake) KEK, as create would.
        [[nodiscard]] bool InstallVectorKey(const std::string &service) const {
            d::DeliveryKeyFile file;
            file.created_at = v::kHostNow - 86400;
            file.ek = HexArray<d::kEkLen>(v::kDeliveryEkHex);
            const auto seed = HexArray<d::kKemSeedLen>(v::kDeliverySeedHex);
            HeapStaging staging(4096);
            d::SealSeed(service, seed, staging.get(), file.wrapped_seed);
            return WriteBytes(KeyFile(service), d::SerializeKeyFile(file));
        }
    };

    // Unwraps `payload` as the DLL would (with the fake KEK in place).
    bool UnwrapsTo(const std::string &service, std::span<const uint8_t> payload, std::span<const uint8_t> dek) {
        HeapStaging staging(4096);
        std::array<uint8_t, HKDFGUARD_DEK_LEN> out{};
        try {
            hkdfguard::UnwrapCore(service, payload, staging.get(), out);
        } catch (const hkdfguard::HkdfGuardError &) {
            return false;
        }
        const bool same = Same(out, dek);
        SecureZeroMemory(out.data(), out.size());
        return same;
    }

    // Whether `payload` opens as `service`'s secret `name`, and is `secret`.
    bool UnwrapsToSecret(const std::string &service, const std::string &name, std::span<const uint8_t> payload,
                         std::span<const uint8_t> secret) {
        HeapStaging staging(4096);
        std::array<uint8_t, hkdfguard::kSecretBlockLen> block{};
        bool same = false;
        try {
            const hkdfguard::RevealedSecret revealed =
                hkdfguard::UnwrapSecretCore(service, name, payload, staging.get(), block);
            same = Same(std::span<const uint8_t>(block).subspan(2, revealed.secret_len), secret);
        } catch (const hkdfguard::HkdfGuardError &) {
            same = false;
        }
        SecureZeroMemory(block.data(), block.size());
        return same;
    }

    // Sealed secrets through the host procedure (secret spec section 7.1).
    void SecretHostChecks() {
        std::printf("3b. The host procedure for sealed secrets (secret spec section 7.1)\n");
        HostFixture fx;
        bool installed = true;
        for (const sv::Valid &vec : sv::kValid) installed = fx.InstallVectorKey(vec.service) && installed;
        Check(installed, "setup: the vectors' delivery key is installed for each service");
        TakeEvents();
        std::array<uint8_t, hkdfguard::kSecretTotalLen> payload{};
        // \\?\ because the longest names' path is over MAX_PATH; the library
        // opens it by handle, so it has no such limit.
        const auto state_of = [&](const std::string &service, const std::string &name) {
            return L"\\\\?\\" + fx.dir + L"\\state\\" + Wide(service) + (name.empty() ? L"" : L"@" + Wide(name)) + L".state";
        };

        for (const sv::Invalid &vec : sv::kInvalid) {
            const std::string n = std::string("[secret ") + vec.name + "] ";
            const int expected = ReasonCode(vec.reason);
            const std::vector<uint8_t> sealed = Hex(vec.envelope_hex);
            const int before = g_kek_calls.load();
            payload.fill(0xCC);
            const int got = CodeOf([&] { d::WrapFromSealedSecret(vec.service, vec.secret_name, sealed, payload); });
            Check(got == expected, n + "refused as " + vec.reason + Code(got));
            Check(vec.after_decryption == (g_kek_calls.load() != before),
                  n + (vec.after_decryption ? "in step 8: the seed was unsealed" : "before step 8: the KEK was never used"));
            Check(std::ranges::all_of(payload, [](uint8_t b) { return b == 0; }), n + "the payload buffer is wiped");
            const std::vector<hkdfguard::CapturedEvent> events = TakeEvents();
            const hkdfguard::CapturedEvent *refusal = FindId(events, 2012);
            Check(events.size() == 1 && refusal != nullptr && Contains(refusal->text, vec.secret_name),
                  n + "one 2012 record, naming the secret");
            // DEL-7: the record says how far it got.
            Check(refusal != nullptr && Contains(refusal->text, "nothing was unwrapped or written") != vec.after_decryption,
                  n + (vec.after_decryption ? "2012 doesn't claim nothing was unwrapped" : "2012 says nothing was unwrapped"));
        }
        Check(!Exists(state_of("com.company.orders", "ssl.certificate")), "no refusal wrote replay state");

        for (const sv::Valid &vec : sv::kValid) {
            const std::string n = std::string("[secret ") + vec.name + "] ";
            const std::vector<uint8_t> sealed = Hex(vec.envelope_hex);
            const std::vector<uint8_t> secret = Hex(vec.secret_hex);
            // Several vectors are one secret's, not in the order sealed.
            DeleteFileW(state_of(vec.service, vec.secret_name).c_str());
            int got = CodeOf([&] { d::WrapFromSealedSecret(vec.service, vec.secret_name, sealed, payload); });
            const std::vector<hkdfguard::CapturedEvent> uncommitted = TakeEvents();
            Check(got == HKDFGUARD_OK && !Exists(state_of(vec.service, vec.secret_name)) &&
                      CountId(uncommitted, 1017) == 0,
                  n + "wrapped and not committed: nothing recorded" + Code(got));
            const hkdfguard::CapturedEvent *abandoned = FindId(uncommitted, 2015);
            Check(CountId(uncommitted, 2015) == 1 && abandoned != nullptr && Contains(abandoned->text, vec.secret_name) &&
                      Contains(abandoned->text, "op=protect_envelope") && Contains(abandoned->text, "result=NOT_RECORDED"),
                  n + "and one 2015 naming the secret (DEL-7)");
            const int before = g_kek_calls.load();
            got = CodeOf([&] {
                d::PendingDelivery pending = d::WrapFromSealedSecret(vec.service, vec.secret_name, sealed, payload);
                Check(Same(pending.envelope_id(), Hex(vec.envelope_id_hex)) &&
                          Same(pending.signer(), Hex(v::kSignerFingerprintHex)),
                      n + "the pending delivery's ID and signer");
                pending.Commit();
            });
            Check(got == HKDFGUARD_OK, n + "wrapped and committed" + Code(got));
            Check(g_kek_calls.load() - before == 2, n + "the KEK was used twice: the seed, and the wrap");
            Check(UnwrapsToSecret(vec.service, vec.secret_name, payload, secret), n + "the payload unwraps to the secret");
            Check(!UnwrapsToSecret(vec.service, "another.name", payload, secret), n + "and under no other name");
            Check(!UnwrapsTo(vec.service, payload, secret), n + "and never as a DEK");

            const std::vector<hkdfguard::CapturedEvent> events = TakeEvents();
            const hkdfguard::CapturedEvent *wrapped = FindId(events, 1017);
            Check(wrapped != nullptr && CountId(events, 1002) == 0 && CountId(events, 1015) == 0,
                  n + "one 1017, and no 1002 or 1015");
            if (wrapped != nullptr) {
                Check(Contains(wrapped->text, vec.secret_name) && Contains(wrapped->text, vec.envelope_id_hex) &&
                          Contains(wrapped->text, v::kSignerFingerprintHex) && Contains(wrapped->text, v::kDeliveryKeyIdHex),
                      n + "1017 names the secret, the sealed secret, its signer and the delivery key");
            }
            Check(Exists(state_of(vec.service, vec.secret_name)) && !Exists(state_of(vec.service, "")),
                  n + "the replay state is the secret's own, not the DEK's");
            got = CodeOf([&] { d::WrapFromSealedSecret(vec.service, vec.secret_name, sealed, payload); });
            Check(got == HKDFGUARD_ERR_ENVELOPE_REPLAYED, n + "delivered again: REPLAYED" + Code(got));
            TakeEvents();
        }

        // The DEK's state and another secret's say nothing of this secret.
        {
            const sv::Valid &vec = sv::kValid[0];
            d::ReplayState far_on;
            far_on.floor = v::kHostNow;
            d::StateEntry newer; // a state always remembers at least one
            newer.created_at = v::kHostNow;
            newer.envelope_id.fill(0x5A);
            far_on.entries.push_back(newer);
            WriteBytes(state_of(vec.service, ""), d::SerializeState(far_on));
            WriteBytes(state_of(vec.service, "other"), d::SerializeState(far_on));
            DeleteFileW(state_of(vec.service, vec.secret_name).c_str());
            const std::vector<uint8_t> sealed = Hex(vec.envelope_hex);
            int got = CodeOf([&] { d::WrapFromSealedSecret(vec.service, vec.secret_name, sealed, payload); });
            Check(got == HKDFGUARD_OK, "a newer DEK or other secret does not make this one a replay" + Code(got));
            WriteBytes(state_of(vec.service, vec.secret_name), d::SerializeState(far_on));
            got = CodeOf([&] { d::WrapFromSealedSecret(vec.service, vec.secret_name, sealed, payload); });
            Check(got == HKDFGUARD_ERR_ENVELOPE_REPLAYED, "a newer version of the same secret does" + Code(got));
            TakeEvents();
        }

        // Each format is refused by the other's command, before any key.
        {
            std::array<uint8_t, hkdfguard::kTotalLen> dek_payload{};
            int got = CodeOf([&] { d::WrapFromEnvelope("a", Hex(sv::kValid[0].envelope_hex), dek_payload); });
            Check(got == HKDFGUARD_ERR_ENVELOPE_MALFORMED, "wrap refuses a sealed secret" + Code(got));
            got = CodeOf([&] { d::WrapFromSealedSecret("a", "b", Hex(v::kValid[0].envelope_hex), payload); });
            Check(got == HKDFGUARD_ERR_ENVELOPE_MALFORMED, "protect refuses a DEK envelope" + Code(got));
            TakeEvents();
        }
    }

    void HostChecks() {
        std::printf("3. The host procedure (spec section 7.1)\n");
        HostFixture fx;
        bool installed = true;
        for (const v::Valid &vec : v::kValid) installed = fx.InstallVectorKey(vec.service) && installed;
        Check(installed, "setup: the vectors' delivery key is installed for each service");
        TakeEvents();

        const auto dek = HexArray<d::kDekLen>(v::kDekHex);
        std::array<uint8_t, hkdfguard::kTotalLen> payload{};

        // Every invalid vector is refused with its reason, before any
        // envelope is accepted (so the replay floor is still unset).
        for (const v::Invalid &vec : v::kInvalid) {
            const std::string n = std::string("[") + vec.name + "] ";
            const int expected = ReasonCode(vec.reason);
            const std::vector<uint8_t> envelope = Hex(vec.envelope_hex);
            const int before = g_kek_calls.load();
            payload.fill(0xCC);
            const int got = CodeOf([&] { d::WrapFromEnvelope(vec.service, envelope, payload); });
            Check(got == expected, n + "refused as " + vec.reason + Code(got));
            const bool after_step8 = expected == HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED;
            Check(after_step8 || g_kek_calls.load() == before, n + "the KEK was never used");
            Check(std::ranges::all_of(payload, [](uint8_t b) { return b == 0; }),
                  n + "the payload buffer is wiped");
            const std::vector<hkdfguard::CapturedEvent> events = TakeEvents();
            const hkdfguard::CapturedEvent *refusal = FindId(events, 2012);
            Check(events.size() == 1 && refusal != nullptr, n + "one 2012 record");
            if (refusal != nullptr) {
                const bool error = expected == HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED ||
                                   expected == HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID ||
                                   expected == HKDFGUARD_ERR_ENVELOPE_REPLAYED ||
                                   expected == HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED;
                Check(refusal->type == (error ? EVENTLOG_ERROR_TYPE : EVENTLOG_WARNING_TYPE),
                      n + (error ? "an error" : "a warning"));
                Check(!Contains(refusal->text, v::kDekHex), n + "the record holds no DEK");
                // DEL-7: an AUTH_FAILED comes after decapsulation, and says so.
                Check(Contains(refusal->text, "nothing was unwrapped or written") != after_step8 &&
                          Contains(refusal->text, "used to decapsulate it") == after_step8,
                      n + (after_step8 ? "2012 says the delivery key was used" : "2012 says nothing was unwrapped"));
            }
        }
        Check(!Exists(fx.dir + L"\\state\\com.company.orders.state"), "no refusal wrote replay state");

        // An uncommitted delivery records nothing: the envelope may come again.
        {
            const v::Valid &vec = v::kValid[0];
            const std::vector<uint8_t> envelope = Hex(vec.envelope_hex);
            const int got = CodeOf([&] { d::PendingDelivery pending = d::WrapFromEnvelope(vec.service, envelope, payload); });
            Check(got == HKDFGUARD_OK, "an envelope wrapped but not committed" + Code(got));
            Check(!Exists(fx.dir + L"\\state\\" + Wide(vec.service) + L".state"), "an uncommitted delivery records nothing");
            const std::vector<hkdfguard::CapturedEvent> events = TakeEvents();
            Check(CountId(events, 1015) == 0, "an uncommitted delivery writes no 1015");
            // DEL-7: but it is audited, as decrypted and not recorded.
            const hkdfguard::CapturedEvent *abandoned = FindId(events, 2015);
            Check(CountId(events, 2015) == 1 && abandoned != nullptr && abandoned->type == EVENTLOG_WARNING_TYPE &&
                      Contains(abandoned->text, "result=NOT_RECORDED") &&
                      Contains(abandoned->text, vec.envelope_id_hex) && Contains(abandoned->text, "payload_sha256=") &&
                      !Contains(abandoned->text, v::kDekHex),
                  "an uncommitted delivery writes one 2015 warning naming the envelope and the payload, not the DEK "
                  "(DEL-7)");
        }

        for (const v::Valid &vec : v::kValid) {
            const std::string n = std::string("[") + vec.name + "] ";
            const std::vector<uint8_t> envelope = Hex(vec.envelope_hex);
            const int before = g_kek_calls.load();
            int got = HKDFGUARD_OK;
            try {
                d::PendingDelivery pending = d::WrapFromEnvelope(vec.service, envelope, payload);
                Check(Same(pending.envelope_id(), Hex(vec.envelope_id_hex)), n + "the pending delivery's envelope ID");
                Check(Same(pending.signer(), Hex(v::kSignerFingerprintHex)), n + "and its signer");
                pending.Commit();
                Check(CodeOf([&] { pending.Commit(); }) == HKDFGUARD_ERR_INTERNAL_ERROR, n + "a second Commit is refused");
            } catch (const hkdfguard::HkdfGuardError &e) {
                got = e.code();
            }
            Check(got == HKDFGUARD_OK, n + "wrapped and committed" + Code(got));
            Check(g_kek_calls.load() - before == 2, n + "the KEK was used twice: the seed, and the wrap");
            Check(UnwrapsTo(vec.service, payload, dek), n + "the payload unwraps to the DEK");

            const std::vector<hkdfguard::CapturedEvent> events = TakeEvents();
            const hkdfguard::CapturedEvent *wrapped = FindId(events, 1015);
            Check(wrapped != nullptr && CountId(events, 1002) == 0, n + "one 1015, and no 1002");
            if (wrapped != nullptr) {
                Check(Contains(wrapped->text, "delivery=envelope") &&
                          Contains(wrapped->text, vec.envelope_id_hex) &&
                          Contains(wrapped->text, v::kSignerFingerprintHex) &&
                          Contains(wrapped->text, v::kDeliveryKeyIdHex),
                      n + "1015 names the envelope, its signer and the delivery key");
                Check(!Contains(wrapped->text, v::kDekHex), n + "1015 holds no DEK");
            }

            const std::optional<std::vector<uint8_t>> state = ReadBytes(fx.dir + L"\\state\\" + Wide(vec.service) + L".state");
            std::string why;
            const std::optional<d::ReplayState> parsed = state ? d::ParseState(*state, why) : std::nullopt;
            Check(parsed && parsed->floor == vec.created_at && parsed->entries.size() == 1,
                  n + "the state records the envelope, the floor at its created_at");

            const int again = CodeOf([&] { d::WrapFromEnvelope(vec.service, envelope, payload); });
            Check(again == HKDFGUARD_ERR_ENVELOPE_REPLAYED, n + "delivered again: REPLAYED" + Code(again));
            TakeEvents();

            const d::TestMapping mapping = d::TestLastMapping();
            MEMORY_BASIC_INFORMATION info{};
            const bool queried = mapping.base != nullptr && VirtualQuery(mapping.base, &info, sizeof(info)) != 0;
            Check(mapping.length > 0 && queried && info.State != MEM_COMMIT,
                  n + "step 8's secrets mapping is gone once the call returns");
        }

        // A state file whose floor is far ahead of the clock is refused as
        // tampering, not taken as a replay.
        {
            d::ReplayState ahead;
            ahead.floor = v::kHostNow + 7ULL * 86400;
            WriteBytes(fx.dir + L"\\state\\a.state", d::SerializeState(ahead));
            const std::vector<uint8_t> envelope = Hex(v::kValid[0].envelope_hex);
            const int got = CodeOf([&] { d::WrapFromEnvelope("a", envelope, payload); });
            Check(got == HKDFGUARD_ERR_FILE_MALFORMED, "a replay floor far ahead of the clock is FILE_MALFORMED" + Code(got));
            // So is an envelope it remembers: it would refuse every older
            // one until the clock reached it.
            ahead.floor = 0;
            d::StateEntry far_entry;
            far_entry.created_at = v::kHostNow + 7ULL * 86400;
            far_entry.envelope_id.fill(0x5A);
            ahead.entries = {far_entry};
            WriteBytes(fx.dir + L"\\state\\a.state", d::SerializeState(ahead));
            const int entry_got = CodeOf([&] { d::WrapFromEnvelope("a", envelope, payload); });
            Check(entry_got == HKDFGUARD_ERR_FILE_MALFORMED,
                  "a remembered envelope dated far ahead of the clock is FILE_MALFORMED, not a replay" + Code(entry_got));
            DeleteFileW((fx.dir + L"\\state\\a.state").c_str());
            TakeEvents();
        }

        // DEL-1: a state that has accepted an envelope newer than this one,
        // the floor still below this one, refuses it as REPLAYED, and the
        // message names the time deliveries resume.
        {
            const v::Valid &vec = v::kValid[0];
            const std::wstring state_path = fx.dir + L"\\state\\" + Wide(vec.service) + L".state";
            const std::optional<std::vector<uint8_t>> saved = ReadBytes(state_path);
            const uint64_t newest = vec.created_at + 100;
            d::ReplayState newer;
            newer.floor = vec.created_at - 10;
            d::StateEntry entry;
            entry.created_at = newest;
            entry.envelope_id.fill(0x5A);
            newer.entries.push_back(entry);
            WriteBytes(state_path, d::SerializeState(newer));
            const std::vector<uint8_t> envelope = Hex(vec.envelope_hex);
            int got = HKDFGUARD_OK;
            std::string message;
            try {
                d::WrapFromEnvelope(vec.service, envelope, payload);
            } catch (const hkdfguard::HkdfGuardError &e) {
                got = e.code();
                message = e.what();
            }
            Check(got == HKDFGUARD_ERR_ENVELOPE_REPLAYED, "an envelope older than one accepted, above the floor, is REPLAYED" + Code(got));
            const auto has = [&message](const std::string &part) { return message.find(part) != std::string::npos; };
            Check(has("before one already accepted for this service, created at " + std::to_string(newest)) &&
                      has("once this host's clock reaches " + std::to_string(newest)),
                  "the refusal names the newer envelope's time, when deliveries resume");
            if (saved) WriteBytes(state_path, *saved);
            TakeEvents();
        }

        // A key file that is not this library's is refused, not used.
        {
            const std::wstring key = fx.KeyFile("a");
            std::optional<std::vector<uint8_t>> bytes = ReadBytes(key);
            if (bytes) {
                std::vector<uint8_t> broken = *bytes;
                broken[0] ^= 1;
                WriteBytes(key, broken);
                const std::vector<uint8_t> envelope = Hex(v::kValid[0].envelope_hex);
                const int got = CodeOf([&] { d::WrapFromEnvelope("a", envelope, payload); });
                Check(got == HKDFGUARD_ERR_FILE_MALFORMED, "a damaged delivery key file is FILE_MALFORMED" + Code(got));
                WriteBytes(key, *bytes);
            }
            TakeEvents();
        }

        // DEL-9: a service's delivery lock that can't be trusted. One this
        // call created - as a nested member of a deployer group's would be,
        // owned by them - is deleted again, so it doesn't refuse every later
        // delivery; one that was already there is left for an administrator.
        {
            const v::Valid &vec = v::kValid[0];
            const std::wstring state = fx.dir + L"\\state";
            const std::wstring lock = state + L"\\" + Wide(vec.service) + L".lock";
            const std::vector<uint8_t> envelope = Hex(vec.envelope_hex);
            // `path`'s DACL as SDDL, or set from SDDL.
            const auto dacl_of = [](const std::wstring &path) {
                std::wstring sddl;
                PSECURITY_DESCRIPTOR sd = nullptr;
                if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                          nullptr, nullptr, &sd) == ERROR_SUCCESS) {
                    LPWSTR text = nullptr;
                    if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1,
                                                                             DACL_SECURITY_INFORMATION, &text, nullptr)) {
                        sddl = text;
                        LocalFree(text);
                    }
                    LocalFree(sd);
                }
                return sddl;
            };
            const auto set_dacl = [](const std::wstring &path, const std::wstring &sddl) {
                PSECURITY_DESCRIPTOR sd = nullptr;
                if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
                    return false;
                }
                const bool ok = SetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION, sd) != FALSE;
                LocalFree(sd);
                return ok;
            };
            DeleteFileW(lock.c_str());

            // Already there, and writable by Everyone: refused, left alone.
            const bool planted = WriteBytes(lock, {}) && set_dacl(lock, L"D:P(A;;FA;;;WD)");
            Check(planted, "test setup: a delivery lock Everyone can write");
            int got = CodeOf([&] { d::WrapFromEnvelope(vec.service, envelope, payload); });
            Check(planted && got == HKDFGUARD_ERR_FILE_UNTRUSTED && Exists(lock),
                  "a delivery lock that was already there and can't be trusted is refused, and left in place" + Code(got));
            DeleteFileW(lock.c_str());

            // Created by this call with an ACL it can't trust (here inherited
            // from an inherit-only grant on the state folder, which the
            // folder's own check doesn't count): refused, and removed again.
            const std::wstring saved = dacl_of(state);
            const bool inheriting = !saved.empty() && set_dacl(state, saved + L"(A;OIIO;FA;;;WD)");
            Check(inheriting, "test setup: new files in the state folder grant Everyone full control");
            got = CodeOf([&] { d::WrapFromEnvelope(vec.service, envelope, payload); });
            Check(inheriting && got == HKDFGUARD_ERR_FILE_UNTRUSTED && !Exists(lock),
                  "a delivery lock this call created and can't trust is refused, and deleted again (DEL-9)" + Code(got));
            Check(!saved.empty() && set_dacl(state, saved), "test setup: the state folder's DACL restored");
            DeleteFileW(lock.c_str());
            got = CodeOf([&] { d::WrapFromEnvelope(vec.service, envelope, payload); });
            Check(got != HKDFGUARD_ERR_FILE_UNTRUSTED, "and the next delivery gets past the lock" + Code(got));
            TakeEvents();
        }

        // An encapsulation key ML-KEM refuses is caught as the file is read,
        // so `show`, which never unseals the seed, can't hand it out.
        {
            const std::wstring key = fx.KeyFile("a");
            const std::optional<std::vector<uint8_t>> good = ReadBytes(key);
            if (good) {
                std::vector<uint8_t> bad = *good;
                std::fill(bad.begin() + 14, bad.begin() + 14 + 384, static_cast<uint8_t>(0xFF));
                WriteBytes(key, bad);
                const int got = CodeOf([&] { d::ShowDeliveryKey("a", false); });
                Check(got == HKDFGUARD_ERR_FILE_MALFORMED,
                      "a delivery key file whose encapsulation key is not valid is FILE_MALFORMED to show" + Code(got));
                WriteBytes(key, *good);
            }
            TakeEvents();
        }

        // The seed must open only as a seed: under another service's name
        // (another SP 800-108 context) it does not.
        {
            const std::optional<std::vector<uint8_t>> mine = ReadBytes(fx.KeyFile("a"));
            if (mine) {
                std::string why;
                const std::optional<d::DeliveryKeyFile> file = d::ParseKeyFile(*mine, why);
                HeapStaging heap(hkdfguard::kRevealStagingBytes);
                hkdfguard::Staging &staging = heap.get();
                std::array<uint8_t, d::kKemSeedLen> seed{};
                const int own = file ? CodeOf([&] { d::UnsealSeed("a", file->wrapped_seed, staging, seed); }) : -1;
                Check(own == HKDFGUARD_OK && Same(seed, Hex(v::kDeliverySeedHex)),
                      "the sealed seed unseals for its own service" + Code(own));
                const int other = file ? CodeOf([&] { d::UnsealSeed("b", file->wrapped_seed, staging, seed); }) : -1;
                Check(other == HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED, "and not for another service" + Code(other));
                Check(file && !UnwrapsTo("a", file->wrapped_seed, dek), "a sealed seed never unwraps as a DEK");
            }
        }

        // The service has no delivery key.
        {
            const std::vector<uint8_t> envelope = Hex(v::kValid[0].envelope_hex);
            DeleteFileW(fx.KeyFile("a").c_str());
            const int got = CodeOf([&] { d::WrapFromEnvelope("a", envelope, payload); });
            Check(got == HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND, "no delivery key: DELIVERY_KEY_NOT_FOUND" + Code(got));
            TakeEvents();
        }
    }

    // ==== 4. The delivery key's lifecycle ================================

    void LifecycleChecks(bool supported) {
        std::printf("4. The delivery key's lifecycle\n");
        if (!supported) {
            std::printf("  skip  (no CNG ML-KEM on this host)\n");
            return;
        }
        HostFixture fx;
        const std::string service = "life.svc";
        TakeEvents();

        const int missing = CodeOf([&] { d::ShowDeliveryKey(service, false); });
        Check(missing == HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND, "show before create: DELIVERY_KEY_NOT_FOUND" + Code(missing));

        d::DeliveryKey created;
        Check(CodeOf([&] { created = d::CreateDeliveryKey(service); }) == HKDFGUARD_OK && created.created,
              "create makes a delivery key");
        Check(Same(d::Sha256(created.encapsulation_key), created.id) && d::EncapsulationKeyIsValid(created.encapsulation_key),
              "its ID is SHA-256 of a valid ek");
        std::vector<hkdfguard::CapturedEvent> events = TakeEvents();
        Check(CountId(events, 1013) == 1 && Contains(FindId(events, 1013)->text, d::Hex(created.id)),
              "create writes 1013 with the key's ID");
        d::DeliveryKey again;
        Check(CodeOf([&] { again = d::CreateDeliveryKey(service); }) == HKDFGUARD_OK && !again.created &&
                  again.id == created.id,
              "create again returns the same key and makes nothing");
        d::DeliveryKey shown;
        Check(CodeOf([&] { shown = d::ShowDeliveryKey(service, false); }) == HKDFGUARD_OK && shown.id == created.id &&
                  shown.encapsulation_key == created.encapsulation_key,
              "show returns the current key");
        TakeEvents();

        d::RotatedKey rotated;
        Check(CodeOf([&] { rotated = d::RotateDeliveryKey(service); }) == HKDFGUARD_OK &&
                  rotated.previous == created.id && rotated.key.id != created.id,
              "rotate makes a new current key and keeps the old one");
        events = TakeEvents();
        Check(CountId(events, 1014) == 1, "rotate writes 1014");
        Check(Exists(fx.KeyFile(service, true)), "the previous key's file exists");
        Check(CodeOf([&] { d::RotateDeliveryKey(service); }) != HKDFGUARD_OK, "a second rotate before retire is refused");
        d::DeliveryKey previous;
        Check(CodeOf([&] { previous = d::ShowDeliveryKey(service, true); }) == HKDFGUARD_OK && previous.id == created.id,
              "show --previous returns the old key");

        // An envelope sealed to the previous key is still accepted.
        {
            const auto signer_seed = HexArray<d::kSignerSeedLen>(v::kSignerSeedHex);
            d::SealRequest request;
            request.service = service;
            request.encapsulation_key = created.encapsulation_key;
            request.signer_pubkey = d::SignerPubkeyOf(signer_seed);
            request.created_at = v::kHostNow - 10;
            request.expires_at = v::kHostNow + 600;
            const auto dek = HexArray<d::kDekLen>(v::kDekHex);
            const std::vector<uint8_t> envelope = d::SignEnvelope(d::SealUnsigned(request, dek), signer_seed);
            std::array<uint8_t, hkdfguard::kTotalLen> payload{};
            int got = CodeOf([&] { d::WrapFromEnvelope(service, envelope, payload).Commit(); });
            Check(got == HKDFGUARD_OK && UnwrapsTo(service, payload, dek),
                  "an envelope sealed to the previous key is accepted until it is retired" + Code(got));

            Check(CodeOf([&] { d::RetireDeliveryKey(service, rotated.key.id); }) != HKDFGUARD_OK,
                  "retire refuses the current key");
            Check(CodeOf([&] { d::RetireDeliveryKey(service, created.id); }) == HKDFGUARD_OK, "retire removes the previous key");
            Check(!Exists(fx.KeyFile(service, true)), "its file is gone");
            Check(CodeOf([&] { d::ShowDeliveryKey(service, true); }) == HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND,
                  "show --previous after retire: DELIVERY_KEY_NOT_FOUND");

            request.created_at = v::kHostNow;
            const std::vector<uint8_t> late = d::SignEnvelope(d::SealUnsigned(request, dek), signer_seed);
            got = CodeOf([&] { d::WrapFromEnvelope(service, late, payload); });
            Check(got == HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY,
                  "an envelope sealed to the retired key: WRONG_DELIVERY_KEY" + Code(got));
        }
        TakeEvents();

        // An interrupted rotation (a .dk-prev equal to the .dk) is put
        // right by create.
        {
            const std::optional<std::vector<uint8_t>> current = ReadBytes(fx.KeyFile(service));
            if (current) WriteBytes(fx.KeyFile(service, true), *current);
            d::DeliveryKey healed;
            Check(CodeOf([&] { healed = d::CreateDeliveryKey(service); }) == HKDFGUARD_OK && !healed.created &&
                      !Exists(fx.KeyFile(service, true)),
                  "create removes a duplicate previous key left by an interrupted rotation");
        }

        // Without a KEK there is no delivery key.
        {
            hkdfguard::SetTestV2KekOpener([](const std::wstring &) -> std::unique_ptr<hkdfguard::V2Kek> {
                throw hkdfguard::HkdfGuardError(HKDFGUARD_ERR_KEK_NOT_FOUND, "no KEK");
            });
            const int got = CodeOf([&] { d::CreateDeliveryKey("nokek.svc"); });
            Check(got == HKDFGUARD_ERR_KEK_NOT_FOUND, "create with no KEK: KEK_NOT_FOUND" + Code(got));
            Check(!Exists(fx.KeyFile("nokek.svc")), "and writes no key file");
            UseFakeKek();
        }

        // hkdfguard retire's clean-up.
        for (const wchar_t *file : {L"other.svc.state", L"other.svc@db.password.state", L"life.svc@db.password.state",
                                    L"life.svc@ssl.certificate.state", L"life.svc.b@a.state"}) {
            WriteBytes(fx.dir + L"\\state\\" + file, d::SerializeState(d::ReplayState{}));
        }
        const std::vector<std::string> problems = d::RemoveDeliveryFiles(service);
        Check(problems.empty(), "RemoveDeliveryFiles reports no problem");
        Check(!Exists(fx.KeyFile(service)) && !Exists(fx.dir + L"\\state\\" + Wide(service) + L".state"),
              "it removes the service's key and state files");
        Check(!Exists(fx.dir + L"\\state\\life.svc@db.password.state") &&
                  !Exists(fx.dir + L"\\state\\life.svc@ssl.certificate.state"),
              "and the state of each of its secrets");
        Check(Exists(fx.dir + L"\\state\\other.svc.state") && Exists(fx.dir + L"\\state\\other.svc@db.password.state") &&
                  Exists(fx.dir + L"\\state\\life.svc.b@a.state"),
              "and no other service's");
        TakeEvents();
    }

    // ==== 5. The plaintext refusal and DELIVERY_UNSUPPORTED ==============

    void PlaintextAndCapabilityChecks(bool supported) {
        std::printf("5. The plaintext refusal, and DELIVERY_UNSUPPORTED\n");
        HostFixture fx;
        TakeEvents();
        Check(d::PlaintextDeliveryAllowed("com.company.orders"), "no RequireSignedDelivery: a plaintext DEK is allowed");
        Check(TakeEvents().empty(), "and nothing is logged");

        fx.Policy([](d::DeliveryPolicyValues &values) {
            values.require_signed_delivery = d::RegistryValue::MultiString({L"com.company.orders"});
        });
        if (supported) {
            Check(!d::PlaintextDeliveryAllowed("com.company.orders"), "a listed service's plaintext DEK is refused");
            std::vector<hkdfguard::CapturedEvent> events = TakeEvents();
            Check(CountId(events, 2013) == 1 && FindId(events, 2013)->type == EVENTLOG_WARNING_TYPE,
                  "the refusal writes one 2013 warning");
            Check(d::PlaintextDeliveryAllowed("other.svc"), "another service's plaintext DEK is allowed");
        } else {
            // No envelope could reach the listed services, so the policy
            // itself is invalid, and refuses every plaintext DEK.
            const int got = CodeOf([&] { d::PlaintextDeliveryAllowed("com.company.orders"); });
            Check(got == HKDFGUARD_ERR_POLICY_INVALID,
                  "no CNG ML-KEM: RequireSignedDelivery is POLICY_INVALID" + Code(got));
            TakeEvents();
        }

        fx.Policy([](d::DeliveryPolicyValues &values) {
            values.require_signed_secrets = d::RegistryValue::MultiString({L"com.company.orders"});
        });
        if (supported) {
            Check(!d::PlaintextSecretAllowed("com.company.orders", "db.password"), "a listed service's plaintext secret is refused");
            const std::vector<hkdfguard::CapturedEvent> events = TakeEvents();
            const hkdfguard::CapturedEvent *refusal = FindId(events, 2013);
            Check(events.size() == 1 && refusal != nullptr && refusal->type == EVENTLOG_WARNING_TYPE &&
                      Contains(refusal->text, "db.password") && Contains(refusal->text, "DeliveryRequireSignedSecrets"),
                  "the refusal writes one 2013 warning naming the secret and the policy");
            Check(d::PlaintextSecretAllowed("other.svc", "db.password") && d::PlaintextDeliveryAllowed("com.company.orders") &&
                      TakeEvents().empty(),
                  "another service's plaintext secret, and this one's DEK, are allowed");
        } else {
            const int refused = CodeOf([&] { d::PlaintextSecretAllowed("com.company.orders", "db.password"); });
            Check(refused == HKDFGUARD_ERR_POLICY_INVALID,
                  "no CNG ML-KEM: DeliveryRequireSignedSecrets is POLICY_INVALID" + Code(refused));
            TakeEvents();
        }

        fx.Policy([](d::DeliveryPolicyValues &values) {
            values.max_envelope_lifetime_seconds = d::RegistryValue::Dword(5);
        });
        Check(CodeOf([&] { d::PlaintextDeliveryAllowed("other.svc"); }) == HKDFGUARD_ERR_POLICY_INVALID,
              "an invalid delivery policy refuses even a plaintext DEK (POLICY_INVALID)");
        fx.Policy();

        d::SetTestDeliveryUnsupported(std::string("test: no ML-KEM"));
        std::array<uint8_t, hkdfguard::kTotalLen> payload{};
        const std::vector<uint8_t> envelope = Hex(v::kValid[0].envelope_hex);
        int got = CodeOf([&] { d::WrapFromEnvelope("a", envelope, payload); });
        Check(got == HKDFGUARD_ERR_DELIVERY_UNSUPPORTED, "no CNG ML-KEM: wrap from an envelope is DELIVERY_UNSUPPORTED" + Code(got));
        std::array<uint8_t, hkdfguard::kSecretTotalLen> secret_payload{};
        got = CodeOf([&] { d::WrapFromSealedSecret("a", "b", Hex(sv::kValid[0].envelope_hex), secret_payload); });
        Check(got == HKDFGUARD_ERR_DELIVERY_UNSUPPORTED, "and from a sealed secret" + Code(got));
        got = CodeOf([&] { d::CreateDeliveryKey("a"); });
        Check(got == HKDFGUARD_ERR_DELIVERY_UNSUPPORTED, "and so is create" + Code(got));
        Check(d::PlaintextDeliveryAllowed("com.company.orders"), "but a plaintext DEK still wraps");
        d::SetTestDeliveryUnsupported(g_simulated_unsupported);

        hkdfguard::SetTestPayloadVersionOverride(hkdfguard::PayloadVersionPolicy::Version1);
        got = CodeOf([&] { d::WrapFromEnvelope("a", envelope, payload); });
        Check(got == HKDFGUARD_ERR_DELIVERY_UNSUPPORTED, "ClassicalMode 1: DELIVERY_UNSUPPORTED" + Code(got));
        hkdfguard::SetTestPayloadVersionOverride(hkdfguard::PayloadVersionPolicy::Version2);
        TakeEvents();
    }

    // ---- 6. Setting up the delivery directory (INST-1) -----------------

    // Turns the empty folder `dir` into a mount point (a junction) to
    // `target`, as a deployer could with FILE_WRITE_DATA on it. Returns the
    // Win32 error, 0 on success. `access` is what the folder is opened with.
    DWORD MakeMountPoint(const std::wstring &dir, const std::wstring &target, DWORD access = GENERIC_WRITE) {
        HANDLE h = CreateFileW(dir.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                               OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return GetLastError();
        const std::wstring substitute = L"\\??\\" + target;
        const auto sub_bytes = static_cast<USHORT>(substitute.size() * sizeof(wchar_t));
        const auto print_bytes = static_cast<USHORT>(target.size() * sizeof(wchar_t));
        // REPARSE_DATA_BUFFER's MountPointReparseBuffer: tag, length,
        // reserved, then four offsets/lengths and both names, each
        // NUL-terminated.
        const USHORT path_bytes = static_cast<USHORT>(sub_bytes + sizeof(wchar_t) + print_bytes + sizeof(wchar_t));
        std::vector<BYTE> buffer(8 + 8 + path_bytes, 0);
        const ULONG tag = IO_REPARSE_TAG_MOUNT_POINT;
        const USHORT data_len = static_cast<USHORT>(8 + path_bytes);
        const USHORT print_offset = static_cast<USHORT>(sub_bytes + sizeof(wchar_t));
        std::memcpy(buffer.data(), &tag, 4);
        std::memcpy(buffer.data() + 4, &data_len, 2);
        const USHORT zero = 0;
        std::memcpy(buffer.data() + 8, &zero, 2);
        std::memcpy(buffer.data() + 10, &sub_bytes, 2);
        std::memcpy(buffer.data() + 12, &print_offset, 2);
        std::memcpy(buffer.data() + 14, &print_bytes, 2);
        std::memcpy(buffer.data() + 16, substitute.c_str(), sub_bytes);
        std::memcpy(buffer.data() + 16 + print_offset, target.c_str(), print_bytes);
        DWORD returned = 0;
        const BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buffer.data(), static_cast<DWORD>(buffer.size()),
                                        nullptr, 0, &returned, nullptr);
        const DWORD error = ok ? 0 : GetLastError();
        CloseHandle(h);
        return error;
    }

    // An object's owner and DACL as SDDL, read by name (never through a
    // link: FILE_FLAG_OPEN_REPARSE_POINT), or "" if it can't be read.
    std::string SddlOf(const std::wstring &path) {
        HANDLE h = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                               nullptr);
        if (h == INVALID_HANDLE_VALUE) return {};
        PSECURITY_DESCRIPTOR sd = nullptr;
        const DWORD rc = GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                         nullptr, nullptr, nullptr, nullptr, &sd);
        CloseHandle(h);
        if (rc != ERROR_SUCCESS) return {};
        wchar_t *text = nullptr;
        std::string out;
        if (ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &text, nullptr)) {
            for (const wchar_t *p = text; *p != 0; ++p) out.push_back(static_cast<char>(*p)); // SDDL is ASCII
            LocalFree(text);
        }
        LocalFree(sd);
        return out;
    }

    // Whether the object at `path` (opened as itself) has exactly `sddl`'s
    // owner and DACL, by the library's own comparison.
    bool HasSecurity(const std::wstring &path, const std::wstring &sddl, std::string &why) {
        HANDLE h = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                               nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            why = "can't be opened";
            return false;
        }
        const bool same = d::SecurityIs(h, sddl, why);
        CloseHandle(h);
        return same;
    }

    // Sets the owner and/or DACL of `path` (opened as itself) from `sddl`,
    // on that object alone.
    bool SetSecurity(const std::wstring &path, const std::wstring &sddl, SECURITY_INFORMATION what) {
        HANDLE h = CreateFileW(path.c_str(), READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        PSECURITY_DESCRIPTOR sd = nullptr;
        bool ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) &&
                  SetKernelObjectSecurity(h, what, sd);
        if (sd != nullptr) LocalFree(sd);
        CloseHandle(h);
        return ok;
    }

    bool IsReparsePoint(const std::wstring &path) {
        const DWORD attributes = GetFileAttributesW(path.c_str());
        return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }

    std::string SetupMessage(const std::wstring &dir, PSID deployers, int &code) {
        try {
            d::SetUpDeliveryDirs(dir, deployers);
            code = HKDFGUARD_OK;
            return {};
        } catch (const hkdfguard::HkdfGuardError &e) {
            code = e.code();
            return e.what();
        }
    }

    std::wstring TokenUserSid() {
        BYTE buffer[SECURITY_MAX_SID_SIZE + sizeof(TOKEN_USER)] = {};
        DWORD size = 0;
        if (!GetTokenInformation(GetCurrentProcessToken(), TokenUser, buffer, sizeof(buffer), &size)) return {};
        wchar_t *text = nullptr;
        if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(buffer)->User.Sid, &text)) return {};
        std::wstring out = text;
        LocalFree(text);
        return out;
    }

    void SetupChecks() {
        std::printf("6. Setting up the delivery directory (setup-delivery-dirs, INST-1)\n");
        constexpr ACCESS_MASK kMayRedirect = FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | FILE_ADD_SUBDIRECTORY |
                                             FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;
        // What the deployers' ACEs grant, on the descriptors themselves.
        {
            const std::wstring users = L"S-1-5-32-545"; // a stand-in for the deployer group's SID
            PSID users_sid = nullptr;
            ConvertStringSidToSidW(users.c_str(), &users_sid);
            for (const bool state : {false, true}) {
                const std::wstring sddl = state ? d::StateDirSddl(users) : d::DeliveryDirSddl(users);
                PSECURITY_DESCRIPTOR sd = nullptr;
                ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr);
                BOOL present = FALSE;
                BOOL defaulted = FALSE;
                PACL dacl = nullptr;
                GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
                ACCESS_MASK on_folder = 0;
                bool inherit_ok = true;
                for (DWORD i = 0; dacl != nullptr && i < dacl->AceCount; ++i) {
                    void *raw = nullptr;
                    GetAce(dacl, i, &raw);
                    const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
                    if (!EqualSid(const_cast<DWORD *>(&ace->SidStart), users_sid)) continue;
                    if ((ace->Header.AceFlags & INHERIT_ONLY_ACE) == 0) {
                        on_folder |= ace->Mask;
                    }
                    // A deployer right that reaches a subfolder could reach
                    // a folder a deployer may make a link of.
                    if (state && (ace->Header.AceFlags & INHERIT_ONLY_ACE) != 0 &&
                        (ace->Header.AceFlags & CONTAINER_INHERIT_ACE) != 0) {
                        inherit_ok = false;
                    }
                }
                if (state) {
                    Check((on_folder & FILE_ADD_FILE) != 0 && (on_folder & kMayRedirect) == 0 && inherit_ok,
                          "state: deployers may add files to the folder, and no more: no write attributes, no "
                          "subfolders, no delete, no permission change; their Modify is inherit-only, on files");
                } else {
                    Check((on_folder & (FILE_ADD_FILE | FILE_APPEND_DATA | kMayRedirect)) == 0,
                          "delivery directory: deployers may only read it");
                }
                LocalFree(sd);
            }
            LocalFree(users_sid);
        }

        const std::wstring root = TestDirectory(L"hkdfguard-setup-");
        const std::wstring dir = root + L"\\Delivery";
        const std::wstring state = dir + L"\\state";
        const std::wstring sentinel = state + L"\\" + d::kStateSentinelName;
        hkdfguard::SetTestSecurityModelOverride(hkdfguard::SecurityModel::Developer);
        std::optional<std::vector<BYTE>> deployers = hkdfguard::FindHkdfGuardDeployersSid();
        std::vector<BYTE> users(SECURITY_MAX_SID_SIZE);
        DWORD users_size = SECURITY_MAX_SID_SIZE;
        CreateWellKnownSid(WinBuiltinUsersSid, nullptr, users.data(), &users_size);
        PSID group = deployers ? deployers->data() : users.data();
        wchar_t *group_text = nullptr;
        ConvertSidToStringSidW(group, &group_text);
        const std::wstring group_sid = group_text != nullptr ? group_text : L"";
        if (group_text != nullptr) LocalFree(group_text);
        int code = 0;
        std::string message;

        if (!IsElevated()) {
            message = SetupMessage(dir, group, code);
            Check(code == HKDFGUARD_ERR_FILE_ACCESS_DENIED && message.find("elevated administrator") != std::string::npos &&
                      !Exists(dir),
                  "not elevated: refused as FILE_ACCESS_DENIED, nothing created" + Code(code));
            std::printf("  skip  the rest: not elevated (it sets Administrators as the owner)\n");
            hkdfguard::SetTestSecurityModelOverride(std::nullopt);
            RemoveTree(root);
            return;
        }

        std::string why;
        message = SetupMessage(dir, group, code);
        Check(code == HKDFGUARD_OK, "a missing delivery directory is created, with its state folder" + Code(code) +
                                        " " + message);
        Check(HasSecurity(dir, d::DeliveryDirSddl(group_sid), why), "the delivery directory has exactly its owner and DACL " + why);
        Check(HasSecurity(state, d::StateDirSddl(group_sid), why), "so has the state folder " + why);
        Check(HasSecurity(sentinel, d::StateSentinelSddl(), why), "and the sentinel in it " + why);

        // A deployer's FILE_WRITE_DATA on the state folder - FILE_ADD_FILE,
        // which it holds - can't make it a mount point while the sentinel
        // is there.
        const std::wstring elsewhere = root + L"\\elsewhere";
        CreateDirectoryW(elsewhere.c_str(), nullptr);
        DWORD error = MakeMountPoint(state, elsewhere, FILE_WRITE_DATA | SYNCHRONIZE);
        Check(error == ERROR_DIR_NOT_EMPTY && !IsReparsePoint(state),
              "with FILE_WRITE_DATA, the state folder can't be made a junction: the sentinel keeps it non-empty (got " +
                  std::to_string(error) + ")");

        message = SetupMessage(dir, group, code);
        Check(code == HKDFGUARD_OK, "run again: nothing to create, and it succeeds" + Code(code));

        // INST-3: a repair resets the folders' whole descriptors - an extra
        // ACE and another owner go - and changes nothing inside them.
        const std::wstring me = TokenUserSid();
        const std::wstring child = state + L"\\other.state";
        WriteBytes(child, std::vector<uint8_t>{1, 2, 3});
        const std::wstring child_sddl = L"O:" + me + L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)";
        SetSecurity(child, child_sddl, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
        const std::string child_before = SddlOf(child);
        const bool widened = SetSecurity(dir, L"O:" + me + L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;WD)",
                                         OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION) &&
                             SetSecurity(state, L"D:(A;OICI;0x1301bf;;;" + group_sid + L")", DACL_SECURITY_INFORMATION);
        Check(widened && !HasSecurity(dir, d::DeliveryDirSddl(group_sid), why), "test setup: another owner, Everyone "
                                                                                 "and inheritance put on the folders");
        // The state folder now grants Administrators nothing but what its
        // owner always has: setup must still get in (backup intent).
        why.clear();
        message = SetupMessage(dir, group, code);
        Check(code == HKDFGUARD_OK && HasSecurity(dir, d::DeliveryDirSddl(group_sid), why) &&
                  HasSecurity(state, d::StateDirSddl(group_sid), why),
              "a repair resets both folders' owner and DACL exactly (INST-3), even one that no longer grants "
              "Administrators access" + Code(code) + " " + message + " " + why);
        Check(!child_before.empty() && SddlOf(child) == child_before, "and leaves a file inside them as it was");
        DeleteFileW(child.c_str());

        // A sentinel setup didn't make is refused, not adopted.
        SetSecurity(sentinel, L"O:" + me, OWNER_SECURITY_INFORMATION);
        message = SetupMessage(dir, group, code);
        Check(code == HKDFGUARD_ERR_FILE_UNTRUSTED && message.find(".sentinel") != std::string::npos,
              "a sentinel not owned by Administrators is refused, changing nothing" + Code(code));
        DeleteFileW(sentinel.c_str());
        message = SetupMessage(dir, group, code);
        Check(code == HKDFGUARD_OK && HasSecurity(sentinel, d::StateSentinelSddl(), why),
              "deleted, setup makes it again" + Code(code));

        // The attack: state emptied and made a junction to a folder outside
        // the delivery directory. Setup refuses it, and neither the target's
        // descriptor nor the junction changes.
        const std::wstring target = root + L"\\target";
        CreateDirectoryW(target.c_str(), nullptr);
        SetSecurity(target, L"O:" + me + L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me + L")",
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
        const std::string target_before = SddlOf(target);
        DeleteFileW(sentinel.c_str());
        RemoveDirectoryW(state.c_str());
        CreateDirectoryW(state.c_str(), nullptr);
        error = MakeMountPoint(state, target);
        Check(error == 0 && IsReparsePoint(state), "test setup: state made a junction to another folder (got " +
                                                       std::to_string(error) + ")");
        message = SetupMessage(dir, group, code);
        Check(code == HKDFGUARD_ERR_FILE_UNTRUSTED && message.find("reparse point") != std::string::npos &&
                  message.find("rmdir") != std::string::npos,
              "a state folder that is a junction is refused, with how to remove it" + Code(code));
        Check(!target_before.empty() && SddlOf(target) == target_before && IsReparsePoint(state) &&
                  !Exists(target + L"\\" + d::kStateSentinelName),
              "and the folder it points to is untouched: same owner and DACL, no sentinel in it");
        RemoveDirectoryW(state.c_str()); // the junction itself, never its target

        // The delivery directory itself a junction: refused the same way.
        RemoveTree(dir);
        CreateDirectoryW(dir.c_str(), nullptr);
        error = MakeMountPoint(dir, target);
        message = SetupMessage(dir, group, code);
        Check(error == 0 && code == HKDFGUARD_ERR_FILE_UNTRUSTED && message.find("reparse point") != std::string::npos &&
                  SddlOf(target) == target_before && !Exists(target + L"\\state"),
              "a delivery directory that is a junction is refused, and its target untouched" + Code(code));
        RemoveDirectoryW(dir.c_str());

        // A folder another account made first is refused, not adopted: it may
        // hold a handle that outlives any new permissions. Users stands in
        // for that account; setting such an owner needs the restore privilege.
        {
            HANDLE token = nullptr;
            TOKEN_PRIVILEGES restore{};
            restore.PrivilegeCount = 1;
            restore.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token)) {
                if (LookupPrivilegeValueW(nullptr, SE_RESTORE_NAME, &restore.Privileges[0].Luid)) {
                    AdjustTokenPrivileges(token, FALSE, &restore, 0, nullptr, nullptr);
                }
                CloseHandle(token);
            }
            CreateDirectoryW(dir.c_str(), nullptr);
            const bool given = SetSecurity(dir, L"O:BU", OWNER_SECURITY_INFORMATION);
            const std::string theirs = SddlOf(dir);
            message = SetupMessage(dir, group, code);
            Check(given && code == HKDFGUARD_ERR_FILE_UNTRUSTED && message.find("already exists") != std::string::npos &&
                      SddlOf(dir) == theirs && !Exists(state),
                  "a delivery directory another account made is refused and left as it was" + Code(code));
            RemoveDirectoryW(dir.c_str());
        }

        // The key folder: made with its permissions, or not at all. Under
        // the developer model (in force here) the deployer group is given
        // nothing: that model doesn't trust it in a key folder, so a folder
        // granting it would refuse its own key files.
        {
            const std::wstring keys = root + L"\\Keys";
            const auto create = [&] { return CodeOf([&] { d::CreateKeyDir(keys, group); }); };
            Check(create() == HKDFGUARD_OK && HasSecurity(keys, d::KeyDirSddl(L""), why),
                  "a key folder is created with exactly its owner and permissions, and, under the developer model, "
                  "no deployer group " + why);
            Check(create() == HKDFGUARD_ERR_FILE_UNTRUSTED && HasSecurity(keys, d::KeyDirSddl(L""), why),
                  "one that exists is never adopted, even with the right permissions");
            Check(CodeOf([&] { d::CreateKeyDir(keys + L"\\app", group); }) == HKDFGUARD_OK &&
                      HasSecurity(keys + L"\\app", d::KeyDirSddl(L""), why),
                  "a folder inside it passes the check of the folder above " + why);
            RemoveDirectoryW((keys + L"\\app").c_str());
            RemoveDirectoryW(keys.c_str());
            // Under the production model, with the real group (the only one
            // that model trusts to create entries): granted, and a folder
            // inside one that grants it still passes the check above it.
            // Not under %TEMP%: the production model trusts no folder this
            // account owns, and the profile is one. A folder at the drive
            // root instead, owned by Administrators with nothing inherited.
            if (deployers) {
                const std::wstring prod_root = L"C:\\hkdfguard-setup-prod-" + std::to_wstring(GetCurrentProcessId());
                const std::wstring prod_keys = prod_root + L"\\Keys";
                PSECURITY_DESCRIPTOR prod_sd = nullptr;
                bool made = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                                L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &prod_sd, nullptr) != FALSE;
                if (made) {
                    SECURITY_ATTRIBUTES attributes{sizeof(attributes), prod_sd, FALSE};
                    made = CreateDirectoryW(prod_root.c_str(), &attributes) != FALSE;
                    LocalFree(prod_sd);
                }
                Check(made, "test setup: a protected folder at the drive root for the production key folder");
                hkdfguard::SetTestSecurityModelOverride(hkdfguard::SecurityModel::Production);
                int prod_code = CodeOf([&] { d::CreateKeyDir(prod_keys, group); });
                Check(prod_code == HKDFGUARD_OK && HasSecurity(prod_keys, d::KeyDirSddl(group_sid), why),
                      "production: the key folder grants HkdfGuardDeployers create rights" + Code(prod_code) + " " +
                          why);
                prod_code = CodeOf([&] { d::CreateKeyDir(prod_keys + L"\\app", nullptr); });
                Check(prod_code == HKDFGUARD_OK && HasSecurity(prod_keys + L"\\app", d::KeyDirSddl(L""), why),
                      "production: a folder inside it, with no deployer group, grants none, and passes the check "
                      "of the folder above" + Code(prod_code) + " " + why);
                hkdfguard::SetTestSecurityModelOverride(hkdfguard::SecurityModel::Developer);
                RemoveDirectoryW((prod_keys + L"\\app").c_str());
                RemoveDirectoryW(prod_keys.c_str());
                RemoveDirectoryW(prod_root.c_str());
            } else {
                std::printf("  skip  production key folder: no HkdfGuardDeployers group on this machine\n");
            }
            Check(CodeOf([&] { d::CreateKeyDir(root + L"\\missing\\Keys", group); }) != HKDFGUARD_OK &&
                      !Exists(root + L"\\missing"),
                  "a missing folder above it is an error, not created");
        }

        // A folder on the way to it that is a junction: refused by the walk.
        const std::wstring via = root + L"\\via";
        CreateDirectoryW(via.c_str(), nullptr);
        error = MakeMountPoint(via, target);
        message = SetupMessage(via + L"\\Delivery", group, code);
        Check(error == 0 && code == HKDFGUARD_ERR_FILE_UNTRUSTED && !Exists(target + L"\\Delivery"),
              "a junction above the delivery directory is refused, and nothing is created through it" + Code(code));
        RemoveDirectoryW(via.c_str());

        hkdfguard::SetTestSecurityModelOverride(std::nullopt);
        RemoveTree(root);
    }
} // namespace

int main(int argc, char *argv[]) try {
    // --simulate-unsupported: run as on a Windows without CNG ML-KEM,
    // ML-DSA and SHAKE256 (before 11 24H2 / Server 2025), on any host.
    if (argc > 1 && std::string_view(argv[1]) == "--simulate-unsupported") {
        g_simulated_unsupported = "simulated by --simulate-unsupported";
        d::SetTestDeliveryUnsupported(g_simulated_unsupported);
    }
    hkdfguard::SetTestEventCapture(true);
    const bool supported = d::DeliverySupported();
    std::printf("CNG ML-KEM-1024 and ML-DSA-87: %s\n", supported ? "available" : "NOT available");
    VectorChecks(supported);
    PolicyChecks();
    if (supported) {
        HostChecks();
        SecretHostChecks();
    } else {
        std::printf("3. The host procedure\n  skip  (no CNG ML-KEM on this host)\n");
    }
    LifecycleChecks(supported);
    PlaintextAndCapabilityChecks(supported);
    SetupChecks();
    hkdfguard::SetTestEventCapture(false);

    if (g_failures == 0) {
        std::printf("\nAll checks passed.\n");
        return 0;
    }
    std::printf("\n%d check(s) failed.\n", g_failures);
    return 1;
} catch (const std::exception &e) {
    std::printf("\nFAIL: unexpected exception: %s\n", e.what());
    return 1;
}
