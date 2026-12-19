#include "delivery_host.h"

#include "../include/hkdfguard.h"
#include "aes_gcm.h"         // AesGcmEncrypt, AesGcmDecrypt (staging)
#include "delivery_crypto.h"
#include "hkdf_errors.h"
#include "kek_v2.h"          // OpenV2KekForWrap / ForUnwrap, LabeledKey
#include "policy.h"          // LoadSecurityModel, LoadSetupMinDelayMs
#include "reveal_staging.h"  // Staging, HKDFGUARD_REVEAL_PROBE
#include "secure_buffer.h"
#include "secure_pages.h"
#include "service_name.h"    // ServiceToWide
#include "sp800_108.h"       // kDeliveryKeyLabel
#include "stack_scrub.h"     // WithStackScrubbed
#include "wall_clock.h"      // FirstWrapTime - a delivered DEK's dek_created_at
#include "wrap_core.h"       // WrapPayload - the one wrap

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>

namespace hkdfguard::delivery {
    namespace {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::optional<uint64_t> g_test_now;
        TestMapping g_last_mapping;
#endif

        [[noreturn]] void Refuse(int32_t code, const std::string &message) {
            throw HkdfGuardError(code, message.c_str());
        }

        std::string HexOf(std::span<const uint8_t> bytes) {
            return Hex(bytes);
        }

        Fingerprint IdOf(std::span<const uint8_t, kEkLen> ek) {
            return Sha256(ek);
        }

        // Step 0, and the first check of every host command: the OS can,
        // and this host's payload version lets it.
        void RequireCapability() {
            const DeliveryCapability capability = CurrentDeliveryCapability();
            if (!capability.possible) {
                Refuse(HKDFGUARD_ERR_DELIVERY_UNSUPPORTED,
                       "envelope delivery is not available on this host: " + capability.why);
            }
        }

        // Whether this process's token is elevated.
        bool Elevated() {
            TOKEN_ELEVATION elevation{};
            DWORD size = 0;
            return GetTokenInformation(GetCurrentProcessToken(), TokenElevation, &elevation, sizeof(elevation),
                                       &size) != FALSE &&
                   elevation.TokenIsElevated != 0;
        }

        // Every setup call takes at least LoadSetupMinDelayMs(), as
        // hkdfguard_create_kek does (hkdfguard.cpp GatedSetup).
        template <typename F>
        auto Gated(F &&f) {
            const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(LoadSetupMinDelayMs());
            struct Floor {
                explicit Floor(std::chrono::steady_clock::time_point u) : until(u) {}
                std::chrono::steady_clock::time_point until;
                Floor(const Floor &) = delete;
                Floor &operator=(const Floor &) = delete;
                Floor(Floor &&) = delete;
                Floor &operator=(Floor &&) = delete;
                ~Floor() {
                    while (std::chrono::steady_clock::now() < until) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(5));
                    }
                }
            } floor{until};
            return std::forward<F>(f)();
        }

        // The secrets of one call, in one SecurePages mapping (section 7.2):
        // locked, guard-paged, excluded from crash dumps where Windows allows,
        // wiped and released when destroyed whatever the outcome.
        class SecretMapping {
        public:
            static constexpr size_t kSeedOffset = 0;
            static constexpr size_t kSharedSecretOffset = kSeedOffset + kKemSeedLen;
            static constexpr size_t kKeyOffset = kSharedSecretOffset + kSharedSecretLen;
            static constexpr size_t kDekOffset = kKeyOffset + 32;
            static constexpr size_t kSignerSeedOffset = kDekOffset + kDekLen;
            static constexpr size_t kStagingOffset = 256;
            static constexpr size_t kStagingLen = 3 * kRevealStagingBytes;
            static_assert(kSignerSeedOffset + kSignerSeedLen <= kStagingOffset);

            SecretMapping()
                : pages_(SecurePages::Allocate(kStagingOffset + kStagingLen, true)),
                  staging_(pages_.bytes().subspan(kStagingOffset, kStagingLen)) {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
                g_last_mapping = {pages_.bytes().data(), pages_.bytes().size(), pages_.protection()};
#endif
            }
            SecretMapping(const SecretMapping &) = delete;
            SecretMapping &operator=(const SecretMapping &) = delete;
            SecretMapping(SecretMapping &&) = delete;
            SecretMapping &operator=(SecretMapping &&) = delete;
            ~SecretMapping() = default; // staging_ wipes what it lent; SecurePages wipes everything

            std::span<uint8_t, kKemSeedLen> seed() { return Fixed<kKemSeedLen>(kSeedOffset); }
            std::span<uint8_t, kSharedSecretLen> shared_secret() { return Fixed<kSharedSecretLen>(kSharedSecretOffset); }
            std::span<uint8_t, 32> key() { return Fixed<32>(kKeyOffset); }
            std::span<uint8_t, kDekLen> dek() { return Fixed<kDekLen>(kDekOffset); }
            Staging &staging() { return staging_; }

            static void Wipe(std::span<uint8_t> bytes) { SecureZeroMemory(bytes.data(), bytes.size()); }

        private:
            template <size_t N>
            std::span<uint8_t, N> Fixed(size_t offset) {
                return std::span<uint8_t, N>(pages_.bytes().data() + offset, N);
            }

            SecurePages pages_;
            Staging staging_;
        };

        std::string Hint(const std::string &service) {
            return "create one as an elevated administrator (hkdfguard delivery-key create --service-name " + service +
                   " --public-key-out <path>)";
        }

        // What every delivery-key setup call checks first: the capability,
        // the policy, who may run it, the service's KEK (its provider and
        // fingerprint for the record), and the delivery directory. Then
        // takes the key-management lock.
        struct Setup {
            DeliveryPolicy policy;
            uint8_t provider_type = 0;
            uint8_t kek_fingerprint[32] = {};
            std::optional<DeliveryDir> dir;
            FileLock lock;
        };

        Setup BeginSetup(const std::string &service) {
            RequireCapability();
            Setup setup;
            setup.policy = LoadDeliveryPolicy();
            if (LoadSecurityModel() != SecurityModel::Developer && !Elevated()) {
                Refuse(HKDFGUARD_ERR_KEK_ACCESS_DENIED,
                       "under the production security model only an elevated administrator manages delivery keys");
            }
            {
                const std::unique_ptr<V2Kek> kek = OpenV2KekForWrap(ServiceToWide(service)); // KEK_NOT_FOUND
                kek->Fingerprint(setup.kek_fingerprint);
                setup.provider_type = kek->provider_type();
            }
            setup.dir.emplace(DeliveryDir::Open(setup.policy.key_dir));
            setup.lock = setup.dir->LockKeyManagement();
            return setup;
        }

        // A new delivery key for `service`: a seed from the OS generator
        // straight into protected memory, its encapsulation key, and the
        // seed sealed under the service's KEK. The seed is wiped before this
        // returns.
        DeliveryKeyFile Generate(const std::string &service) {
            DeliveryKeyFile file;
            WithStackScrubbed([&] {
                SecretMapping secrets;
                const auto seed = secrets.seed();
                if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, seed.data(), static_cast<ULONG>(seed.size()),
                                                    BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
                    Refuse(HKDFGUARD_ERR_CRYPTO_ERROR, "the OS random number generator failed");
                }
                EkFromSeed(seed, secrets.staging(), file.ek);
                SealSeed(service, seed, file.wrapped_seed);
                SecretMapping::Wipe(seed);
            }); // the mapping is wiped and released, then the stack scrubbed, whatever happened
            file.created_at = Now();
            return file;
        }

        DeliveryKey KeyOf(const DeliveryKeyFile &file, bool created) {
            DeliveryKey key;
            key.encapsulation_key = file.ek;
            key.id = IdOf(file.ek);
            key.created = created;
            return key;
        }

        // An audited setup failure: the existing failure events (2000,
        // 2003, 2004, 2005) with the delivery op.
        template <typename F>
        auto AuditedSetup(AuditOp op, const std::string &service, F &&f) {
            try {
                return Gated(std::forward<F>(f));
            } catch (const HkdfGuardError &e) {
                LogOperationFailure(op, service, e.code());
                throw;
            } catch (...) {
                LogOperationFailure(op, service, HKDFGUARD_ERR_INTERNAL_ERROR);
                throw;
            }
        }

        // ---- The checks that need no secret (steps 2 to 7) --------------

        void CheckService(const Envelope &envelope, const std::string &service) {
            if (envelope.service() != service) {
                Refuse(HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE,
                       "the envelope was sealed for service \"" + std::string(envelope.service()) + "\", not \"" +
                           service + "\"");
            }
        }

        struct Acceptance {
            std::vector<Fingerprint> delivery_key_ids;
            const std::vector<Fingerprint> *pinned_signers = nullptr;
            uint64_t now = 0;
            uint64_t max_lifetime_seconds = 0;
            uint64_t clock_skew_seconds = 0;
        };

        bool Contains(const std::vector<Fingerprint> &set, std::span<const uint8_t, kFingerprintLen> id) {
            return std::ranges::any_of(set, [&](const Fingerprint &f) { return std::ranges::equal(f, id); });
        }

        // Steps 3 (the ID half), 4, 5 and 6, in that order.
        void CheckPublic(const Envelope &envelope, const Acceptance &a) {
            if (!Contains(a.delivery_key_ids, envelope.delivery_key_id())) {
                std::string known;
                for (const Fingerprint &id : a.delivery_key_ids) {
                    known += (known.empty() ? "" : ", ") + HexOf(id);
                }
                Refuse(HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY,
                       "the envelope was sealed to delivery key " + HexOf(envelope.delivery_key_id()) +
                           ", which is not this service's current or previous delivery key (" + known + ")");
            }
            const Fingerprint signer = Sha256(envelope.signer_pubkey());
            if (!Contains(*a.pinned_signers, signer)) {
                Refuse(HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED,
                       a.pinned_signers->empty()
                           ? "the policy pins no signer for this service under PinnedSigners, so no envelope is "
                             "accepted for it (this one was signed by " + HexOf(signer) + ")"
                           : "the envelope's signer, " + HexOf(signer) +
                                 ", is not pinned for this service under PinnedSigners");
            }
            if (!envelope.is_signed() ||
                !VerifySignature(envelope.signer_pubkey(), BuildMessage(envelope.unsigned_bytes()),
                                 envelope.signature())) {
                Refuse(HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID,
                       "the envelope's signature does not verify under its signer's key (" + HexOf(signer) + ")");
            }
            const uint64_t created_at = envelope.created_at();
            const uint64_t expires_at = envelope.expires_at();
            if (created_at > a.now + a.clock_skew_seconds) {
                Refuse(HKDFGUARD_ERR_ENVELOPE_EXPIRED,
                       "the envelope is not yet valid: it was created at " + std::to_string(created_at) +
                           ", more than " + std::to_string(a.clock_skew_seconds) +
                           " seconds after this host's clock (" + std::to_string(a.now) + ")");
            }
            if (a.now >= expires_at) {
                Refuse(HKDFGUARD_ERR_ENVELOPE_EXPIRED, "the envelope has expired: it expired at " +
                                                           std::to_string(expires_at) + ", and this host's clock is " +
                                                           std::to_string(a.now));
            }
            if (expires_at - created_at > a.max_lifetime_seconds) {
                Refuse(HKDFGUARD_ERR_ENVELOPE_EXPIRED,
                       "the envelope's lifetime is " + std::to_string(expires_at - created_at) +
                           " seconds, longer than the " + std::to_string(a.max_lifetime_seconds) +
                           " the policy allows (DeliveryMaxEnvelopeLifetimeSeconds); seal it with a shorter "
                           "--expires-in");
            }
        }

        // Step 7. A state whose floor is more than S ahead of the clock was
        // not written by a delivery on this host: refused as it stands
        // (FILE_MALFORMED), never obeyed and never ignored.
        ReplayState CheckReplay(const Envelope &envelope, const std::optional<ReplayState> &state, uint64_t now,
                                uint64_t clock_skew_seconds) {
            if (state.has_value() && state->floor > now + clock_skew_seconds) {
                Refuse(HKDFGUARD_ERR_FILE_MALFORMED,
                       "this service's replay state says no envelope created before " + std::to_string(state->floor) +
                           " may be accepted, and this host's clock is " + std::to_string(now) +
                           ": the state was not written by a delivery on this host, or the clock has been set back. "
                           "Nothing was accepted. Check the clock; if it is right, have an administrator delete the "
                           "state file - envelopes that have not yet expired can then be delivered again, once");
            }
            ReplayState next;
            std::array<uint8_t, kEnvelopeIdLen> id{};
            std::ranges::copy(envelope.envelope_id(), id.begin());
            switch (AcceptEnvelope(state, envelope.created_at(), id, now, next)) {
                case ReplayRefusal::None:
                    return next;
                case ReplayRefusal::AlreadyAccepted:
                    Refuse(HKDFGUARD_ERR_ENVELOPE_REPLAYED, "envelope " + HexOf(id) +
                                                                " was refused as a replay: it has already been "
                                                                "accepted");
                case ReplayRefusal::BeforeTheFloor:
                    Refuse(HKDFGUARD_ERR_ENVELOPE_REPLAYED,
                           "envelope " + HexOf(id) + " was refused as a replay: it was created at " +
                               std::to_string(envelope.created_at()) +
                               ", before an envelope already accepted for this service (no envelope created before " +
                               std::to_string(state.has_value() ? state->floor : 0) +
                               " is accepted any more); envelopes are delivered in the order they were sealed");
                case ReplayRefusal::BeforeANewerOne: {
                    uint64_t newest = 0;
                    for (const StateEntry &e : state->entries) newest = (std::max)(newest, e.created_at);
                    Refuse(HKDFGUARD_ERR_ENVELOPE_REPLAYED,
                           "envelope " + HexOf(id) + " was refused as a replay: it was created at " +
                               std::to_string(envelope.created_at()) +
                               ", before an envelope already accepted for this service, created at " +
                               std::to_string(newest) +
                               "; accepting it would replace that envelope's DEK with an older one. Envelopes are "
                               "delivered in the order they were sealed. If the newer envelope was sealed by a clock "
                               "running ahead, envelopes are accepted again once this host's clock reaches " +
                               std::to_string(newest));
                }
                case ReplayRefusal::Full:
                    Refuse(HKDFGUARD_ERR_ENVELOPE_REPLAYED,
                           "envelope " + HexOf(id) + " was refused as a replay: " + std::to_string(kMaxStateEntries) +
                               " envelopes created at or after that time are already remembered for this service, "
                               "the most a host keeps");
            }
            Refuse(HKDFGUARD_ERR_INTERNAL_ERROR, "unknown replay verdict");
        }

        EnvelopeAuditFields FieldsOf(const Envelope &envelope) {
            EnvelopeAuditFields fields;
            fields.envelope_service = std::string(envelope.service());
            std::ranges::copy(envelope.envelope_id(), fields.envelope_id);
            const Fingerprint signer = Sha256(envelope.signer_pubkey());
            std::ranges::copy(signer, fields.signer);
            std::ranges::copy(envelope.delivery_key_id(), fields.delivery_key_id);
            fields.created_at = envelope.created_at();
            fields.expires_at = envelope.expires_at();
            return fields;
        }
    } // namespace

    uint64_t Now() {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_test_now.has_value()) {
            return *g_test_now;
        }
#endif
        const auto since = std::chrono::system_clock::now().time_since_epoch();
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(since).count();
        return seconds > 0 ? static_cast<uint64_t>(seconds) : 0;
    }

    void SealSeed(const std::string &service, std::span<const uint8_t, kKemSeedLen> seed,
                  std::span<uint8_t, kWrappedSeedLen> out) {
        const std::unique_ptr<V2Kek> kek = OpenV2KekForWrap(ServiceToWide(service));
        uint8_t fingerprint[hkdfguard::kFingerprintLen];
        kek->Fingerprint(fingerprint);
        uint8_t salt[kSaltLen];
        if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, salt, sizeof(salt), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
            Refuse(HKDFGUARD_ERR_CRYPTO_ERROR, "the OS random number generator failed");
        }
        // The wrapped seed's layout is a payload's, with a 64-byte
        // ciphertext: header | nonce | ciphertext | tag | fingerprint.
        uint8_t *const header = out.data();
        uint8_t *const nonce = header + kHeaderLen;
        uint8_t *const ciphertext = nonce + kNonceLen;
        uint8_t *const tag = ciphertext + kKemSeedLen;
        uint8_t *const stamped = tag + kTagLen;
        // Stamped like every first wrap (wall_clock.h): when the seed was
        // sealed. Nothing reads it back; it is authenticated like the rest.
        SerializeWrappedDekHeader(kFormatVersion2, kek->provider_type(), kek->key_id(), salt, FirstWrapTime(),
                                  header);
        const std::vector<uint8_t> authenticated = BuildWrappedDekAuthenticated(header, fingerprint);
        SecureBuffer<32> key;
        kek->LabeledKey(kDeliveryKeyLabel, service, header, key.span());
        AesGcmEncrypt(key.span(), seed, authenticated, std::span<uint8_t, kNonceLen>(nonce, kNonceLen),
                      std::span<uint8_t>(ciphertext, kKemSeedLen), std::span<uint8_t, kTagLen>(tag, kTagLen));
        std::memcpy(stamped, fingerprint, sizeof(fingerprint));
    }

    void UnsealSeed(const std::string &service, std::span<const uint8_t, kWrappedSeedLen> wrapped, Staging &staging,
                    std::span<uint8_t, kKemSeedLen> seed_out) {
        HKDFGUARD_REVEAL_PROBE(seed_out.data(), seed_out.size(), "delivery key seed");
        const uint8_t *const header = wrapped.data();
        const uint8_t *const nonce = header + kHeaderLen;
        const uint8_t *const ciphertext = nonce + kNonceLen;
        const uint8_t *const tag = ciphertext + kKemSeedLen;
        const uint8_t *const fingerprint = tag + kTagLen;
        // ParseKeyFile checked the version (2), reserved bytes and KeyId;
        // the provider type routes, as a payload's does.
        const uint8_t provider_type = header[kProviderTypeOffset];
        const uint32_t key_id = static_cast<uint32_t>(header[kKeyIdOffset]) |
                                (static_cast<uint32_t>(header[kKeyIdOffset + 1]) << 8) |
                                (static_cast<uint32_t>(header[kKeyIdOffset + 2]) << 16) |
                                (static_cast<uint32_t>(header[kKeyIdOffset + 3]) << 24);
        const std::unique_ptr<V2Kek> kek = OpenV2KekForUnwrap(ServiceToWide(service), provider_type, key_id);
        uint8_t expected[hkdfguard::kFingerprintLen];
        kek->Fingerprint(expected);
        if (std::memcmp(expected, fingerprint, sizeof(expected)) != 0) {
            Refuse(HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH,
                   "this service's delivery key was sealed under another KEK than its current one; create a new "
                   "delivery key (retire the KEK's delivery files, then delivery-key create)");
        }
        const std::vector<uint8_t> authenticated = BuildWrappedDekAuthenticated(header, fingerprint);
        const Staging::Scope scope(staging);
        const std::span<uint8_t, 32> key = staging.Take<32>();
        kek->LabeledKey(kDeliveryKeyLabel, service, header, key);
        AesGcmDecrypt(key, std::span<const uint8_t, kNonceLen>(nonce, kNonceLen),
                      std::span<const uint8_t>(ciphertext, kKemSeedLen), authenticated,
                      std::span<const uint8_t, kTagLen>(tag, kTagLen), seed_out, staging);
    }

    DeliveryKey CreateDeliveryKey(const std::string &service) {
        struct Result {
            DeliveryKey key;
            uint8_t provider_type = 0;
            uint8_t kek_fingerprint[32] = {};
        };
        const Result result = AuditedSetup(AuditOp::DeliveryKeyCreate, service, [&] {
            Setup setup = BeginSetup(service);
            Result r;
            r.provider_type = setup.provider_type;
            std::memcpy(r.kek_fingerprint, setup.kek_fingerprint, sizeof(r.kek_fingerprint));
            if (const std::optional<DeliveryKeyFile> current = setup.dir->ReadKeyFile(service, false)) {
                // A rotation that stopped after its first step left the
                // current key under both names. Nothing was rotated: put it
                // right.
                const std::optional<DeliveryKeyFile> previous = setup.dir->ReadKeyFile(service, true);
                if (previous.has_value() && previous->ek == current->ek) {
                    setup.dir->RemoveKeyFile(service, true);
                }
                r.key = KeyOf(*current, false);
                return r;
            }
            const DeliveryKeyFile created = Generate(service);
            setup.dir->WriteKeyFile(service, false, created, false);
            r.key = KeyOf(created, true);
            return r;
        });
        if (result.key.created) {
            LogDeliveryKeyCreated(service, result.key.id.data(), result.provider_type, result.kek_fingerprint);
        }
        return result.key;
    }

    RotatedKey RotateDeliveryKey(const std::string &service) {
        const RotatedKey rotated = AuditedSetup(AuditOp::DeliveryKeyRotate, service, [&] {
            Setup setup = BeginSetup(service);
            const std::optional<DeliveryKeyFile> current = setup.dir->ReadKeyFile(service, false);
            if (!current.has_value()) {
                Refuse(HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND,
                       "this service has no delivery key to rotate; create one first (delivery-key create)");
            }
            const std::optional<DeliveryKeyFile> previous = setup.dir->ReadKeyFile(service, true);
            if (previous.has_value() && previous->ek != current->ek) {
                const std::string id = HexOf(IdOf(previous->ek));
                Refuse(HKDFGUARD_ERR_INVALID_ARGUMENT,
                       "this service still has a previous delivery key (" + id +
                           "), and a service keeps at most two. Retire it first: hkdfguard delivery-key retire "
                           "--service-name " + service + " --fingerprint " + id);
            }
            if (!previous.has_value()) {
                // Step one: the current key under its second name. A crash
                // after it leaves the same key under both, which create or
                // a second rotate puts right.
                setup.dir->WriteKeyFile(service, true, *current, false);
            }
            const DeliveryKeyFile created = Generate(service);
            setup.dir->WriteKeyFile(service, false, created, true);
            RotatedKey r;
            r.key = KeyOf(created, true);
            r.previous = IdOf(current->ek);
            return r;
        });
        LogDeliveryKeyChanged(AuditOp::DeliveryKeyRotate, service, rotated.key.id.data(), rotated.previous.data());
        return rotated;
    }

    void RetireDeliveryKey(const std::string &service, const Fingerprint &id) {
        AuditedSetup(AuditOp::DeliveryKeyRetire, service, [&] {
            Setup setup = BeginSetup(service);
            const std::optional<DeliveryKeyFile> current = setup.dir->ReadKeyFile(service, false);
            const std::optional<DeliveryKeyFile> previous = setup.dir->ReadKeyFile(service, true);
            if (previous.has_value() && IdOf(previous->ek) == id) {
                setup.dir->RemoveKeyFile(service, true);
                return 0;
            }
            if (current.has_value() && IdOf(current->ek) == id) {
                Refuse(HKDFGUARD_ERR_INVALID_ARGUMENT,
                       "that is the fingerprint of this service's current delivery key, which is never retired by "
                       "itself: rotate it first (delivery-key rotate), then retire the key that becomes the "
                       "previous one");
            }
            if (previous.has_value()) {
                Refuse(HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND, "this service's previous delivery key is " +
                                                                  HexOf(IdOf(previous->ek)) + ", not " + HexOf(id) +
                                                                  "; nothing was removed");
            }
            Refuse(HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND,
                   "this service has no previous delivery key to retire; nothing was removed");
        });
        LogDeliveryKeyChanged(AuditOp::DeliveryKeyRetire, service, id.data(), nullptr);
    }

    DeliveryKey ShowDeliveryKey(const std::string &service, bool previous) {
        RequireCapability();
        const DeliveryPolicy policy = LoadDeliveryPolicy();
        const DeliveryDir dir = DeliveryDir::Open(policy.key_dir);
        const std::optional<DeliveryKeyFile> file = dir.ReadKeyFile(service, previous);
        if (!file.has_value()) {
            Refuse(HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND,
                   previous ? "service \"" + service +
                                  "\" has no previous delivery key on this host: none has been rotated out, or it "
                                  "was retired"
                            : "service \"" + service + "\" has no delivery key on this host; " + Hint(service));
        }
        return KeyOf(*file, false);
    }

    std::vector<std::string> RemoveDeliveryFiles(const std::string &service) {
        std::wstring key_dir;
        try {
            const DeliveryPolicyValues values = ReadDeliveryPolicyValues();
            // Only the directory matters here, so a policy that is invalid
            // for other reasons doesn't stop the clean-up.
            if (values.key_dir.has_value()) {
                DeliveryPolicyValues only_dir;
                only_dir.key_dir = values.key_dir;
                key_dir = ValidateDeliveryPolicy(only_dir, DeliveryCapability{}, std::wstring()).key_dir;
            } else {
                key_dir = DefaultDeliveryKeyDir();
            }
        } catch (const HkdfGuardError &e) {
            return {std::string("the delivery directory could not be determined (") + e.what() + ")"};
        }
        return RemoveServiceFiles(key_dir, service);
    }

    bool PlaintextDeliveryAllowed(const std::string &service) {
        // Only the policy: no capability check, so a host that can't do
        // envelope delivery still wraps plaintext (its policy can't require
        // envelopes: rule 6).
        const DeliveryPolicy policy = LoadDeliveryPolicy();
        if (!policy.RequiresSignedDelivery(service)) {
            return true;
        }
        LogPlaintextDeliveryRefused(service);
        return false;
    }

    void PendingDelivery::Commit() {
        if (committed_) {
            Refuse(HKDFGUARD_ERR_INTERNAL_ERROR, "the delivery was already committed");
        }
        try {
            state_dir_->WriteState(service_, next_state_);
        } catch (const HkdfGuardError &e) {
            LogOperationFailure(AuditOp::WrapEnvelope, service_, e.code());
            throw;
        }
        committed_ = true;
        LogEnvelopeWrapped(service_, record_, provider_type_, kFormatVersion2, kek_fingerprint_, payload_.data(),
                           payload_.size());
        lock_ = FileLock(); // released
    }

    PendingDelivery WrapFromEnvelope(const std::string &service, std::span<const uint8_t> envelope,
                                     std::span<uint8_t, hkdfguard::kTotalLen> payload_out) {
        std::optional<EnvelopeAuditFields> parsed;
        // A lambda, so it has this friend's access to PendingDelivery.
        const auto inner = [&](std::span<const uint8_t> bytes) {
            PendingDelivery pending;

            // 0. The capability and the policy.
            RequireCapability();
            const DeliveryPolicy policy = LoadDeliveryPolicy();

            // 1. Structure.
            std::string why;
            const std::optional<Envelope> envelope = ParseEnvelope(bytes, why);
            if (!envelope.has_value()) {
                Refuse(HKDFGUARD_ERR_ENVELOPE_MALFORMED, "this is not a delivery envelope: " + why);
            }
            parsed = FieldsOf(*envelope);

            // 2. Service.
            CheckService(*envelope, service);

            // 3. Delivery key: the service's delivery lock, then its key
            // files. Read without the key-management lock, which a delivery
            // can't take: each file only ever appears whole, but a rotation
            // landing between the two reads shows the old key twice and the
            // new one not at all, so when the envelope's key is not among
            // those read they are read once more.
            const DeliveryDir dir = DeliveryDir::Open(policy.key_dir);
            StateDir state_dir = dir.OpenState();
            FileLock lock = state_dir.LockService(service);
            const auto read_keys = [&] {
                std::vector<DeliveryKeyFile> keys;
                for (const bool previous : {false, true}) {
                    if (std::optional<DeliveryKeyFile> key = dir.ReadKeyFile(service, previous)) {
                        keys.push_back(std::move(*key));
                    }
                }
                return keys;
            };
            std::vector<DeliveryKeyFile> keys = read_keys();
            const auto ids_of = [](const std::vector<DeliveryKeyFile> &files) {
                std::vector<Fingerprint> ids;
                for (const DeliveryKeyFile &file : files) {
                    ids.push_back(IdOf(file.ek));
                }
                return ids;
            };
            if (!Contains(ids_of(keys), envelope->delivery_key_id())) {
                keys = read_keys();
            }
            if (keys.empty()) {
                Refuse(HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND, "service \"" + service +
                                                                 "\" has no delivery key on this host; " +
                                                                 Hint(service) + " and seal the envelope to it");
            }
            Acceptance acceptance;
            acceptance.delivery_key_ids = ids_of(keys);
            acceptance.pinned_signers = &policy.PinnedSigners(service);
            acceptance.now = Now();
            acceptance.max_lifetime_seconds = policy.max_envelope_lifetime_seconds;
            acceptance.clock_skew_seconds = policy.clock_skew_seconds;
            CheckPublic(*envelope, acceptance);
            const auto found = std::ranges::find_if(acceptance.delivery_key_ids, [&](const Fingerprint &id) {
                return std::ranges::equal(id, envelope->delivery_key_id());
            });
            const DeliveryKeyFile &key_file =
                keys[static_cast<size_t>(std::distance(acceptance.delivery_key_ids.begin(), found))];

            // 7. Replay.
            const std::optional<ReplayState> state = state_dir.ReadState(service);
            ReplayState next_state = CheckReplay(*envelope, state, acceptance.now, acceptance.clock_skew_seconds);

            // 8. Only now: the seed, the shared secret, K and the DEK, each
            // in the protected mapping and each wiped as soon as it has been
            // used.
            WrapResult wrapped;
            WithStackScrubbed([&] {
                SecretMapping secrets;
                Staging &staging = secrets.staging();
                const auto seed = secrets.seed();
                const auto shared_secret = secrets.shared_secret();
                const auto key = secrets.key();
                const auto dek = secrets.dek();
                HKDFGUARD_REVEAL_PROBE(shared_secret.data(), shared_secret.size(), "shared secret");
                HKDFGUARD_REVEAL_PROBE(key.data(), key.size(), "K");
                HKDFGUARD_REVEAL_PROBE(dek.data(), dek.size(), "DEK");
                UnsealSeed(service, key_file.wrapped_seed, staging, seed);
                const bool matches =
                    DecapsulateWithSeed(seed, key_file.ek, envelope->kem_ciphertext(), staging, shared_secret);
                SecretMapping::Wipe(seed);
                if (!matches) {
                    Refuse(HKDFGUARD_ERR_FILE_MALFORMED,
                           "this service's delivery key file holds a seed that does not derive the encapsulation "
                           "key beside it; nothing was decapsulated. Restore the file from backup, or rotate the "
                           "delivery key");
                }
                DeriveEnvelopeKey(shared_secret, envelope->header(), staging, key);
                SecretMapping::Wipe(shared_secret);
                const auto encrypted = envelope->encrypted_dek();
                try {
                    AesGcmDecrypt(key, envelope->nonce(), encrypted.first<kDekLen>(), envelope->aad(),
                                  encrypted.last<kGcmTagLen>(), dek, staging);
                } catch (const HkdfGuardError &e) {
                    if (e.code() != HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED) {
                        throw;
                    }
                    Refuse(HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED,
                           "the envelope's DEK failed authentication after decapsulation: its ciphertext is damaged, "
                           "or it was sealed with another key than the one it names");
                }
                SecretMapping::Wipe(key);

                // 9. Wrap, exactly as a plaintext DEK is wrapped.
                // A first wrap: stamped now, never with the envelope's
                // created_at (spec section 17.1).
                wrapped = WrapPayload(kFormatVersion2, service, dek, FirstWrapTime(), payload_out);
                SecretMapping::Wipe(dek);
            }); // the mapping is wiped and released, then the stack scrubbed, whatever happened

            pending.lock_ = std::move(lock);
            pending.service_ = service;
            pending.state_dir_ = std::make_unique<StateDir>(std::move(state_dir));
            pending.next_state_ = std::move(next_state);
            pending.record_ = *parsed;
            pending.provider_type_ = wrapped.provider_type;
            std::memcpy(pending.kek_fingerprint_, wrapped.fingerprint, sizeof(pending.kek_fingerprint_));
            std::ranges::copy(payload_out, pending.payload_.begin());
            return pending;
        };
        try {
            return inner(envelope);
        } catch (const HkdfGuardError &e) {
            SecureZeroMemory(payload_out.data(), payload_out.size());
            if (IsEnvelopeReason(e.code())) {
                LogEnvelopeRefused(service, e.code(), parsed.has_value() ? &*parsed : nullptr);
            } else {
                LogOperationFailure(AuditOp::WrapEnvelope, service, e.code());
            }
            throw;
        } catch (...) {
            SecureZeroMemory(payload_out.data(), payload_out.size());
            LogOperationFailure(AuditOp::WrapEnvelope, service, HKDFGUARD_ERR_INTERNAL_ERROR);
            throw;
        }
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestNow(std::optional<uint64_t> now) {
        g_test_now = now;
    }

    TestMapping TestLastMapping() {
        return g_last_mapping;
    }
#endif
} // namespace hkdfguard::delivery

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(delivery_host)
#endif
