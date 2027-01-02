#pragma once

// The host side of envelope delivery (docs/specs/dek-delivery-v1.md
// sections 5 and 7; docs/specs/dek-delivery-v1-windows.md): the delivery
// key lifecycle, the plaintext refusal, and `wrap` from an envelope - the
// fixed order of checks that verifies everything public before any secret
// is touched. `protect` from a sealed secret (docs/specs/secret-delivery-v1.md
// section 7) is the same code.
//
// Compiled into hkdfguard.exe (and the tests), never into HkdfGuard.dll:
// no C function delivers an envelope or consults the delivery policy
// (spec R2, R6). Every function takes the service name already normalized
// (service_name.h) and throws HkdfGuardError with the spec's reason code
// and an operator's message; each writes its own audit record (section 11).

#include "delivery_format.h"
#include "delivery_policy.h" // Fingerprint
#include "delivery_store.h"  // FileLock
#include "event_log.h"       // EnvelopeAuditFields
#include "wire_format.h"     // kTotalLen, kSecretTotalLen

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace hkdfguard {
    class Staging;
}

namespace hkdfguard::delivery {
    // A service's delivery key, as the setup calls report it.
    struct DeliveryKey {
        std::array<uint8_t, kEkLen> encapsulation_key{};
        Fingerprint id{}; // SHA-256(encapsulation_key)
        bool created = false;
    };

    // `delivery-key create`: the service's delivery key, generated if it has
    // none (event 1013). Idempotent: an existing, trusted key is returned as
    // it is, and a rotation that stopped half-way is put right. A setup
    // call: an elevated administrator only under the production model
    // (KEK_ACCESS_DENIED), the service's version 2 KEK must exist
    // (KEK_NOT_FOUND).
    DeliveryKey CreateDeliveryKey(const std::string &service);

    // `delivery-key rotate`: the current key becomes the previous one and a
    // new current key is written (event 1014). Refused while a distinct
    // previous key exists. Returns the new key and the previous key's ID.
    struct RotatedKey {
        DeliveryKey key;
        Fingerprint previous{};
    };
    RotatedKey RotateDeliveryKey(const std::string &service);

    // `delivery-key retire`: removes the previous delivery key if its ID is
    // `id` (event 1014); refuses anything else, the current key included.
    void RetireDeliveryKey(const std::string &service, const Fingerprint &id);

    // `delivery-key show`: the current key, or with `previous` the one a
    // rotation kept, as its file holds it. Reads the policy and the one
    // file: no KEK, no lock, no gate, no audit record.
    DeliveryKey ShowDeliveryKey(const std::string &service, bool previous);

    // Removes the service's delivery files after its KEK was retired
    // (`hkdfguard retire`). Best effort; one sentence per file left.
    std::vector<std::string> RemoveDeliveryFiles(const std::string &service);

    // Section 7.3: whether `wrap` may take a plaintext DEK for `service`.
    // False - after writing event 2013 - when RequireSignedDelivery covers
    // it. Reads the policy and nothing else; an invalid policy throws
    // HKDFGUARD_ERR_POLICY_INVALID.
    bool PlaintextDeliveryAllowed(const std::string &service);

    // The same for `protect` and the secret `secret_name`:
    // DeliveryRequireSignedSecrets.
    bool PlaintextSecretAllowed(const std::string &service, const std::string &secret_name);

    // A DEK or a secret wrapped from a delivery whose output is not yet
    // written. It holds the service's delivery lock. Commit() records the
    // envelope (step 11) and writes event 1015, or 1017 for a sealed secret;
    // destroying it uncommitted records nothing in the replay state and
    // releases the lock, so the envelope may be delivered again - and writes
    // event 2015, so that a delivery decrypted but never recorded still
    // leaves an audit record (remediation DEL-7). Only a destructor that
    // runs writes it: a process that is killed leaves none.
    class PendingDelivery {
    public:
        PendingDelivery(const PendingDelivery &) = delete;
        PendingDelivery &operator=(const PendingDelivery &) = delete;
        PendingDelivery(PendingDelivery &&) = default;
        // Not assignable: assigning over an uncommitted delivery would drop
        // it without its 2015.
        PendingDelivery &operator=(PendingDelivery &&) = delete;
        ~PendingDelivery();

        [[nodiscard]] std::span<const uint8_t, kEnvelopeIdLen> envelope_id() const {
            return std::span<const uint8_t, kEnvelopeIdLen>(record_.envelope_id, kEnvelopeIdLen);
        }
        [[nodiscard]] std::span<const uint8_t, kFingerprintLen> signer() const {
            return std::span<const uint8_t, kFingerprintLen>(record_.signer, kFingerprintLen);
        }

        // Records the envelope in its replay state, writes event 1015 or
        // 1017 and releases the lock. Throws HKDFGUARD_ERR_PROVIDER_ERROR
        // (audited) if it can't be recorded. Once only.
        void Commit();

    private:
        friend struct DeliveryAccess; // delivery_host.cpp: builds one
        PendingDelivery() = default;

        FileLock lock_;
        std::string service_;
        std::string secret_name_; // empty for a DEK
        std::unique_ptr<StateDir> state_dir_;
        ReplayState next_state_;
        EnvelopeAuditFields record_;
        uint8_t provider_type_ = 0;
        uint8_t kek_fingerprint_[32] = {};
        std::vector<uint8_t> payload_;
        bool committed_ = false;
    };

    // Steps 0 to 9 of section 7.1 for `envelope`, which the CLI read for
    // `service`: the wrapped payload into `payload_out` - all that leaves
    // here; the DEK never does - and the pending delivery to commit once the
    // key file is written. Every refusal writes one audit record: 2012 for
    // an envelope reason, an existing failure event otherwise.
    PendingDelivery WrapFromEnvelope(const std::string &service, std::span<const uint8_t> envelope,
                                     std::span<uint8_t, hkdfguard::kTotalLen> payload_out);

    // The same for `sealed` (docs/specs/secret-delivery-v1.md section 7.1),
    // which the CLI read for `service` and the valid name `secret_name`: the
    // secret's payload into `payload_out`, the secret itself never. Its
    // replay state is its own; its lock is the service's.
    PendingDelivery WrapFromSealedSecret(const std::string &service, const std::string &secret_name,
                                         std::span<const uint8_t> sealed,
                                         std::span<uint8_t, hkdfguard::kSecretTotalLen> payload_out);

    // ---- Exposed for the tests ------------------------------------------

    // Seals a 64-byte seed under the service's version 2 KEK, under the
    // delivery-key label (sp800_108.h): the 172-byte wrapped seed. The
    // sealing key and CNG's key object are placed in `staging` and wiped
    // before this returns.
    void SealSeed(const std::string &service, std::span<const uint8_t, kKemSeedLen> seed, Staging &staging,
                  std::span<uint8_t, kWrappedSeedLen> out);

    // Reverses SealSeed, as UnwrapCore reverses a wrap: the KEK the routing
    // fields select (OpenV2KekForUnwrap), its fingerprint checked
    // (KEK_FINGERPRINT_MISMATCH), the key derived into `staging`, the seed
    // decrypted into `seed_out` (PAYLOAD_AUTH_FAILED).
    void UnsealSeed(const std::string &service, std::span<const uint8_t, kWrappedSeedLen> wrapped, Staging &staging,
                    std::span<uint8_t, kKemSeedLen> seed_out);

    // Unix seconds, from the system clock.
    uint64_t Now();

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seams: a fixed clock (std::nullopt clears it); and the
    // protection bits and address range of the last step 8 mapping.
    void SetTestNow(std::optional<uint64_t> now);
    struct TestMapping {
        const void *base = nullptr;
        size_t length = 0;
        uint32_t protection = 0;
    };
    TestMapping TestLastMapping();
#endif
} // namespace hkdfguard::delivery
