#pragma once

// The reveal: everything hkdfguard_unwrap_dek does after its argument
// checks, as one function shared by unwrap and by an encrypt/decrypt
// session's open and refresh (docs/specs/aead-sessions-v1.md section 7.4),
// so both run every check in the same order with the same codes.

#include "../include/hkdfguard.h" // HKDFGUARD_DEK_LEN
#include "wire_format.h"          // ParsedWrappedDek

#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>

namespace hkdfguard {
    class Staging;

    // The one payload version this host writes and accepts, from the
    // ClassicalMode policy (policy.h), read on every call; an invalid value
    // throws HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID). Every KEK
    // operation takes its path from this, and nothing else: there is no
    // fallback from one version to the other.
    uint8_t RequirePayloadVersion();

    // What UnwrapCore authenticated: its own copy of the payload, taken
    // once before anything was parsed, and the fields decoded from that
    // copy - never from the caller's buffer, which another thread may be
    // writing (remediation ABI-1). Owns everything; no pointer into the
    // caller's memory. Public: no secret here.
    struct RevealedPayload {
        std::array<uint8_t, kTotalLen> bytes{};
        uint8_t version = 0;
        uint8_t provider_type = 0;
        uint32_t key_id = 0;
        uint64_t dek_created_at = 0; // authenticated: the tag covered these bytes
        std::array<uint8_t, kFingerprintLen> fingerprint{}; // the opened KEK's, which the payload's matched
    };

    // The same for UnwrapSecretCore, with the length of the secret in the
    // block it authenticated.
    struct RevealedSecret {
        std::array<uint8_t, kSecretTotalLen> bytes{};
        uint8_t version = 0;
        uint8_t provider_type = 0;
        uint32_t key_id = 0;
        uint64_t created_at = 0; // when the secret was wrapped; authenticated
        std::array<uint8_t, kFingerprintLen> fingerprint{};
        size_t secret_len = 0; // 1 to kSecretMaxLen: `out_block` + 2 on
    };

    // Recovers the DEK from `payload` into `out_dek`, for the already
    // normalized `normalized_service` (service_name.h). In order: parses
    // the payload (PAYLOAD_MALFORMED / PAYLOAD_UNSUPPORTED); refuses a
    // version this host's policy doesn't use (PAYLOAD_VERSION_REFUSED),
    // before any key is opened; opens, never creates, the KEK its routing
    // fields select; checks the KEK fingerprint (KEK_FINGERPRINT_MISMATCH);
    // derives the wrapping key; and decrypts (PAYLOAD_AUTH_FAILED).
    //
    // Every transient secret - the wrapping key, version 1's shared secret,
    // PRK and T(1), CNG's HMAC hash objects and AES-GCM key object - is
    // placed in `staging` and wiped before this returns. The DEK is
    // decrypted straight into `out_dek`, which may hold unauthenticated
    // bytes after a throw: the caller wipes it.
    //
    // `payload` is read once: a payload of kTotalLen bytes is copied
    // before it is parsed, and every later step - the version check, the
    // KEK's routing fields, the fingerprint, the AAD, the wrapping key and
    // the decryption - uses the copy. Returns that copy and its fields, for
    // the caller's age check and audit record. Throws HkdfGuardError on any
    // failure.
    //
    // Under PreferTpm, a Software KSP payload that opens is checked against
    // the TPM: if the service also has a TPM KEK there, event 1018 is
    // written, once per process (docs/specs/aead-sessions-v1-windows.md
    // section 7). Each service is probed at most once per process, and
    // never once the event is written.
    RevealedPayload UnwrapCore(
        const std::string &normalized_service,
        std::span<const uint8_t> payload,
        Staging &staging,
        std::span<uint8_t, HKDFGUARD_DEK_LEN> out_dek);

    // UnwrapCore for a wrapped secret (kSecretTotalLen bytes) of the name
    // `secret_name` (valid: service_name.h's IsValidSecretName): the same
    // steps, checks and codes in the same order, the key derived under the
    // secret's label. The block is decrypted straight into `out_block`, which
    // the caller wipes, and whose length and padding are checked once it has
    // authenticated (PAYLOAD_MALFORMED). No age limit applies to a secret.
    RevealedSecret UnwrapSecretCore(
        const std::string &normalized_service,
        std::string_view secret_name,
        std::span<const uint8_t> payload,
        Staging &staging,
        std::span<uint8_t, kSecretBlockLen> out_block);

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test seam: called by UnwrapCore just after the KEK opens, before its
    // fingerprint is compared - where a thread writing the caller's buffer
    // would have done the most harm. An empty function removes it.
    void SetTestUnwrapAfterKekOpenHook(std::function<void()> hook);

    // Test seam: forgets the lower-provider warning and the services probed
    // for it, so the next Software KSP payload is checked again.
    void TestResetLowerProviderWarning();
#endif
} // namespace hkdfguard
