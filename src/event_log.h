#pragma once

// Audit events written to the Windows Application event log under the
// source "hkdfguard-native-windows" - see event_log.cpp for exactly what is
// and isn't logged, and src/event_messages.mc for the event IDs.
//
// Every function here is noexcept and best-effort: a failure to log (no
// rights to the log, event log service stopped, out of memory) is silently
// ignored and can never change the outcome of the operation being logged.
// No key material, DEK, or payload byte is ever passed to these functions.

#include <cstdint>
#include <string>
#include <vector>

namespace hkdfguard {

    enum class AuditOp {
        KekExists,
        KekFingerprint,
        CreateKek,
        Wrap,
        GenerateAndWrap,
        Unwrap,
        Encrypt,        // hkdfguard_encrypt
        Decrypt,        // hkdfguard_decrypt
        EncryptWrapped, // hkdfguard_encrypt_wrapped (ADR-0005)
        DecryptWrapped, // hkdfguard_decrypt_wrapped
        Rewrap,         // hkdfguard_rewrap_dek, and hkdfguard.exe rewrap
        WrapSecret,     // hkdfguard_wrap_secret
        UnwrapSecret,   // hkdfguard_unwrap_secret
        OpenFile,       // hkdfguard_open_file
        OpenSecretFile, // hkdfguard_open_secret_file
        SessionRefresh, // an encrypt/decrypt session's refresher (session_refresh)
        // Envelope delivery (docs/specs/dek-delivery-v1.md section 11), all
        // hkdfguard.exe's: the library's C functions never deliver.
        WrapEnvelope,         // wrap from an envelope
        DeliveryKeyCreate,    // delivery-key create
        DeliveryKeyRotate,    // delivery-key rotate
        DeliveryKeyRetire,    // delivery-key retire
        WrapPlaintextRefused, // a plaintext DEK refused by RequireSignedDelivery
        // The same for secrets (docs/specs/secret-delivery-v1.md section 11).
        ProtectEnvelope,         // protect from a sealed secret
        ProtectPlaintextRefused, // a plaintext secret refused by DeliveryRequireSignedSecrets
    };

    // A KEK was newly created (not merely found already present).
    // `tpmFallbackCode` is HKDFGUARD_OK for an ordinary creation, or the
    // TPM attempt's HKDFGUARD_ERR_* code when PreferTpm fell back to the
    // software provider - logged as a warning, since the KEK then lacks the
    // hardware protection the policy preferred.
    void LogKekCreated(const std::wstring &service, uint8_t providerType, int32_t tpmFallbackCode) noexcept;

    // Payload version 2 is unavailable for `service` (event 2008): the TPM
    // can't be used for it, for `reason`, and policy - or a TPM KEK or
    // payload - rules out the software KSP. kek_v2.cpp writes this, since only
    // it knows the reason; LogOperationFailure doesn't log
    // HKDFGUARD_ERR_PROVIDER_UNAVAILABLE again.
    void LogVersion2Unavailable(const std::wstring &service, const std::string &reason) noexcept;

    // A wrap (op Wrap or GenerateAndWrap) or unwrap (op Unwrap) succeeded.
    // Records the payload version, which KEK was used (its fingerprint) and
    // which payload (SHA-256 of the 140 wrapped bytes) and the DEK's
    // dek_created_at, read from the payload - all public values that reveal
    // nothing about the DEK - so an unwrap can be matched back to the wrap
    // that produced it, and a substituted older payload is visible.
    // `payload` is the wrapped output (wrap) or input (unwrap, after it
    // authenticated); it is only hashed and its time field read.
    void LogDekOperation(
        AuditOp op,
        const std::string &service,
        uint8_t providerType,
        uint8_t payloadVersion,
        const uint8_t *kekFingerprint,
        const uint8_t *payload,
        size_t payloadLen) noexcept;

    // The same for a secret (op WrapSecret or UnwrapSecret): the DEK
    // events' IDs and fields, plus the secret's name, which is public. Never
    // the secret, nor its length.
    void LogSecretOperation(
        AuditOp op,
        const std::string &service,
        const std::string &secretName,
        uint8_t providerType,
        uint8_t payloadVersion,
        const uint8_t *kekFingerprint,
        const uint8_t *payload,
        size_t payloadLen) noexcept;

    // An ABI call failed with `code`. Only security- or operations-relevant
    // codes produce an event; caller mistakes (bad arguments, buffer too
    // small, malformed service name) and "not provisioned yet" do not.
    // `service` is the normalized service name, or empty if it was invalid.
    void LogOperationFailure(AuditOp op, const std::string &service, int32_t code) noexcept;

    // hkdfguard_open_file refused `path` because it holds what looks like an
    // unwrapped DEK - 32 raw bytes, optionally followed by one line ending
    // (LF or CRLF), or its hex or base64
    // (HKDFGUARD_ERR_FILE_PLAINTEXT_KEY): possibly a plaintext key on disk.
    // One of two events that call writes - its other failures concern no
    // KEK and are reported to the caller alone. The path is logged so an
    // administrator can find the file; none of its contents are logged.
    void LogPlaintextKeyFile(const std::wstring &path) noexcept;

    // `op` - OpenFile (hkdfguard_open_file) or OpenSecretFile
    // (hkdfguard_open_secret_file) - refused `path` as outside every key file root
    // (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS): 2003, warning, naming the path
    // and the roots in force (`roots`, as KeyFileOutsideRoots gives them),
    // so an administrator can tell a misplaced file from a misconfigured
    // KeyRootPaths. The file was not opened.
    void LogKeyFileOutsideRoots(AuditOp op, const std::wstring &path, const std::wstring &roots) noexcept;

    // `op` - OpenFile or OpenSecretFile - refused `path` for a reason that
    // points at tampering rather than a setup mistake: 2003, warning, for
    // HKDFGUARD_ERR_FILE_UNTRUSTED (someone the security model doesn't trust
    // could have written or replaced it, or the path is a link, a second
    // name, a short name or not local) and for a file that isn't a
    // well-formed payload (FILE_MALFORMED, FILE_TOO_SHORT, FILE_TOO_LONG),
    // as Linux's key_file_refused writes them (remediation KEY-10). Other
    // codes write nothing here: FILE_PLAINTEXT_KEY has LogPlaintextKeyFile,
    // FILE_OUTSIDE_ROOTS LogKeyFileOutsideRoots, and a missing or unreadable
    // file is a setup mistake. Names the file; none of its contents are logged.
    void LogKeyFileRefused(AuditOp op, const std::wstring &path, int32_t code) noexcept;

    // This process has just made its (`calls` + 1)th setup call
    // (hkdfguard_create_kek / hkdfguard_kek_exists), each held to at least
    // `floor_ms`: the signature of a caller looping on them. Logged once
    // per process, as a warning.
    void LogSetupCallsExceeded(unsigned long calls, unsigned long floor_ms) noexcept;

    // hkdfguard_open_file is trusting key files under the developer
    // security model (HKLM\Software\Policies\HkdfGuard\SecurityModel = 1):
    // the calling account's own files are accepted, so an application that
    // can write files could persist a key file of its own. Logged once per
    // process, a warning, so a developer setting left on a production
    // machine is noticed.
    void LogDeveloperModeKeyFile() noexcept;

    // ---- Encrypt and decrypt sessions (docs/specs/aead-sessions-v1.md
    // sections 10 and 16.10). `source` names the session's key: a key-file
    // session's path as the caller passed it, converted to UTF-16 (key_file.h
    // KeyFilePathToWide) and logged in quotes as key_file; a wrapped-key
    // session's payload as key_source=payload and payload_sha256.
    // `algorithm` is an HKDFGUARD_AEAD_* value, logged as aesgcm256 or
    // chachapoly. Nothing secret is passed to any of these.

    struct SessionSource {
        bool payload = false; // a wrapped-key session
        std::wstring fields;  // key_file="..." or key_source=payload payload_sha256=...
    };

    // A key-file session's source.
    SessionSource KeyFileSource(const std::wstring &keyFile);
    // A wrapped-key session's source: `payload` is only hashed.
    SessionSource PayloadSource(const uint8_t *payload, size_t payloadLen);

    // The HKDFGUARD_ERR_* name of `code`, or for the refresher's own
    // results, as event 2009's last_result writes them.
    const wchar_t *AuditCodeName(int32_t code) noexcept;

    // A session opened (1008, information), plus 1010 (warning) when it
    // opened fail-open (max_refresh_failures 0). `payload` is the session's
    // 140 bytes, only hashed. `memoryProtection` is secure_pages.h's
    // kMemProt* bits.
    void LogSessionOpened(
        AuditOp op,
        const std::string &service,
        const SessionSource &source,
        uint8_t providerType,
        uint8_t payloadVersion,
        const uint8_t *kekFingerprint,
        const uint8_t *payload,
        size_t payloadLen,
        uint64_t dekCreatedAt,
        uint32_t refreshSeconds,
        uint32_t maxRefreshFailures,
        uint32_t idleSeconds,
        uint32_t memoryProtection) noexcept;

    // A suspended session's refresh succeeded (1009). `failures`: the
    // consecutive failures before it.
    void LogSessionResumed(const std::string &service, const SessionSource &source, uint32_t failures) noexcept;

    // A key's encryption count reached the warning threshold (1011).
    void LogEncryptionBudgetWarning(
        AuditOp op, const std::string &service, const SessionSource &source, int algorithm,
        uint64_t count, uint64_t limit) noexcept;

    // A session's key memory could not be locked and policy allowed that
    // (1012). Written once per process; later calls do nothing.
    void LogSessionMemoryUnlocked(
        AuditOp op, const std::string &service, const SessionSource &source, unsigned long win32Error) noexcept;

    // A session was suspended (2009): after `failures` consecutive refresh
    // failures, the last `lastResult` (an AuditCodeName, TIMEOUT or
    // DEK_MISMATCH), or because a call found it past its hard expiry
    // (`expired`).
    void LogSessionSuspended(
        AuditOp op, const std::string &service, const SessionSource &source, bool expired,
        uint32_t failures, const wchar_t *lastResult) noexcept;

    // A key reached its encryption limit (2010). The caller writes it once
    // per key per process.
    void LogEncryptionLimitReached(
        AuditOp op, const std::string &service, const SessionSource &source, int algorithm, uint64_t limit) noexcept;

    // Decrypt tag-check failures on one session (2011), `failures` since the
    // last 2011 for it. The caller rate-limits.
    void LogDecryptAuthFailures(
        const std::string &service, const SessionSource &source, int algorithm, uint64_t failures) noexcept;

    // A refresh revealed a DEK that differs from the session's, though the
    // key file (or the stored payload) is unchanged (2003, op
    // session_refresh): the KEK or the provider is not the one that wrapped
    // it.
    void LogRefreshDekMismatch(const std::string &service, const SessionSource &source) noexcept;

    // A session's key file was refused, at open (op Encrypt or Decrypt) or
    // by a refresh (SessionRefresh): 2006 for HKDFGUARD_ERR_FILE_PLAINTEXT_KEY,
    // as hkdfguard_open_file writes it; 2003 for FILE_UNTRUSTED,
    // FILE_OUTSIDE_ROOTS and FILE_MALFORMED (spec section 10). Other codes
    // write nothing here.
    void LogSessionKeyFileRefused(AuditOp op, const std::wstring &keyFile, int32_t code) noexcept;

    // A session could not get the memory protection policy requires
    // (2005, HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED), for `reason`.
    void LogMemoryProtectionFailed(
        AuditOp op, const std::string &service, const SessionSource &source, const std::wstring &reason) noexcept;

    // ---- DEK age and re-wrapping (docs/specs/aead-sessions-v1.md section
    // 17.7).

    // A DEK refused, or a session ended, by an age limit (2014, warning):
    // `limitName` is L"encrypt" or L"max"; `future` for a payload dated more
    // than 300 seconds ahead. `sourceFields` is a SessionSource's fields, or
    // payload_sha256=... for unwrap and rewrap. The caller writes it once per
    // payload and limit per process (dek_age.h).
    void LogDekAgeLimit(AuditOp op, const std::string &service, const std::wstring &sourceFields,
                        uint64_t dekCreatedAt, const wchar_t *limitName, bool future) noexcept;

    // A DEK was re-wrapped (1016; spec 17.7): information, or a warning
    // when `oldProviderType` and `providerType` differ - a payload moved
    // from one provider to another, which an administrator checks against
    // the key files meant to move. `keyFile` is the key file hkdfguard.exe
    // rewrap replaced, or null for hkdfguard_rewrap_dek.
    void LogDekRewrapped(const std::string &service, const uint8_t *oldPayload, size_t oldPayloadLen,
                         const uint8_t *payload, size_t payloadLen, const uint8_t oldKekFingerprint[32],
                         const uint8_t kekFingerprint[32], uint8_t oldProviderType, uint8_t providerType,
                         uint64_t dekCreatedAt, const std::wstring *keyFile) noexcept;

    // hkdfguard.exe rewrap re-wrapped `keyFile`'s DEK but did not write the
    // new payload to it (2005, error; spec 17.6 step 7): the file could not
    // be staged or replaced, or the CLI refused the result. Written in place
    // of the 1016 a replaced file gets, so no 1016 names a payload that
    // exists nowhere.
    void LogRewrapNotWritten(const std::string &service, const std::wstring &keyFile) noexcept;

    // A Software KSP payload was unwrapped or re-wrapped for `service`, which
    // also has a TPM KEK, under PreferTpm (1018, warning; Windows only, see
    // docs/specs/aead-sessions-v1-windows.md section 7). The caller writes it
    // once per process.
    void LogLowerProviderPayload(const std::string &service) noexcept;

    // ---- Envelope delivery (docs/specs/dek-delivery-v1.md section 11).
    // Written by hkdfguard.exe (delivery_host.cpp); their messages live in
    // this DLL's table. Nothing secret is passed to any of these. The sealed
    // secret's are docs/specs/secret-delivery-v1.md section 11's.

    // The public fields of an envelope, for its records. Until its signature
    // has verified they are whatever its sender wrote: logged as hex or as
    // numbers, and the service name (which the parser has already held to
    // the service-name character set) quoted.
    struct EnvelopeAuditFields {
        std::string envelope_service;
        std::string envelope_secret; // the name a sealed secret was sealed under; empty for a DEK's
        uint8_t envelope_id[16] = {};
        uint8_t signer[32] = {}; // SHA-256 of the signer's public key, pinned or not
        uint8_t delivery_key_id[32] = {};
        uint64_t created_at = 0;
        uint64_t expires_at = 0;
    };

    // A delivery key was created (1013, information).
    void LogDeliveryKeyCreated(const std::string &service, const uint8_t deliveryKeyId[32], uint8_t providerType,
                               const uint8_t kekFingerprint[32]) noexcept;

    // A delivery key was rotated (op DeliveryKeyRotate: `deliveryKeyId` is
    // the new current key, `previous` the one kept) or a previous one
    // retired (op DeliveryKeyRetire: `deliveryKeyId` is the key removed,
    // `previous` null). 1014, warning.
    void LogDeliveryKeyChanged(AuditOp op, const std::string &service, const uint8_t deliveryKeyId[32],
                               const uint8_t *previous) noexcept;

    // A DEK was wrapped from an envelope and the envelope recorded (1015,
    // information): its public fields, and the payload's as 1002 has them.
    void LogEnvelopeWrapped(const std::string &service, const EnvelopeAuditFields &envelope, uint8_t providerType,
                            uint8_t payloadVersion, const uint8_t kekFingerprint[32],
                            const uint8_t *payload, size_t payloadLen) noexcept;

    // The secret `secretName` was wrapped from a sealed secret and that
    // recorded (1017, information): 1015's fields, and the name. In place of
    // 1002.
    void LogSealedSecretWrapped(const std::string &service, const std::string &secretName,
                                const EnvelopeAuditFields &sealed, uint8_t providerType, uint8_t payloadVersion,
                                const uint8_t kekFingerprint[32], const uint8_t *payload, size_t payloadLen) noexcept;

    // A delivery was decrypted and wrapped - into the payload whose hash is
    // logged - but abandoned before it was recorded: no 1015 or 1017 will
    // follow, and the envelope may be delivered again (2015, warning;
    // remediation DEL-7). `secretName` is empty for a DEK's envelope. Written
    // by PendingDelivery's destructor, so a process that is killed writes
    // nothing.
    void LogDeliveryNotRecorded(const std::string &service, const std::string &secretName,
                                const EnvelopeAuditFields &envelope, uint8_t providerType, uint8_t payloadVersion,
                                const uint8_t kekFingerprint[32], const uint8_t *payload, size_t payloadLen) noexcept;

    // An envelope for `service` was refused for `reason`, an envelope
    // reason (IsEnvelopeReason). `envelope` holds its fields when it parsed,
    // else null. 2012: error for SIGNER_UNTRUSTED, SIGNATURE_INVALID,
    // REPLAYED and AUTH_FAILED, warning for the rest.
    void LogEnvelopeRefused(const std::string &service, int32_t reason, const EnvelopeAuditFields *envelope) noexcept;

    // A sealed secret for `service` and the name `secretName` was refused:
    // the same event and severities, with the name asked for and, once it
    // parsed, the name it was sealed under.
    void LogSealedSecretRefused(const std::string &service, const std::string &secretName, int32_t reason,
                                const EnvelopeAuditFields *sealed) noexcept;

    // Whether `code` is one event 2012 records: an envelope that was looked
    // at and turned down, as opposed to a host that could not look.
    bool IsEnvelopeReason(int32_t code) noexcept;

    // A plaintext DEK for `service` was refused by RequireSignedDelivery
    // before it was read (2013, warning).
    void LogPlaintextDeliveryRefused(const std::string &service) noexcept;

    // A plaintext secret for `service` was refused by
    // DeliveryRequireSignedSecrets before it was read (2013, warning).
    void LogPlaintextSecretRefused(const std::string &service, const std::string &secretName) noexcept;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test seam: every record written while capture is on, as written -
    // the insertion string with its " Process: ..." suffix, and the SID
    // it was written under (empty if none). Lets tests check each event
    // field by field and that no record carries secret bytes.
    struct CapturedEvent {
        unsigned long id;
        unsigned short type;
        std::wstring text;
        std::vector<unsigned char> sid;
    };

    // Turns capture on or off; either way, drops what was captured.
    void SetTestEventCapture(bool capture) noexcept;
    std::vector<CapturedEvent> TestCapturedEvents();
#endif

} // namespace hkdfguard
