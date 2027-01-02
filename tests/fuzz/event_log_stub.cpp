// The fuzz harnesses' stand-in for src/event_log.cpp: every audit event is
// dropped. The ABI targets make millions of failing calls, each of which the
// library would otherwise write to the Application event log. The arguments
// are still read, so a bad pointer passed to the logger is still a finding
// under AddressSanitizer.
#include "event_log.h"

#include "../include/hkdfguard.h" // the envelope reason codes, for IsEnvelopeReason

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace hkdfguard {
    namespace {
        std::atomic<uint64_t> g_sink{0};

        void Touch(const void *bytes, size_t len) noexcept {
            uint64_t sum = 0;
            const auto *p = static_cast<const uint8_t *>(bytes);
            for (size_t i = 0; i < len; ++i) {
                sum += p[i];
            }
            g_sink += sum;
        }
    } // namespace

    void LogKekCreated(const std::wstring &service, uint8_t providerType, int32_t tpmFallbackCode) noexcept {
        Touch(service.data(), service.size() * sizeof(wchar_t));
        g_sink += static_cast<uint64_t>(providerType) + static_cast<uint64_t>(tpmFallbackCode);
    }

    void LogVersion2Unavailable(const std::wstring &service, const std::string &reason) noexcept {
        Touch(service.data(), service.size() * sizeof(wchar_t));
        Touch(reason.data(), reason.size());
    }

    void LogDekOperation(AuditOp op, const std::string &service, uint8_t providerType, uint8_t payloadVersion,
                         const uint8_t *kekFingerprint, const uint8_t *payload, size_t payloadLen) noexcept {
        Touch(service.data(), service.size());
        Touch(kekFingerprint, 32);
        Touch(payload, payloadLen);
        g_sink += static_cast<uint64_t>(op) + providerType + payloadVersion;
    }

    void LogSecretOperation(AuditOp op, const std::string &service, const std::string &secretName,
                            uint8_t providerType, uint8_t payloadVersion, const uint8_t *kekFingerprint,
                            const uint8_t *payload, size_t payloadLen) noexcept {
        Touch(service.data(), service.size());
        Touch(secretName.data(), secretName.size());
        Touch(kekFingerprint, 32);
        Touch(payload, payloadLen);
        g_sink += static_cast<uint64_t>(op) + providerType + payloadVersion;
    }

    void LogOperationFailure(AuditOp op, const std::string &service, int32_t code) noexcept {
        Touch(service.data(), service.size());
        g_sink += static_cast<uint64_t>(op) + static_cast<uint64_t>(code);
    }

    void LogKeyFileOutsideRoots(AuditOp /*op*/, const std::wstring & /*path*/, const std::wstring & /*roots*/) noexcept {}
    void LogKeyFileRefused(AuditOp /*op*/, const std::wstring & /*path*/, int32_t /*code*/) noexcept {}
    void LogPlaintextKeyFile(const std::wstring &path) noexcept {
        Touch(path.data(), path.size() * sizeof(wchar_t));
    }

    void LogSetupCallsExceeded(unsigned long calls, unsigned long floor_ms) noexcept {
        g_sink += calls + floor_ms;
    }

    void LogDeveloperModeKeyFile() noexcept {
        ++g_sink;
    }
    const wchar_t *AuditCodeName(int32_t code) noexcept {
        g_sink += static_cast<uint64_t>(code);
        return L"(fuzz)";
    }

    void LogSessionOpened(AuditOp op, const std::string &service, const SessionSource &source, uint8_t providerType,
                          uint8_t payloadVersion, const uint8_t *kekFingerprint, const uint8_t *payload,
                          size_t payloadLen, uint64_t dekCreatedAt, uint32_t refreshSeconds,
                          uint32_t maxRefreshFailures,
                          uint32_t idleSeconds, uint32_t memoryProtection) noexcept {
        Touch(service.data(), service.size());
        Touch(source.fields.data(), source.fields.size() * sizeof(wchar_t));
        Touch(kekFingerprint, 32);
        Touch(payload, payloadLen);
        g_sink += static_cast<uint64_t>(op) + providerType + payloadVersion + dekCreatedAt + refreshSeconds +
                  maxRefreshFailures +
                  idleSeconds + memoryProtection;
    }

    void LogSessionResumed(const std::string &service, const SessionSource &source, uint32_t failures) noexcept {
        Touch(service.data(), service.size());
        Touch(source.fields.data(), source.fields.size() * sizeof(wchar_t));
        g_sink += failures;
    }

    void LogEncryptionBudgetWarning(AuditOp op, const std::string &service, const SessionSource &source,
                                    int algorithm, uint64_t count, uint64_t limit) noexcept {
        Touch(service.data(), service.size());
        Touch(source.fields.data(), source.fields.size() * sizeof(wchar_t));
        g_sink += static_cast<uint64_t>(op) + static_cast<uint64_t>(algorithm) + count + limit;
    }

    void LogSessionMemoryUnlocked(AuditOp op, const std::string &service, const SessionSource &source,
                                  unsigned long win32Error) noexcept {
        Touch(service.data(), service.size());
        Touch(source.fields.data(), source.fields.size() * sizeof(wchar_t));
        g_sink += static_cast<uint64_t>(op) + win32Error;
    }

    void LogSessionSuspended(AuditOp op, const std::string &service, const SessionSource &source, bool expired,
                             uint32_t failures, const wchar_t *lastResult) noexcept {
        Touch(service.data(), service.size());
        Touch(source.fields.data(), source.fields.size() * sizeof(wchar_t));
        if (lastResult != nullptr) {
            Touch(lastResult, 2);
        }
        g_sink += static_cast<uint64_t>(op) + (expired ? 1u : 0u) + failures;
    }

    void LogEncryptionLimitReached(AuditOp op, const std::string &service, const SessionSource &source,
                                   int algorithm, uint64_t limit) noexcept {
        Touch(service.data(), service.size());
        Touch(source.fields.data(), source.fields.size() * sizeof(wchar_t));
        g_sink += static_cast<uint64_t>(op) + static_cast<uint64_t>(algorithm) + limit;
    }

    void LogDecryptAuthFailures(const std::string &service, const SessionSource &source, int algorithm,
                                uint64_t failures) noexcept {
        Touch(service.data(), service.size());
        Touch(source.fields.data(), source.fields.size() * sizeof(wchar_t));
        g_sink += static_cast<uint64_t>(algorithm) + failures;
    }

    void LogRefreshDekMismatch(const std::string &service, const SessionSource &source) noexcept {
        Touch(service.data(), service.size());
        Touch(source.fields.data(), source.fields.size() * sizeof(wchar_t));
    }

    SessionSource KeyFileSource(const std::wstring &keyFile) {
        return {false, keyFile};
    }

    SessionSource PayloadSource(const uint8_t *payload, size_t payloadLen) {
        Touch(payload, payloadLen);
        return {true, L"payload"};
    }

    void LogDekAgeLimit(AuditOp op, const std::string &service, const std::wstring &sourceFields,
                        uint64_t dekCreatedAt, const wchar_t *limitName, bool future) noexcept {
        Touch(service.data(), service.size());
        Touch(sourceFields.data(), sourceFields.size() * sizeof(wchar_t));
        Touch(limitName, 2);
        g_sink += static_cast<uint64_t>(op) + dekCreatedAt + (future ? 1u : 0u);
    }

    void LogDekRewrapped(const std::string &service, const uint8_t *oldPayload, size_t oldPayloadLen,
                         const uint8_t *payload, size_t payloadLen, const uint8_t oldKekFingerprint[32],
                         const uint8_t kekFingerprint[32], uint8_t oldProviderType, uint8_t providerType,
                         uint64_t dekCreatedAt, const std::wstring *keyFile) noexcept {
        g_sink += oldProviderType;
        Touch(service.data(), service.size());
        Touch(oldPayload, oldPayloadLen);
        Touch(payload, payloadLen);
        Touch(oldKekFingerprint, 32);
        Touch(kekFingerprint, 32);
        if (keyFile != nullptr) {
            Touch(keyFile->data(), keyFile->size() * sizeof(wchar_t));
        }
        g_sink += providerType + dekCreatedAt;
    }

    void LogRewrapNotWritten(const std::string &service, const std::wstring &keyFile) noexcept {
        Touch(service.data(), service.size());
        Touch(keyFile.data(), keyFile.size() * sizeof(wchar_t));
    }

    void LogLowerProviderPayload(const std::string &service) noexcept {
        Touch(service.data(), service.size());
    }

    void LogSessionKeyFileRefused(AuditOp op, const std::wstring &keyFile, int32_t code) noexcept {
        Touch(keyFile.data(), keyFile.size() * sizeof(wchar_t));
        g_sink += static_cast<uint64_t>(op) + static_cast<uint64_t>(code);
    }

    void LogMemoryProtectionFailed(AuditOp op, const std::string &service, const SessionSource &source,
                                   const std::wstring &reason) noexcept {
        Touch(service.data(), service.size());
        Touch(source.fields.data(), source.fields.size() * sizeof(wchar_t));
        Touch(reason.data(), reason.size() * sizeof(wchar_t));
        g_sink += static_cast<uint64_t>(op);
    }

    // Envelope delivery's events (1013, 1014, 1015, 1017, 2012, 2013).
    void LogDeliveryKeyCreated(const std::string &service, const uint8_t deliveryKeyId[32], uint8_t providerType,
                               const uint8_t kekFingerprint[32]) noexcept {
        Touch(service.data(), service.size());
        Touch(deliveryKeyId, 32);
        Touch(kekFingerprint, 32);
        g_sink += providerType;
    }

    void LogDeliveryKeyChanged(AuditOp op, const std::string &service, const uint8_t deliveryKeyId[32],
                               const uint8_t *previous) noexcept {
        Touch(service.data(), service.size());
        Touch(deliveryKeyId, 32);
        if (previous != nullptr) Touch(previous, 32);
        g_sink += static_cast<uint64_t>(op);
    }

    void LogEnvelopeWrapped(const std::string &service, const EnvelopeAuditFields &envelope, uint8_t providerType,
                            uint8_t payloadVersion, const uint8_t kekFingerprint[32], const uint8_t *payload,
                            size_t payloadLen) noexcept {
        Touch(service.data(), service.size());
        Touch(envelope.envelope_service.data(), envelope.envelope_service.size());
        Touch(kekFingerprint, 32);
        Touch(payload, payloadLen);
        g_sink += providerType + payloadVersion + envelope.created_at + envelope.expires_at;
    }

    void LogDeliveryNotRecorded(const std::string &service, const std::string &secretName,
                                const EnvelopeAuditFields &envelope, uint8_t providerType, uint8_t payloadVersion,
                                const uint8_t kekFingerprint[32], const uint8_t *payload, size_t payloadLen) noexcept {
        Touch(secretName.data(), secretName.size());
        LogEnvelopeWrapped(service, envelope, providerType, payloadVersion, kekFingerprint, payload, payloadLen);
    }

    void LogEnvelopeRefused(const std::string &service, int32_t reason, const EnvelopeAuditFields *envelope) noexcept {
        Touch(service.data(), service.size());
        if (envelope != nullptr) Touch(envelope->envelope_service.data(), envelope->envelope_service.size());
        g_sink += static_cast<uint64_t>(reason);
    }

    void LogSealedSecretWrapped(const std::string &service, const std::string &secretName,
                                const EnvelopeAuditFields &sealed, uint8_t providerType, uint8_t payloadVersion,
                                const uint8_t kekFingerprint[32], const uint8_t *payload, size_t payloadLen) noexcept {
        Touch(secretName.data(), secretName.size());
        LogEnvelopeWrapped(service, sealed, providerType, payloadVersion, kekFingerprint, payload, payloadLen);
    }

    void LogSealedSecretRefused(const std::string &service, const std::string &secretName, int32_t reason,
                                const EnvelopeAuditFields *sealed) noexcept {
        Touch(secretName.data(), secretName.size());
        if (sealed != nullptr) Touch(sealed->envelope_secret.data(), sealed->envelope_secret.size());
        LogEnvelopeRefused(service, reason, sealed);
    }

    // The real classification, not a stub: callers branch on it.
    bool IsEnvelopeReason(int32_t code) noexcept {
        return (code <= HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND && code >= HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED) ||
               code == HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET;
    }

    void LogPlaintextDeliveryRefused(const std::string &service) noexcept {
        Touch(service.data(), service.size());
    }

    void LogPlaintextSecretRefused(const std::string &service, const std::string &secretName) noexcept {
        Touch(service.data(), service.size());
        Touch(secretName.data(), secretName.size());
    }
} // namespace hkdfguard
