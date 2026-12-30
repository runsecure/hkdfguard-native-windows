#include "event_log.h"

#include "../include/hkdfguard.h"
#include "status_names.h" // StatusCodeNameW
#include "wire_format.h" // kProviderTypeTpm / kProviderTypeSoftware

#include <windows.h>
#include <bcrypt.h> // BCryptHash - payload fingerprint for the wrap/unwrap events

#include <algorithm> // std::min - the module path buffer (parenthesized: windows.h defines min)
#include <atomic>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

// What is logged, and why:
//
//   1000 Information  A KEK was created. Creation is rare and
//                     consequential (it fixes who can ever use the key),
//                     so every one is recorded with who did it.
//   1001 Warning      A KEK was created on the software provider because
//                     PreferTpm's TPM attempt failed - the key exists, but
//                     without the hardware protection the policy preferred.
//   1002 Information  A DEK was wrapped (hkdfguard_wrap_dek or
//                     hkdfguard_generate_and_wrap_dek).
//                     Also a secret (hkdfguard_wrap_secret), with its name.
//   1003 Information  A DEK, or a secret (hkdfguard_unwrap_secret), was
//                     unwrapped.
//                     Both record the payload version, the KEK fingerprint
//                     and a SHA-256 of the
//                     wrapped payload, so each unwrap can be matched to the
//                     wrap that produced it - which also makes a substituted
//                     older payload visible, since deployment rollback is
//                     deliberately allowed by the format itself.
//   1005 Warning      hkdfguard_open_file trusted a key file under the
//                     developer security model, once per process - the
//                     caller's own files are accepted, which a production
//                     machine must not do.
//   1004 Warning      A KEK was retired (deleted) by hkdfguard.exe retire.
//                     Written by the CLI, not this file - the library has no
//                     delete - but its message lives in this DLL's table.
//   2000 Warning      KEK_ACCESS_DENIED on any call: someone tried to use (or
//                     create) a KEK they aren't authorized for, or tried
//                     to provision without elevation.
//   2002 Error        KEK_INVALID: an existing KEK under a service's
//                     name has an ACL this library would never create -
//                     possibly pre-planted or widened. Worth investigating.
//   2003 Warning      PAYLOAD_AUTH_FAILED / KEK_FINGERPRINT_MISMATCH /
//                     PAYLOAD_MALFORMED / PAYLOAD_UNSUPPORTED /
//                     PAYLOAD_VERSION_REFUSED on unwrap:
//                     the payload was tampered with, truncated, wrapped
//                     for a different service, under a different KEK, in
//                     a format version this build does not know, or in the
//                     version this host's ClassicalMode policy doesn't use.
//   2004 Error        POLICY_INVALID / WIN_GROUP_INVALID: the machine policy in
//                     the registry is misconfigured, so calls fail closed.
//   2005 Error        PROVIDER_ERROR / CRYPTO_ERROR / INTERNAL_ERROR: the
//                     key storage provider or crypto layer itself failed.
//   2006 Error        FILE_PLAINTEXT_KEY: hkdfguard_open_file refused a file
//                     that looks like an unwrapped DEK - a possible key
//                     exposure. The path is logged, never the contents.
//   2007 Warning      The process exceeded the expected number of setup
//                     calls (hkdfguard_create_kek / hkdfguard_kek_exists),
//                     once per process - likely a caller looping on them.
//   2008 Error        PROVIDER_UNAVAILABLE: this host can't do payload
//                     version 2 - the TPM can't be used for it (named: the
//                     Platform Crypto Provider can't be opened, no TPM
//                     device, or the TPM can't create an HMAC key) and the
//                     KeyStoragePolicy, or a TPM KEK or payload, rules out
//                     the software KSP.
//                     Written by kek_v2.cpp, which knows the reason, on
//                     every failing call.
//
//   1008 Information  An encrypt/decrypt session opened: the key file, KEK
//                     and payload it revealed, its refresh settings and
//                     the memory protection it got.
//   1009 Information  A suspended session resumed.
//   1010 Warning      A session opened fail-open (SessionMaxRefreshFailures 0).
//   1011 Warning      A key reached its encryption warning threshold (2^28).
//   1012 Warning      Session key memory could not be locked and policy
//                     allowed it; once per process.
//   2009 Error        A session was suspended: refreshes kept failing, or
//                     a call found it past its hard expiry.
//   2010 Error        A key reached its encryption limit; once per key.
//   2011 Warning      Decrypt authentication failures on a session,
//                     rate-limited (the first, then at most one per 60 s).
//
//   Envelope delivery (docs/specs/dek-delivery-v1.md section 11), all
//   written by hkdfguard.exe:
//   1013 Information  A delivery key was created.
//   1014 Warning      A delivery key was rotated, or a previous one retired.
//   1015 Information  A DEK was wrapped from an envelope (and the envelope
//                     recorded) - in place of 1002, which a caller-supplied
//                     DEK's wrap writes with delivery=plaintext.
//   1017 Information  A secret was wrapped from a sealed secret (and that
//                     recorded) - in place of 1002.
//   2012 Error/Warn   An envelope or a sealed secret was refused: error for an untrusted
//                     signer, a bad signature, a replay or a failed
//                     decryption; warning for the other envelope reasons.
//   2013 Warning      A plaintext DEK was refused by RequireSignedDelivery,
//                     or a plaintext secret by DeliveryRequireSignedSecrets.
//   2015 Warning      An envelope or a sealed secret was decrypted and wrapped,
//                     but the delivery was abandoned before it was recorded
//                     (no 1015 or 1017): the key file may or may not have been
//                     written, and the envelope may be delivered again.
//
// Not logged: INVALID_ARGUMENT / BUFFER_TOO_SMALL /
// INVALID_SERVICE_NAME, ALGORITHM_UNSUPPORTED, CIPHERTEXT_MALFORMED (caller
// programming errors), SESSION_SUSPENDED and SESSION_LIMIT_REACHED (their
// causes are logged as 2009 and by policy), and KEK_NOT_FOUND
// (the normal "provision first" state). Ending a session (idle, key file
// changed) and a successful refresh are not logged. Nothing secret is ever logged -
// only the service name, provider, operation, error code, calling user
// and calling process.
//
// The event's user field is the caller's identity - the thread token if
// the thread is impersonating (a service acting for a client), otherwise
// the process token - so Event Viewer's "User" column says who acted.
//
// Any local user can write to the Application log, so an unprivileged
// process can add noise under this source name; these events are an audit
// aid, not tamper-proof evidence.

namespace hkdfguard {
    namespace {
        constexpr wchar_t kEventSource[] = L"hkdfguard-native-windows";

        // Must match src/event_messages.mc.
        constexpr DWORD kEvtKekCreated = 1000;
        constexpr DWORD kEvtKekCreatedSoftwareFallback = 1001;
        constexpr DWORD kEvtDekWrapped = 1002;
        constexpr DWORD kEvtDekUnwrapped = 1003;
        constexpr DWORD kEvtDeveloperMode = 1005;
        constexpr DWORD kEvtSessionOpened = 1008;
        constexpr DWORD kEvtSessionResumed = 1009;
        constexpr DWORD kEvtSessionFailOpen = 1010;
        constexpr DWORD kEvtEncryptionBudgetWarning = 1011;
        constexpr DWORD kEvtSessionMemoryUnlocked = 1012;
        constexpr DWORD kEvtDeliveryKeyCreated = 1013;
        constexpr DWORD kEvtDeliveryKeyChanged = 1014;
        constexpr DWORD kEvtDekWrappedFromEnvelope = 1015;
        constexpr DWORD kEvtDekRewrapped = 1016;
        constexpr DWORD kEvtSecretWrappedFromSealed = 1017;
        // Windows only: the other platforms log their lower-provider
        // warning outside the event table. The number is taken on every
        // platform all the same.
        constexpr DWORD kEvtLowerProviderPayload = 1018;
        constexpr DWORD kEvtAccessDenied = 2000;
        constexpr DWORD kEvtKekAclInvalid = 2002;
        constexpr DWORD kEvtIntegrityFailure = 2003;
        constexpr DWORD kEvtPolicyInvalid = 2004;
        constexpr DWORD kEvtOperationFailed = 2005;
        constexpr DWORD kEvtPlaintextKeyFile = 2006;
        constexpr DWORD kEvtSetupCallsExceeded = 2007;
        constexpr DWORD kEvtVersion2Unavailable = 2008;
        constexpr DWORD kEvtSessionSuspended = 2009;
        constexpr DWORD kEvtEncryptionLimitReached = 2010;
        constexpr DWORD kEvtDecryptAuthFailures = 2011;
        constexpr DWORD kEvtEnvelopeRefused = 2012;
        constexpr DWORD kEvtPlaintextDeliveryRefused = 2013;
        constexpr DWORD kEvtDekAgeLimit = 2014;
        constexpr DWORD kEvtDeliveryNotRecorded = 2015;

        const wchar_t *CodeName(int32_t code) noexcept {
            const wchar_t *name = StatusCodeNameW(code);
            return name != nullptr ? name : L"(unknown code)";
        }

        const wchar_t *OpName(AuditOp op) noexcept {
            switch (op) {
                case AuditOp::KekExists: return L"hkdfguard_kek_exists";
                case AuditOp::KekFingerprint: return L"hkdfguard_kek_fingerprint";
                case AuditOp::CreateKek: return L"hkdfguard_create_kek";
                case AuditOp::Wrap: return L"hkdfguard_wrap_dek";
                case AuditOp::GenerateAndWrap: return L"hkdfguard_generate_and_wrap_dek";
                case AuditOp::Unwrap: return L"hkdfguard_unwrap_dek";
                case AuditOp::Encrypt: return L"hkdfguard_encrypt";
                case AuditOp::Decrypt: return L"hkdfguard_decrypt";
                case AuditOp::EncryptWrapped: return L"hkdfguard_encrypt_wrapped";
                case AuditOp::DecryptWrapped: return L"hkdfguard_decrypt_wrapped";
                case AuditOp::Rewrap: return L"hkdfguard_rewrap_dek";
                case AuditOp::WrapSecret: return L"hkdfguard_wrap_secret";
                case AuditOp::UnwrapSecret: return L"hkdfguard_unwrap_secret";
                case AuditOp::OpenFile: return L"hkdfguard_open_file";
                case AuditOp::OpenSecretFile: return L"hkdfguard_open_secret_file";
                case AuditOp::SessionRefresh: return L"session_refresh";
                case AuditOp::WrapEnvelope: return L"wrap_envelope";
                case AuditOp::DeliveryKeyCreate: return L"delivery_key_create";
                case AuditOp::DeliveryKeyRotate: return L"delivery_key_rotate";
                case AuditOp::DeliveryKeyRetire: return L"delivery_key_retire";
                case AuditOp::WrapPlaintextRefused: return L"wrap_plaintext_refused";
                case AuditOp::ProtectEnvelope: return L"protect_envelope";
                case AuditOp::ProtectPlaintextRefused: return L"protect_plaintext_refused";
            }
            return L"(unknown operation)";
        }

        const wchar_t *ProviderLabel(uint8_t providerType) noexcept {
            switch (providerType) {
                case kProviderTypeTpm: return L"Microsoft Platform Crypto Provider (TPM, provider_type 1)";
                case kProviderTypeSoftware: return L"Microsoft Software Key Storage Provider (provider_type 2)";
                default: return L"(unknown provider)";
            }
        }

        // The service names reaching here are already restricted to ASCII
        // letters, digits and '.', so a byte-for-byte widen is exact - and
        // there is no way to smuggle formatting or newlines into an event.
        std::wstring Widen(const std::string &s) {
            return {s.begin(), s.end()};
        }

        // A name as one double-quoted field. Service and secret names are
        // held to their character sets before they get here (service_name.h);
        // anything else is escaped anyway, so nothing an envelope carries can
        // shape the record.
        std::wstring Quoted(const std::string &s) {
            static constexpr wchar_t kDigits[] = L"0123456789abcdef";
            std::wstring out = L"\"";
            for (const char ch : s) {
                const auto u = static_cast<unsigned char>(ch);
                if (u >= 0x21 && u <= 0x7E && ch != '"' && ch != '\\') {
                    out.push_back(static_cast<wchar_t>(u));
                } else {
                    out += L"\\x";
                    out.push_back(kDigits[u >> 4]);
                    out.push_back(kDigits[u & 0x0F]);
                }
            }
            out.push_back(L'"');
            return out;
        }

        std::wstring Hex(const uint8_t *bytes, size_t len) {
            static const wchar_t kDigits[] = L"0123456789abcdef";
            std::wstring out;
            out.reserve(len * 2);
            for (size_t i = 0; i < len; ++i) {
                out.push_back(kDigits[bytes[i] >> 4]);
                out.push_back(kDigits[bytes[i] & 0x0F]);
            }
            return out;
        }

        // SHA-256 of a public buffer (the wrapped payload), hex-encoded, or a
        // placeholder if hashing fails - the event is still worth writing.
        std::wstring Sha256Hex(const uint8_t *data, size_t len) {
            uint8_t digest[32] = {};
            NTSTATUS status = BCryptHash(
                BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
                const_cast<PUCHAR>(data), static_cast<ULONG>(len), digest, sizeof(digest));
            if (!BCRYPT_SUCCESS(status)) {
                return L"(unavailable)";
            }
            return Hex(digest, sizeof(digest));
        }

        // " dek_created_at=<seconds>" read from a payload of this build's
        // layout (wire_format.h) - a DEK's or a secret's, whose header is the
        // same - or nothing for any other length.
        std::wstring DekCreatedAtField(const uint8_t *payload, size_t len) {
            if (payload == nullptr || (len != kTotalLen && len != kSecretTotalLen)) {
                return {};
            }
            uint64_t created = 0;
            for (size_t i = 0; i < kDekCreatedAtLen; ++i) {
                created |= uint64_t{payload[kDekCreatedAtOffset + i]} << (8 * i);
            }
            return L" dek_created_at=" + std::to_wstring(created);
        }

        // The acting user's SID: the thread's impersonation token if there is
        // one, otherwise the process token. Empty on any failure (the event is
        // then written without a user, rather than not at all).
        std::vector<BYTE> CallerSid() {
            HANDLE token = nullptr;
            if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token) &&
                !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
                return {};
            }
            DWORD size = 0;
            GetTokenInformation(token, TokenUser, nullptr, 0, &size);
            std::vector<BYTE> buffer(size);
            std::vector<BYTE> sid;
            if (size != 0 && GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
                PSID user = reinterpret_cast<TOKEN_USER *>(buffer.data())->User.Sid;
                DWORD length = GetLengthSid(user);
                sid.resize(length);
                if (!CopySid(length, sid.data(), user)) {
                    sid.clear();
                }
            }
            CloseHandle(token);
            return sid;
        }

        // What HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS means, for the 2003 events.
        std::wstring OutsideRootsMeaning() {
            return L"the file is not under a folder the policy allows key files in (KeyRootPaths, "
                   L"HKLM\\Software\\Policies\\HkdfGuard; default %SystemDrive%\\HkdfGuardKeys), so it was not "
                   L"opened. Move it under one of those folders, or add its folder to KeyRootPaths";
        }

        // Bidirectional controls and invisible characters: in Event Viewer
        // they reorder or hide the text around them, so a path holding one
        // can display as another (U+061C, U+200B-U+200F, U+202A-U+202E,
        // U+2060-U+2069, U+FEFF).
        constexpr bool IsBidiOrInvisible(uint32_t u) {
            return u == 0x061C || (u >= 0x200B && u <= 0x200F) || (u >= 0x202A && u <= 0x202E) ||
                   (u >= 0x2060 && u <= 0x2069) || u == 0xFEFF;
        }

        // A path as one double-quoted field: '"', control characters
        // (C0, DEL, C1), the Unicode line and paragraph separators, and
        // bidirectional and invisible characters are written as \xNN or
        // \uNNNN, so no path - a caller's key-file path or this process's
        // own - can end the field early, start a new line, forge the fields
        // after it or display as another path. A backslash is left as it
        // is, so a path stays readable; it can't end the field either.
        std::wstring QuotedWhole(std::wstring_view path) {
            static constexpr wchar_t kHex[] = L"0123456789abcdef";
            std::wstring out = L"\"";
            for (const wchar_t ch : path) {
                const auto u = static_cast<uint32_t>(ch);
                const bool escape = u < 0x20 || (u >= 0x7F && u <= 0x9F) || u == 0x2028 || u == 0x2029 ||
                                    IsBidiOrInvisible(u) || ch == L'"';
                if (!escape) {
                    out.push_back(ch);
                } else if (u <= 0xFF) {
                    out += L"\\x";
                    out.push_back(kHex[(u >> 4) & 0x0F]);
                    out.push_back(kHex[u & 0x0F]);
                } else {
                    out += L"\\u";
                    for (int shift = 12; shift >= 0; shift -= 4) {
                        out.push_back(kHex[(u >> shift) & 0x0F]);
                    }
                }
            }
            out.push_back(L'"');
            return out;
        }

        // Windows refuses an event whose text is over 31,839 characters, so a
        // path near the longest it allows (32,767) - or a shorter one that
        // escaping lengthens - would lose the whole record. A path over
        // kMaxPathShown keeps its two ends, each quoted, with how much was
        // left out between them. The note stands outside the quotes, where
        // nothing in a path can put text, so it can't be forged.
        constexpr size_t kMaxPathShown = 1024;

        std::wstring QuotedPath(const std::wstring &path) {
            if (path.size() <= kMaxPathShown) {
                return QuotedWhole(path);
            }
            constexpr size_t kEnd = kMaxPathShown / 2;
            const std::wstring_view all(path);
            return QuotedWhole(all.substr(0, kEnd)) + L"...(" + std::to_wstring(path.size() - 2 * kEnd) +
                   L" characters omitted)..." + QuotedWhole(all.substr(path.size() - kEnd));
        }

        // This process's executable, quoted, and its PID. The buffer grows
        // to the longest path Windows allows, 32,767 characters.
        std::wstring ProcessDescription() {
            constexpr size_t kMaxModulePath = 32768;
            std::wstring path(MAX_PATH, L'\0');
            while (true) {
                DWORD written = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
                if (written == 0) {
                    path = L"(unknown)";
                    break;
                }
                if (written < path.size()) {
                    path.resize(written);
                    path = QuotedPath(path);
                    break;
                }
                if (path.size() >= kMaxModulePath) {
                    path = L"(unknown)";
                    break;
                }
                path.assign((std::min)(path.size() * 2, kMaxModulePath), L'\0');
            }
            return path + L" (PID " + std::to_wstring(GetCurrentProcessId()) + L")";
        }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::mutex g_capture_lock;
        bool g_capturing = false;

        std::vector<CapturedEvent> &Captured() {
            static auto *events = new std::vector<CapturedEvent>(); // leaked: written at any time
            return *events;
        }

        void CaptureForTest(WORD type, DWORD eventId, const std::wstring &text, const std::vector<BYTE> &sid) {
            const std::scoped_lock lock(g_capture_lock);
            if (g_capturing) {
                Captured().push_back(CapturedEvent{eventId, type, text, sid});
            }
        }
#endif

        void Write(WORD type, DWORD eventId, const std::wstring &text) noexcept {
            try {
                std::wstring full = text + L" Process: " + ProcessDescription() + L".";
                std::vector<BYTE> sid = CallerSid();
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
                CaptureForTest(type, eventId, full, sid);
#endif
                HANDLE source = RegisterEventSourceW(nullptr, kEventSource);
                if (source == nullptr) {
                    return;
                }
                LPCWSTR strings[1] = {full.c_str()};
                ReportEventW(
                    source, type, 0, eventId, sid.empty() ? nullptr : sid.data(),
                    1, 0, strings, nullptr);
                DeregisterEventSource(source);
            } catch (...) {
                // best-effort: logging must never affect the operation being logged.
            }
        }
    } // namespace

    void LogKekCreated(const std::wstring &service, uint8_t providerType, int32_t tpmFallbackCode) noexcept {
        try {
            if (tpmFallbackCode == HKDFGUARD_OK) {
                Write(EVENTLOG_INFORMATION_TYPE, kEvtKekCreated,
                      L"KEK created for service '" + service + L"' on " + ProviderLabel(providerType) + L".");
            } else {
                Write(EVENTLOG_WARNING_TYPE, kEvtKekCreatedSoftwareFallback,
                      L"KEK created for service '" + service + L"' on " + ProviderLabel(providerType) +
                      L" because the KeyStoragePolicy is PreferTpm and the TPM attempt failed with " +
                      CodeName(tpmFallbackCode) + L" (" + std::to_wstring(tpmFallbackCode) +
                      L"). This KEK is not hardware-protected.");
            }
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogVersion2Unavailable(const std::wstring &service, const std::string &reason) noexcept {
        try {
            Write(EVENTLOG_ERROR_TYPE, kEvtVersion2Unavailable,
                  L"Payload version 2 is unavailable for service '" + service + L"': " + Widen(reason) +
                  L". The call failed with HKDFGUARD_ERR_PROVIDER_UNAVAILABLE. Fix the TPM, set "
                  L"KeyStoragePolicy to allow the software key store, or set ClassicalMode to 1 to use payload "
                  L"version 1 on this host.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogDekOperation(
        AuditOp op,
        const std::string &service,
        uint8_t providerType,
        uint8_t payloadVersion,
        const uint8_t *kekFingerprint,
        const uint8_t *payload,
        size_t payloadLen) noexcept {
        try {
            const bool unwrap = (op == AuditOp::Unwrap);
            const wchar_t *format = payloadVersion == kFormatVersion2
                                        ? L"version 2 (post-quantum). KEK fingerprint (a PRF output of the KEK): "
                                        : L"version 1 (classical). KEK fingerprint (SHA-256 of public key): ";
            std::wstring text =
                    std::wstring(OpName(op)) + L" succeeded: DEK " + (unwrap ? L"unwrapped" : L"wrapped") +
                    L" for service '" + Widen(service) + L"' using the KEK on " + ProviderLabel(providerType) +
                    L". Payload " + format + Hex(kekFingerprint, kFingerprintLen) +
                    L". Wrapped payload SHA-256: " + Sha256Hex(payload, payloadLen) + L"." +
                    DekCreatedAtField(payload, payloadLen);
            // A DEK the caller supplied (hkdfguard_wrap_dek, whoever calls
            // it) says so, as the delivery spec's section 11 requires: a DEK
            // delivered in an envelope is recorded as 1015 instead, and a
            // generated one is unchanged.
            if (op == AuditOp::Wrap) {
                text += L" delivery=plaintext";
            }
            Write(EVENTLOG_INFORMATION_TYPE, unwrap ? kEvtDekUnwrapped : kEvtDekWrapped, text);
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogSecretOperation(
        AuditOp op,
        const std::string &service,
        const std::string &secretName,
        uint8_t providerType,
        uint8_t payloadVersion,
        const uint8_t *kekFingerprint,
        const uint8_t *payload,
        size_t payloadLen) noexcept {
        try {
            const bool unwrap = (op == AuditOp::UnwrapSecret);
            Write(EVENTLOG_INFORMATION_TYPE, unwrap ? kEvtDekUnwrapped : kEvtDekWrapped,
                  std::wstring(OpName(op)) + L" succeeded: secret " + (unwrap ? L"unwrapped" : L"wrapped") +
                      L" for service '" + Widen(service) + L"' secret=" + Quoted(secretName) +
                      L" using the KEK on " + ProviderLabel(providerType) + L". Payload version " +
                      std::to_wstring(payloadVersion) + L". KEK fingerprint: " +
                      Hex(kekFingerprint, kFingerprintLen) + L". Wrapped payload SHA-256: " +
                      Sha256Hex(payload, payloadLen) + L"." + DekCreatedAtField(payload, payloadLen));
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogOperationFailure(AuditOp op, const std::string &service, int32_t code) noexcept {
        try {
            DWORD eventId = 0;
            WORD type = EVENTLOG_ERROR_TYPE;
            const wchar_t *meaning = nullptr; // set by every case that logs

            switch (code) {
                case HKDFGUARD_ERR_KEK_ACCESS_DENIED:
                    eventId = kEvtAccessDenied;
                    type = EVENTLOG_WARNING_TYPE;
                    meaning = op == AuditOp::CreateKek
                                  ? L"the caller is not authorized to open this KEK, or tried to create a new KEK "
                                    L"without an elevated process"
                                  : L"the caller is not authorized to use this KEK";
                    break;
                case HKDFGUARD_ERR_KEK_INVALID:
                    eventId = kEvtKekAclInvalid;
                    meaning = L"a KEK already exists under this service name, but its ACL is missing, lacks "
                              L"SYSTEM/Administrators, or grants an over-broad principal - it may have been "
                              L"pre-planted or widened; it was left untouched";
                    break;
                case HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED:
                case HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH:
                case HKDFGUARD_ERR_PAYLOAD_MALFORMED:
                case HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED:
                case HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED:
                    // Only calls that unwrap a payload: unwrap itself, an
                    // encrypt/decrypt session's open and refresh, and a
                    // re-wrap.
                    if (op != AuditOp::Unwrap && op != AuditOp::Encrypt && op != AuditOp::Decrypt &&
                        op != AuditOp::EncryptWrapped && op != AuditOp::DecryptWrapped &&
                        op != AuditOp::SessionRefresh && op != AuditOp::WrapEnvelope && op != AuditOp::Rewrap &&
                        op != AuditOp::UnwrapSecret && op != AuditOp::ProtectEnvelope) {
                        return;
                    }
                    eventId = kEvtIntegrityFailure;
                    type = EVENTLOG_WARNING_TYPE;
                    meaning = code == HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED
                                  ? (op == AuditOp::UnwrapSecret
                                         ? L"the payload failed authentication: tampered with, or presented for "
                                           L"the wrong service or under another secret name"
                                         : L"the payload failed authentication: tampered with, or presented for "
                                           L"the wrong service")
                                  : code == HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH
                                        ? L"the payload was not wrapped under this service's current KEK"
                                        : code == HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED
                                              ? L"the payload's format version is not one this build "
                                                L"understands (corrupted, tampered with, or from a newer version)"
                                              : code == HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED
                                                    ? L"the payload's version is not the one this host's "
                                                      L"ClassicalMode policy uses (wrapped under the other "
                                                      L"setting, or relabeled); it was refused before any key "
                                                      L"was opened"
                                              : op == AuditOp::UnwrapSecret
                                                    ? L"the payload is not a valid wrapped secret (truncated, "
                                                      L"corrupted, tampered with, or a wrapped DEK)"
                                                    : L"the payload is not a valid wrapped DEK (truncated, "
                                                      L"corrupted, or tampered with)";
                    break;
                case HKDFGUARD_ERR_POLICY_INVALID:
                case HKDFGUARD_ERR_WIN_GROUP_INVALID:
                    eventId = kEvtPolicyInvalid;
                    meaning = code == HKDFGUARD_ERR_POLICY_INVALID
                                  ? L"a value under HKLM\\Software\\Policies\\HkdfGuard is present but invalid "
                                    L"(KeyStoragePolicy not a REG_DWORD 0, 1 or 2, SecurityModel or "
                                    L"ClassicalMode not a REG_DWORD 0 or 1, a Session* value of the wrong type, "
                                    L"out of range, or SessionMaxRefreshFailures 0 without SessionAllowFailOpen 1, "
                                    L"or a Payload*MaxAgeSeconds value of the wrong type, out of range, or "
                                    L"PayloadEncryptMaxAgeSeconds above PayloadMaxAgeSeconds, or KeyRootPaths "
                                    L"not a REG_MULTI_SZ of 1 to 64 distinct absolute folders, none a drive root); "
                                    L"every call that reads it fails "
                                    L"closed until it is fixed"
                                  : L"an entry in HKLM\\Software\\Policies\\HkdfGuard\\KeyUseGroups is "
                                    L"unresolvable, not a group, over-broad, or not host-local";
                    break;
                case HKDFGUARD_ERR_FILE_UNTRUSTED:
                case HKDFGUARD_ERR_FILE_MALFORMED:
                    // A delivery key or replay state file (or its folder)
                    // that is present but can't be trusted or isn't one this
                    // tool wrote: possibly planted or damaged.
                    if (op != AuditOp::WrapEnvelope && op != AuditOp::ProtectEnvelope &&
                        op != AuditOp::DeliveryKeyCreate && op != AuditOp::DeliveryKeyRotate &&
                        op != AuditOp::DeliveryKeyRetire) {
                        return;
                    }
                    eventId = kEvtIntegrityFailure;
                    type = EVENTLOG_WARNING_TYPE;
                    meaning = code == HKDFGUARD_ERR_FILE_UNTRUSTED
                                  ? L"a delivery key or replay state file, or the folder holding it, could be "
                                    L"written or replaced by an account the security model does not trust"
                                  : L"a delivery key or replay state file is not one this tool wrote (damaged, "
                                    L"planted, or a replay floor ahead of the clock)";
                    break;
                case HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED:
                    if (op != AuditOp::WrapEnvelope && op != AuditOp::ProtectEnvelope &&
                        op != AuditOp::DeliveryKeyCreate && op != AuditOp::DeliveryKeyRotate) {
                        return;
                    }
                    eventId = kEvtOperationFailed;
                    meaning = L"the delivery key's protected memory could not be made or locked";
                    break;
                case HKDFGUARD_ERR_PROVIDER_UNAVAILABLE:
                    // Payload version 2 unavailable: event 2008, written by
                    // kek_v2.cpp with the specific reason, which isn't known
                    // here.
                    return;
                case HKDFGUARD_ERR_PROVIDER_ERROR:
                case HKDFGUARD_ERR_CRYPTO_ERROR:
                case HKDFGUARD_ERR_INTERNAL_ERROR:
                    eventId = kEvtOperationFailed;
                    meaning = L"the key storage provider or a cryptographic operation failed";
                    break;
                default:
                    // Caller mistakes and "not provisioned yet" - not logged.
                    return;
            }

            std::wstring serviceText = service.empty() ? L"(invalid service name)" : L"'" + Widen(service) + L"'";
            Write(type, eventId,
                  std::wstring(OpName(op)) + L" failed for service " + serviceText + L": " + CodeName(code) +
                  L" (" + std::to_wstring(code) + L") - " + meaning + L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogRewrapNotWritten(const std::string &service, const std::wstring &keyFile) noexcept {
        try {
            Write(EVENTLOG_ERROR_TYPE, kEvtOperationFailed,
                  std::wstring(OpName(AuditOp::Rewrap)) + L" failed for service '" + Widen(service) + L"': " +
                      CodeName(HKDFGUARD_ERR_FILE_IO) + L" (" + std::to_wstring(HKDFGUARD_ERR_FILE_IO) +
                      L") key_file=" + QuotedPath(keyFile) +
                      L" - the DEK was re-wrapped, but the new payload was not written to the key file, which is "
                      L"unchanged.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogLowerProviderPayload(const std::string &service) noexcept {
        try {
            Write(EVENTLOG_WARNING_TYPE, kEvtLowerProviderPayload,
                  L"A payload wrapped under " + std::wstring(ProviderLabel(kProviderTypeSoftware)) +
                      L" was used for service '" + Widen(service) + L"', which also has a KEK in " +
                      ProviderLabel(kProviderTypeTpm) +
                      L". KeyStoragePolicy PreferTpm accepts such payloads, so services keep working while they "
                      L"move to the TPM: re-wrap each remaining key file with `hkdfguard.exe rewrap`, check each "
                      L"re-wrap's event 1016 against the key files meant to move, then retire the software KEK. "
                      L"Logged once per process.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogPlaintextKeyFile(const std::wstring &path) noexcept {
        try {
            // An error, like 2002: not a failed operation but a finding that
            // needs an administrator's attention.
            Write(EVENTLOG_ERROR_TYPE, kEvtPlaintextKeyFile,
                  L"hkdfguard_open_file refused " + QuotedPath(path) + L": " + CodeName(HKDFGUARD_ERR_FILE_PLAINTEXT_KEY) +
                  L" (" + std::to_wstring(HKDFGUARD_ERR_FILE_PLAINTEXT_KEY) + L") - the file holds what looks "
                  L"like an unwrapped DEK (" + std::to_wstring(HKDFGUARD_DEK_LEN) +
                  L" raw bytes, optionally followed by one line ending (LF or CRLF), or its hex or base64), so it may be a plaintext key written to disk by "
                  L"mistake. None of its contents were returned. Treat that key as exposed: find out how the "
                  L"file was written, remove it, and re-mint the DEK.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogKeyFileOutsideRoots(AuditOp op, const std::wstring &path, const std::wstring &roots) noexcept {
        try {
            Write(EVENTLOG_WARNING_TYPE, kEvtIntegrityFailure,
                  std::wstring(OpName(op)) + L" refused key file " + QuotedPath(path) + L": " +
                      CodeName(HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS) + L" (" +
                      std::to_wstring(HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS) + L") - " + OutsideRootsMeaning() +
                      L". Roots in force: " + QuotedPath(roots) + L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogKeyFileRefused(AuditOp op, const std::wstring &path, int32_t code) noexcept {
        try {
            std::wstring meaning;
            if (code == HKDFGUARD_ERR_FILE_UNTRUSTED) {
                meaning = L"the file, or a folder above it, could be written or replaced by an account the security "
                          L"model does not trust, or the path is a link, a second name (hard link), a short name or "
                          L"not local; it was not read";
            } else if (code == HKDFGUARD_ERR_FILE_MALFORMED || code == HKDFGUARD_ERR_FILE_TOO_SHORT ||
                       code == HKDFGUARD_ERR_FILE_TOO_LONG) {
                meaning = L"the file is not a well-formed wrapped payload (truncated, corrupted, or tampered with)";
            } else {
                return;
            }
            Write(EVENTLOG_WARNING_TYPE, kEvtIntegrityFailure,
                  std::wstring(OpName(op)) + L" refused key file " + QuotedPath(path) + L": " + CodeName(code) +
                      L" (" + std::to_wstring(code) + L") - " + meaning + L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogDeveloperModeKeyFile() noexcept {
        static std::atomic<bool> logged{false};
        if (logged.exchange(true)) {
            return;
        }
        try {
            Write(EVENTLOG_WARNING_TYPE, kEvtDeveloperMode,
                  L"hkdfguard_open_file is running under the developer security model "
                  L"(HKLM\\Software\\Policies\\HkdfGuard\\SecurityModel = 1): key files owned by the calling "
                  L"account are trusted, so an application that can write files could persist a key file its own "
                  L"service accepts. Remove the value (or set it to 0) on any production machine. Logged once per "
                  L"process.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogSetupCallsExceeded(unsigned long calls, unsigned long floor_ms) noexcept {
        try {
            Write(EVENTLOG_WARNING_TYPE, kEvtSetupCallsExceeded,
                  L"This process has made more than " + std::to_wstring(calls) +
                  L" hkdfguard_create_kek / hkdfguard_kek_exists calls. These are meant to run once per "
                  L"application startup; each costs a fresh key storage provider connection plus at least " +
                  std::to_wstring(floor_ms) +
                  L" ms, and they run one at a time. A caller is probably calling them per request or in a "
                  L"loop: call them once at startup, then use hkdfguard_wrap_dek / hkdfguard_unwrap_dek.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }
    namespace {
        const wchar_t *AlgorithmName(int algorithm) noexcept {
            switch (algorithm) {
                case HKDFGUARD_AEAD_AES_256_GCM: return L"aesgcm256";
                case HKDFGUARD_AEAD_CHACHA20_POLY1305: return L"chachapoly";
                default: return L"(unknown)";
            }
        }

        // The common fields of every session event.
        std::wstring SessionFields(const std::string &service, const SessionSource &source) {
            return L"service='" + Widen(service) + L"' " + source.fields;
        }

        std::wstring Win32Name(unsigned long error) {
            switch (error) {
                case ERROR_WORKING_SET_QUOTA: return L"ERROR_WORKING_SET_QUOTA";
                case ERROR_NOT_ENOUGH_MEMORY: return L"ERROR_NOT_ENOUGH_MEMORY";
                case ERROR_NO_SYSTEM_RESOURCES: return L"ERROR_NO_SYSTEM_RESOURCES";
                case ERROR_PRIVILEGE_NOT_HELD: return L"ERROR_PRIVILEGE_NOT_HELD";
                case ERROR_ACCESS_DENIED: return L"ERROR_ACCESS_DENIED";
                default: return L"Win32 error " + std::to_wstring(error);
            }
        }

        wchar_t HexDigit(uint32_t v) noexcept {
            return L"0123456789abcdef"[v & 0x0F];
        }
    } // namespace

    const wchar_t *AuditCodeName(int32_t code) noexcept {
        return CodeName(code);
    }

    SessionSource KeyFileSource(const std::wstring &keyFile) {
        return {false, L"key_file=" + QuotedPath(keyFile)};
    }

    SessionSource PayloadSource(const uint8_t *payload, size_t payloadLen) {
        return {true, L"key_source=payload payload_sha256=" + Sha256Hex(payload, payloadLen)};
    }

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
        uint32_t memoryProtection) noexcept {
        try {
            std::wstring protection = L"0x";
            protection.push_back(HexDigit(memoryProtection >> 4));
            protection.push_back(HexDigit(memoryProtection));
            // A wrapped-key session's source already carries payload_sha256.
            const std::wstring fields =
                SessionFields(service, source) + L" provider='" + ProviderLabel(providerType) +
                L"' payload_version=" + std::to_wstring(payloadVersion) +
                L" kek_fingerprint=" + Hex(kekFingerprint, kFingerprintLen) +
                (source.payload ? std::wstring() : L" payload_sha256=" + Sha256Hex(payload, payloadLen)) +
                L" dek_created_at=" + std::to_wstring(dekCreatedAt) +
                L" refresh_seconds=" + std::to_wstring(refreshSeconds) +
                L" max_refresh_failures=" + std::to_wstring(maxRefreshFailures) +
                L" idle_seconds=" + std::to_wstring(idleSeconds) +
                L" memory_protection=" + protection;
            Write(EVENTLOG_INFORMATION_TYPE, kEvtSessionOpened,
                  std::wstring(OpName(op)) + L" opened an encrypt/decrypt session: " + fields +
                  L". The DEK stays in this process's protected memory until the session ends.");
            if (maxRefreshFailures == 0) {
                Write(EVENTLOG_WARNING_TYPE, kEvtSessionFailOpen,
                      std::wstring(OpName(op)) + L" opened a session fail-open (SessionMaxRefreshFailures 0, "
                      L"SessionAllowFailOpen 1): it keeps its keys however many refreshes fail, so a revoked or "
                      L"removed KEK does not stop it. " + fields + L".");
            }
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogSessionResumed(const std::string &service, const SessionSource &source, uint32_t failures) noexcept {
        try {
            Write(EVENTLOG_INFORMATION_TYPE, kEvtSessionResumed,
                  L"session_refresh resumed a suspended session: " + SessionFields(service, source) +
                  L" failures=" + std::to_wstring(failures) + L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogEncryptionBudgetWarning(
        AuditOp op, const std::string &service, const SessionSource &source, int algorithm,
        uint64_t count, uint64_t limit) noexcept {
        try {
            Write(EVENTLOG_WARNING_TYPE, kEvtEncryptionBudgetWarning,
                  std::wstring(OpName(op)) + L": a key reached its encryption warning threshold in this process: " +
                  SessionFields(service, source) + L" algorithm=" + AlgorithmName(algorithm) +
                  L" count=" + std::to_wstring(count) + L" limit=" + std::to_wstring(limit) +
                  L". Plan to rotate the DEK: at the limit, encryption with it stops in this process.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogSessionMemoryUnlocked(
        AuditOp op, const std::string &service, const SessionSource &source, unsigned long win32Error) noexcept {
        static std::atomic<bool> logged{false};
        if (logged.exchange(true)) {
            return;
        }
        try {
            Write(EVENTLOG_WARNING_TYPE, kEvtSessionMemoryUnlocked,
                  std::wstring(OpName(op)) + L": session key memory could not be locked into RAM, and "
                  L"SessionRequireLockedMemory 0 allows that, so the keys may be paged out: " +
                  SessionFields(service, source) + L" reason=" + Win32Name(win32Error) +
                  L". Raise the process's minimum working set (see docs/admin-guide.md). Logged once per process.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogSessionSuspended(
        AuditOp op, const std::string &service, const SessionSource &source, bool expired,
        uint32_t failures, const wchar_t *lastResult) noexcept {
        try {
            Write(EVENTLOG_ERROR_TYPE, kEvtSessionSuspended,
                  std::wstring(OpName(op)) + L" suspended an encrypt/decrypt session and wiped its keys: " +
                  SessionFields(service, source) + L" reason=" + (expired ? L"expired" : L"refresh_failures") +
                  L" failures=" + std::to_wstring(failures) + L" last_result=" +
                  (lastResult != nullptr ? lastResult : L"(none)") +
                  L". Calls return HKDFGUARD_ERR_SESSION_SUSPENDED until a refresh succeeds.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogEncryptionLimitReached(
        AuditOp op, const std::string &service, const SessionSource &source, int algorithm, uint64_t limit) noexcept {
        try {
            Write(EVENTLOG_ERROR_TYPE, kEvtEncryptionLimitReached,
                  std::wstring(OpName(op)) + L": a key reached its encryption limit in this process: " +
                  SessionFields(service, source) + L" algorithm=" + AlgorithmName(algorithm) +
                  L" limit=" + std::to_wstring(limit) +
                  L". Encryption with it now fails with HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED; decryption still "
                  L"works. Rotate the DEK.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogDecryptAuthFailures(
        const std::string &service, const SessionSource &source, int algorithm, uint64_t failures) noexcept {
        try {
            Write(EVENTLOG_WARNING_TYPE, kEvtDecryptAuthFailures,
                  std::wstring(source.payload ? L"hkdfguard_decrypt_wrapped" : L"hkdfguard_decrypt") +
                  L": values failed authentication (tampered with, truncated, wrong associated "
                  L"data, wrong algorithm, or encrypted under another DEK): " + SessionFields(service, source) +
                  L" algorithm=" + AlgorithmName(algorithm) + L" failures=" + std::to_wstring(failures) +
                  L". Rate-limited: at most one such event per session per 60 seconds.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogRefreshDekMismatch(const std::string &service, const SessionSource &source) noexcept {
        try {
            Write(EVENTLOG_WARNING_TYPE, kEvtIntegrityFailure,
                  L"session_refresh failed for service '" + Widen(service) + L"': INTEGRITY_FAILURE - the " +
                  (source.payload ? L"session's payload" : L"key file") + L" (" + source.fields +
                  L") is unchanged, but it now unwraps to a different DEK, so the KEK or the key "
                  L"storage provider is not the one that wrapped it. The new DEK was wiped and not used.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogSessionKeyFileRefused(AuditOp op, const std::wstring &keyFile, int32_t code) noexcept {
        try {
            if (code == HKDFGUARD_ERR_FILE_PLAINTEXT_KEY) {
                Write(EVENTLOG_ERROR_TYPE, kEvtPlaintextKeyFile,
                      std::wstring(OpName(op)) + L" refused " + QuotedPath(keyFile) + L": " + CodeName(code) + L" (" +
                      std::to_wstring(code) + L") - the file holds what looks like an unwrapped DEK, so it may be "
                      L"a plaintext key written to disk by mistake. None of its contents were used. Treat that key "
                      L"as exposed: find out how the file was written, remove it, and re-mint the DEK.");
            } else if (code == HKDFGUARD_ERR_FILE_UNTRUSTED || code == HKDFGUARD_ERR_FILE_MALFORMED ||
                       code == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS) {
                Write(EVENTLOG_WARNING_TYPE, kEvtIntegrityFailure,
                      std::wstring(OpName(op)) + L" refused key file " + QuotedPath(keyFile) + L": " + CodeName(code) +
                      L" (" + std::to_wstring(code) + L") - " +
                      (code == HKDFGUARD_ERR_FILE_UNTRUSTED
                           ? std::wstring(L"the file, or a folder above it, could be written or replaced by an "
                                          L"account the security model does not trust, or the path is a link, a "
                                          L"short name or not local")
                       : code == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS ? OutsideRootsMeaning()
                                                                  : std::wstring(L"the file is not a valid wrapped payload")) +
                      L".");
            }
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogMemoryProtectionFailed(
        AuditOp op, const std::string &service, const SessionSource &source, const std::wstring &reason) noexcept {
        try {
            Write(EVENTLOG_ERROR_TYPE, kEvtOperationFailed,
                  std::wstring(OpName(op)) + L" failed: " + SessionFields(service, source) + L": " +
                  CodeName(HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED) + L" (" +
                  std::to_wstring(HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED) + L") - " + reason + L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }
    void LogDekAgeLimit(AuditOp op, const std::string &service, const std::wstring &sourceFields,
                        uint64_t dekCreatedAt, const wchar_t *limitName, bool future) noexcept {
        try {
            const bool encrypt = std::wstring_view(limitName) == L"encrypt";
            std::wstring text = std::wstring(OpName(op)) + L": a DEK was refused by an age limit: service='" +
                                Widen(service) + L"' " + sourceFields + L" dek_created_at=" +
                                std::to_wstring(dekCreatedAt) + L" limit=" + limitName;
            if (future) {
                text += L" future=true";
            }
            text += future ? L". The payload is dated more than 300 seconds ahead of this host's clock, and an age "
                             L"limit is set, so it can't be used: check the clock of the host that wrapped it"
                           : encrypt ? L". It is older than PayloadEncryptMaxAgeSeconds: encrypt with a new DEK "
                                       L"(HKDFGUARD_ERR_KEY_ROTATION_REQUIRED); it still decrypts"
                                     : L". It is older than PayloadMaxAgeSeconds and can't be used "
                                       L"(HKDFGUARD_ERR_PAYLOAD_EXPIRED)";
            Write(EVENTLOG_WARNING_TYPE, kEvtDekAgeLimit, text + L". Logged once per payload and limit per process.");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogDekRewrapped(const std::string &service, const uint8_t *oldPayload, size_t oldPayloadLen,
                         const uint8_t *payload, size_t payloadLen, const uint8_t oldKekFingerprint[32],
                         const uint8_t kekFingerprint[32], uint8_t oldProviderType, uint8_t providerType,
                         uint64_t dekCreatedAt, const std::wstring *keyFile) noexcept {
        try {
            const bool moved = oldProviderType != providerType;
            std::wstring text = L"hkdfguard_rewrap_dek succeeded: DEK re-wrapped for service='" + Widen(service) +
                                L"'";
            if (keyFile != nullptr) {
                text += L" key_file=" + QuotedPath(*keyFile);
            }
            text += L" old_payload_sha256=" + Sha256Hex(oldPayload, oldPayloadLen) + L" payload_sha256=" +
                    Sha256Hex(payload, payloadLen) + L" old_kek_fingerprint=" +
                    Hex(oldKekFingerprint, kFingerprintLen) + L" kek_fingerprint=" +
                    Hex(kekFingerprint, kFingerprintLen) + L" old_provider='" + ProviderLabel(oldProviderType) +
                    L"' provider='" + ProviderLabel(providerType) + L"' dek_created_at=" +
                    std::to_wstring(dekCreatedAt) + L". The DEK and its age are unchanged; only its wrapping is new.";
            if (moved) {
                // Spec 17.7: a re-wrap across providers makes a payload that
                // opened under the weaker KEK genuine under the stronger one
                // for good, so each is a warning to check.
                text += L" The payload moved to another provider: check that it was one meant to move.";
            }
            Write(moved ? EVENTLOG_WARNING_TYPE : EVENTLOG_INFORMATION_TYPE, kEvtDekRewrapped, text);
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    // ---- Envelope delivery.
    namespace {
        std::wstring EnvelopeFieldsText(const EnvelopeAuditFields &e) {
            return L"envelope_id=" + Hex(e.envelope_id, sizeof(e.envelope_id)) + L" signer=" +
                   Hex(e.signer, sizeof(e.signer)) + L" delivery_key_id=" +
                   Hex(e.delivery_key_id, sizeof(e.delivery_key_id)) + L" created_at=" +
                   std::to_wstring(e.created_at) + L" expires_at=" + std::to_wstring(e.expires_at);
        }

        const wchar_t *ProviderShortName(uint8_t providerType) noexcept {
            switch (providerType) {
                case kProviderTypeTpm: return L"tpm";
                case kProviderTypeSoftware: return L"software";
                default: return L"unknown";
            }
        }
    } // namespace

    void LogDeliveryKeyCreated(const std::string &service, const uint8_t deliveryKeyId[32], uint8_t providerType,
                               const uint8_t kekFingerprint[32]) noexcept {
        try {
            Write(EVENTLOG_INFORMATION_TYPE, kEvtDeliveryKeyCreated,
                  L"Delivery key created: op=" + std::wstring(OpName(AuditOp::DeliveryKeyCreate)) +
                  L" result=OK service=" + Quoted(service) + L" delivery_key_id=" + Hex(deliveryKeyId, 32) +
                  L" provider=" + ProviderShortName(providerType) + L" kek_fingerprint=" +
                  Hex(kekFingerprint, kFingerprintLen) + L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogDeliveryKeyChanged(AuditOp op, const std::string &service, const uint8_t deliveryKeyId[32],
                               const uint8_t *previous) noexcept {
        try {
            const bool rotated = op == AuditOp::DeliveryKeyRotate;
            std::wstring text =
                std::wstring(rotated ? L"Delivery key rotated (envelopes sealed to the previous key are accepted "
                                       L"until it is retired): "
                                     : L"Previous delivery key retired (envelopes sealed to it are no longer "
                                       L"accepted): ") +
                L"op=" + OpName(op) + L" result=OK service=" + Quoted(service) + L" action=" +
                (rotated ? L"rotated" : L"retired") + L" delivery_key_id=" + Hex(deliveryKeyId, 32);
            if (previous != nullptr) {
                text += L" previous_delivery_key_id=" + Hex(previous, 32);
            }
            Write(EVENTLOG_WARNING_TYPE, kEvtDeliveryKeyChanged, text + L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogEnvelopeWrapped(const std::string &service, const EnvelopeAuditFields &envelope, uint8_t providerType,
                            uint8_t payloadVersion, const uint8_t kekFingerprint[32], const uint8_t *payload,
                            size_t payloadLen) noexcept {
        try {
            Write(EVENTLOG_INFORMATION_TYPE, kEvtDekWrappedFromEnvelope,
                  L"DEK wrapped from an envelope: op=" + std::wstring(OpName(AuditOp::WrapEnvelope)) +
                  L" result=OK service=" + Quoted(service) + L" delivery=envelope " + EnvelopeFieldsText(envelope) +
                  L" provider=" + ProviderShortName(providerType) + L" payload_version=" +
                  std::to_wstring(payloadVersion) + L" kek_fingerprint=" + Hex(kekFingerprint, kFingerprintLen) +
                  L" payload_sha256=" + Sha256Hex(payload, payloadLen) + DekCreatedAtField(payload, payloadLen) +
                  L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    bool IsEnvelopeReason(int32_t code) noexcept {
        switch (code) {
            case HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND:
            case HKDFGUARD_ERR_ENVELOPE_MALFORMED:
            case HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE:
            case HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET:
            case HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY:
            case HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED:
            case HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID:
            case HKDFGUARD_ERR_ENVELOPE_EXPIRED:
            case HKDFGUARD_ERR_ENVELOPE_REPLAYED:
            case HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED:
                return true;
            default:
                return false;
        }
    }

    void LogSealedSecretWrapped(const std::string &service, const std::string &secretName,
                                const EnvelopeAuditFields &sealed, uint8_t providerType, uint8_t payloadVersion,
                                const uint8_t kekFingerprint[32], const uint8_t *payload, size_t payloadLen) noexcept {
        try {
            Write(EVENTLOG_INFORMATION_TYPE, kEvtSecretWrappedFromSealed,
                  L"Secret wrapped from a sealed secret: op=" + std::wstring(OpName(AuditOp::ProtectEnvelope)) +
                  L" result=OK service=" + Quoted(service) + L" secret=" + Quoted(secretName) +
                  L" delivery=envelope " + EnvelopeFieldsText(sealed) + L" provider=" +
                  ProviderShortName(providerType) + L" payload_version=" + std::to_wstring(payloadVersion) +
                  L" kek_fingerprint=" + Hex(kekFingerprint, kFingerprintLen) + L" payload_sha256=" +
                  Sha256Hex(payload, payloadLen) + DekCreatedAtField(payload, payloadLen) + L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogDeliveryNotRecorded(const std::string &service, const std::string &secretName,
                                const EnvelopeAuditFields &envelope, uint8_t providerType, uint8_t payloadVersion,
                                const uint8_t kekFingerprint[32], const uint8_t *payload, size_t payloadLen) noexcept {
        try {
            const bool secret = !secretName.empty();
            Write(EVENTLOG_WARNING_TYPE, kEvtDeliveryNotRecorded,
                  std::wstring(secret ? L"Secret decrypted from a sealed secret and wrapped"
                                      : L"DEK decrypted from an envelope and wrapped") +
                      L", but the delivery was not recorded (the command failed or stopped before step 11; the "
                      L"output may or may not have been written, and the same " +
                      (secret ? L"sealed secret" : L"envelope") + L" may be delivered again): op=" +
                      OpName(secret ? AuditOp::ProtectEnvelope : AuditOp::WrapEnvelope) +
                      L" result=NOT_RECORDED service=" + Quoted(service) +
                      (secret ? L" secret=" + Quoted(secretName) : std::wstring()) + L" delivery=envelope " +
                      EnvelopeFieldsText(envelope) + L" provider=" + ProviderShortName(providerType) +
                      L" payload_version=" + std::to_wstring(payloadVersion) + L" kek_fingerprint=" +
                      Hex(kekFingerprint, kFingerprintLen) + L" payload_sha256=" + Sha256Hex(payload, payloadLen) +
                      L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    namespace {
    // Event 2012, for either format. `subject` is what was asked for
    // (service=, and secret= for a sealed secret); throws what building a
    // string can.
    void WriteDeliveryRefused(AuditOp op, const std::wstring &subject, int32_t reason,
                              const EnvelopeAuditFields *envelope) {
            const bool secret = op == AuditOp::ProtectEnvelope;
            WORD type = EVENTLOG_WARNING_TYPE;
            const wchar_t *meaning = L"it could not be accepted";
            // What the refusal left untouched. Most come before step 8, which
            // is the first to use a secret; the two below come after it, and
            // say so (remediation DEL-7).
            const wchar_t *outcome = L"nothing was unwrapped or written";
            switch (reason) {
                case HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED:
                    type = EVENTLOG_ERROR_TYPE;
                    meaning = L"its signer is not pinned for this service in the policy";
                    break;
                case HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID:
                    type = EVENTLOG_ERROR_TYPE;
                    meaning = L"its signature does not verify";
                    break;
                case HKDFGUARD_ERR_ENVELOPE_REPLAYED:
                    type = EVENTLOG_ERROR_TYPE;
                    meaning = L"it was accepted before, or is older than one that was";
                    break;
                case HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED:
                    type = EVENTLOG_ERROR_TYPE;
                    meaning = secret ? L"its secret failed authentication after decapsulation"
                                     : L"its DEK failed authentication after decapsulation";
                    outcome = L"the delivery key was unsealed and used to decapsulate it, but nothing was decrypted, "
                              L"wrapped or written";
                    break;
                case HKDFGUARD_ERR_ENVELOPE_MALFORMED:
                    meaning = L"it is not one this version understands";
                    // With its fields parsed, the only refusal left under this
                    // reason is a sealed secret whose decrypted content is not
                    // a padded secret (step 9).
                    if (envelope != nullptr) {
                        outcome = L"it was decrypted and the content wiped; nothing was wrapped or written";
                    }
                    break;
                case HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE:
                    meaning = L"it was sealed for another service";
                    break;
                case HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET:
                    meaning = L"it was sealed under another secret name";
                    break;
                case HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY:
                    meaning = L"it was sealed to a key that is not this service's current or previous delivery key";
                    break;
                case HKDFGUARD_ERR_ENVELOPE_EXPIRED:
                    meaning = L"it has expired, is not yet valid, or is older than the policy allows";
                    break;
                case HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND:
                    meaning = L"the service has no delivery key on this host";
                    break;
                default:
                    break;
            }
            std::wstring text = (secret ? L"Sealed secret refused (" : L"Envelope refused (") +
                                std::wstring(meaning) + L"; " + outcome + L"): op=" + OpName(op) +
                                L" result=" + CodeName(reason) + L"(" + std::to_wstring(reason) + L") " + subject +
                                L" reason=" + CodeName(reason);
            if (envelope != nullptr) {
                text += L" envelope_service=" + Quoted(envelope->envelope_service);
                if (secret) {
                    text += L" envelope_secret=" + Quoted(envelope->envelope_secret);
                }
                text += L" " + EnvelopeFieldsText(*envelope);
            }
            Write(type, kEvtEnvelopeRefused, text + L".");
    }
    } // namespace

    void LogEnvelopeRefused(const std::string &service, int32_t reason, const EnvelopeAuditFields *envelope) noexcept {
        try {
            WriteDeliveryRefused(AuditOp::WrapEnvelope, L"service=" + Quoted(service), reason, envelope);
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogSealedSecretRefused(const std::string &service, const std::string &secretName, int32_t reason,
                                const EnvelopeAuditFields *sealed) noexcept {
        try {
            WriteDeliveryRefused(AuditOp::ProtectEnvelope,
                                 L"service=" + Quoted(service) + L" secret=" + Quoted(secretName), reason, sealed);
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogPlaintextDeliveryRefused(const std::string &service) noexcept {
        try {
            Write(EVENTLOG_WARNING_TYPE, kEvtPlaintextDeliveryRefused,
                  L"Plaintext DEK delivery refused (the RequireSignedDelivery policy covers this service; the DEK "
                  L"was not read): op=" + std::wstring(OpName(AuditOp::WrapPlaintextRefused)) + L" result=" +
                  CodeName(HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED) + L"(" +
                  std::to_wstring(HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED) + L") service=" + Quoted(service) + L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

    void LogPlaintextSecretRefused(const std::string &service, const std::string &secretName) noexcept {
        try {
            Write(EVENTLOG_WARNING_TYPE, kEvtPlaintextDeliveryRefused,
                  L"Plaintext secret refused (the DeliveryRequireSignedSecrets policy covers this service; the "
                  L"secret was not read): op=" + std::wstring(OpName(AuditOp::ProtectPlaintextRefused)) +
                  L" result=" + CodeName(HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED) + L"(" +
                  std::to_wstring(HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED) + L") service=" + Quoted(service) +
                  L" secret=" + Quoted(secretName) + L".");
        } catch (...) {
            // best-effort: logging must never affect the operation being logged.
        }
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestEventCapture(bool capture) noexcept {
        const std::scoped_lock lock(g_capture_lock);
        g_capturing = capture;
        Captured().clear();
    }

    std::vector<CapturedEvent> TestCapturedEvents() {
        const std::scoped_lock lock(g_capture_lock);
        return Captured();
    }
#endif
} // namespace hkdfguard

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(event_log)
#endif
