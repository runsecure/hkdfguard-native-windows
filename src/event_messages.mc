; // Message table for the "hkdfguard-native-windows" Application event log
; // source. Compiled by mc.exe into a resource linked into
; // HkdfGuard.dll (see CMakeLists.txt); the MSI registers
; // that DLL as the source's EventMessageFile so Event Viewer can render
; // these. Every message is just "%1": event_log.cpp builds the full text,
; // and the event *type* passed to ReportEventW sets the level.
; //
; // The IDs here must match the constants in event_log.cpp.
; //   1000-1999  informational / warning: KEK lifecycle
; //   2000-2999  failures

MessageIdTypedef=DWORD
LanguageNames=(English=0x409:MSG00409)

MessageId=1000
SymbolicName=HKDFGUARD_EVT_KEK_CREATED
Language=English
%1
.

MessageId=1001
SymbolicName=HKDFGUARD_EVT_KEK_CREATED_SOFTWARE_FALLBACK
Language=English
%1
.

MessageId=1002
SymbolicName=HKDFGUARD_EVT_DEK_WRAPPED
Language=English
%1
.

MessageId=1003
SymbolicName=HKDFGUARD_EVT_DEK_UNWRAPPED
Language=English
%1
.

; // Written by hkdfguard.exe retire (tools/hkdfguard_cli.cpp), which is the
; // only code that deletes a KEK; the library itself never writes it.
MessageId=1004
SymbolicName=HKDFGUARD_EVT_KEK_RETIRED
Language=English
%1
.

MessageId=1005
SymbolicName=HKDFGUARD_EVT_DEVELOPER_MODE
Language=English
%1
.

; // Encrypt and decrypt sessions (docs/specs/aead-sessions-v1.md section 10).

MessageId=1008
SymbolicName=HKDFGUARD_EVT_SESSION_OPENED
Language=English
%1
.

MessageId=1009
SymbolicName=HKDFGUARD_EVT_SESSION_RESUMED
Language=English
%1
.

MessageId=1010
SymbolicName=HKDFGUARD_EVT_SESSION_FAIL_OPEN
Language=English
%1
.

MessageId=1011
SymbolicName=HKDFGUARD_EVT_ENCRYPTION_BUDGET_WARNING
Language=English
%1
.

MessageId=1012
SymbolicName=HKDFGUARD_EVT_SESSION_MEMORY_UNLOCKED
Language=English
%1
.

MessageId=1013
SymbolicName=HKDFGUARD_EVT_DELIVERY_KEY_CREATED
Language=English
%1
.

MessageId=1014
SymbolicName=HKDFGUARD_EVT_DELIVERY_KEY_CHANGED
Language=English
%1
.

MessageId=1015
SymbolicName=HKDFGUARD_EVT_DEK_WRAPPED_FROM_ENVELOPE
Language=English
%1
.

MessageId=1016
SymbolicName=HKDFGUARD_EVT_DEK_REWRAPPED
Language=English
%1
.

MessageId=1017
SymbolicName=HKDFGUARD_EVT_SECRET_WRAPPED_FROM_SEALED
Language=English
%1
.

MessageId=1018
SymbolicName=HKDFGUARD_EVT_LOWER_PROVIDER_PAYLOAD
Language=English
%1
.

MessageId=2000
SymbolicName=HKDFGUARD_EVT_ACCESS_DENIED
Language=English
%1
.

MessageId=2002
SymbolicName=HKDFGUARD_EVT_KEK_ACL_INVALID
Language=English
%1
.

MessageId=2003
SymbolicName=HKDFGUARD_EVT_INTEGRITY_FAILURE
Language=English
%1
.

MessageId=2004
SymbolicName=HKDFGUARD_EVT_POLICY_INVALID
Language=English
%1
.

MessageId=2005
SymbolicName=HKDFGUARD_EVT_OPERATION_FAILED
Language=English
%1
.

MessageId=2006
SymbolicName=HKDFGUARD_EVT_PLAINTEXT_KEY_FILE
Language=English
%1
.

MessageId=2007
SymbolicName=HKDFGUARD_EVT_SETUP_CALLS_EXCEEDED
Language=English
%1
.

MessageId=2008
SymbolicName=HKDFGUARD_EVT_VERSION2_UNAVAILABLE
Language=English
%1
.

MessageId=2009
SymbolicName=HKDFGUARD_EVT_SESSION_SUSPENDED
Language=English
%1
.

MessageId=2010
SymbolicName=HKDFGUARD_EVT_ENCRYPTION_LIMIT_REACHED
Language=English
%1
.

MessageId=2011
SymbolicName=HKDFGUARD_EVT_DECRYPT_AUTH_FAILURES
Language=English
%1
.

MessageId=2012
SymbolicName=HKDFGUARD_EVT_ENVELOPE_REFUSED
Language=English
%1
.

MessageId=2013
SymbolicName=HKDFGUARD_EVT_PLAINTEXT_DELIVERY_REFUSED
Language=English
%1
.

MessageId=2014
SymbolicName=HKDFGUARD_EVT_DEK_AGE_LIMIT
Language=English
%1
.

MessageId=2015
SymbolicName=HKDFGUARD_EVT_DELIVERY_NOT_RECORDED
Language=English
%1
.
