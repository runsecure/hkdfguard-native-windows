# Agent brief: implement encrypt and decrypt (ADR-0003) in hkdfguard-native-windows

You are implementing a new feature in this repository (C++20, MSVC, CMake + Ninja; one
DLL, `HkdfGuard.dll`, with its C ABI in `include/hkdfguard.h`, and the CLI
`hkdfguard.exe`). **Linux is the reference implementation and has landed first.** Its
header is the source of record for every new constant and error code; this repository
copies them exactly.

The C ABI gains exactly two functions, `hkdfguard_encrypt` and `hkdfguard_decrypt`. Each
takes a service and a key file path; the library keeps one implicit session per (caller
identity, service, path), holding that key file's DEK in locked memory. There are no
handles and no other new exports.

This brief covers **milestone 1**: everything except the VBS enclave (spec §7.5). In
milestone 1, `SessionUseVbsEnclave = 1` fails closed (see "Policy" below). The enclave is
milestone 2 and gets its own brief once spec §14's open questions 1 and 2 are answered.

## Read these first, in order

1. `docs/specs/aead-sessions-v1.md`: **the spec. It is normative.** Every MUST in it is
   a requirement of this task. When this brief and the spec disagree, the spec wins.
   Stop and report the conflict. It is a byte-identical copy of
   `hkdfguard-native-linux/docs/specs/aead-sessions-v1.md`: never edit it here. If it
   needs to change, say so; the Linux copy changes first and is copied back.
2. `docs/adr/0003-native-aead-sessions.md`: why this exists. Decisions 9 (caller
   identity) and 10 (unloading) matter more on Windows than anywhere else. Also a
   byte-identical copy of the Linux file.
3. `docs/specs/aead-sessions-v1-vectors.json` (and its generator `.mjs`): the
   known-answer vectors. **Never edit the vectors to make a test pass.**
4. The Linux implementation, as a worked example of the spec (not as code to port line
   by line): `hkdfguard-native-linux/src/aead/` (`cache.rs`, `refresh.rs`, `slab.rs`,
   `keys.rs`, `format.rs`, `mod.rs`), `src/secure_pages.rs`, and its brief
   `docs/agents/aead-sessions-linux.md`. Where Linux resolved an ambiguity in the spec,
   follow its resolution unless Windows has a reason not to, and say so in the PR.
5. Existing code in this repository you will reuse or imitate:
   - `src/hkdfguard.cpp`: the export pattern. Every export is
     `extern "C" HKDFGUARD_API`, validates `out_len` first, captures `capacity`, has a
     `fail` lambda that zeroes the caller's whole declared buffer, and catches
     `HkdfGuardError` and `...` so no exception crosses the ABI.
     `hkdfguard_unwrap_dek` is the model for decrypt, and its body is the reveal you will
     refactor (step 2 below). `NormalizeService` and `ServiceToWide` are the service
     helpers to reuse.
   - `src/key_file.h/.cpp`: `ReadWrappedKeyFile`, the checks behind
     `hkdfguard_open_file`, and `KeyFilePathToWide`, whose rules define a valid key file
     path (spec §4.4 step 3). Sessions read key files through the same code, with the
     same codes and audit records.
   - `src/kek_v2.h/.cpp`: `V2Kek::WrappingKey` (TPM: `NCryptSignHash`; software KSP:
     `NCryptKeyDerivation`, `KspDerive`), `OpenV2KekForUnwrap`.
   - `src/ecdh_hkdf.h/.cpp` and `src/kek_store.h/.cpp`: version 1's
     `DeriveWrappingKey` (ECDH, then the HKDF-SHA512 written here) and
     `OpenKekForUnwrap`.
   - `src/aes_gcm.h/.cpp`: CNG AES-GCM. Today it lets CNG allocate the key object
     (`pbKeyObject = nullptr`); see step 2.
   - `src/sp800_108.h/.cpp`: the SP 800-108 block builder spec §3.2 reuses for
     `K_chacha`.
   - `src/secure_buffer.h`: `SecureBuffer<N>`, `SecureZero`, `ScopedSecureZero`.
   - `src/policy.h/.cpp`: how a registry value is read from
     `HKLM\Software\Policies\HkdfGuard`, with "absent means the default" and "present
     but invalid means `POLICY_INVALID`".
   - `src/event_log.h/.cpp` and `src/event_messages.mc`: `AuditOp`, the event builders,
     and how the User field becomes the impersonated client's.
   - `src/handle_traits.h`: the RAII handle wrappers to extend for new handle types.
   - `src/process_hardening.cpp`: existing `WerRegisterExcludedMemoryBlock` and token
     handling style.
   - `tools/hkdfguard_cli.cpp`: the CLI's parsing rules, `Print`, and the console
     handling.
   - `tests/test_roundtrip.cpp`, `tests/test_v2_kek.cpp`, `tests/test_support.h`
     (`ScopedMachinePolicyDword`), and `HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE`: how tests
     get a KEK and set policy.
   - `tests/fuzz/` and `tests/CMakeLists.txt` (`hkdfguard_add_abi_fuzzer`), and
     `tests/bench_hkdfguard.cpp`.
   - `SecurityAssumptions.md`: the format of a numbered section with "verified how".

## Starting point

Nothing for this feature exists in this repository yet, except the copied ADR, spec and
vectors. The version is 0.9.2 (`CMakeLists.txt`). The branch is `feature/NativeDecrypt`.

## Order of work, and where to stop

Do the work in the numbered order below. **Stop and ask the user for review after
step 2** (the header and the reveal-path refactor): step 2 changes the code under the
existing `hkdfguard_unwrap_dek`, and the user wants to see that before anything is built
on it. Report what changed, the equivalence test results, and anything you had to decide.

## What to build

### 1. Header, version and constants

- Copy into `include/hkdfguard.h`, from `hkdfguard-native-linux/include/hkdfguard.h`,
  exactly: the band comment (`-112 .. -127`), the seven error codes and the reserved
  line, the `HKDFGUARD_AEAD_*` constants and `HKDFGUARD_AEAD_VALUE_LEN`, and both
  function declarations with `HKDFGUARD_API`. Bring over the doc comments, adapting
  only what is platform-specific (registry policy names instead of `[session]` keys,
  event log instead of syslog, no fork, Windows memory-protection bits).
- Add a test that checks each new constant's value against the spec's §4.1 and §4.2
  table, and that `HKDFGUARD_AEAD_VALUE_LEN(n)` equals the strict encoder's output length
  for every n in 0..=1000 and at `HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN`, whose value plus NUL
  fits an `int` while one byte more does not.
- Bump `project(... VERSION 0.9.3 ...)` in `CMakeLists.txt`; `version.rc.in` and the MSI
  take it from there. There is no `.def` file: exports come from `HKDFGUARD_API`.
  Confirm with `dumpbin /exports` that exactly the two new names were added.

### 2. The protected reveal path (spec §7.4), shared with unwrap

This is the riskiest step, and the one to stop after.

- **Protected pages first.** Add `src/secure_pages.h/.cpp`: `VirtualAlloc` reserves a
  region with a `PAGE_NOACCESS` guard page each side, commits the inner pages
  `PAGE_READWRITE`, `VirtualLock`s them, and registers them with
  `WerRegisterExcludedMemoryBlock`. Release is `SecureZeroMemory`, `VirtualUnlock`,
  `WerUnregisterExcludedMemoryBlock`, `VirtualFree`. Report which of these succeeded as
  the §10 `memory_protection` bits (locked 0x01, no-dump 0x02, guard pages 0x10; never
  0x04 or 0x08 in milestone 1). Never call `SetProcessWorkingSetSize`. A test seam makes
  `VirtualLock` fail.
- **One core for both callers.** Factor the body of `hkdfguard_unwrap_dek` after its
  argument checks into an `UnwrapCore(service, payload, Staging&, out_dek)` that runs
  every check in the same order with the same codes. `hkdfguard_unwrap_dek` calls it
  with a stack-backed staging area and writes the DEK to the caller's `out`, exactly as
  today. Sessions call it with staging in the protected slab. Add a test that feeds both
  paths the same corpus of good and bad payloads (both versions, every provider the test
  build has, wrong service, wrong fingerprint, tampered tag, wrong version) and gets
  identical codes and DEKs.
- **What `Staging` holds**, all inside the slab for sessions: `K_wrap`; version 1's
  shared secret `Z`, PRK, and HKDF `T1`; the HMAC hash objects of the v1 HKDF (today
  `std::vector` on the heap in `ecdh_hkdf.cpp`; pass `BCryptCreateHash` a buffer in
  staging instead, sized from `BCRYPT_OBJECT_LENGTH`); the unwrap AES-GCM key object
  (`BCryptGenerateSymmetricKey` with `pbKeyObject` in staging, sized from
  `BCRYPT_OBJECT_LENGTH`); and the DEK being decrypted.
- **Change the producers, not just their callers.** `V2Kek::WrappingKey` and
  `DeriveWrappingKey` take a `SecureBuffer<32>&` today; give them a
  `std::span<uint8_t, 32>` output (keep a thin `SecureBuffer` overload if that keeps
  unwrap's code simple). `NCryptSignHash`, `NCryptKeyDerivation` and `NCryptDeriveKey`
  already write into caller-supplied buffers, so this is mostly plumbing.
- **The probe.** Add the reveal-path probe (spec §11.3): in test builds
  (`HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE`), record the address and length of every
  buffer that held `K_wrap`, `Z`, the PRK, the DEK or a key object during a reveal; in
  other builds it compiles to nothing. The tests in spec §11.2 "Reveal path" assert
  that every recorded range lies inside the slab.
- **Uncontrolled copies.** List them for the README's "Encrypt and decrypt: reveal
  path" table (spec §7.4 names the TPM provider and TBS buffers, and the software KSP's
  round trip to `lsass` and its RPC buffers). Record anything else you find, such as a
  CNG call that still allocates internally.

### 3. Module layout (suggested; keep files focused)

| File | Contents |
|---|---|
| `src/secure_pages.h/.cpp` | Protected pages (step 2). |
| `src/reveal_core.h/.cpp` | `UnwrapCore` and `Staging` (step 2). |
| `src/base64_strict.h/.cpp` | Strict, padded, standard base64 encode and decode (spec §3.4). |
| `src/aead_format.h/.cpp` | §3: `K_chacha`, seal and open with CNG, the test-only nonce seam. |
| `src/aead_identity.h/.cpp` | The caller identity of spec §5.1 and the duplicated token. |
| `src/aead_slab.h/.cpp` | Key slots (active and staging regions) and the key-object chunks. |
| `src/aead_keys.h/.cpp` | `process_key`, the commitment, the budget registry (§8). |
| `src/aead_cache.h/.cpp` | The session cache, find-or-open with single-flight, idle eviction. |
| `src/aead_refresh.h/.cpp` | Threadpool timers, attempts, the state machine (§5.4). |
| `src/aead.cpp` | `EncryptImpl` / `DecryptImpl`: the normative check order of spec §4.4. |
| `src/hkdfguard.cpp` | The two `extern "C"` exports, wrapped like the others. |

Add each file to `add_library(hkdfguard ...)` and, where the fuzz ABI library needs it,
to `hkdfguard_fuzz_abi` in `tests/CMakeLists.txt`.

Key points the spec leaves to you, decided here:

- **Base64.** Windows has no strict decoder: `CryptStringToBinaryA` accepts whitespace
  and other leniencies the spec forbids. Write a small codec in `base64_strict.cpp`
  that refuses everything spec §3.4 lists, and make the decoder constant-time over the
  text, reusing the branch-free character classification in `key_file.cpp`'s
  `CtBase64` (share it rather than copy it). Base64 is an encoding, not a cryptographic
  primitive, so this does not need the spec §4.6 approval. Test it against every
  `invalid[]` vector and a table of edge cases.
- **The ciphers.** AES-256-GCM through `BCRYPT_AES_ALGORITHM` with
  `BCRYPT_CHAIN_MODE_GCM`, as `aes_gcm.cpp` does. ChaCha20-Poly1305 through CNG's
  `BCRYPT_CHACHA20_POLY1305_ALGORITHM` provider; if the SDK in use lacks the macro,
  stop and report rather than hard-coding a name. Open both providers once per process.
  `K_chacha` is HMAC-SHA-256 with `BCRYPT_HMAC_SHA256_ALG_HANDLE`, its hash object in
  staging, over the block from `sp800_108.h` with label `hkdfguard-aead-v1` and context
  `0x02`; check the 27-byte input against `chachapoly_key.kdf_input`.
- **Key handles and their pool (spec §6.2).** Look for Microsoft documentation that
  concurrent `BCryptEncrypt`/`BCryptDecrypt` on one authenticated-mode key handle is
  safe. Unless you find and cite it, pool: up to 4 handles per algorithm per session,
  created lazily, each key object in locked memory; a call that finds none free waits.
  A refresh builds the new pool in staging before the swap and destroys the old pool
  (`BCryptDestroyKey`, then wipe its key-object memory) after.
- **Encrypt.** `BCryptGenRandom` (`BCRYPT_USE_SYSTEM_PREFERRED_RNG`) for the nonce, then
  `BCryptEncrypt` from the caller's plaintext straight into a ciphertext buffer, then
  base64 into `out`. The ciphertext is not secret, so an ordinary heap buffer is fine;
  no copy of the plaintext is ever made.
- **Decrypt.** Decode and length-check the value before touching the session (spec
  §4.4), into an ordinary buffer (it is ciphertext). Then `BCryptDecrypt` straight into
  `out`. CNG may write plaintext before it reports a tag mismatch (see `aes_gcm.cpp`),
  so on any failure zero `out`'s whole declared capacity, exactly as unwrap's `fail`
  does. Record in the README that CNG offers no verify-before-decrypt mode.
- **Reading the key file.** Extend `ReadWrappedKeyFile` (or add a sibling) so it also
  returns the file's identity: `GetFileInformationByHandleEx(FileIdInfo)` on the handle
  the payload was read through, giving the volume serial number and the 128-bit file
  ID (spec §5.2 step 3.7). Do not open the file a second time to get it. Audit refusals
  exactly as `hkdfguard_open_file` does, with the session's op.
- **The cache.** A `std::shared_mutex` (or `SRWLOCK`) around an `unordered_map` keyed by
  the bytes of (identity, normalized service, path as passed), plus a per-key "opening"
  entry so concurrent first calls open once (spec §5.2). Each session has its own
  `SRWLOCK` around its key state: encrypt and decrypt take it shared; a refresh swap, a
  suspension or an end takes it exclusive. Nothing process-wide is held across a cipher
  call. `last_used` is an atomic. The hit path must not allocate: build the lookup key
  in a fixed stack buffer (identity, service and path all have known maximum sizes) and
  use heterogeneous lookup.
- **Caller identity (spec §5.1).** On every call: `OpenThreadToken(GetCurrentThread(),
  TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, ...)`, falling back to the process token on
  `ERROR_NO_TOKEN`, then `GetTokenInformation` for `TokenStatistics`
  (`AuthenticationId`), `TokenUser`, `TokenIntegrityLevel` and `TokenIsAppContainer`,
  and `IsTokenRestricted`. Any other failure is `INTERNAL_ERROR` and opens nothing. At
  open, `DuplicateTokenEx(..., SecurityImpersonation, TokenImpersonation, ...)` for the
  refresher; failure is `KEK_ACCESS_DENIED` (spec §5.2 step 3.8). Measure the per-call
  cost in the benchmark. If it breaks the 1.5× budget of spec §11.6, report it before
  you add any caching of identity.
- **The refresher (spec §5.9).** One threadpool timer per session, in a private
  callback environment (`InitializeThreadpoolEnvironment`,
  `SetThreadpoolCallbackLibrary` with this DLL's `HMODULE`). The timer callback only
  schedules: attempts go to `TrySubmitThreadpoolCallback`. An attempt impersonates the
  session's token with `SetThreadToken(nullptr, token)` and reverts with
  `SetThreadToken(nullptr, nullptr)` through an RAII guard, on every path, exceptions
  included. A failure to impersonate is a failed attempt (`KEK_ACCESS_DENIED`).
  Ending a session is `SetThreadpoolTimer(timer, nullptr, 0, 0)`, then
  `WaitForThreadpoolTimerCallbacks(timer, TRUE)`, then `CloseThreadpoolTimer`, and is
  **never** done from inside a timer or work callback: an idle eviction or a key-file
  change found in a callback is handed to the next caller or to a separate work item.
- **Unloading (spec §5.10).** When the first session in the process opens, pin the DLL
  with `GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
  GET_MODULE_HANDLE_EX_FLAG_PIN, ...)` on an address inside it. A failure is
  `INTERNAL_ERROR` and opens nothing. Add no `DllMain` work: never wait for threadpool
  work under the loader lock.
- **The clock.** `QueryInterruptTime` (counts sleep). **Not**
  `QueryUnbiasedInterruptTime`. Behind a test seam.
- **The slab (spec §7.2, §7.4).** Key slots (two regions each, at the 64-session
  ceiling) in one `secure_pages` region. The CNG key objects of the pools grow in
  additional locked chunks as sessions open, rather than being reserved for 64 sessions
  up front. A chunk that can't be locked follows `SessionRequireLockedMemory`: refuse
  with `MEMORY_PROTECTION_FAILED`, or open unlocked and write 1012 once per process.
  `process_key` and the budget key live in the slab too.
- **Policy (spec §9).** Add the seven `Session*` values to `policy.h/.cpp`, read like
  the existing ones: absent means the default; present with the wrong type or out of
  range, or `SessionMaxRefreshFailures = 0` without `SessionAllowFailOpen = 1`, is
  `POLICY_INVALID`. Confirm that absent-key behaviour matches the existing values and
  document it (spec §9 requires this). **`SessionUseVbsEnclave = 1` in milestone 1:**
  every open fails with `MEMORY_PROTECTION_FAILED` and event 2005 says that this build
  has no enclave support. Never fall back silently.
- **Audit (spec §10).** Add `AuditOp::Encrypt`, `Decrypt` and `SessionRefresh` (named
  `hkdfguard_encrypt`, `hkdfguard_decrypt`, `session_refresh`), messages 1008–1012 and
  2009–2011 in `event_messages.mc`, and builders with the fields of spec §10. Refresh
  failures are logged while the attempt is impersonating, so the event's User field is
  the session's opener. Implement 2011's rate limit per session. Extend the existing
  test that checks code → event ID mappings.

### 3b. CLI: `hkdfguard decrypt` (spec §15)

Do this after the exports work. In `tools/hkdfguard_cli.cpp`, add a fifth subcommand
following the existing four's parsing rules (every flag once, no value starting with
`-`, unknown and other commands' flags refused with a message naming `decrypt`).
Update the header comment's subcommand list, the usage text (with an example of
stripping an `enc::v<n>::` prefix in PowerShell) and the "missing subcommand" list.

- Harden first with the strict flag, as `wrap` does, and refuse to run if that fails.
- `--secret-name` arrives as UTF-16: refuse an unpaired surrogate, then convert to UTF-8
  and upper-case ASCII `a`–`z` only (spec §15.3).
- `--value-file`: open without following a reparse point at the final component (reuse
  `no_follow_open.h`), require a regular file, bounded read of at most 1 MiB, strip one
  trailing LF or CRLF. No owner or ACL checks (spec §15.2).
- Call `hkdfguard_decrypt` through the DLL's export, into a buffer in locked memory
  (`VirtualAlloc` + `VirtualLock`), and wipe it, the value and the AAD on every exit.
- Output (spec §15.5): when stdout is a console, text mode converts to UTF-16 and uses
  `WriteConsoleW`; otherwise it writes UTF-8 bytes. `--raw` and `--base64` set
  `_setmode(_fileno(stdout), _O_BINARY)`. The terminal-safety rule applies when stdout
  is a console.
- Tests: extend `tests/test_cli_v2.ps1` (or add `tests/test_cli_decrypt.ps1` registered
  in `tests/CMakeLists.txt`) with every spec §15.8 case, driven from the vectors' `cli`
  section. For the terminal test use ConPTY if you can drive it from the test, or skip
  with a recorded reason. Windows has no CLI argument fuzzer today: add one for the
  `decrypt` flags if it fits the fuzz layout, or record why not.
- Docs: the README "Command-line tool" section gains "Decrypting a value". It warns that
  assigning the output to a variable, and above all an environment variable, hands the
  secret to child processes, so piping `--raw` into the consumer is preferred.

### 4. Tests

Implement every item of spec §11 that applies to Windows. Put the ABI tests in a new
`tests/test_aead.cpp` (built with `HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE`, registered
with `add_test`), split further if it grows large. Specifically:

- Known answers (§11.1): wrap the vector DEK with `hkdfguard_wrap_dek` under a test
  service using the test policy override's KEK, write it where the security model
  trusts it (as the existing tests do), then run every `valid[]` and `invalid[]` case.
- Every behaviour test of §11.2, with the Windows specifics:
  - revocation: delete the test KEK through the test policy override; after
    R × (F + 1), encrypt returns `SESSION_SUSPENDED`;
  - memory protection: 1008's `memory_protection` has locked, no-dump and guard pages;
    a `VirtualLock` failure (seam) gives `MEMORY_PROTECTION_FAILED` by default and
    success plus 1012 with `SessionRequireLockedMemory = 0`;
  - `SessionUseVbsEnclave = 1` fails with `MEMORY_PROTECTION_FAILED` and 2005;
  - caller identity: a thread impersonating a restricted token
    (`CreateRestrictedToken`, then `ImpersonateLoggedOnUser`) gets its own session; a
    second local test account where the runner has one; revoking that identity's KEK
    access suspends only its session; an identification-level token fails the open with
    `KEK_ACCESS_DENIED`; pool threads are reverted after every attempt;
  - unloading: `LoadLibraryW`, encrypt, `FreeLibrary`, wait past R: no crash and
    `GetModuleHandleW` still finds the DLL; a process that only wraps and unwraps still
    unloads it;
  - key file identity: a byte-identical replacement (new file ID) ends the session;
  - no fork tests (Windows has no fork).
- Concurrency (§11.2): MSVC has no ThreadSanitizer, so run the concurrency test under
  the existing ASan build (`HKDFGUARD_ENABLE_ASAN`) and say so in the PR.
- Test seams (§11.3) compile only with `HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE`. Add a
  check that the shipped DLL contains none of them (for example, that a seam's export
  or string is absent from a Release build).
- The container suite (`scripts/Test-Containers.ps1`, Server 2022 and 2025) and the
  hardware tests (`scripts/hardware-tests/`, TPM) must run the new tests too.

### 5. Fuzzing

Add `fuzz_decrypt`, `fuzz_encrypt_round_trip` and `fuzz_aead_threads` under
`tests/fuzz/`, registered with `hkdfguard_add_abi_fuzzer`, with seeds generated from the
vectors by `tests/fuzz/Make-AbiSeeds.ps1`, in `Run-Campaign.ps1`, and in
`.github/workflows/fuzz.yml`, the way `fuzz_unwrap_dek` was added. Follow
`fuzz_api_threads.cpp` for the threads target.

### 6. Benchmarks

Add encrypt and decrypt of 64 B, 1 KiB and 64 KiB to `tests/bench_hkdfguard.cpp`, against
CNG plus the base64 codec called directly, and the cost of the first (opening) call per
provider. Include the identity read's per-call cost on its own line.

### 7. Docs

Spec §12, for Windows:

- `README.md`: an "Encrypt and decrypt" section; the "Design" section's statement that
  nothing is cached, narrowed to everything but encrypt and decrypt, with a link to
  ADR-0003; "Encrypt and decrypt: reveal path" (uncontrolled copies, and CNG's lack of
  verify-before-decrypt); the status-code, audit and policy tables; the support matrix
  (Windows 11, Server 2022 and later; Windows 10 as established below).
- `docs/admin-guide.md`: the seven `Session*` values with examples; the locked memory
  one session needs, and how a host raises its minimum working set for the
  `SessionMaxSessions` it sets; impersonating services needing one session per client.
- `SecurityAssumptions.md`: a new numbered section (18) with "verified how" for
  everything in "Establish and record" below.
- An example program, following the repository's existing example conventions.
- ADR-0003 here is a byte-identical copy: do not edit it. When the work merges, tell the
  user so the Linux copy's status can be updated and copied back.

## Establish and record

Each of these is a fact the spec asks the Windows implementation to confirm. Record the
answer, how you established it, and the OS build, in `SecurityAssumptions.md` section 18:

1. ChaCha20-Poly1305 availability on each tested build: Windows 11, Server 2022
   (20348), Server 2025, and Windows 10 22H2 / LTSC 2021 if a host is available (spec
   §4.6). If no Windows 10 host is available, say so.
2. `BCRYPT_OBJECT_LENGTH` for both algorithms, and the locked memory one session needs at
   the pool bound (spec §6.2, §7.2).
3. Whether Microsoft documents concurrent use of one authenticated-mode key handle as
   safe (spec §6.2), with the citation, or that you found no such documentation.
4. That each element of the caller identity changes across the token variants the spec
   names: elevated and filtered admin tokens, restricted tokens, AppContainer tokens,
   and another user (spec §5.1).
5. That absent policy values take their defaults, matching the existing values (spec
   §9).
6. Every copy of `K_wrap` or the DEK outside the slab that you could find (spec §7.4).
7. That the shipped DLL carries no test seams (spec §11.3).

## Rules

- Never weaken an existing check, test or default to make something pass.
  `hkdfguard_unwrap_dek`'s behaviour and tests MUST stay identical after step 2.
- No exception may cross the C ABI: every new export catches `HkdfGuardError` and `...`
  like the existing ones. Threadpool callbacks catch everything too; an exception there
  would terminate the process.
- Every handle (token, timer, key, algorithm, file) is held by an RAII type from
  `handle_traits.h`, extended as needed.
- Every buffer that can hold key material or plaintext is a `SecureBuffer`, a
  `ScopedSecureZero`-guarded buffer, or memory in the slab.
- Keep the comment density and tone of the surrounding code: explain *why*.
- The build stays warning-clean with the project's warning settings, and clean under
  `HKDFGUARD_CLANG_TIDY` (`.clang-tidy`).
- Do not commit to `main` or `develop`. Work on `feature/NativeDecrypt` and do not push
  unless the user asks.

## Definition of done

- [ ] Step 2 was reviewed by the user before step 3 began.
- [ ] All of spec §11 that applies to Windows is implemented and passing.
- [ ] `scripts/Build-Test-Verify.ps1` passes (elevated), Debug and Release.
- [ ] The ASan build of the tests passes.
- [ ] `scripts/Test-Containers.ps1` passes on Server 2022 and Server 2025.
- [ ] The TPM hardware tests pass on at least one physical TPM. Say which.
- [ ] Fuzz smoke runs of the three new targets, at least 10 min each, with no findings.
- [ ] "Establish and record" is complete in `SecurityAssumptions.md` section 18.
- [ ] Docs from spec §12 are updated.
- [ ] `hkdfguard decrypt` passes every spec §15.8 test, including the `cli` vectors.
- [ ] Benchmark numbers (spec §11.6), including the identity read, are in the PR
      description.
- [ ] The PR description lists any spec ambiguity you hit and how you resolved it, and
      anything that should go back into the Linux canonical spec.
