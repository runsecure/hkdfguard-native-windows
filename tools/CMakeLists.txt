# hkdfguard-cli (built as hkdfguard.exe): the command-line tool that
# provisions KEKs, wraps a caller-supplied DEK and writes it to a file, and
# inspects and retires KEKs, and decrypts a value. Provisioning, wrapping and
# decrypting go through
# HkdfGuard.dll's public C ABI (include/hkdfguard.h) only. The hkdfguard
# target supplies include/.
#
# retire and status need more than the ABI: one provider's key, and a
# delete, which the DLL deliberately doesn't offer. For a payload version 1
# KEK the tool opens the persisted key with NCrypt itself. A payload version
# 2 KEK has no public key - its fingerprint is a PRF output of the KEK,
# an HMAC computed by the TPM or the Software KSP - so for it the tool
# compiles the library's own version 2 key code
# (kek_v2.cpp and what it uses) rather than a second copy of it. Apart from
# the strict base64 codec (decrypt's --base64 output), nothing else from
# src/ is compiled in; and none of this is in the DLL that
# applications load, so the library itself still can't delete a key.
add_executable(hkdfguard-cli
    hkdfguard_cli.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/kek_v2.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/sp800_108.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/key_acl.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/policy.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/event_log.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/wire_format.cpp
    # decrypt --base64: the library's own strict codec, not a second copy.
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/base64_strict.cpp
    # Envelope delivery (docs/specs/dek-delivery-v1.md): the host side -
    # the delivery key, the delivery policy, the checks before any secret
    # is touched, the replay state - and the pipeline side (seal-dek,
    # attach-signature, signer-key). Here and in the tests only, never in
    # HkdfGuard.dll: no C function delivers an envelope (ADR-0004 R2).
    # wrap_core.cpp is the one wrap a plaintext DEK takes too, inside the
    # DLL; it brings the version 1 key code with it.
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/delivery_crypto.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/delivery_format.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/delivery_host.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/delivery_policy.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/delivery_seal.cpp
    # setup-delivery-dirs: the installer's set-up of the delivery directory.
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/delivery_setup.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/delivery_store.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/wrap_core.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/aes_gcm.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/ecdh_hkdf.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/hash_to_curve.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/kek_store.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/key_file.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/secure_pages.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/service_name.cpp
    # rewrap (ADR-0005 decision 11): the library's own re-wrap, so event
    # 1016 can name the key file, with the reveal and the age limits it
    # runs. wall_clock.cpp also stamps every DEK an envelope delivers.
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/wall_clock.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/dek_age.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/reveal_core.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/rewrap.cpp
)
# The src/ files above are linted in HkdfGuard.dll's build (see
# HKDFGUARD_CLANG_TIDY); this directory's copies need not be again.
file(GLOB HKDFGUARD_SRC_COPIES ${CMAKE_CURRENT_SOURCE_DIR}/../src/*.cpp)
set_source_files_properties(${HKDFGUARD_SRC_COPIES} PROPERTIES SKIP_LINTING ON)
# shell32 and ole32: the delivery directory's default, under the Program
# Files known folder (SHGetKnownFolderPath, CoTaskMemFree). wer.lib: the
# copy of secure_pages.cpp (WerRegisterExcludedMemoryBlock), as the DLL
# links it; HkdfGuard's PRIVATE libraries don't reach this target.
target_link_libraries(hkdfguard-cli PRIVATE hkdfguard bcrypt.lib ncrypt.lib advapi32.lib ntdll.lib
    netapi32.lib shell32.lib ole32.lib wer.lib)
# src/ for no_follow_open.h and dacl_walk.h - header-only and exception-free:
# the path walk that never follows a link and the ACE walk behind every
# owner/DACL trust check, which the wrapped-key and --dek-file paths must use
# exactly as hkdfguard_open_file does - for key_acl.h, so --group refuses
# exactly the over-broad and non-local groups the library refuses as
# key-use groups, and for the version 2 key code's headers.
target_include_directories(hkdfguard-cli PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../src)
# The version 2 sources expect the wide (UTF-16) Windows APIs, as the DLL
# builds them.
target_compile_definitions(hkdfguard-cli PRIVATE UNICODE _UNICODE)

# The executable is hkdfguard.exe. The CMake *target* can't share that name:
# "hkdfguard" is already the DLL's target (output HkdfGuard.dll), so the
# target is hkdfguard-cli and only its output file is renamed.
set_target_properties(hkdfguard-cli PROPERTIES OUTPUT_NAME "hkdfguard")

# The same version resource as the DLL (see the root CMakeLists.txt).
hkdfguard_add_version_resource(hkdfguard-cli "HkdfGuard provisioning tool" "hkdfguard.exe" VFT_APP)

# Same hardening as the DLL (see hkdfguard_apply_hardening in the root
# CMakeLists.txt): this tool runs elevated and handles the plaintext DEK.
hkdfguard_apply_hardening(hkdfguard-cli)

# Its static imports load from its own folder (HkdfGuard.dll) and System32
# only (LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32),
# never from the current folder or PATH: it runs elevated and as SYSTEM,
# often from a folder others can write (remediation CLI-7). wmain then
# restricts later loads to System32. Not for an ASan build, whose binaries
# import the ASan runtime from the toolset's folder. scripts/Build-Dist.ps1
# checks the released tool carries it.
if(MSVC AND NOT HKDFGUARD_ENABLE_ASAN)
    target_link_options(hkdfguard-cli PRIVATE /DEPENDENTLOADFLAG:0xA00)
    # So, as in a release, HkdfGuard.dll sits beside the tool in the build
    # tree: the tool no longer finds it on PATH.
    add_custom_command(TARGET hkdfguard-cli POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_FILE:hkdfguard> $<TARGET_FILE_DIR:hkdfguard-cli>
        VERBATIM)
endif()
