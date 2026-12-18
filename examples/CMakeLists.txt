# Example programs, built with the project so they keep compiling against the
# current header. They are not tests (each needs a provisioned KEK and a key
# file) and are not installed.

# encrypt_decrypt.cpp: hkdfguard_encrypt / hkdfguard_decrypt through the C
# ABI, with the DLL loaded by full path. It doesn't link HkdfGuard.lib.
add_executable(example_encrypt_decrypt encrypt_decrypt.cpp)
target_include_directories(example_encrypt_decrypt PRIVATE ${PROJECT_SOURCE_DIR}/include)
hkdfguard_apply_warnings(example_encrypt_decrypt)

# wrapped_key.cpp: hkdfguard_encrypt_wrapped / hkdfguard_decrypt_wrapped /
# hkdfguard_wrapped_key_release with a payload held in memory (ADR-0005).
add_executable(example_wrapped_key wrapped_key.cpp)
target_include_directories(example_wrapped_key PRIVATE ${PROJECT_SOURCE_DIR}/include)
hkdfguard_apply_warnings(example_wrapped_key)
