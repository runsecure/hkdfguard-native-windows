#pragma once

// HKDFGUARD_TEST_SEAM_MARKER(family): one per source file that has test
// seams (spec section 11.3), placed at file scope inside that file's
// HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE block. It puts the string
// "hkdfguard-test-seam:<family>" into the binary and keeps it there
// (/INCLUDE, so /OPT:REF can't drop it as unreferenced), so a binary
// carries the string exactly when that family's seams were compiled in.
//
// tests/test_no_seams.ps1 and scripts/Build-Dist.ps1 look for it: no
// shipped binary may contain "hkdfguard-test-seam:", and a seam build must
// contain every family's marker, so the search can't pass vacuously.

#ifndef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#error "test_seam_marker.h is for seam builds only"
#endif

#if defined(_M_IX86)
#define HKDFGUARD_TEST_SEAM_SYMBOL_PREFIX "_"
#else
#define HKDFGUARD_TEST_SEAM_SYMBOL_PREFIX ""
#endif

#define HKDFGUARD_TEST_SEAM_MARKER(family)                                         \
    extern "C" const char hkdfguard_test_seam_##family[] =                         \
        "hkdfguard-test-seam:" #family;                                            \
    __pragma(comment(linker, "/INCLUDE:" HKDFGUARD_TEST_SEAM_SYMBOL_PREFIX          \
                             "hkdfguard_test_seam_" #family))
