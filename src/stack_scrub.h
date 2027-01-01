#pragma once

// The "wiped stack" of docs/specs/dek-delivery-v1.md section 7.2 and
// dek-delivery-v1-windows.md section 4: after each call that handled a
// seed, shared secret, K, DEK or signing key, the stack CNG used below the
// caller is overwritten, whether the call succeeded or threw.

#include <windows.h>

#include <cstdint>
#include <exception>
#include <optional>
#include <type_traits>
#include <utility>

namespace hkdfguard::delivery {

    // Overwrites the stack below the caller's frame: what CNG's ML-KEM,
    // ML-DSA, HMAC and AES-GCM left there (on Windows CNG runs on the
    // caller's stack). 4 x 12 KiB, each frame below the last.
    // NOLINTNEXTLINE(misc-no-recursion): recursing is how it reaches further down the stack; `depth` bounds it
    __declspec(noinline) inline void ScrubStack(int depth = 4) {
        volatile uint8_t region[12 * 1024];
        SecureZeroMemory(const_cast<uint8_t *>(region), sizeof(region));
        if (depth > 1) {
            ScrubStack(depth - 1);
        }
        region[0] = 0; // keeps the frame from being folded into the call
    }

    // Runs `f`, the block that handles the secrets (its own SecurePages
    // mapping is destroyed as `f` returns or throws), then scrubs the stack
    // below this frame, on success and on failure alike, and returns f's
    // result or rethrows its exception.
    //
    // Not a destructor: on x64 MSVC an exception's destructors and catch
    // blocks run on stack *below* the throwing frames, which are released
    // only when the catch block ends. A scrub run during unwinding would
    // miss the frames between. So the exception is caught here, the catch
    // block ends, and only then - back at this frame - is the stack
    // scrubbed and the exception rethrown.
    template <typename F>
    decltype(auto) WithStackScrubbed(F &&f) {
        using Result = std::invoke_result_t<F>;
        std::exception_ptr failure;
        if constexpr (std::is_void_v<Result>) {
            try {
                std::forward<F>(f)();
            } catch (...) {
                failure = std::current_exception();
            }
            ScrubStack();
            if (failure) {
                std::rethrow_exception(failure);
            }
        } else {
            std::optional<Result> result;
            try {
                result.emplace(std::forward<F>(f)());
            } catch (...) {
                failure = std::current_exception();
            }
            ScrubStack();
            if (failure) {
                std::rethrow_exception(failure);
            }
            return Result(std::move(*result));
        }
    }

} // namespace hkdfguard::delivery
