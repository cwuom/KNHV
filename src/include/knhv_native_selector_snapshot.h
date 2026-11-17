#pragma once

#include <cstdint>

namespace knhv {

// diagnostic evidence only; matching selectors do not prove safe restoration
struct NativeSelectorSnapshot {
    std::uint64_t GuestLow;
    std::uint64_t GuestHigh;
    std::uint32_t MismatchMask;
    std::uint32_t InvalidWidthMask;
};

inline NativeSelectorSnapshot CaptureNativeSelectorSnapshot(
    const std::uint64_t (&guest)[8], std::uint64_t hostLow,
    std::uint64_t hostHigh) {
    NativeSelectorSnapshot result{};
    for (unsigned index = 0; index < 8; ++index) {
        const unsigned shift = (index % 4) * 16;
        const std::uint64_t packed = (guest[index] & 0xFFFFULL) << shift;
        const std::uint64_t host = index < 4 ? hostLow : hostHigh;
        if (index < 4) result.GuestLow |= packed;
        else result.GuestHigh |= packed;
        if (guest[index] != ((host >> shift) & 0xFFFFULL)) {
            result.MismatchMask |= 1U << index;
        }
        if (guest[index] > 0xFFFFULL) {
            result.InvalidWidthMask |= 1U << index;
        }
    }
    return result;
}

}  // namespace knhv
