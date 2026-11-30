#pragma once

#include <cstddef>
#include "knhv_abi.h"

namespace knhv {
constexpr u64 kNativeLaunchMinimumStack = 0x3B0;
constexpr u64 kNativeLaunchStackBudget = 0x2000;
struct NativeLaunchStackGuard {
    u64 epoch = 0, low = 0, high = 0, required_bytes = 0;
};
static_assert(sizeof(NativeLaunchStackGuard) == 0x20);
static_assert(offsetof(NativeLaunchStackGuard, low) == 8);
static_assert(offsetof(NativeLaunchStackGuard, high) == 0x10);
static_assert(offsetof(NativeLaunchStackGuard, required_bytes) == 0x18);

inline bool IsNativeLaunchStackEntry(const NativeLaunchStackGuard& guard, u64 epoch, u64 rsp) {
    return epoch != 0 && epoch == guard.epoch && (rsp & 0xFU) == 8 &&
        guard.required_bytes >= kNativeLaunchMinimumStack && rsp >= guard.required_bytes &&
        rsp - guard.required_bytes >= guard.low && rsp <= ~u64{0} - 8 && rsp + 8 <= guard.high;
}
}  // namespace knhv
