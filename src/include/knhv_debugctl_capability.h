#pragma once

#include "knhv_abi.h"

namespace knhv {

constexpr u64 kNativeDebugctlBusLock = 1ULL << 2;

template <typename Cpuid>
u64 CaptureNativeDebugctlMask(Cpuid& cpuid, u64 baseline) {
    u32 registers[4]{};
    cpuid(0, 0, registers);
    if (registers[0] < 7) return baseline & ~kNativeDebugctlBusLock;
    cpuid(7, 0, registers);
    return (registers[2] & (1U << 24)) != 0 ? baseline : baseline & ~kNativeDebugctlBusLock;
}

}  // namespace knhv
