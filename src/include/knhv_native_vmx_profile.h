#pragma once

#include "knhv_native_vmx_msrs.h"

namespace knhv {

constexpr u32 kNativeNestedPinControlMask = 0x0000003FU;
constexpr u32 kNativeNestedPrimaryControlMask = 0xFFD9FFFEU;
constexpr u32 kNativeNestedSecondaryControlMask = 0x061010AAU;
constexpr u32 kNativeNestedEntryControlMask = 0x0010F3FFU;
constexpr u32 kNativeNestedExitControlMask = 0x103FFFFFU;

// projection describes implemented controls, not permission to execute a guest
// source and destination must differ so failure cannot alter the physical bank
bool BuildNativeNestedVmxProfile(const NativeVmxMsrBank& raw, u64 generation,
    u32 logical_index, NativeVmxMsrBank& projected);

}  // namespace knhv
