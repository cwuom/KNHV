#pragma once

#include "knhv_nested.h"
#include "knhv_vmx_probe_guest.h"
#include "knhv_vmx_probe_preflight.h"

namespace knhv {

constexpr u32 kNativeL2GuestFieldCount = 54;
constexpr u64 kNativeL2LaunchRip = kVmxProbeCodeGpa;
constexpr u64 kNativeL2ResumeRip = kVmxProbeCodeGpa + 12U;

struct NativeL2VmcsField {
    u32 field;
    u64 value;
};

struct NativeL2GuestPlan {
    GuestAddressSpace hardware_space{};
    NativeL2VmcsField fields[kNativeL2GuestFieldCount]{};
    u32 count = 0;
};

bool BuildNativeL2GuestPlan(const VmxProbeCapabilityObservation& observation,
                           const VmxProbeEptIdentity& identity,
                           const GuestAddressSpace& source_space,
                           const VmxProbeGuestPageTables& guest_tables,
                           u64 entry_rip, u64 native_pat, NativeL2GuestPlan& plan);

}  // namespace knhv
