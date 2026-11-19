#pragma once

#include "knhv_vmx_capability.h"

namespace knhv {

constexpr u32 kVmxPinActivatePreemptionTimer = 1U << 6U;
constexpr u32 kVmxProbeTimerMaxRateShift = 31U;

struct VmxProbeTimerCapability {
    u64 generation;
    u32 logical_index;
    u32 rate_shift;
};

struct VmxProbeTimerRequest {
    u64 session_id;
    u64 capability_generation;
    u64 entry_sequence;
    u64 budget_tsc_ticks;
    u32 logical_index;
    u32 guest_activity_state;
};

struct VmxProbeTimerPlan {
    VmxProbeTimerRequest request;
    // this bound covers the running countdown, not VM-exit delivery latency
    u64 bounded_tsc_ticks;
    u32 required_pin_controls;
    u32 initial_count;
};

// callers supply a successful VMX_MISC read from the CPU that produced sample
bool DecodeVmxProbeTimerCapability(const VmxCapabilitySample& sample,
                                   u64 vmx_misc, VmxProbeTimerCapability& capability);

// prepare a fresh budget of at least two timer counts for the isolated active guest
bool BuildVmxProbeTimerPlan(const VmxProbeTimerCapability& capability,
                            const VmxProbeTimerRequest& request,
                            VmxProbeTimerPlan& plan);

}  // namespace knhv
