#include "knhv_vmx_probe_timer.h"

namespace knhv {
namespace {

constexpr u64 kVmxMiscTimerRateMask = 0x1FULL;
constexpr u32 kGuestActivityActive = 0;
constexpr u64 kVmxProbeMinTimerCount = 2;
constexpr u64 kVmxTimerMaxCount = 0xFFFFFFFFULL;

}  // namespace

bool DecodeVmxProbeTimerCapability(const VmxCapabilitySample& sample,
                                   u64 vmx_misc, VmxProbeTimerCapability& capability) {
    capability = {};
    if ((GetVmxCapabilityFeatureFlags(&sample) & kVmxFeatureControlReady) == 0 ||
        (sample.pin_controls.allowed_one & kVmxPinActivatePreemptionTimer) == 0) {
        return false;
    }
    capability = {sample.generation, sample.logical_index,
                  static_cast<u32>(vmx_misc & kVmxMiscTimerRateMask)};
    return true;
}

bool BuildVmxProbeTimerPlan(const VmxProbeTimerCapability& capability,
                            const VmxProbeTimerRequest& request,
                            VmxProbeTimerPlan& plan) {
    // callers may refresh a plan using its previous request
    const auto entry = request;
    plan = {};
    if (capability.generation == 0 ||
        capability.generation != entry.capability_generation ||
        capability.logical_index >= kVmxCapabilityMaxProcessors ||
        capability.logical_index != entry.logical_index ||
        capability.rate_shift > kVmxProbeTimerMaxRateShift ||
        entry.session_id == 0 || entry.entry_sequence == 0 ||
        entry.guest_activity_state != kGuestActivityActive) {
        return false;
    }

    // rounding down preserves the requested upper bound across timer phases
    const u64 count = entry.budget_tsc_ticks >> capability.rate_shift;
    // a count of one can miss the expected exit on processors covered by Intel RPL030
    if (count < kVmxProbeMinTimerCount || count > kVmxTimerMaxCount) return false;
    plan = {entry, count << capability.rate_shift,
            kVmxPinActivatePreemptionTimer, static_cast<u32>(count)};
    return true;
}

}  // namespace knhv
