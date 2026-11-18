#include "knhv_vmx_probe_preflight.h"

namespace knhv {
namespace {

constexpr u64 kRequiredEptInvalidation =
    kVmxEptVpidCapInvept | kVmxEptVpidCapInveptSingleContext;
constexpr u32 kGuestIa32eControl = 1U << 9;
constexpr u32 kHostAddressSpaceSizeControl = 1U << 9;

}  // namespace

u32 ClassifyVmxProbeCapabilityGaps(const VmxCapabilitySample& sample,
                                  const VmxProbeTimerCapability& timer,
                                  u64 generation, u32 logical_index) {
    const u64 features = GetVmxCapabilityFeatureFlags(&sample);
    if ((features & kVmxFeatureVmx) == 0) return kVmxProbeGapSampleUnavailable;
    if (sample.generation != generation || sample.logical_index != logical_index) {
        return kVmxProbeGapSampleIdentity;
    }

    u32 gaps = 0;
    if ((features & kVmxFeatureControlReady) == 0) gaps |= kVmxProbeGapFeatureControl;
    if ((features & kVmxFeatureEpt) == 0) gaps |= kVmxProbeGapEpt;
    if ((sample.ept_vpid_cap & kRequiredEptInvalidation) != kRequiredEptInvalidation) {
        gaps |= kVmxProbeGapSingleContextInvept;
    }
    if ((sample.pin_controls.allowed_one & kVmxPinActivatePreemptionTimer) == 0) {
        gaps |= kVmxProbeGapTimerControl;
    } else if (timer.generation != generation || timer.logical_index != logical_index ||
               timer.rate_shift > kVmxProbeTimerMaxRateShift) {
        gaps |= kVmxProbeGapTimerObservation;
    }
    if ((sample.entry_controls.allowed_one & kGuestIa32eControl) == 0) {
        gaps |= kVmxProbeGapGuestIa32e;
    }
    if ((sample.exit_controls.allowed_one & kHostAddressSpaceSizeControl) == 0) {
        gaps |= kVmxProbeGapHostIa32e;
    }
    return gaps;
}

}  // namespace knhv
