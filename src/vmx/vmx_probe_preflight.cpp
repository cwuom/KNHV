#include "knhv_vmx_probe_preflight.h"

namespace knhv {
namespace {

constexpr u64 kRequiredEptInvalidation =
    kVmxEptVpidCapInvept | kVmxEptVpidCapInveptSingleContext;
constexpr u32 kGuestIa32eControl = 1U << 9;
constexpr u32 kHostAddressSpaceSizeControl = 1U << 9;
constexpr u32 kCpuidNx = 1U << 20;

}  // namespace

VmxProbeAddressSample DecodeVmxProbeAddressSample(u32 max_extended_leaf,
                                                  u32 extended_feature_edx,
                                                  u32 address_size_eax,
                                                  u64 generation, u32 logical_index) {
    if (generation == 0 || logical_index >= kVmxCapabilityMaxProcessors) return {};
    VmxProbeAddressSample result{generation, logical_index, 0, VmxProbeNxState::Unknown};
    if (max_extended_leaf >= kVmxProbeExtendedFeatureLeaf) {
        result.nx = (extended_feature_edx & kCpuidNx) != 0
                        ? VmxProbeNxState::Supported : VmxProbeNxState::Unsupported;
    }
    const u32 physical_bits = address_size_eax & 0xFFU;
    if (max_extended_leaf >= kVmxProbeAddressSizeLeaf &&
        IsVmxProbePhysicalWidthValid(physical_bits)) {
        result.physical_bits = physical_bits;
    }
    return result;
}

u32 ClassifyVmxProbeCapabilityGaps(const VmxCapabilitySample& sample,
                                  const VmxProbeTimerCapability& timer,
                                  const VmxProbeAddressSample& address,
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
    if (address.generation != generation || address.logical_index != logical_index) {
        return gaps | kVmxProbeGapAddressObservation;
    }
    if (!IsVmxProbePhysicalWidthValid(address.physical_bits)) gaps |= kVmxProbeGapPhysicalWidth;
    if (address.nx == VmxProbeNxState::Unsupported) {
        gaps |= kVmxProbeGapNxUnsupported;
    } else if (address.nx != VmxProbeNxState::Supported) {
        gaps |= kVmxProbeGapNxObservation;
    }
    return gaps;
}

}  // namespace knhv
