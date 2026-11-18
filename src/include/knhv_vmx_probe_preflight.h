#pragma once

#include "knhv_vmx_probe_timer.h"
#include "knhv_ept.h"

namespace knhv {

constexpr u32 kVmxProbeGapSampleUnavailable = 1U << 0;
constexpr u32 kVmxProbeGapSampleIdentity = 1U << 1;
constexpr u32 kVmxProbeGapFeatureControl = 1U << 2;
constexpr u32 kVmxProbeGapEpt = 1U << 3;
constexpr u32 kVmxProbeGapSingleContextInvept = 1U << 4;
constexpr u32 kVmxProbeGapTimerControl = 1U << 5;
constexpr u32 kVmxProbeGapTimerObservation = 1U << 6;
constexpr u32 kVmxProbeGapGuestIa32e = 1U << 7;
constexpr u32 kVmxProbeGapHostIa32e = 1U << 8;
constexpr u32 kVmxProbeGapAddressObservation = 1U << 9;
constexpr u32 kVmxProbeGapPhysicalWidth = 1U << 10;
constexpr u32 kVmxProbeGapNxObservation = 1U << 11;
constexpr u32 kVmxProbeGapNxUnsupported = 1U << 12;
constexpr u32 kVmxProbeGapControlProfile = 1U << 13;

enum class VmxProbeNxState : u32 { Unknown, Unsupported, Supported };
constexpr u32 kVmxProbeExtendedBaseLeaf = 0x80000000U;
constexpr u32 kVmxProbeExtendedFeatureLeaf = 0x80000001U;
constexpr u32 kVmxProbeAddressSizeLeaf = 0x80000008U;

struct VmxProbeAddressSample {
    u64 generation;
    u32 logical_index;
    u32 physical_bits;
    VmxProbeNxState nx;
};

struct VmxProbeControlPlan {
    u64 generation;
    u32 logical_index;
    VmxControlSet controls;
};

constexpr bool IsVmxProbePhysicalWidthValid(u32 bits) {
    return bits >= 32U && bits <= kEptMaxPhysicalAddressBits;
}

VmxProbeAddressSample DecodeVmxProbeAddressSample(u32 max_extended_leaf,
                                                  u32 extended_feature_edx,
                                                  u32 address_size_eax,
                                                  u64 generation, u32 logical_index);

// the kernel sampler collects the processor index and CPUID on a single logical CPU
VmxProbeAddressSample CaptureVmxProbeAddressSample(u64 generation);

// select controls for the fixed isolated payload using this CPU's capability masks
// host state, the VMCS fields and the recovery path require separate validation
bool BuildVmxProbeControlPlan(const VmxCapabilitySample& sample, u64 generation,
                              u32 logical_index, VmxProbeControlPlan& plan);

// a zero mask reports the selected capability prerequisites only
u32 ClassifyVmxProbeCapabilityGaps(const VmxCapabilitySample& sample,
                                  const VmxProbeTimerCapability& timer,
                                  const VmxProbeAddressSample& address,
                                  u64 generation, u32 logical_index);

}  // namespace knhv
