#pragma once

#include "knhv_vmx_probe_timer.h"
#include "knhv_vmx_probe_ept.h"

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
constexpr u32 kVmxProbeGapRegionFormat = 1U << 14;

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

struct VmxProbeCaptureCpu {
    u64 generation;
    u32 logical_index;
    u32 processor_group;
    u32 processor_number;
};

struct VmxProbeCaptureSource {
    void* context;
    void (*cpuid)(void* context, u32 leaf, u32 (&registers)[4]);
    bool (*read_msr)(void* context, u32 msr, u64& value);
};

struct VmxProbeCapabilityObservation {
    VmxCapabilitySample sample;
    VmxProbeTimerCapability timer;
    VmxProbeAddressSample address;
};

struct VmxProbeVmcsPage {
    u32 revision;
    u32 abort_indicator;
    u8 data[kEptPageSize - 2U * sizeof(u32)];
};
static_assert(sizeof(VmxProbeVmcsPage) == kEptPageSize);

// the owner derives the frame from this page and keeps it private until retention
struct VmxProbeVmcsBacking {
    u64 frame;
    const VmxProbeCapabilityObservation& observation;
    const VmxProbeVmcsPage& page;
};

// prepare only a private page that is outside all probe guest and EPT mappings
bool PrepareVmxProbeVmcsPage(const VmxProbeCapabilityObservation& observation,
                             const VmxProbePageInventory& inventory,
                             u64 vmcs_frame, VmxProbeVmcsPage& page);
bool VerifyVmxProbeVmcsPage(const VmxProbeVmcsPage& page, u32 expected_revision);
bool VerifyUnexposedVmxProbeVmcs(const VmxProbeVmcsBacking& vmcs,
                                const VmxProbePageInventory& inventory);

constexpr bool IsVmxProbePhysicalWidthValid(u32 bits) {
    return bits >= 32U && bits <= kEptMaxPhysicalAddressBits;
}

VmxProbeAddressSample DecodeVmxProbeAddressSample(u32 max_extended_leaf,
                                                  u32 extended_feature_edx,
                                                  u32 address_size_eax,
                                                  u64 generation, u32 logical_index);

// the sampling source stays on the supplied logical CPU for the full observation
VmxProbeCapabilityObservation CollectVmxProbeCapabilityObservation(
    const VmxProbeCaptureSource& source, const VmxProbeCaptureCpu& cpu);

// the kernel sampler keeps CPUID and MSR observations within one dispatch window
VmxProbeCapabilityObservation CaptureVmxProbeCapabilityObservation(u64 generation);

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
