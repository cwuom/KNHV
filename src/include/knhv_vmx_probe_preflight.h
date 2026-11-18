#pragma once

#include "knhv_vmx_probe_timer.h"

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

// a zero mask reports the selected capability prerequisites only
u32 ClassifyVmxProbeCapabilityGaps(const VmxCapabilitySample& sample,
                                  const VmxProbeTimerCapability& timer,
                                  u64 generation, u32 logical_index);

}  // namespace knhv
