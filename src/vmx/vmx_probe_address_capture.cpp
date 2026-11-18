#include <ntddk.h>
#include <intrin.h>

#include "knhv_vmx_probe_preflight.h"

namespace knhv {

VmxProbeAddressSample CaptureVmxProbeAddressSample(u64 generation) {
    // passive callers need a short nonmigrating window for the CPUID sequence
    const bool raised = KeGetCurrentIrql() < DISPATCH_LEVEL;
    const KIRQL previous = raised ? KeRaiseIrqlToDpcLevel() : DISPATCH_LEVEL;
    const u32 logical_index = KeGetCurrentProcessorNumberEx(nullptr);
    int registers[4] = {};
    __cpuidex(registers, static_cast<int>(kVmxProbeExtendedBaseLeaf), 0);
    const u32 max_extended_leaf = static_cast<u32>(registers[0]);
    u32 extended_feature_edx = 0;
    if (max_extended_leaf >= kVmxProbeExtendedFeatureLeaf) {
        __cpuidex(registers, static_cast<int>(kVmxProbeExtendedFeatureLeaf), 0);
        extended_feature_edx = static_cast<u32>(registers[3]);
    }
    u32 address_size_eax = 0;
    if (max_extended_leaf >= kVmxProbeAddressSizeLeaf) {
        __cpuidex(registers, static_cast<int>(kVmxProbeAddressSizeLeaf), 0);
        address_size_eax = static_cast<u32>(registers[0]);
    }
    if (raised) KeLowerIrql(previous);
    return DecodeVmxProbeAddressSample(max_extended_leaf, extended_feature_edx,
                                       address_size_eax, generation, logical_index);
}

}  // namespace knhv
