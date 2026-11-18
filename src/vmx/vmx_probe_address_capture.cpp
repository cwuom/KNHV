#include <ntddk.h>
#include <intrin.h>

#include "knhv_vmx_probe_preflight.h"

bool ReadMsrSafe(knhv::u32 msr, knhv::u64* value) {
    if (value == nullptr) return false;
    __try {
        *value = __readmsr(msr);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return true;
}

namespace knhv {
namespace {

void ReadProbeCpuid(void*, u32 leaf, u32 (&registers)[4]) {
    int raw[4]{};
    __cpuidex(raw, static_cast<int>(leaf), 0);
    for (u32 index = 0; index < RTL_NUMBER_OF(raw); ++index) {
        registers[index] = static_cast<u32>(raw[index]);
    }
}

bool ReadProbeMsr(void*, u32 msr, u64& value) {
    return ReadMsrSafe(msr, &value);
}

}  // namespace

VmxProbeCapabilityObservation CaptureVmxProbeCapabilityObservation(u64 generation) {
    const KIRQL current = KeGetCurrentIrql();
    if (current > DISPATCH_LEVEL || generation == 0) return {};

    // the processor identity stays valid for CPUID and every capability MSR in this sample
    const bool raised = current < DISPATCH_LEVEL;
    const KIRQL previous = raised ? KeRaiseIrqlToDpcLevel() : current;
    VmxProbeCapabilityObservation observation{};
    __try {
        PROCESSOR_NUMBER processor{};
        const u32 index = KeGetCurrentProcessorNumberEx(&processor);
        const VmxProbeCaptureSource source{nullptr, ReadProbeCpuid, ReadProbeMsr};
        observation = CollectVmxProbeCapabilityObservation(
            source, {generation, index, processor.Group, processor.Number});
    }
    __finally {
        if (raised) KeLowerIrql(previous);
    }
    return observation;
}

}  // namespace knhv
