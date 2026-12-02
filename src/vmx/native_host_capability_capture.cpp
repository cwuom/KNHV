#include "nested_vmx_internal.h"

namespace {

void ReadCpuid(void*, u32 leaf, u32 subleaf, u32 (&registers)[4]) {
    int raw[4]{};
    __cpuidex(raw, static_cast<int>(leaf), static_cast<int>(subleaf));
    for (u32 index = 0; index < RTL_NUMBER_OF(raw); ++index) registers[index] = static_cast<u32>(raw[index]);
}

bool ReadMsr(void*, u32 msr, u64& value) { return ReadMsrSafe(msr, &value); }

}  // namespace

void CaptureNativeNestedHostCapabilities(VcpuContext& vcpu, u64 generation) {
    if (vcpu.NativeEntry == nullptr || !CanReleaseNativeNestedEntry(vcpu)) return;
    auto& snapshot = vcpu.NativeEntry->host_capabilities;
    snapshot = {};
    vcpu.NativeEntry->vmx_msrs = {};
    vcpu.NativeEntry->virtual_vmx_msrs = {};
    const KIRQL current = KeGetCurrentIrql();
    if (current > DISPATCH_LEVEL || generation == 0) return;
    const bool raised = current < DISPATCH_LEVEL;
    const KIRQL previous = raised ? KeRaiseIrqlToDpcLevel() : current;
    __try {
        const u32 cpu = KeGetCurrentProcessorNumberEx(nullptr);
        const knhv::NativeHost12CaptureSource source{nullptr, ReadCpuid, ReadMsr};
        if (knhv::CollectNativeHost12Capabilities(source, generation, cpu, snapshot) &&
            snapshot.vmx_misc_known && snapshot.generation == vcpu.NestedCapabilitySample.generation &&
            cpu == vcpu.NestedCapabilitySample.logical_index) {
            const knhv::NativeVmxMsrCaptureInput input{&vcpu.NestedCapabilitySample, nullptr, ReadMsr,
                snapshot.vmx_misc, generation, cpu, snapshot.vmx_misc_known};
            if (knhv::CollectNativeVmxMsrBank(input, vcpu.NativeEntry->vmx_msrs) ==
                knhv::NativeVmxMsrCaptureStatus::Success) {
                knhv::BuildNativeNestedVmxProfile(vcpu.NativeEntry->vmx_msrs, generation, cpu,
                    vcpu.NativeEntry->virtual_vmx_msrs, g_CetVmcsEnabled != 0);
            }
        }
        MemoryBarrier();
    } __finally {
        if (raised) KeLowerIrql(previous);
    }
}
