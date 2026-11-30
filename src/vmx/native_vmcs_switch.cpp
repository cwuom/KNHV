#include "vmm_internal.h"
#include "knhv_native_vmcs_state.h"

namespace {

struct PhysicalVmcsAccess {
    bool ReadCurrent(u64& frame) { return VmxOk(HvVmPtrSt(&frame)); }
    bool Clear(u64 frame) { return VmxOk(HvVmClear(&frame)); }
    bool Load(u64 frame) { return VmxOk(HvVmPtrLd(&frame)); }
    bool WriteField(u32 field, u64 value) { return VmxOk(HvVmWrite(field, value)); }
    bool ReadField(u32 field, u64& value) { return VmxOk(HvVmReadChecked(field, &value)); }
};

bool HasLocalVmcs02Page(const VcpuContext& vcpu, u32 cpu) {
    const auto& width = vcpu.NestedProbeAddressSample;
    const auto& caps = vcpu.NestedCapabilitySample;
    const u64 frame = vcpu.NativeVmcs02Phys;
    return vcpu.NativeVmcs02Virt != nullptr && frame != 0 && vcpu.VmcsPhys != 0 &&
           ((frame | vcpu.VmcsPhys) & (PAGE_SIZE - 1)) == 0 &&
           frame != vcpu.VmcsPhys && frame != vcpu.VmxOnPhys && frame != vcpu.MsrBitmapPhys &&
           width.generation != 0 && width.generation == caps.generation &&
           width.logical_index == cpu && caps.logical_index == cpu &&
           knhv::IsVmxProbePhysicalWidthValid(width.physical_bits) &&
           (frame >> width.physical_bits) == 0 &&
           ((vcpu.VmxBasic & VMX_BASIC_PHYSICAL_ADDRESS_32) == 0 || frame <= 0xFFFFFFFFULL);
}

}  // namespace

void CheckNativeVmcs02OnOwnerCpu(VcpuContext& vcpu, u32 cpu) {
    InterlockedExchange(&vcpu.NativeVmcs02Verified, 0);
    vcpu.NativeVmcs02FailureField = ~u32{0};
    vcpu.NativeVmcs02FieldsVerified = 0;
    if (!HasLocalVmcs02Page(vcpu, cpu)) {
        vcpu.NativeVmcs02Failure = static_cast<u32>(STATUS_NOT_SUPPORTED);
        return;
    }
    // the allocator zeroed this dedicated page before the local processor entered VMX
    *static_cast<volatile u32*>(vcpu.NativeVmcs02Virt) = vcpu.RevisionId;
    PhysicalVmcsAccess hardware;
    __try {
        const auto result = knhv::RunNativeVmcsStateCheck(hardware, vcpu.VmcsPhys, vcpu.NativeVmcs02Phys);
        const auto& ownership = result.switch_result;
        vcpu.NativeVmcs02Failure = static_cast<u32>(ownership.failure);
        vcpu.NativeVmcs02RecoveryFailure = static_cast<u32>(ownership.recovery_failure);
        vcpu.NativeVmcs02FailureField = result.failure_field;
        vcpu.NativeVmcs02FieldsVerified = result.verified_fields;
        if (!ownership.original_current ||
            (result.probe_touched && !ownership.probe_released)) {
            HvFailVmcsClear();
        }
        if (result.Succeeded()) InterlockedExchange(&vcpu.NativeVmcs02Verified, 1);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // both frames belong to this CPU, even if an instruction interrupted the switch
        vcpu.NativeVmcs02Failure = static_cast<u32>(GetExceptionCode());
        const bool cleared = hardware.Clear(vcpu.NativeVmcs02Phys);
        const bool restored = hardware.Load(vcpu.VmcsPhys);
        u64 current = ~0ULL;
        const bool verified = hardware.ReadCurrent(current) && current == vcpu.VmcsPhys;
        if (!cleared || !restored || !verified) HvFailVmcsClear();
    }
}
