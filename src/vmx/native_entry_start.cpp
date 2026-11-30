#include "nested_vmx_internal.h"
#include "knhv_native_reflection_context.h"

namespace knhv_native {
namespace {

knhv::NativeEntryStartInput Input(VcpuContext& vcpu) {
    auto& entry = *vcpu.NativeEntry;
    return {&entry.coordinator, &entry.ticket, NativeEntryControl(vcpu), &entry.plan02,
        reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys, vcpu.NativeVmcs02Phys, vcpu.NestedCapabilitySample.generation};
}

bool Source(const VcpuContext& vcpu) {
    const auto* entry = vcpu.NativeEntry;
    const u32 cpu = vcpu.NestedCapabilitySample.logical_index;
    return entry != nullptr && HasNativeNestedHardwareGrant(vcpu) &&
        entry->coordinator.vcpu == vcpu.NestedState && vcpu.NestedState != nullptr &&
        entry->coordinator.logical_index == cpu && CurrentProcessorIndex() == cpu && HasNativeVmxMsrData(vcpu) &&
        entry->plan_status == knhv::NativeVmcs02Status::Success && entry->programming.Succeeded() &&
        entry->vmcs02_active && !entry->physical_launched && !entry->memory.active && entry->saved_l1 != nullptr &&
        vcpu.NativeVmcs02Verified == 1 && vcpu.NativeL2ProbeStatus != 1 && knhv::CanReleaseNativeVmxAbort(entry->vmx_abort);
}

struct StartOps {
    VcpuContext& vcpu;
    GuestContext& context;

    bool Identity() const {
        return Source(vcpu) && !vcpu.NativeEntry->continuation_valid && context.HaltVm == 0 && context.AbortVm == 0;
    }
    bool ReadCurrent(u64& frame) const { MemoryBarrier(); return VmxOk(HvVmPtrSt(&frame)); }
    bool CommitContext(const knhv::NativeVmcsImage& image) {
        if (!VerifyNativeExitMsrLists02(vcpu, knhv::NativeExitMsrScope::Stage) || !VerifyArmedNativeEntryMsrs02(vcpu) ||
            !knhv::ApplyNativeReflectionContext(image, context)) return false;
        SyncNativeContextShadows(vcpu, context);
        return true;
    }
};

}  // namespace

bool CommitStagedNativeEntry02(VcpuContext& vcpu, GuestContext& context) {
    if (vcpu.NativeEntry == nullptr || !ConfigureNativeNmiKick02(vcpu)) return false;
    StartOps ops{vcpu, context};
    vcpu.NativeEntry->entry_start = knhv::CommitNativeEntryStart(ops, Input(vcpu));
    MemoryBarrier();
    return vcpu.NativeEntry->entry_start.armed;
}

bool ValidateInitialTail(VcpuContext& vcpu) {
    if (!Source(vcpu)) return false;
    const auto& entry = *vcpu.NativeEntry;
    const auto input = Input(vcpu);
    u64 current = 0;
    return entry.continuation_valid && entry.entry_start.armed && entry.entry_start.context_committed &&
        entry.entry_start.step == knhv::NativeEntryStartStep::Complete && knhv::IsNativeEntryStartOwnerValid(input) &&
        input.control != nullptr && input.control->phase == knhv::NativeVmEntryPhase::Pending02 &&
        input.control->action == knhv::NativeVmEntryAction::Launch02 && input.control->sequence == entry.ticket.sequence &&
        VmxOk(HvVmPtrSt(&current)) && current == vcpu.NativeVmcs02Phys &&
        knhv::IsNativeVmEntryControlValid(*input.control, input.owner_cookie, current);
}

}  // namespace knhv_native

bool ValidateNativeEntryStartTail(VcpuContext& vcpu) {
    if (knhv_native::ValidateInitialTail(vcpu)) return true;
    if (vcpu.NativeEntry != nullptr) vcpu.NativeEntry->coordinator.quarantined = true;
    return false;
}
