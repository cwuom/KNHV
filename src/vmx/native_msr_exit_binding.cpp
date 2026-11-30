#include "nested_vmx_internal.h"
#include "native_host_memory_internal.h"

namespace knhv_native {
namespace {
using namespace knhv;

NativeExitMsrBindInput Input(const VcpuContext& vcpu) {
    const auto& entry = *vcpu.NativeEntry;
    const auto& source = entry.msr_identity;
    return {&entry.coordinator, &entry.ticket, &entry.msr_preflight, &entry.host_capabilities,
        &entry.vmx_msrs, &entry.source01, &entry.vmx_abort,
        {source.capability_generation, source.epoch, source.sequence, source.region_gpa, source.cpu, source.model_generation}};
}
NativeMsrLiveIdentity CaptureIdentity(const VcpuContext& vcpu) {
    const auto& entry = *vcpu.NativeEntry;
    return {vcpu.NestedCapabilitySample.generation, entry.coordinator.epoch, entry.ticket.sequence, entry.live02_serial,
        vcpu.NativeVmcs02Phys, vcpu.NestedCapabilitySample.logical_index, entry.coordinator.generation, NativeMsrLiveOrigin::Normal02};
}
bool Base(const VcpuContext& vcpu) {
    const auto* entry = vcpu.NativeEntry;
    const auto* memory = g_native_host_memory;
    const u32 cpu = vcpu.NestedCapabilitySample.logical_index;
    return entry != nullptr && vcpu.NestedState != nullptr && entry->coordinator.vcpu == vcpu.NestedState &&
        entry->coordinator.logical_index == cpu &&
        CurrentProcessorIndex() == cpu && HasNativeVmxMsrData(vcpu) && !entry->coordinator.quarantined &&
        entry->host_capabilities.ready && entry->host_capabilities.generation == vcpu.NestedCapabilitySample.generation &&
        entry->host_capabilities.logical_index == cpu && CanReleaseNativeVmxAbort(entry->vmx_abort) &&
        memory != nullptr && memory->ready == 1 && cpu < memory->cpu_count && memory->windows[cpu] != nullptr &&
        memory->windows[cpu]->vcpu == &vcpu && memory->windows[cpu]->cpu == cpu &&
        memory->windows[cpu]->ready == 1 && memory->windows[cpu]->probe_status == 2;
}
bool Root01(const VcpuContext& vcpu) {
    if (!Base(vcpu)) return false;
    const auto& entry = *vcpu.NativeEntry;
    const auto* control = NativeEntryControl(vcpu);
    return !entry.vmcs02_active && !entry.continuation_valid && !entry.physical_launched && control != nullptr &&
        control->phase == NativeVmEntryPhase::Root01 && control->original_vmcs == vcpu.VmcsPhys &&
        IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys) &&
        (!entry.coordinator.pending || (control->sequence < entry.ticket.sequence &&
            ValidatePreparedNestedEntry(entry.coordinator, entry.ticket)));
}

struct Access {
    VcpuContext& vcpu;
    NativeExitMsrScope scope;

    bool Identity() const {
        if (!Base(vcpu)) return false;
        const auto& entry = *vcpu.NativeEntry;
        const auto* control = NativeEntryControl(vcpu);
        if (!entry.vmcs02_active || !entry.programming.Succeeded() || entry.memory.active ||
            vcpu.NativeVmcs02Verified != 1 || vcpu.NativeL2ProbeStatus == 1 || control == nullptr ||
            control->original_vmcs != vcpu.VmcsPhys || !ValidatePreparedNestedEntry(entry.coordinator, entry.ticket)) return false;
        if (scope == NativeExitMsrScope::Stage)
            return !entry.continuation_valid && !entry.physical_launched && control->phase == NativeVmEntryPhase::Root01 &&
                control->sequence < entry.ticket.sequence &&
                IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys);
        if ((scope != NativeExitMsrScope::Capture && scope != NativeExitMsrScope::Resume) || !entry.continuation_valid ||
            !entry.exit_capture.Succeeded() || entry.physical_launched != !entry.exit_capture.entry_failure ||
            control->phase != NativeVmEntryPhase::Pending02 || control->sequence != entry.ticket.sequence ||
            !IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.NativeVmcs02Phys) ||
            !IsNativeMsrHostSource(entry.exit_assembly, CaptureIdentity(vcpu), entry.exit_capture.entry_failure)) return false;
        return scope == NativeExitMsrScope::Capture || (!entry.exit_capture.entry_failure &&
            entry.continuation_commit.step == NativeContinueStep::Context);
    }
    bool ReadCurrent(u64& frame) const { MemoryBarrier(); return VmxOk(HvVmPtrSt(&frame)); }
    bool ReadField(u32 field, u64& value) const { return VmxOk(HvVmReadChecked(field, &value)); }
};

bool Fail(EntryState& entry) {
    if (entry.exit_msr_hardware.status != NativeExitMsrCheckStatus::Failed) {
        entry.exit_msr_hardware.step = NativeExitMsrCheckStep::Identity;
        entry.exit_msr_hardware.capture = {};
    }
    entry.exit_msr_hardware.status = NativeExitMsrCheckStatus::Failed;
    entry.coordinator.quarantined = true;
    return false;
}

}  // namespace

bool DescribeNativeExitMsrs01(VcpuContext& vcpu, knhv::NativeMsrExitArea& area) {
    area = {};
    u64 current = 0;
    if (!Root01(vcpu) || !VmxOk(HvVmPtrSt(&current)) || current != vcpu.VmcsPhys ||
        !knhv::DescribeNativeExitMsrArea(Input(vcpu), area) || !Root01(vcpu) ||
        !VmxOk(HvVmPtrSt(&current)) || current != vcpu.VmcsPhys) { area = {}; return false; }
    return true;
}

bool VerifyNativeExitMsrLists02(VcpuContext& vcpu, knhv::NativeExitMsrScope scope) {
    if (vcpu.NativeEntry == nullptr) return false;
    auto& entry = *vcpu.NativeEntry;
    Access access{vcpu, scope};
    if (!access.Identity()) return Fail(entry);
    if (entry.plan02.msr_lists.ranges[1].count != 0 || entry.plan02.msr_lists.ranges[2].count != 0) {
        knhv::NativeMsrExitArea area{};
        if (!knhv::DescribeNativeExitMsrArea(Input(vcpu), area)) return Fail(entry);
    }
    if (!knhv::VerifyNativeExitMsrHardware(access, vcpu.NativeVmcs02Phys, entry.exit_msr_hardware)) return Fail(entry);
    entry.exit_msr_hardware.scope = scope;
    if (scope != NativeExitMsrScope::Stage) entry.exit_msr_hardware.capture = CaptureIdentity(vcpu);
    MemoryBarrier();
    return true;
}

bool IsNativeExitMsrCaptureVerified(const VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr) return false;
    const auto& entry = *vcpu.NativeEntry;
    return knhv::IsNativeExitMsrCaptureReady(entry.exit_msr_hardware, CaptureIdentity(vcpu),
        entry.exit_assembly, entry.exit_capture.entry_failure);
}

}  // namespace knhv_native
