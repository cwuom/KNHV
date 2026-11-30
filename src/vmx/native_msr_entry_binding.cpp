#include "nested_vmx_internal.h"

namespace knhv_native {
namespace {
using namespace knhv;

NativeEntryMsrBindInput Input(const VcpuContext& vcpu) {
    const auto& entry = *vcpu.NativeEntry;
    return {&entry.coordinator, &entry.ticket, &entry.entry_msr_shadow, entry.entry_msr_shadow_buffer,
        kNativeEntryMsrShadowCapacity, vcpu.NestedCapabilitySample.generation, vcpu.VmcsPhys, vcpu.NativeVmcs02Phys};
}

bool Storage(const VcpuContext& vcpu) {
    const auto& entry = *vcpu.NativeEntry;
    return entry.entry_msr_shadow_buffer != nullptr && entry.entry_msr_shadow_frame != 0 &&
        entry.entry_msr_shadow.physical == entry.entry_msr_shadow_frame;
}

NativeMsrLiveIdentity CaptureIdentity(const VcpuContext& vcpu) {
    const auto& entry = *vcpu.NativeEntry;
    const auto& owner = entry.coordinator;
    return {vcpu.NestedCapabilitySample.generation, owner.epoch, entry.ticket.sequence, entry.live02_serial,
        vcpu.NativeVmcs02Phys, vcpu.NestedCapabilitySample.logical_index, owner.generation, NativeMsrLiveOrigin::Normal02};
}

bool Fail(VcpuContext& vcpu) {
    FailNativeEntryMsrBinding(vcpu.NativeEntry->entry_msr_binding);
    vcpu.NativeEntry->coordinator.quarantined = true;
    return false;
}

struct Access {
    VcpuContext& vcpu;
    bool staging = false;

    bool Identity() const {
        const auto& entry = *vcpu.NativeEntry;
        const auto& host = entry.host_capabilities;
        const auto* control = NativeEntryControl(vcpu);
        if (!HasNativeVmxMsrData(vcpu) || vcpu.NestedState == nullptr || entry.coordinator.vcpu != vcpu.NestedState ||
            !Storage(vcpu) || !host.ready || host.generation != vcpu.NestedCapabilitySample.generation ||
            host.logical_index != vcpu.NestedCapabilitySample.logical_index || !entry.vmcs02_active || entry.memory.active ||
            !entry.programming.Succeeded() || !ValidateNativeEntryMsrBinding(Input(vcpu), entry.entry_msr_binding) ||
            control == nullptr || control->original_vmcs != vcpu.VmcsPhys) return false;
        if (staging)
            return !entry.physical_launched && control->phase == NativeVmEntryPhase::Root01 &&
                control->sequence < entry.ticket.sequence &&
                IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys);
        return entry.continuation_valid && entry.exit_capture.Succeeded() &&
            entry.physical_launched == !entry.exit_capture.entry_failure &&
            control->phase == NativeVmEntryPhase::Pending02 && control->sequence == entry.ticket.sequence &&
            IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.NativeVmcs02Phys);
    }
    bool ReadCurrent(u64& value) {
        MemoryBarrier();
        return VmxOk(HvVmPtrSt(&value));
    }
    bool ReadField(u32 field, u64& value) { return VmxOk(HvVmReadChecked(field, &value)); }
    bool WriteField(u32 field, u64 value) { return VmxOk(HvVmWrite(field, value)); }
};

}  // namespace

bool DescribeNativeEntryMsrs01(VcpuContext& vcpu, knhv::NativeMsrEntryArea& area) {
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr || !HasNativeVmxMsrData(vcpu) || !Storage(vcpu)) return false;
    const auto& entry = *vcpu.NativeEntry;
    const auto& source = entry.entry_msr_shadow.source;
    return !entry.coordinator.quarantined && source.capability_generation == vcpu.NestedCapabilitySample.generation &&
        source.cpu == vcpu.NestedCapabilitySample.logical_index && source.epoch == entry.coordinator.epoch &&
        source.model_generation == vcpu.NestedState->generation &&
        source.region_gpa == vcpu.NestedState->current_vmcs_gpa &&
        knhv::DescribeNativeEntryMsrShadow(entry.entry_msr_shadow, entry.entry_msr_shadow_buffer,
            knhv::kNativeEntryMsrShadowCapacity, area);
}

bool SealPreparedNativeEntryMsrs01(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr || !Storage(vcpu)) return false;
    u64 current = 0;
    const auto* control = NativeEntryControl(vcpu);
    auto& entry = *vcpu.NativeEntry;
    if (!HasNativeVmxMsrData(vcpu) || control == nullptr || control->phase != knhv::NativeVmEntryPhase::Root01 ||
        !knhv::IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys) ||
        !VmxOk(HvVmPtrSt(&current)) || current != vcpu.VmcsPhys ||
        !knhv::SealNativeEntryMsrBinding(Input(vcpu), entry.entry_msr_binding)) return Fail(vcpu);
    MemoryBarrier();
    return true;
}

bool ArmPreparedNativeEntryMsrs02(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr) return false;
    Access access{vcpu, true};
    return knhv::ArmNativeEntryMsrBinding(access, vcpu.NativeEntry->entry_msr_binding) || Fail(vcpu);
}

bool VerifyArmedNativeEntryMsrs02(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr) return false;
    auto& entry = *vcpu.NativeEntry;
    if (entry.plan02.msr_lists.ranges[0].count == 0) {
        u64 count = 0, address = 0;
        return VmxOk(HvVmReadChecked(kVmcsFieldVmentryMsrLoadCount, &count)) && count == 0 &&
            VmxOk(HvVmReadChecked(kVmcsFieldVmentryMsrLoadAddress, &address)) && address == 0;
    }
    Access access{vcpu, true};
    return entry.entry_msr_binding.phase == NativeMsrBindingPhase::Armed &&
        CheckNativeEntryMsrHardware(access, entry.entry_msr_shadow.range.count, entry.entry_msr_binding) &&
        FinishNativeEntryMsrHardware(access, entry.entry_msr_binding);
}

bool ObserveNativeEntryMsrs02(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr) return false;
    auto& entry = *vcpu.NativeEntry;
    if (entry.plan02.msr_lists.ranges[0].count == 0) {
        u64 count = ~u64{0};
        if (!VmxOk(HvVmReadChecked(knhv::kVmcsFieldVmentryMsrLoadCount, &count)) || count != 0) return Fail(vcpu);
        return true;
    }
    Access access{vcpu};
    if (!knhv::ObserveNativeEntryMsrBinding(access, entry.exit_capture.entry_failure, entry.entry_msr_binding)) return Fail(vcpu);
    if (!entry.exit_capture.entry_failure && !entry.runtime02.Put(knhv::kVmcsFieldVmentryMsrLoadCount, 0)) return Fail(vcpu);
    return true;
}

bool CaptureNativeEntryMsrFailure02(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr) return false;
    auto& entry = *vcpu.NativeEntry;
    entry.entry_msr_failure.ready = false;
    if (!entry.exit_capture.entry_failure || entry.exit_capture.raw_reason != 0x80000022U) return true;
    entry.entry_msr_failure = {};
    Access access{vcpu};
    u64 current = 0, exit_controls = 0;
    if (!access.Identity() || !access.ReadCurrent(current) || current != vcpu.NativeVmcs02Phys ||
        !entry.source01.Get(kVmcsFieldExitControls, exit_controls)) return Fail(vcpu);
    NativeEntryMsrFailureInput input{};
    input.source = Input(vcpu);
    input.binding = &entry.entry_msr_binding;
    input.exit = &entry.exit_capture;
    input.plan = &entry.plan02;
    input.assembly = &entry.exit_assembly;
    input.expected = CaptureIdentity(vcpu);
    input.policy = {&entry.host_capabilities, &entry.vmx_msrs, g_GuestXssWriteMask & g_XsavesMask,
        g_XsavesEnabled && entry.host_capabilities.xss_available,
        (exit_controls & ((1U << 19) | (1U << 21))) == ((1U << 19) | (1U << 21)), HasNativeCetUserImage(vcpu)};
    if (!BuildNativeEntryMsrFailure(input, entry.entry_msr_failure) || !access.Identity() ||
        !access.ReadCurrent(current) || current != vcpu.NativeVmcs02Phys) {
        entry.entry_msr_failure.ready = false;
        return Fail(vcpu);
    }
    MemoryBarrier();
    return true;
}

bool GetNativeEntryMsrFailureView02(VcpuContext& vcpu, knhv::NativeEntryMsrFailureView& view) {
    view = {};
    if (vcpu.NativeEntry == nullptr) return false;
    auto& entry = *vcpu.NativeEntry;
    Access access{vcpu};
    u64 current = 0;
    const NativeEntryMsrFailureView candidate{&entry.entry_msr_failure, CaptureIdentity(vcpu)};
    if (!access.Identity() || !access.ReadCurrent(current) || current != vcpu.NativeVmcs02Phys ||
        !IsNativeMsrHostSource(entry.exit_assembly, candidate.expected, true) ||
        !MatchNativeEntryMsrFailure(candidate, entry.exit_capture, entry.plan02) ||
        !access.Identity() || !access.ReadCurrent(current) || current != vcpu.NativeVmcs02Phys) return false;
    view = candidate;
    return true;
}

}  // namespace knhv_native
