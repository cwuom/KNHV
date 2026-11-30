#include "nested_vmx_internal.h"

namespace {
static_assert(knhv::kNativePrivateStopMagic == HYPERVISOR_MAGIC);
static_assert(knhv::kNativePrivateStopCommand == VMCALL_UNLOAD);
bool ValidateStop(const knhv::NativePrivateStopView& source) {
    const u32 cpu = source.stop.cpu;
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount || CurrentProcessorIndex() != cpu ||
        reinterpret_cast<u64>(&g_VcpuData[cpu]) != source.stop.owner) return false;
    auto& vcpu = g_VcpuData[cpu];
    if (source.context != &vcpu || vcpu.NativeEntry == nullptr || source.handoff != &vcpu.NativeHandoff ||
        vcpu.HostStackTop < VMEXIT_FRAME_SIZE || source.stop.frame != vcpu.HostStackTop - VMEXIT_FRAME_SIZE ||
        source.stop.vmcs01 != vcpu.VmcsPhys || source.vmcs02 != vcpu.NativeVmcs02Phys ||
        InterlockedCompareExchange(&vcpu.State, 0, 0) != VcpuTearingDown ||
        InterlockedCompareExchange(&vcpu.LaunchStage, 0, 0) != LaunchStageTeardown ||
        InterlockedCompareExchange(&vcpu.TeardownRequest, 0, 0) != 1 ||
        InterlockedCompareExchange(&vcpu.TeardownQuiesced, 0, 0) != 0 ||
        InterlockedCompareExchange(&vcpu.VmcsCurrent, 0, 0) != VmcsCurrentStateActive ||
        vcpu.NativeVmcs02Verified != 1 || vcpu.NativeL2ProbeStatus == 1) return false;
    const auto& entry = *vcpu.NativeEntry;
    const auto& live = entry.live02;
    const auto& context = *reinterpret_cast<const GuestContext*>(source.stop.frame);
    return source.capture == &entry.exit_capture && source.coordinator == &entry.coordinator && source.ticket == &entry.ticket &&
        source.control == NativeEntryControl(vcpu) && source.live_serial == &entry.live02_serial &&
        entry.vmcs02_active && entry.continuation_valid && entry.physical_launched && !entry.memory.active &&
        entry.programming.Succeeded() && entry.coordinator.vcpu == vcpu.NestedState &&
        live.ready && live.status == knhv::NativeMsrLiveStatus::Success && live.identity.origin == knhv::NativeMsrLiveOrigin::Normal02 &&
        live.identity.serial == source.serial && live.identity.epoch == source.epoch && live.identity.sequence == source.sequence &&
        live.identity.vmcs == source.vmcs02 && live.identity.cpu == cpu &&
        live.identity.capability_generation == vcpu.NestedCapabilitySample.generation &&
        live.identity.model_generation == entry.coordinator.generation &&
        source.instruction == reinterpret_cast<u64>(HvNativeCallInstruction) &&
        source.continuation == reinterpret_cast<u64>(HvNativeCallContinuation) &&
        context.AbortVm == 0 && context.Rcx == source.rcx && context.Rdx == source.rdx && context.R8 == 0 && context.R9 == 0;
}
}  // namespace

namespace knhv_native {
knhv::NativePrivateStopView NativePrivateStopSource02(VcpuContext& vcpu, const GuestContext& context) {
    knhv::NativePrivateStopView source{};
    if (vcpu.NativeEntry == nullptr) return source;
    const auto& entry = *vcpu.NativeEntry;
    source.claimed = InterlockedCompareExchange(&vcpu.State, 0, 0) == VcpuTearingDown ||
        InterlockedCompareExchange(&vcpu.LaunchStage, 0, 0) == LaunchStageTeardown ||
        InterlockedCompareExchange(&vcpu.TeardownRequest, 0, 0) != 0 || vcpu.NativeHandoff.phase != knhv::NativeHandoffPhase::Idle;
    source.handoff = &vcpu.NativeHandoff; source.capture = &entry.exit_capture;
    source.coordinator = &entry.coordinator; source.ticket = &entry.ticket; source.control = NativeEntryControl(vcpu);
    source.live_serial = &entry.live02_serial; source.context = &vcpu; source.validate = ValidateStop;
    source.stop = MakeNativeHandoffBinding(vcpu, CurrentProcessorIndex(), 0, vcpu.NativeHandoff.attempt);
    source.vmcs02 = vcpu.NativeVmcs02Phys; source.epoch = entry.ticket.epoch; source.sequence = entry.ticket.sequence;
    source.serial = entry.live02_serial; source.instruction = reinterpret_cast<u64>(HvNativeCallInstruction);
    source.continuation = reinterpret_cast<u64>(HvNativeCallContinuation);
    source.rcx = context.Rcx; source.rdx = context.Rdx; source.r8 = context.R8; source.r9 = context.R9;
    source.linear_bits = g_LinearAddressBits;
    return source;
}
}  // namespace knhv_native
