#include "vmm_internal.h"

#if KNHV_NATIVE_HOST_MEMORY
namespace {
using Phase = knhv::NativeLaunchPhase;
constexpr u64 kResumeFlag = 1ULL << 16;

bool Tracking(Phase phase) {
    return phase == Phase::Bound || phase == Phase::Armed ||
        phase == Phase::ExitObserved || phase == Phase::ResumeReady;
}

bool LocalOwner(const VcpuContext& vcpu) {
    const u32 cpu = CurrentProcessorIndex();
    return g_VcpuData != nullptr && cpu < g_ProcessorCount && &g_VcpuData[cpu] == &vcpu &&
        vcpu.NativeLaunch.binding.owner == reinterpret_cast<u64>(&vcpu) &&
        vcpu.NativeLaunch.binding.cpu == cpu;
}

bool Binding(VcpuContext& vcpu, knhv::NativeLaunchBinding& binding) {
    const auto& record = vcpu.NativeLaunch;
    const LONG generation = InterlockedCompareExchange(&g_HvTargetWorkGeneration, 0, 0);
    if (!LocalOwner(vcpu) || !NativeLaunchFreezeHeld() || KeGetCurrentIrql() != IPI_LEVEL ||
        InterlockedCompareExchange(&g_HvLifecycle, 0, 0) != kHvLifecycleStarting || generation <= 0 ||
        vcpu.HostStackTop < VMEXIT_FRAME_SIZE ||
        !MatchesFrozenNativeLaunch(CurrentProcessorIndex(), record.binding.epoch)) return false;
    binding = {reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys, vcpu.HostStackTop - VMEXIT_FRAME_SIZE,
        record.binding.epoch, record.binding.attempt, CurrentProcessorIndex(), g_ProcessorCount,
        static_cast<u32>(generation)};
    return knhv::IsNativeLaunchOwner(record, binding);
}

bool PhysicalOwner(VcpuContext& vcpu, const GuestContext& context,
    const knhv::NativeLaunchBinding& binding) {
    const auto* control = NativeEntryControl(vcpu);
    const auto& source = vcpu.NativeLaunch.source;
    u64 current = 0;
    return reinterpret_cast<u64>(&context) == binding.root_frame &&
        source.thunk == reinterpret_cast<u64>(GuestStartThunk) &&
        source.cpuid == reinterpret_cast<u64>(HvNativeLaunchFirstCpuidInstruction) &&
        source.continuation == reinterpret_cast<u64>(HvNativeLaunchFirstCpuidContinuation) &&
        source.cpuid <= ~u64{0} - 2 && source.continuation == source.cpuid + 2 &&
        InterlockedCompareExchange(&vcpu.State, 0, 0) == VcpuLaunched &&
        InterlockedCompareExchange(&vcpu.LaunchStage, 0, 0) == LaunchStageHandoff &&
        InterlockedCompareExchange(&vcpu.VmcsCurrent, 0, 0) == VmcsCurrentStateActive &&
        InterlockedCompareExchange(&vcpu.VmcsWriteFailed, 0, 0) == 0 &&
        InterlockedCompareExchange(&vcpu.VmcsReadFailed, 0, 0) == 0 &&
        control != nullptr && control->phase == knhv::NativeVmEntryPhase::Root01 &&
        control->sequence == vcpu.NativeLaunch.source.root_sequence &&
        HasNativeFirstExitCanonicalRoot(vcpu) && ValidateFrozenNativeLaunchAttempt(vcpu) &&
        knhv::IsNativeVmEntryControlValid(*control, binding.owner, binding.vmcs) &&
        VmxOk(HvVmPtrSt(&current)) && current == binding.vmcs;
}

bool ReadEquals(u32 field, u64 expected) {
    u64 actual = 0;
    return VmReadChecked(field, &actual) && actual == expected;
}

bool SafeSnapshot(const VcpuContext& vcpu, const GuestContext& context, bool completed) {
    const auto& source = vcpu.NativeLaunch.source;
    const u64 flags = source.flags & ~kResumeFlag;
    return context.HaltVm == 0 && context.AbortVm == 0 &&
        vcpu.LastExitReasonRaw == VM_EXIT_REASON_CPUID && vcpu.LastExitReasonBasic == VM_EXIT_REASON_CPUID &&
        vcpu.LastExitEntryFailure == 0 && vcpu.LastExitInstructionLength == 2 &&
        InterlockedCompareExchange(const_cast<volatile LONG*>(&vcpu.LastEventSnapshotValid), 0, 0) == 1 &&
        (vcpu.LastVmExitIntrInfo & VM_ENTRY_INTR_INFO_VALID) == 0 &&
        (vcpu.LastIdtVectoringInfo & VM_ENTRY_INTR_INFO_VALID) == 0 &&
        (vcpu.LastVmEntryIntrInfo & VM_ENTRY_INTR_INFO_VALID) == 0 &&
        vcpu.LastGuestInterruptibility == 0 && vcpu.LastGuestActivity == 0 &&
        vcpu.LastGuestPendingDbgExceptions == 0 && vcpu.LastGuestRip == source.cpuid &&
        vcpu.LastGuestRsp == source.frame && vcpu.LastRflags == flags &&
        context.GuestRip == (completed ? source.continuation : source.cpuid) &&
        context.GuestRsp == source.frame && context.Rbp == source.frame + 0x80 && context.Rflags == flags &&
        ReadEquals(VM_EXIT_REASON, VM_EXIT_REASON_CPUID) && ReadEquals(VM_EXIT_INSTRUCTION_LEN, 2) &&
        ReadEquals(GUEST_RIP, context.GuestRip) && ReadEquals(GUEST_RSP, context.GuestRsp) &&
        ReadEquals(GUEST_RFLAGS, context.Rflags) && ReadEquals(GUEST_INTERRUPTIBILITY_INFO, 0) &&
        ReadEquals(GUEST_ACTIVITY_STATE, 0) && ReadEquals(GUEST_PENDING_DBG_EXCEPTIONS, 0) &&
        ReadEquals(CONTROL_VM_ENTRY_INTR_INFO_FIELD, 0);
}

void Reject(VcpuContext& vcpu) {
    // ownership failure must not mutate another CPU's record
    if (LocalOwner(vcpu)) knhv::FailNativeLaunch(vcpu.NativeLaunch, vcpu.NativeLaunch.binding);
}
}  // namespace

bool ObserveFrozenNativeLaunchExit(VcpuContext& vcpu, GuestContext& context, u32 length) {
    auto& record = vcpu.NativeLaunch;
    if (!Tracking(record.phase)) return record.phase != Phase::Failed || !NativeLaunchFreezeHeld();
    if (record.phase == Phase::Bound) {
        Reject(vcpu);
        return false;
    }
    // an NMI handler may exit at HIGH_LEVEL while the original IPI remains held
    if (record.phase != Phase::Armed || vcpu.LastExitReasonRaw != VM_EXIT_REASON_CPUID ||
        context.GuestRip != record.source.cpuid) return true;
    knhv::NativeLaunchBinding binding{};
    const LONG count = InterlockedCompareExchange(&vcpu.VmExitCount, 0, 0);
    if (!Binding(vcpu, binding) || !PhysicalOwner(vcpu, context, binding) || count <= 0 ||
        vcpu.LastExitEntryFailure != 0) {
        Reject(vcpu);
        return false;
    }
    if (length != 2 || !SafeSnapshot(vcpu, context, false)) {
        Reject(vcpu);
        return false;
    }
    const auto* control = NativeEntryControl(vcpu);
    const knhv::NativeLaunchExitSource source{reinterpret_cast<u64>(&context), context.GuestRip,
        context.GuestRsp, context.Rbp, static_cast<u64>(count), control->sequence,
        vcpu.LastExitReasonRaw, length, static_cast<u32>(context.Rax), static_cast<u32>(context.Rcx)};
    const auto result = knhv::ObserveNativeLaunchExit(record, binding, source);
    if (result != knhv::NativeLaunchObservation::Observed ||
        InterlockedCompareExchange(&vcpu.VmExitCount, 0, 0) != count ||
        !PhysicalOwner(vcpu, context, binding)) {
        Reject(vcpu);
        return false;
    }
    return true;
}

void CompleteFrozenNativeLaunchExit(VcpuContext& vcpu, GuestContext& context) {
    auto& record = vcpu.NativeLaunch;
    if (record.phase != Phase::ExitObserved) return;
    knhv::NativeLaunchBinding binding{};
    const LONG count = InterlockedCompareExchange(&vcpu.VmExitCount, 0, 0);
    const bool safe = Binding(vcpu, binding) && count > 0 && PhysicalOwner(vcpu, context, binding) &&
        SafeSnapshot(vcpu, context, true) &&
        InterlockedCompareExchange(&vcpu.VmExitCount, 0, 0) == count && PhysicalOwner(vcpu, context, binding);
    if (!safe || !knhv::SealNativeLaunchResume(record, binding, static_cast<u64>(count), context.GuestRip, true)) {
        Reject(vcpu);
        context.AbortVm = 0;
        context.HaltVm = 1;
    }
}

void FailFrozenNativeLaunch(VcpuContext& vcpu) {
    if (!Tracking(vcpu.NativeLaunch.phase)) return;
    knhv::NativeLaunchBinding binding{};
    if (Binding(vcpu, binding)) knhv::FailNativeLaunch(vcpu.NativeLaunch, binding);
}
#else
bool ObserveFrozenNativeLaunchExit(VcpuContext& vcpu, GuestContext& context, u32 length) {
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(context); UNREFERENCED_PARAMETER(length);
    return true;
}
void CompleteFrozenNativeLaunchExit(VcpuContext& vcpu, GuestContext& context) {
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(context);
}
void FailFrozenNativeLaunch(VcpuContext& vcpu) { UNREFERENCED_PARAMETER(vcpu); }
#endif
