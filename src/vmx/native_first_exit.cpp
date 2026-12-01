#include "vmm_internal.h"

#if KNHV_NATIVE_HOST_MEMORY
namespace {
using Phase = knhv::NativeFirstExitPhase;
using Root = knhv::NativeFirstExitCanonicalRoot;
LONG ReadLong(const volatile LONG& value) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&value), 0, 0);
}
u64 ReadState(const knhv::NativeFirstExitControl& control) {
    return static_cast<u64>(InterlockedCompareExchange64(
        reinterpret_cast<volatile LONG64*>(const_cast<volatile u64*>(&control.state)), 0, 0));
}
knhv::NativeFirstExitSeed Seed(const VcpuContext& vcpu, u32 cpu) {
    return {reinterpret_cast<u64>(&vcpu), vcpu.VmxHostIdtBase,
        vcpu.HostStackTop >= VMEXIT_FRAME_SIZE ? vcpu.HostStackTop - VMEXIT_FRAME_SIZE : 0,
        vcpu.HostStackTop, vcpu.VmcsPhys, reinterpret_cast<u64>(HvNativeLaunchExitEntry),
        reinterpret_cast<u64>(HvVmExitEntryPoint), reinterpret_cast<u64>(vcpu.HostStack), cpu};
}
bool RecordedOwner(const VcpuContext& vcpu) {
    const auto cpu = vcpu.NativeLaunch.binding.cpu;
    return g_VcpuData != nullptr && cpu < g_ProcessorCount && &g_VcpuData[cpu] == &vcpu &&
        vcpu.NativeLaunch.binding.owner == reinterpret_cast<u64>(&vcpu) &&
        vcpu.NativeLaunch.binding.vmcs == vcpu.VmcsPhys;
}
bool RootValue(const VcpuContext& vcpu, u32 field, u64& value) {
    const auto& source = vcpu.NativeLaunchCurrent;
    if (!source.ready || source.root_count == 0 || source.root_count > knhv::kNativeLaunchRootCapacity) return false;
    bool found = false;
    for (u32 i = 0; i < source.root_count; ++i) if (source.root[i].field == field) {
        if (found) return false;
        value = source.root[i].value; found = true;
    }
    return found;
}
bool ArmSource(const VcpuContext& vcpu, u64 sequence, u64 baseline, knhv::NativeFirstExitArm& arm) {
    arm.binding = vcpu.NativeLaunch.binding; arm.sequence = sequence;
    arm.capture = reinterpret_cast<u64>(&vcpu.NativeLaunchAttempt.capture);
    arm.image = reinterpret_cast<u64>(vcpu.NativeLaunchAttempt.image); arm.baseline = baseline;
    u64 rip = 0, rsp = 0;
    return RootValue(vcpu, knhv::kVmcsFieldHostRip, rip) && rip == NativeInitialHostRip() &&
        RootValue(vcpu, knhv::kVmcsFieldHostRsp, rsp) && rsp == NativeInitialHostRsp(vcpu) &&
        RootValue(vcpu, knhv::kVmcsFieldHostCr3, arm.root_cr3) &&
        RootValue(vcpu, knhv::kVmcsFieldHostCr4, arm.root_cr4);
}
bool LocalHardwareOwner(const VcpuContext& vcpu, const knhv::NativeFirstExitControl& first) {
    const auto* entry = NativeEntryControl(vcpu);
    u64 current = 0;
    return RecordedOwner(vcpu) && CurrentProcessorIndex() == vcpu.NativeLaunch.binding.cpu &&
        (KeGetCurrentIrql() == IPI_LEVEL || KeGetCurrentIrql() == HIGH_LEVEL) && ReadLong(g_HvLifecycle) == kHvLifecycleStarting &&
        MatchesFrozenNativeFirstExit(vcpu.NativeLaunch.binding.cpu, vcpu.NativeLaunch.binding.epoch) &&
        ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateActive && ReadLong(vcpu.VmcsReadFailed) == 0 &&
        ReadLong(vcpu.VmcsWriteFailed) == 0 && entry != nullptr &&
        entry->phase == knhv::NativeVmEntryPhase::Root01 && entry->sequence == first.sequence &&
        knhv::IsNativeVmEntryControlValid(*entry, first.owner, first.vmcs) &&
        __readcr3() == first.root_cr3 && __readcr4() == first.root_cr4 && GetIdtBase() == first.idtr &&
        VmxOk(HvVmPtrSt(&current)) && current == first.vmcs;
}
bool CanonicalField(const knhv::NativeFirstExitControl& first, const knhv::NativeLaunchField& source,
                    knhv::NativeLaunchField& expected) {
    expected = source;
    if (source.field == knhv::kVmcsFieldHostRip) {
        if (source.value != first.first_rip) return false;
        expected.value = first.normal_rip;
    } else if (source.field == knhv::kVmcsFieldHostRsp) {
        if (source.value != first.frame) return false;
        expected.value = first.stack;
    }
    return true;
}
bool CanonicalSource(const VcpuContext& vcpu, const knhv::NativeFirstExitControl& first, const Root& root) {
    const auto& source = vcpu.NativeLaunchCurrent;
    if (!root.ready || !source.ready || source.root_count == 0 ||
        source.root_count > knhv::kNativeLaunchRootCapacity || root.count != source.root_count ||
        root.verified != root.count || root.revision != first.initial_revision ||
        root.sequence != first.sequence || !knhv::IsNativeLaunchOwner(vcpu.NativeLaunch, root.binding)) return false;
    for (u32 i = 0; i < root.count; ++i) {
        knhv::NativeLaunchField expected{};
        if (!CanonicalField(first, source.root[i], expected) || root.fields[i].field != expected.field ||
            root.fields[i].value != expected.value) return false;
        for (u32 j = 0; j < i; ++j) if (root.fields[j].field == root.fields[i].field) return false;
    }
    return true;
}
}
#endif

u64 NativeInitialHostRip() {
#if KNHV_NATIVE_HOST_MEMORY
    return reinterpret_cast<u64>(HvNativeLaunchExitEntry);
#else
    return reinterpret_cast<u64>(HvVmExitEntryPoint);
#endif
}
u64 NativeInitialHostRsp(const VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    return vcpu.HostStackTop >= VMEXIT_FRAME_SIZE ? vcpu.HostStackTop - VMEXIT_FRAME_SIZE : 0;
#else
    return vcpu.HostStackTop;
#endif
}
bool InitializeNativeFirstExitState(VcpuContext& vcpu, u32 cpu) {
#if KNHV_NATIVE_HOST_MEMORY
    auto* first = NativeFirstExitState(vcpu);
    if (first == nullptr || cpu >= g_ProcessorCount) return false;
    return knhv::InitializeNativeFirstExitControl(*first, Seed(vcpu, cpu));
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(cpu);
    return true;
#endif
}
bool ArmNativeFirstExit(VcpuContext& vcpu, const knhv::NativeLaunchFrameSource& source) {
#if KNHV_NATIVE_HOST_MEMORY
    auto* first = NativeFirstExitState(vcpu);
    const auto* entry = NativeEntryControl(vcpu);
    if (first == nullptr || !RecordedOwner(vcpu) || CurrentProcessorIndex() != vcpu.NativeLaunch.binding.cpu ||
        KeGetCurrentIrql() != IPI_LEVEL || !MatchesFrozenNativeLaunch(vcpu.NativeLaunch.binding.cpu, vcpu.NativeLaunch.binding.epoch) ||
        vcpu.NativeLaunch.phase != knhv::NativeLaunchPhase::Bound || ReadLong(vcpu.State) != VcpuVmxOn ||
        entry == nullptr || entry->sequence != source.root_sequence ||
        !knhv::IsNativeVmEntryControlValid(*entry, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys) ||
        entry->phase != knhv::NativeVmEntryPhase::Root01 ||
        vcpu.NativeLaunchAttempt.capture.phase != static_cast<u64>(knhv::NativeLaunchAttemptPhase::Prepared)) return false;
    knhv::NativeFirstExitArm arm{};
    if (!ArmSource(vcpu, source.root_sequence, source.baseline_exits, arm)) return false;
    RtlZeroMemory(&vcpu.NativeFirstExitCanonical, sizeof(vcpu.NativeFirstExitCanonical));
    if (!knhv::ArmNativeFirstExitControl(*first, Seed(vcpu, vcpu.NativeLaunch.binding.cpu), arm)) return false;
    MemoryBarrier();
    return true;
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(source);
    return true;
#endif
}
bool PublishNativeFirstExitRoot(VcpuContext& vcpu, const GuestContext& context) {
#if KNHV_NATIVE_HOST_MEMORY
    auto* first = NativeFirstExitState(vcpu);
    if (first == nullptr || !LocalHardwareOwner(vcpu, *first) || ReadLong(vcpu.State) != VcpuLaunched ||
        reinterpret_cast<u64>(&context) != first->frame ||
        vcpu.NativeLaunch.phase != knhv::NativeLaunchPhase::Armed || !ValidateFrozenNativeLaunchAttemptAtFirstExit(vcpu)) return false;
    knhv::NativeFirstExitArm arm{};
    const auto& source = vcpu.NativeLaunch.source;
    const auto seed = Seed(vcpu, vcpu.NativeLaunch.binding.cpu);
    if (!ArmSource(vcpu, source.root_sequence, source.baseline_exits, arm) ||
        !knhv::IsNativeFirstExitNormalReceipt(*first, seed, arm)) return false;
    u64 raw = 0;
    if (!VmReadChecked(VM_EXIT_REASON, &raw) || raw != first->raw) return false;
    auto& root = vcpu.NativeFirstExitCanonical;
    if (root.ready || root.verified != 0) return false;
    root.binding = arm.binding; root.sequence = arm.sequence; root.revision = first->initial_revision;
    root.count = vcpu.NativeLaunchCurrent.root_count;
    for (u32 i = 0; i < root.count; ++i) {
        if (!LocalHardwareOwner(vcpu, *first) || !knhv::IsNativeFirstExitNormalReceipt(*first, seed, arm) ||
            !CanonicalField(*first, vcpu.NativeLaunchCurrent.root[i], root.fields[i])) return false;
        for (u32 j = 0; j < i; ++j) if (root.fields[j].field == root.fields[i].field) return false;
        u64 actual = 0;
        if (!VmReadChecked(root.fields[i].field, &actual) || actual != root.fields[i].value) return false;
        ++root.verified;
    }
    if (!LocalHardwareOwner(vcpu, *first)) return false;
    first->canonical_revision = first->initial_revision;
    MemoryBarrier();
    for (u32 retry = 0; retry < 2; ++retry) {
        const u64 before = ReadState(*first);
        if ((before & ~knhv::kNativeFirstExitCancel) != static_cast<u64>(Phase::NormalForwarded)) return false;
        const u64 after = (before & knhv::kNativeFirstExitCancel) | static_cast<u64>(Phase::CanonicalPublished);
        if (static_cast<u64>(InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(&first->state),
            static_cast<LONG64>(after), static_cast<LONG64>(before))) == before) {
            root.ready = true;
            MemoryBarrier();
            return HasNativeFirstExitCanonicalRoot(vcpu);
        }
    }
    return false;
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(context);
    return true;
#endif
}
bool HasNativeFirstExitCanonicalRoot(const VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    const auto* first = NativeFirstExitState(vcpu);
    if (first == nullptr || !RecordedOwner(vcpu)) return false;
    knhv::NativeFirstExitArm arm{};
    const auto& source = vcpu.NativeLaunch.source;
    return ArmSource(vcpu, source.root_sequence, source.baseline_exits, arm) &&
        knhv::IsNativeFirstExitCanonicalReceipt(*first, Seed(vcpu, vcpu.NativeLaunch.binding.cpu), arm) &&
        CanonicalSource(vcpu, *first, vcpu.NativeFirstExitCanonical);
#else
    UNREFERENCED_PARAMETER(vcpu);
    return true;
#endif
}
bool CanReleaseNativeFirstExitState(const VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    const auto* first = NativeFirstExitState(vcpu);
    if (first == nullptr || first->signature == 0) return true;
    if (!knhv::IsNativeFirstExitControlValid(*first, Seed(vcpu, static_cast<u32>(first->cpu)))) return false;
    const auto phase = static_cast<Phase>(static_cast<u32>(ReadState(*first)));
    if (phase == Phase::Idle) return true;
    if (phase == Phase::CanonicalPublished) return HasNativeFirstExitCanonicalRoot(vcpu);
    const LONG state = ReadLong(vcpu.State);
    return (phase == Phase::Armed || phase == Phase::Failed) && ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateNone &&
        (state == VcpuUninitialized || state == VcpuFailed || state == VcpuStopped);
#else
    UNREFERENCED_PARAMETER(vcpu);
    return true;
#endif
}
bool ValidateNativeLaunchLateSource(const VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    const u32 cpu = CurrentProcessorIndex();
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount || &g_VcpuData[cpu] != &vcpu) return false;
    const auto* first = NativeFirstExitState(vcpu);
    if (first == nullptr || !LocalHardwareOwner(vcpu, *first) ||
        !ValidateFrozenNativeLaunchAttemptAtFirstExit(vcpu)) return false;
    knhv::NativeFirstExitArm arm{};
    const auto& source = vcpu.NativeLaunch.source;
    return ArmSource(vcpu, source.root_sequence, source.baseline_exits, arm) &&
        knhv::IsNativeFirstExitLateReceipt(*first, Seed(vcpu, cpu), arm);
#else
    UNREFERENCED_PARAMETER(vcpu);
    return false;
#endif
}
extern "C" void HandleNativeLaunchFirstFailure(u64 owner, void* frame, void* control) {
#if KNHV_NATIVE_HOST_MEMORY
    const u32 cpu = CurrentProcessorIndex();
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount) return;
    auto& vcpu = g_VcpuData[cpu];
    const auto* first = NativeFirstExitState(vcpu);
    if (first == nullptr || owner != reinterpret_cast<u64>(&vcpu) || control != first ||
        reinterpret_cast<u64>(frame) != first->frame || !ValidateNativeLaunchLateSource(vcpu)) return;
    vcpu.LastExitReason = static_cast<long>(first->raw & 0xFFFFU);
    vcpu.LastExitReasonRaw = static_cast<u32>(first->raw);
    vcpu.LastExitReasonBasic = static_cast<u32>(first->raw & 0xFFFFU);
    vcpu.LastExitEntryFailure = 1;
    vcpu.LastExitQualification = first->qualification;
    WriteHvTrace(&vcpu, cpu, HvTraceEventVmEntryFailure, first->raw, first->qualification);
    (void)BeginNativeLaunchRecovery(vcpu);
#else
    UNREFERENCED_PARAMETER(owner); UNREFERENCED_PARAMETER(frame); UNREFERENCED_PARAMETER(control);
#endif
}
