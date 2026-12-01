#include "vmm_internal.h"
#include "knhv_native_cpu_freeze.h"

extern "C" {
__declspec(align(64)) knhv::NativeLaunchStackGuard g_HvNativeLaunchStackGuard{};
}

#if KNHV_NATIVE_HOST_MEMORY
namespace {
using Slot = knhv::NativeCpuFreezeSlot;
using Phase = knhv::NativeCpuFreezePhase;
using LaunchPhase = knhv::NativeLaunchPhase;
constexpr u64 kLaunchFreezeBudget = 1ULL << 30;
struct alignas(64) FrozenNativeLaunchState {
    volatile LONG64 slots[static_cast<u32>(Slot::Count)]{};
    volatile LONG64 start_tsc = 0, epoch = 0;
    volatile LONG owner = 0, broadcast_joined = 0;
    knhv::NativeLaunchBinding target{};
};
FrozenNativeLaunchState g_FrozenNativeLaunch;

LONG ReadLong(const volatile LONG& value) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&value), 0, 0);
}
bool Topology(u32 count) {
    return count != 0 && count <= 64 && g_VcpuData != nullptr && count == g_ProcessorCount &&
        ReadLong(g_HvLifecycle) == kHvLifecycleStarting && KeQueryActiveGroupCount() == 1 &&
        KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS) == count &&
        KeQueryActiveProcessorCountEx(0) == count &&
        static_cast<u64>(KeQueryGroupAffinity(0)) == knhv::NativeCpuFreezeMask(count);
}
bool WorkMatches(u32 cpu, u32 generation) {
    if (g_HvTargetLaunchDpcWork == nullptr || cpu >= g_ProcessorCount || generation == 0) return false;
    const auto& work = g_HvTargetLaunchDpcWork[cpu];
    return work.ProcessorIndex == cpu && work.Target.Group == 0 && work.Target.Number == cpu &&
        ReadLong(work.Generation) > 0 && static_cast<u32>(ReadLong(work.Generation)) == generation &&
        ReadLong(work.State) == TargetWorkExecuting && ReadLong(work.DpcQueued) == 1 &&
        ReadLong(work.DpcCompleted) == 0 && ReadLong(work.TimedOut) == 0 &&
        ReadLong(work.ObservedIrql) == DISPATCH_LEVEL && ReadLong(work.ObservedProcessorTag) == static_cast<LONG>(cpu);
}
bool DiagnosticsClean(const VcpuContext& vcpu) {
    const auto* abort_word = vcpu.VmcsVirt == nullptr ? nullptr :
        reinterpret_cast<const volatile u32*>(static_cast<const u8*>(vcpu.VmcsVirt) + sizeof(u32));
    return abort_word != nullptr && *abort_word == 0 &&
        ReadLong(vcpu.FatalSnapshotCommitState) == HvFatalSnapshotEmpty &&
        InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&g_HvHostFaultRecord.CommitState), 0, 0) == 0 &&
        ReadLong(vcpu.VmcsWriteFailed) == 0 && ReadLong(vcpu.VmcsReadFailed) == 0 &&
        ReadLong(vcpu.VmcsValueMismatch) == 0 && ReadLong(vcpu.TeardownRequest) == 0 &&
        vcpu.LastVmResumeFlags == 0 &&
        vcpu.LastExitEntryFailure == 0 && ReadLong(vcpu.LastExitAction) != kExitActionHalt;
}
bool NativeReady(const VcpuContext& vcpu) {
    return ReadLong(vcpu.State) == VcpuVmxOn && ReadLong(vcpu.LaunchStage) == LaunchStageReady &&
        ReadLong(vcpu.LaunchCheckStage) == LaunchCheckReady &&
        ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateActive && ReadLong(vcpu.TeardownQuiesced) == 0 &&
        vcpu.NativeLaunchPrepared.ready;
}
bool CpuEligible(u32 cpu) {
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount) return false;
    auto& vcpu = g_VcpuData[cpu];
    const knhv::NativeLaunchCpuEligibility state{
        cpu == g_FrozenNativeLaunch.target.cpu, NativeReady(vcpu), IsNativeProcessorReleased(vcpu),
        ReadLong(vcpu.State) == VcpuLaunched && ReadLong(vcpu.LaunchStage) == LaunchStageGuestActive &&
            ReadLong(vcpu.TeardownQuiesced) == 0,
        ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateActive,
        CanReleaseNativeNestedEntry(vcpu) && CanReleaseNativeL2Probe(vcpu), DiagnosticsClean(vcpu)};
    return knhv::IsNativeLaunchCpuEligible(state);
}
bool PhysicalTargetReady(VcpuContext& vcpu) {
    if (!NativeReady(vcpu) || (__readcr4() & CR4_VMXE) == 0 || !DiagnosticsClean(vcpu)) return false;
    u64 current = 0;
    return VmxOk(HvVmPtrSt(&current)) && current == vcpu.VmcsPhys;
}
void ClearStackGuard() {
    InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&g_HvNativeLaunchStackGuard.epoch), 0);
}
bool PrepareStackGuard(VcpuContext& vcpu) {
    ULONG_PTR low = 0, high = 0;
    IoGetStackLimits(&low, &high);
    const u64 entry = reinterpret_cast<u64>(_AddressOfReturnAddress());
    knhv::NativeLaunchStackGuard guard{vcpu.NativeLaunch.binding.epoch, low, high, knhv::kNativeLaunchStackBudget};
    if (low == 0 || high <= low || !knhv::IsNativeCallUpperAddress(low, g_LinearAddressBits) ||
        !knhv::IsNativeLaunchStackEntry(guard, guard.epoch, entry) ||
        static_cast<u64>(IoGetRemainingStackSize()) < guard.required_bytes) return false;
    if (!ValidateFrozenNativeLaunchSource(vcpu, guard) ||
        guard.epoch != vcpu.NativeLaunch.binding.epoch || guard.required_bytes != knhv::kNativeLaunchStackBudget ||
        !knhv::IsNativeLaunchStackEntry(guard, vcpu.NativeLaunch.binding.epoch, entry)) return false;
    ClearStackGuard();
    vcpu.NativeLaunch.stack = guard;
    g_HvNativeLaunchStackGuard.low = guard.low;
    g_HvNativeLaunchStackGuard.high = guard.high;
    g_HvNativeLaunchStackGuard.required_bytes = guard.required_bytes;
    MemoryBarrier();
    InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&g_HvNativeLaunchStackGuard.epoch), static_cast<LONG64>(guard.epoch));
    return true;
}
__declspec(noreturn) void UnresolvedLaunch(VcpuContext& vcpu) {
    knhv::FailNativeLaunch(vcpu.NativeLaunch, vcpu.NativeLaunch.binding);
    WriteHvTrace(&vcpu, CurrentProcessorIndex(), HvTraceEventContractFail,
        static_cast<u64>(vcpu.NativeLaunch.phase), static_cast<u64>(vcpu.NativeLaunchPlan.failure));
    InterlockedExchange(&vcpu.LaunchStage, LaunchStageParked);
    InterlockedExchange(&vcpu.State, VcpuParked);
    InterlockedExchange(&g_HvLifecycle, kHvLifecycleQuarantined);
    _disable();
    for (;;) YieldProcessor();
}
void CleanupNativeReady(VcpuContext& vcpu) {
    if (NativeReady(vcpu)) {
        AbortHvLaunch((__readcr4() & CR4_VMXE) != 0 ? VMX_LAUNCH_MARKER_FAILURE_MAGIC : VMX_LAUNCH_NOT_VMX_MAGIC);
    }
    if (!IsNativeProcessorReleased(vcpu)) UnresolvedLaunch(vcpu);
}
bool InvokePreparedLaunch(u32 cpu) {
    auto& vcpu = g_VcpuData[cpu];
    auto& record = vcpu.NativeLaunch;
    const auto binding = record.binding;
    if (!CpuEligible(cpu) || !PrepareStackGuard(vcpu)) {
        (void)knhv::RejectNativeLaunchFrame(record, binding);
        return false;
    }
    (void)EnablePreparedHvCallback(static_cast<ULONG_PTR>(binding.epoch));
    ClearStackGuard();
    const bool cet_live = NativeCetBootstrapIsLive(vcpu);
    if (knhv::IsNativeLaunchGuestReturnReady(record, binding, true, cet_live)) {
        // the actual near return is recorded before MarkRunning so an intervening NMI sees a coherent phase
        const bool guest_owner = ReadLong(vcpu.State) == VcpuLaunched && ReadLong(vcpu.LaunchStage) == LaunchStageHandoff;
        if (!knhv::CompleteNativeLaunchGuestReturn(record, binding, true, guest_owner, cet_live)) UnresolvedLaunch(vcpu);
        MarkCurrentVcpuRunning();
        const bool active = ReadLong(vcpu.State) == VcpuLaunched && ReadLong(vcpu.LaunchStage) == LaunchStageGuestActive;
        if (!active) UnresolvedLaunch(vcpu);
        return true;
    }
    if (NativeReady(vcpu) && knhv::RejectNativeLaunchFrame(record, binding)) return false;
    if (IsNativeProcessorReleased(vcpu) && record.phase == LaunchPhase::NativeReturned &&
        record.result == knhv::NativeLaunchResult::NativeFailure) return false;
    if (IsNativeProcessorReleased(vcpu) && knhv::CompleteNativeLaunchNativeReturn(record, binding, true)) return false;
    UnresolvedLaunch(vcpu);
}
ULONG_PTR FrozenLaunchOnProcessors(ULONG_PTR epoch);
struct FreezeOps {
    bool allow_nmi = false;
    u64 Read(Slot slot) const {
        return static_cast<u64>(InterlockedCompareExchange64(&g_FrozenNativeLaunch.slots[static_cast<u32>(slot)], 0, 0));
    }
    void Write(Slot slot, u64 value) {
        InterlockedExchange64(&g_FrozenNativeLaunch.slots[static_cast<u32>(slot)], static_cast<LONG64>(value));
    }
    u64 CompareExchange(Slot slot, u64 desired, u64 expected) {
        return static_cast<u64>(InterlockedCompareExchange64(&g_FrozenNativeLaunch.slots[static_cast<u32>(slot)],
            static_cast<LONG64>(desired), static_cast<LONG64>(expected)));
    }
    u64 Or(Slot slot, u64 value) {
        return static_cast<u64>(InterlockedOr64(&g_FrozenNativeLaunch.slots[static_cast<u32>(slot)], static_cast<LONG64>(value)));
    }
    bool Identity(u32 cpu) const {
        PROCESSOR_NUMBER processor{};
        KeGetCurrentProcessorNumberEx(&processor);
        const auto& target = g_FrozenNativeLaunch.target;
        const auto irql = KeGetCurrentIrql();
        return (irql == IPI_LEVEL || (allow_nmi && irql == HIGH_LEVEL)) && ReadLong(g_FrozenNativeLaunch.owner) == 1 &&
            Topology(target.cpu_count) && cpu < target.cpu_count && processor.Group == 0 && processor.Number == cpu &&
            KeGetProcessorIndexFromNumber(&processor) == cpu && WorkMatches(target.cpu, target.work_generation) &&
            knhv::IsNativeLaunchOwner(g_VcpuData[target.cpu].NativeLaunch, target);
    }
    bool Eligible(u32 cpu) const { return CpuEligible(cpu); }
    bool Expired() const {
        const u64 start = static_cast<u64>(InterlockedCompareExchange64(&g_FrozenNativeLaunch.start_tsc, 0, 0));
        return __rdtsc() - start >= kLaunchFreezeBudget;
    }
    void Pause() const { YieldProcessor(); }
    void Broadcast(u64 epoch) const {
        (void)KeIpiGenericCall(FrozenLaunchOnProcessors, static_cast<ULONG_PTR>(epoch));
        InterlockedExchange(&g_FrozenNativeLaunch.broadcast_joined, 1);
    }
    bool Operation(u32 cpu) const { return InvokePreparedLaunch(cpu); }
};
ULONG_PTR FrozenLaunchOnProcessors(ULONG_PTR epoch) {
    PROCESSOR_NUMBER processor{};
    KeGetCurrentProcessorNumberEx(&processor);
    FreezeOps ops;
    knhv::RunNativeCpuFreezeParticipant(ops, static_cast<u64>(epoch), processor.Group == 0 ? processor.Number : ~u32{0});
    return 0;
}
bool PrepareLaunchBinding(VcpuContext& vcpu, u32 cpu, knhv::NativeLaunchBinding& binding) {
    const u64 previous = static_cast<u64>(InterlockedCompareExchange64(&g_FrozenNativeLaunch.epoch, 0, 0));
    if (previous == ~u64{0} || vcpu.NativeLaunch.binding.attempt == ~u64{0} ||
        vcpu.HostStackTop < VMEXIT_FRAME_SIZE || g_HvTargetLaunchDpcWork == nullptr) return false;
    const LONG generation = ReadLong(g_HvTargetLaunchDpcWork[cpu].Generation);
    if (generation <= 0 || !WorkMatches(cpu, static_cast<u32>(generation))) return false;
    binding = {reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys, vcpu.HostStackTop - VMEXIT_FRAME_SIZE,
        previous + 1, vcpu.NativeLaunch.binding.attempt + 1, cpu, g_ProcessorCount, static_cast<u32>(generation)};
    if (!knhv::BeginNativeLaunch(vcpu.NativeLaunch, binding, PhysicalTargetReady(vcpu))) return false;
    InterlockedExchange64(&g_FrozenNativeLaunch.epoch, static_cast<LONG64>(binding.epoch));
    g_FrozenNativeLaunch.target = binding;
    return true;
}
void FinishLaunch(VcpuContext& vcpu, const knhv::NativeLaunchBinding& binding, bool success) {
    const bool joined = ReadLong(g_FrozenNativeLaunch.broadcast_joined) == 1;
    if (vcpu.NativeLaunch.phase != LaunchPhase::GuestReturned) {
        CleanupNativeReady(vcpu);
        if (joined) {
            if (vcpu.NativeLaunch.phase != LaunchPhase::NativeReturned &&
                !knhv::CompleteNativeLaunchNativeReturn(vcpu.NativeLaunch, binding, true)) UnresolvedLaunch(vcpu);
        } else if (!knhv::CancelUnbroadcastNativeLaunch(vcpu.NativeLaunch, binding, true)) UnresolvedLaunch(vcpu);
    }
    if (joined && (knhv::CompleteJoinedNativeLaunch(vcpu.NativeLaunch, binding, true) != success ||
        vcpu.NativeLaunch.phase != LaunchPhase::Joined)) UnresolvedLaunch(vcpu);
}
}  // namespace
#endif

extern "C" void RunPreparedNativeLaunchFrozen() {
#if KNHV_NATIVE_HOST_MEMORY
    const u32 cpu = CurrentProcessorIndex();
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount) return;
    auto& vcpu = g_VcpuData[cpu];
    if (KeGetCurrentIrql() != DISPATCH_LEVEL || !Topology(g_ProcessorCount) ||
        ReadLong(g_HvTargetActiveProcessor) != static_cast<LONG>(cpu) ||
        InterlockedCompareExchange(&g_FrozenNativeLaunch.owner, 1, 0) != 0) {
        CleanupNativeReady(vcpu);
        if (!ReleaseNativeLaunchSource(vcpu)) UnresolvedLaunch(vcpu);
        return;
    }
    InterlockedExchange(&g_FrozenNativeLaunch.broadcast_joined, 0);
    knhv::NativeLaunchBinding binding{};
    if (PrepareLaunchBinding(vcpu, cpu, binding)) {
        FreezeOps ops;
        const knhv::NativeCpuFreezePlan plan{binding.epoch, binding.cpu_count, cpu, knhv::NativeCpuFreezeMask(binding.cpu_count)};
        InterlockedExchange64(&g_FrozenNativeLaunch.start_tsc, static_cast<LONG64>(__rdtsc()));
        const bool succeeded = knhv::RunEligibleNativeCpuFreeze(ops, plan);
        FinishLaunch(vcpu, binding, succeeded);
    } else CleanupNativeReady(vcpu);
    ClearStackGuard();
    if (!ReleaseNativeLaunchSource(vcpu)) UnresolvedLaunch(vcpu);
    InterlockedExchange(&g_FrozenNativeLaunch.owner, 0);
#endif
}

bool NativeLaunchFreezeHeld() {
#if KNHV_NATIVE_HOST_MEMORY
    // steady-state exits only read this cache line; no cross-CPU locked write is needed when idle
    if (g_FrozenNativeLaunch.owner == 0) return false;
    FreezeOps ops;
    return ops.Read(Slot::Phase) == static_cast<u64>(Phase::Claimed);
#else
    return false;
#endif
}
bool ReadFrozenNativeLaunch(u32 cpu, u64& epoch) {
#if KNHV_NATIVE_HOST_MEMORY
    FreezeOps ops;
    return ReadLong(g_FrozenNativeLaunch.owner) == 1 && knhv::ReadNativeCpuFreezeEpoch(ops, cpu, KeGetCurrentIrql() == IPI_LEVEL, epoch);
#else
    UNREFERENCED_PARAMETER(cpu); UNREFERENCED_PARAMETER(epoch);
    return false;
#endif
}
bool MatchesFrozenNativeLaunch(u32 cpu, u64 epoch) {
    u64 observed = 0;
    return epoch != 0 && ReadFrozenNativeLaunch(cpu, observed) && observed == epoch;
}
bool MatchesFrozenNativeFirstExit(u32 cpu, u64 epoch) {
#if KNHV_NATIVE_HOST_MEMORY
    FreezeOps ops;
    ops.allow_nmi = true;
    const auto irql = KeGetCurrentIrql();
    u64 observed = 0;
    return epoch != 0 && ReadLong(g_FrozenNativeLaunch.owner) == 1 &&
        knhv::ReadNativeCpuFreezeEpoch(ops, cpu, irql == IPI_LEVEL || irql == HIGH_LEVEL, observed) && observed == epoch;
#else
    UNREFERENCED_PARAMETER(cpu); UNREFERENCED_PARAMETER(epoch);
    return false;
#endif
}
extern "C" ULONG_PTR PrepareFrozenHvCallback(u64 epoch, void* guest_stack, void* guest_ip) {
#if KNHV_NATIVE_HOST_MEMORY
    const u32 cpu = CurrentProcessorIndex();
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount || !MatchesFrozenNativeLaunch(cpu, epoch)) return 0;
    auto& vcpu = g_VcpuData[cpu];
    auto& record = vcpu.NativeLaunch;
    const auto binding = record.binding;
    const u64 frame = reinterpret_cast<u64>(guest_stack);
    if (!PhysicalTargetReady(vcpu) || record.phase != LaunchPhase::Bound ||
        !knhv::IsNativeLaunchOwner(record, g_FrozenNativeLaunch.target) ||
        guest_ip != reinterpret_cast<void*>(GuestStartThunk) || frame > ~u64{0} - knhv::kNativeLaunchFrameBytes ||
        !knhv::IsNativeLaunchStackEntry(record.stack, epoch, frame + knhv::kNativeLaunchFrameBytes)) return 0;
    if (!RetargetFrozenNativeLaunchState(vcpu, epoch, guest_stack, guest_ip)) return 0;
    const auto* control = NativeEntryControl(vcpu);
    const LONG baseline = ReadLong(vcpu.VmExitCount);
    if (control == nullptr || baseline < 0 || control->phase != knhv::NativeVmEntryPhase::Root01 ||
        !knhv::IsNativeVmEntryControlValid(*control, binding.owner, binding.vmcs) || !MatchesFrozenNativeLaunch(cpu, epoch)) return 0;
    const knhv::NativeLaunchFrameSource source{frame, reinterpret_cast<u64>(guest_ip),
        reinterpret_cast<u64>(HvNativeLaunchFirstCpuidInstruction), reinterpret_cast<u64>(HvNativeLaunchFirstCpuidContinuation),
        vcpu.NativeLaunchPlan.flags, static_cast<u64>(baseline), control->sequence, g_LinearAddressBits};
    auto* capture = PrepareFrozenNativeLaunchAttempt(vcpu, frame, control->sequence);
    if (capture == nullptr) return 0;
    MemoryBarrier();
    if (!ArmNativeFirstExit(vcpu, source)) return 0;
    if (!ArmNativeLaunchRecovery(vcpu, source)) return 0;
    return knhv::ArmNativeLaunch(record, binding, source) ? reinterpret_cast<ULONG_PTR>(capture) : 0;
#else
    UNREFERENCED_PARAMETER(epoch); UNREFERENCED_PARAMETER(guest_stack); UNREFERENCED_PARAMETER(guest_ip);
    return 0;
#endif
}
