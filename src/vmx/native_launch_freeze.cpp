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
constexpr u32 kLaunchPeerNmiDrainLimit = 32;
// no retry starts after two budgets, so all attempts fit in three and stay inside the coordinator's target deadline
constexpr u32 kLaunchFreezeRetryLimit = 3, kLaunchFreezeRetryPauses = 1U << 14;
constexpr u64 kLaunchFreezeRetryWindow = 2 * kLaunchFreezeBudget;
constexpr char kPeerNmiDrainStage[] = "peer-nmi-drain", kFreezeCancelledStage[] = "freeze-cancelled";
struct alignas(64) FrozenNativeLaunchState {
    volatile LONG64 slots[static_cast<u32>(Slot::Count)]{};
    volatile LONG64 start_tsc = 0, epoch = 0;
    volatile LONG owner = 0, broadcast_joined = 0;
    knhv::NativeLaunchBinding target{};
};
FrozenNativeLaunchState g_FrozenNativeLaunch;
struct LaunchFailureDiagnostics {
    volatile LONG recorded = 0, complete = 0;
    const char* stage = nullptr;
    const char* release_failure = nullptr;
    u32 cpu = 0, rejected_cpu = 0, eligibility = 0, diagnostics = 0;
    u32 source_failure = 0, current_failure = 0, current_index = 0;
    u32 plan_failure = 0, plan_index = 0, plan_count = 0, plan_verified = 0;
    u64 epoch = 0, slots_epoch = 0, freeze_phase = 0, expected = 0;
    u64 arrived = 0, eligible = 0, departed = 0, callback_returned = 0;
    u64 operation_succeeded = 0, attempt_phase = 0, early_flags = 0;
    u64 nmi_pending = 0, nmi_event = 0, nmi_attempt = 0, nmi_armed = 0, nmi_window = 0;
    u32 nmi_phase = 0, drain_count = 0;
    LONG broadcast_joined = 0;
    bool source_captured = false;
};
LaunchFailureDiagnostics g_LaunchFailureDiagnostics[64]{};
struct LaunchRetryDiagnostics {
    const char* cause = nullptr;
    u32 retries = 0, rejected_cpu = 0, drain_count = 0;
};
LaunchRetryDiagnostics g_LaunchRetryDiagnostics[64]{};
volatile LONG g_LaunchCallerRejected[64]{};

void RecordFailure(u32 target, const char* stage, u32 rejected, u32 eligibility = 0, u32 diagnostics = 0,
    const char* release_failure = nullptr, u32 drain_count = 0) {
    if (target >= 64 || target >= g_ProcessorCount || g_VcpuData == nullptr) return;
    auto& report = g_LaunchFailureDiagnostics[target];
    if (InterlockedCompareExchange(&report.recorded, -1, 0) != 0) return;
    report.cpu = target; report.stage = stage; report.rejected_cpu = rejected;
    report.eligibility = eligibility; report.diagnostics = diagnostics;
    report.release_failure = release_failure;
    report.drain_count = drain_count;
    if (rejected < g_ProcessorCount) {
        const auto& vcpu = g_VcpuData[rejected];
        const auto* capture = NativeRootNmiControl(vcpu);
        const auto* delivery = NativeNmiDeliveryState(vcpu);
        if (capture != nullptr) report.nmi_pending = capture->pending;
        if (delivery != nullptr) {
            report.nmi_phase = static_cast<u32>(delivery->phase); report.nmi_event = delivery->event_id;
            report.nmi_attempt = delivery->attempts; report.nmi_armed = delivery->armed_attempt;
            report.nmi_window = delivery->window_armed;
        }
    }
    InterlockedExchange(&report.recorded, 1);
}
void CaptureLaunchDiagnostics(u32 cpu, bool bound) {
    if (cpu >= 64) return;
    auto& report = g_LaunchFailureDiagnostics[cpu];
    if (InterlockedCompareExchange(&report.recorded, 0, 0) != 1) return;
    // only the target reads preparation state, after the real broadcast has joined
    if (bound) {
        const auto& vcpu = g_VcpuData[cpu];
        report.epoch = vcpu.NativeLaunch.binding.epoch;
        if (!report.source_captured) report.source_failure = static_cast<u32>(vcpu.NativeLaunchSource.failure);
        report.current_failure = static_cast<u32>(vcpu.NativeLaunchCurrent.failure);
        report.current_index = vcpu.NativeLaunchCurrent.failure_index;
        report.plan_failure = static_cast<u32>(vcpu.NativeLaunchPlan.failure);
        report.plan_index = vcpu.NativeLaunchPlan.failure_index;
        report.plan_count = vcpu.NativeLaunchPlan.count; report.plan_verified = vcpu.NativeLaunchPlan.verified;
        report.attempt_phase = vcpu.NativeLaunchAttempt.capture.phase;
        report.early_flags = vcpu.NativeLaunchAttempt.capture.early_flags;
    }
    const auto read = [](Slot slot) {
        return static_cast<u64>(InterlockedCompareExchange64(
            &g_FrozenNativeLaunch.slots[static_cast<u32>(slot)], 0, 0));
    };
    report.slots_epoch = read(Slot::Epoch); report.freeze_phase = read(Slot::Phase);
    report.expected = read(Slot::Expected); report.arrived = read(Slot::Arrived);
    report.eligible = read(Slot::Eligible); report.departed = read(Slot::Departed);
    report.callback_returned = read(Slot::CallbackReturned);
    report.operation_succeeded = read(Slot::OperationSucceeded);
    report.broadcast_joined = InterlockedCompareExchange(&g_FrozenNativeLaunch.broadcast_joined, 0, 0);
    InterlockedExchange(&report.complete, 1);
}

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
bool DiagnosticsClean(const VcpuContext& vcpu, u32* failure = nullptr) {
    const auto* abort_word = vcpu.VmcsVirt == nullptr ? nullptr :
        reinterpret_cast<const volatile u32*>(static_cast<const u8*>(vcpu.VmcsVirt) + sizeof(u32));
    const auto check = [failure](bool good, u32 bit) {
        if (!good && failure != nullptr) *failure = bit;
        return good;
    };
    return check(abort_word != nullptr, 1) && check(*abort_word == 0, 2) &&
        check(ReadLong(vcpu.FatalSnapshotCommitState) == HvFatalSnapshotEmpty, 4) &&
        check(InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&g_HvHostFaultRecord.CommitState), 0, 0) == 0, 8) &&
        check(ReadLong(vcpu.VmcsWriteFailed) == 0, 16) && check(ReadLong(vcpu.VmcsReadFailed) == 0, 32) &&
        check(ReadLong(vcpu.VmcsValueMismatch) == 0, 64) && check(ReadLong(vcpu.TeardownRequest) == 0, 128) &&
        check(vcpu.LastVmResumeFlags == 0, 256) && check(vcpu.LastExitEntryFailure == 0, 512) &&
        check(ReadLong(vcpu.LastExitAction) != kExitActionHalt, 1024);
}
bool NativeReady(const VcpuContext& vcpu) {
    return ReadLong(vcpu.State) == VcpuVmxOn && ReadLong(vcpu.LaunchStage) == LaunchStageReady &&
        ReadLong(vcpu.LaunchCheckStage) == LaunchCheckReady &&
        ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateActive && ReadLong(vcpu.TeardownQuiesced) == 0 &&
        vcpu.NativeLaunchPrepared.ready;
}
bool CpuEligible(u32 cpu, const char* stage = "target-eligibility", bool record = true, u32 drained = 0) {
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount) return false;
    auto& vcpu = g_VcpuData[cpu];
    u32 diagnostics = 0;
    const char* release_failure = nullptr;
    bool nested = false, l2 = false;
    const knhv::NativeLaunchCpuEligibility state{
        cpu == g_FrozenNativeLaunch.target.cpu, NativeReady(vcpu), IsNativeProcessorReleased(vcpu),
        ReadLong(vcpu.State) == VcpuLaunched && ReadLong(vcpu.LaunchStage) == LaunchStageGuestActive &&
            ReadLong(vcpu.TeardownQuiesced) == 0,
        ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateActive,
        (nested = ((release_failure = NativeNestedReleaseFailure(vcpu)) == nullptr)) &&
            (l2 = CanReleaseNativeL2Probe(vcpu)), DiagnosticsClean(vcpu, &diagnostics)};
    const bool eligible = knhv::IsNativeLaunchCpuEligible(state);
    if (!eligible && record) {
        const u32 mask = (state.target ? 1U : 0U) | (state.prepared ? 2U : 0U) |
            (state.native_released ? 4U : 0U) | (state.guest_active ? 8U : 0U) |
            (state.vmcs_active ? 16U : 0U) | (nested ? 32U : 0U) | (l2 ? 64U : 0U) |
            (state.diagnostics_clean ? 128U : 0U);
        RecordFailure(g_FrozenNativeLaunch.target.cpu, stage, cpu, mask, diagnostics, release_failure, drained);
    }
    return eligible;
}
bool CpuCanDrainNmi(u32 cpu) {
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount || cpu == g_FrozenNativeLaunch.target.cpu) return false;
    const auto& vcpu = g_VcpuData[cpu];
    return ReadLong(vcpu.State) == VcpuLaunched && ReadLong(vcpu.LaunchStage) == LaunchStageGuestActive &&
        ReadLong(vcpu.TeardownQuiesced) == 0 && ReadLong(vcpu.VmcsCurrent) == VmcsCurrentStateActive &&
        CanDrainNativeLaunchPeerNmi(vcpu, cpu) && CanReleaseNativeL2Probe(vcpu) && DiagnosticsClean(vcpu);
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
        static_cast<u64>(IoGetRemainingStackSize()) < guard.required_bytes) {
        RecordFailure(vcpu.NativeLaunch.binding.cpu, "stack", vcpu.NativeLaunch.binding.cpu);
        return false;
    }
    if (!ValidateFrozenNativeLaunchSource(vcpu, guard) ||
        guard.epoch != vcpu.NativeLaunch.binding.epoch || guard.required_bytes != knhv::kNativeLaunchStackBudget ||
        !knhv::IsNativeLaunchStackEntry(guard, vcpu.NativeLaunch.binding.epoch, entry)) {
        if (vcpu.NativeLaunch.binding.cpu < 64) {
            auto& report = g_LaunchFailureDiagnostics[vcpu.NativeLaunch.binding.cpu];
            report.source_failure = static_cast<u32>(vcpu.NativeLaunchSource.failure);
            report.source_captured = true;
        }
        RecordFailure(vcpu.NativeLaunch.binding.cpu, "source", vcpu.NativeLaunch.binding.cpu);
        return false;
    }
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
    RecordFailure(cpu, "inner-return", cpu);
    if (NativeReady(vcpu) && knhv::RejectNativeLaunchFrame(record, binding)) return false;
    if (IsNativeProcessorReleased(vcpu) && record.phase == LaunchPhase::NativeReturned &&
        record.result == knhv::NativeLaunchResult::NativeFailure) return false;
    if (IsNativeProcessorReleased(vcpu) && knhv::CompleteNativeLaunchNativeReturn(record, binding, true)) return false;
    UnresolvedLaunch(vcpu);
}
ULONG_PTR FrozenLaunchOnProcessors(ULONG_PTR epoch);
struct FreezeOps {
    bool allow_nmi = false;
    bool record_rejection = false;
    bool drain_local = false;
    const char* eligibility_stage = "prebarrier-eligibility";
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
        const bool valid = (irql == IPI_LEVEL || (allow_nmi && irql == HIGH_LEVEL)) && ReadLong(g_FrozenNativeLaunch.owner) == 1 &&
            Topology(target.cpu_count) && cpu < target.cpu_count && processor.Group == 0 && processor.Number == cpu &&
            KeGetProcessorIndexFromNumber(&processor) == cpu && WorkMatches(target.cpu, target.work_generation) &&
            knhv::IsNativeLaunchOwner(g_VcpuData[target.cpu].NativeLaunch, target);
        if (!valid && record_rejection) RecordFailure(target.cpu, "freeze-identity", cpu);
        return valid;
    }
    bool Eligible(u32 cpu) const {
        if (CpuEligible(cpu, eligibility_stage, false)) return true;
        if (!CpuCanDrainNmi(cpu)) return CpuEligible(cpu, eligibility_stage);
        if (!drain_local) return true;
        u32 drained = 0;
        while (drained < kLaunchPeerNmiDrainLimit &&
            Read(Slot::Phase) == static_cast<u64>(Phase::Gathering) && !Expired() && Identity(cpu) && CpuCanDrainNmi(cpu)) {
            int registers[4]{};
            // the peer drives its own delivery receipt before publishing freeze eligibility
            __cpuidex(registers, 0, 0);
            ++drained;
            if (Read(Slot::Phase) != static_cast<u64>(Phase::Gathering) || Expired()) break;
            if (CpuEligible(cpu, eligibility_stage, false)) return true;
        }
        if (Read(Slot::Phase) == static_cast<u64>(Phase::Gathering) && !Expired() && Identity(cpu) &&
            CpuEligible(cpu, eligibility_stage, false)) return true;
        (void)CpuEligible(cpu, kPeerNmiDrainStage, true, drained);
        RecordFailure(g_FrozenNativeLaunch.target.cpu, kPeerNmiDrainStage, cpu, 0, 0, nullptr, drained);
        return false;
    }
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
    ops.record_rejection = true;
    ops.drain_local = true;
    ops.eligibility_stage = "freeze-eligibility";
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
// a freeze cancelled before its claim never invoked the frame, so the prepared target may gather its peers again
bool RebindCancelledLaunch(VcpuContext& vcpu, u32 cpu, knhv::NativeLaunchBinding& binding) {
    FreezeOps ops;
    auto& report = g_LaunchFailureDiagnostics[cpu];
    const LONG recorded = ReadLong(report.recorded);
    const u64 previous = static_cast<u64>(InterlockedCompareExchange64(&g_FrozenNativeLaunch.epoch, 0, 0));
    if (ReadLong(g_FrozenNativeLaunch.broadcast_joined) != 1 || previous != binding.epoch || previous == ~u64{0} ||
        ops.Read(Slot::Epoch) != binding.epoch || ops.Read(Slot::Phase) != static_cast<u64>(Phase::Joined) ||
        ops.Read(Slot::CallbackReturned) != 0 ||
        (recorded != 0 && (recorded != 1 || report.stage != kPeerNmiDrainStage)) ||
        !Topology(binding.cpu_count) || !WorkMatches(cpu, binding.work_generation) || !PhysicalTargetReady(vcpu)) return false;
    // a peer that can neither join nor drain would only repeat the rejection already recorded
    for (u32 peer = 0; peer < binding.cpu_count; ++peer)
        if (!CpuEligible(peer, nullptr, false) && !CpuCanDrainNmi(peer)) return false;
    if (!knhv::RebindUnclaimedNativeLaunch(vcpu.NativeLaunch, binding, previous + 1, true)) return false;
    auto& retry = g_LaunchRetryDiagnostics[cpu];
    retry.cause = recorded == 1 ? report.stage : kFreezeCancelledStage;
    retry.rejected_cpu = recorded == 1 ? report.rejected_cpu : cpu;
    retry.drain_count = report.drain_count;
    ++retry.retries;
    report = {};
    binding.epoch = previous + 1;
    InterlockedExchange64(&g_FrozenNativeLaunch.epoch, static_cast<LONG64>(binding.epoch));
    g_FrozenNativeLaunch.target = binding;
    InterlockedExchange(&g_FrozenNativeLaunch.broadcast_joined, 0);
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
        if (cpu < 64) {
            InterlockedExchange(&g_LaunchCallerRejected[cpu], 1);
            g_LaunchRetryDiagnostics[cpu] = {};
        }
        CleanupNativeReady(vcpu);
        if (!ReleaseNativeLaunchSource(vcpu)) UnresolvedLaunch(vcpu);
        return;
    }
    g_LaunchFailureDiagnostics[cpu] = {};
    g_LaunchRetryDiagnostics[cpu] = {};
    InterlockedExchange(&g_LaunchCallerRejected[cpu], 0);
    InterlockedExchange(&g_FrozenNativeLaunch.broadcast_joined, 0);
    knhv::NativeLaunchBinding binding{};
    const bool bound = PrepareLaunchBinding(vcpu, cpu, binding);
    if (bound) {
        FreezeOps ops;
        ops.record_rejection = true;
        bool succeeded = false;
        const u64 first_tsc = __rdtsc();
        for (u32 retry = 0;; ++retry) {
            const knhv::NativeCpuFreezePlan plan{binding.epoch, binding.cpu_count, cpu, knhv::NativeCpuFreezeMask(binding.cpu_count)};
            InterlockedExchange64(&g_FrozenNativeLaunch.start_tsc, static_cast<LONG64>(__rdtsc()));
            succeeded = knhv::RunEligibleNativeCpuFreeze(ops, plan);
            if (succeeded || retry == kLaunchFreezeRetryLimit || __rdtsc() - first_tsc >= kLaunchFreezeRetryWindow ||
                !RebindCancelledLaunch(vcpu, cpu, binding)) break;
            // an immediate IPI would land before a released peer retires the instruction that blocked it
            for (u32 pause = 0; pause < kLaunchFreezeRetryPauses; ++pause) YieldProcessor();
        }
        if (!succeeded) RecordFailure(cpu,
            ReadLong(g_FrozenNativeLaunch.broadcast_joined) == 1 && ops.Read(Slot::CallbackReturned) == 0 ?
                kFreezeCancelledStage : "freeze", cpu);
        FinishLaunch(vcpu, binding, succeeded);
    } else {
        RecordFailure(cpu, "binding", cpu);
        CleanupNativeReady(vcpu);
    }
    CaptureLaunchDiagnostics(cpu, bound);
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
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount || !MatchesFrozenNativeLaunch(cpu, epoch)) {
        RecordFailure(cpu, "callback-owner", cpu);
        return 0;
    }
    auto& vcpu = g_VcpuData[cpu];
    auto& record = vcpu.NativeLaunch;
    const auto binding = record.binding;
    const u64 frame = reinterpret_cast<u64>(guest_stack);
    if (!PhysicalTargetReady(vcpu) || record.phase != LaunchPhase::Bound ||
        !knhv::IsNativeLaunchOwner(record, g_FrozenNativeLaunch.target) ||
        guest_ip != reinterpret_cast<void*>(GuestStartThunk) || frame > ~u64{0} - knhv::kNativeLaunchFrameBytes ||
        !knhv::IsNativeLaunchStackEntry(record.stack, epoch, frame + knhv::kNativeLaunchFrameBytes)) {
        RecordFailure(cpu, "callback-frame", cpu);
        return 0;
    }
    if (!RetargetFrozenNativeLaunchState(vcpu, epoch, guest_stack, guest_ip)) {
        RecordFailure(cpu, "retarget", cpu);
        return 0;
    }
    const auto* control = NativeEntryControl(vcpu);
    const LONG baseline = ReadLong(vcpu.VmExitCount);
    if (control == nullptr || baseline < 0 || control->phase != knhv::NativeVmEntryPhase::Root01 ||
        !knhv::IsNativeVmEntryControlValid(*control, binding.owner, binding.vmcs) || !MatchesFrozenNativeLaunch(cpu, epoch)) {
        RecordFailure(cpu, "entry-control", cpu);
        return 0;
    }
    const knhv::NativeLaunchFrameSource source{frame, reinterpret_cast<u64>(guest_ip),
        reinterpret_cast<u64>(HvNativeLaunchFirstCpuidInstruction), reinterpret_cast<u64>(HvNativeLaunchFirstCpuidContinuation),
        vcpu.NativeLaunchPlan.flags, static_cast<u64>(baseline), control->sequence, g_LinearAddressBits};
    auto* capture = PrepareFrozenNativeLaunchAttempt(vcpu, frame, control->sequence);
    if (capture == nullptr) { RecordFailure(cpu, "attempt", cpu); return 0; }
    MemoryBarrier();
    if (!ArmNativeFirstExit(vcpu, source)) { RecordFailure(cpu, "first-exit", cpu); return 0; }
    if (!ArmNativeLaunchRecovery(vcpu, source)) { RecordFailure(cpu, "recovery", cpu); return 0; }
    if (!knhv::ArmNativeLaunch(record, binding, source)) { RecordFailure(cpu, "arm", cpu); return 0; }
    return reinterpret_cast<ULONG_PTR>(capture);
#else
    UNREFERENCED_PARAMETER(epoch); UNREFERENCED_PARAMETER(guest_stack); UNREFERENCED_PARAMETER(guest_ip);
    return 0;
#endif
}

void PrintNativeLaunchRetryDiagnostics(u32 cpu) {
#if KNHV_NATIVE_HOST_MEMORY
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || cpu >= 64 || cpu >= g_ProcessorCount ||
        ReadLong(g_FrozenNativeLaunch.owner) != 0) return;
    const auto& retry = g_LaunchRetryDiagnostics[cpu];
    if (retry.retries == 0 || retry.cause == nullptr) return;
    KNHV_PASSIVE_PRINT("[KNHV] launch retry: cpu=%u retries=%u cause=%s rejected_cpu=%u drain=%u\n",
        cpu, retry.retries, retry.cause, retry.rejected_cpu, retry.drain_count);
#else
    UNREFERENCED_PARAMETER(cpu);
#endif
}

void PrintNativeLaunchFailureDiagnostics(u32 cpu) {
#if KNHV_NATIVE_HOST_MEMORY
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || cpu >= 64 || cpu >= g_ProcessorCount ||
        ReadLong(g_FrozenNativeLaunch.owner) != 0) return;
    if (ReadLong(g_LaunchCallerRejected[cpu]) == 1) {
        KNHV_PASSIVE_PRINT("[KNHV] launch rejection: cpu=%u stage=caller rejected_cpu=%u epoch=0x0\n", cpu, cpu);
        return;
    }
    const auto& report = g_LaunchFailureDiagnostics[cpu];
    if (ReadLong(report.recorded) != 1 || ReadLong(report.complete) != 1 ||
        report.cpu != cpu || report.stage == nullptr) return;
    KNHV_PASSIVE_PRINT("[KNHV] launch rejection: cpu=%u stage=%s rejected_cpu=%u eligibility=0x%X diagnostics=0x%X epoch=0x%llX\n",
        cpu, report.stage, report.rejected_cpu, report.eligibility, report.diagnostics, report.epoch);
    if (report.release_failure != nullptr)
        KNHV_PASSIVE_PRINT("[KNHV] launch release: cpu=%u rejected_cpu=%u check=%s\n",
            cpu, report.rejected_cpu, report.release_failure);
    KNHV_PASSIVE_PRINT("[KNHV] launch NMI: cpu=%u rejected_cpu=%u phase=%u pending=%llu event=%llu attempt=%llu armed=%llu window=%llu drain=%u\n",
        cpu, report.rejected_cpu, report.nmi_phase, report.nmi_pending, report.nmi_event,
        report.nmi_attempt, report.nmi_armed, report.nmi_window, report.drain_count);
    KNHV_PASSIVE_PRINT("[KNHV] launch freeze: slots_epoch=0x%llX phase=%llu expected=0x%llX arrived=0x%llX eligible=0x%llX departed=0x%llX joined=%ld returned=%llu succeeded=%llu\n",
        report.slots_epoch, report.freeze_phase, report.expected, report.arrived, report.eligible,
        report.departed, report.broadcast_joined, report.callback_returned, report.operation_succeeded);
    KNHV_PASSIVE_PRINT("[KNHV] launch preparation: source_failure=%u current=%u/%u plan=%u/%u count=%u verified=%u attempt=%llu early_flags=0x%llX\n",
        report.source_failure, report.current_failure, report.current_index, report.plan_failure,
        report.plan_index, report.plan_count, report.plan_verified, report.attempt_phase, report.early_flags);
#else
    UNREFERENCED_PARAMETER(cpu);
#endif
}
