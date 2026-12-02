#include "vmm_internal.h"
#include "knhv_native_stop_freeze.h"
#include "knhv_native_nested_release.h"
#include "knhv_native_stop_diagnostics.h"

namespace {
using Slot = knhv::NativeStopFreezeSlot;
constexpr u32 kFreezeSlotCount = static_cast<u32>(Slot::Count);
constexpr u64 kStopFreezeBudget = 1ULL << 30;

// driver data is resident and included in the startup owned-root clone
struct alignas(64) FrozenNativeStopState {
    volatile LONG64 slots[kFreezeSlotCount]{};
    volatile LONG64 start_tsc = 0;
    volatile LONG owner = 0;
};
FrozenNativeStopState g_FrozenNativeStop;

struct StopSnapshot {
    u64 exits = 0, rip = 0, handoff_attempt = 0, reject = 0;
    u32 reason = 0, handoff = 0, proof = 0, pages = 0;
};
struct StopDiagnostic {
    volatile LONG64 issued = 0, completed = 0;
    volatile LONG entry_reject = 0;
    u64 attempt = 0, epoch = 0;
    const char* stage = "none";
    volatile LONG rejected_cpu = -1;
    u32 nested = 0, state = 0, launch_stage = 0;
    bool native_released = false, broadcast = false, callback = false;
    u64 slots[kFreezeSlotCount]{};
    StopSnapshot before{}, after{};
    knhv::NativeStopReturnDiagnostic preflight{};
};
StopDiagnostic g_StopDiagnostics[64];
StopDiagnostic* g_ActiveStopDiagnostic = nullptr;

StopSnapshot Snapshot(const VcpuContext& vcpu) {
    return {static_cast<u64>(vcpu.VmExitCount), vcpu.LastGuestRip,
        vcpu.NativeHandoff.attempt, static_cast<u32>(vcpu.NativeTeardownRejectMask),
        vcpu.LastExitReasonBasic, static_cast<u32>(vcpu.NativeHandoff.phase),
        static_cast<u32>(vcpu.NativeReturnProof.phase), vcpu.NativeReturnPlan.page_count};
}

bool StopFreezeTopology(u32 count) {
    return count != 0 && count <= 64 && g_VcpuData != nullptr && g_ProcessorCount == count &&
        InterlockedCompareExchange(&g_HvLifecycle, 0, 0) == kHvLifecycleStopping &&
        KeQueryActiveGroupCount() == 1 &&
        KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS) == count &&
        KeQueryActiveProcessorCountEx(0) == count &&
        static_cast<u64>(KeQueryGroupAffinity(0)) == knhv::NativeStopFreezeMask(count);
}

ULONG_PTR FrozenStopOnProcessors(ULONG_PTR context);

struct FreezeOps {
    u64 Read(Slot slot) const {
        return static_cast<u64>(InterlockedCompareExchange64(
            &g_FrozenNativeStop.slots[static_cast<u32>(slot)], 0, 0));
    }
    void Write(Slot slot, u64 value) {
        InterlockedExchange64(&g_FrozenNativeStop.slots[static_cast<u32>(slot)], static_cast<LONG64>(value));
    }
    u64 CompareExchange(Slot slot, u64 desired, u64 expected) {
        return static_cast<u64>(InterlockedCompareExchange64(&g_FrozenNativeStop.slots[static_cast<u32>(slot)],
            static_cast<LONG64>(desired), static_cast<LONG64>(expected)));
    }
    u64 Or(Slot slot, u64 value) {
        return static_cast<u64>(InterlockedOr64(&g_FrozenNativeStop.slots[static_cast<u32>(slot)],
            static_cast<LONG64>(value)));
    }
    bool Identity(u32 cpu) const {
        const u32 count = static_cast<u32>(Read(Slot::CpuCount));
        PROCESSOR_NUMBER processor{};
        KeGetCurrentProcessorNumberEx(&processor);
        return KeGetCurrentIrql() == IPI_LEVEL && cpu < count && processor.Group == 0 &&
            processor.Number == cpu && KeGetProcessorIndexFromNumber(&processor) == cpu && StopFreezeTopology(count);
    }
    bool Eligible(u32 cpu) const {
        auto& vcpu = g_VcpuData[cpu];
        const auto nested = ClassifyNativeNestedExecution(vcpu);
        const bool nested_released = nested == knhv::NativeNestedReleaseDisposition::Released;
        const bool native = IsNativeProcessorReleased(vcpu);
        const LONG state = InterlockedCompareExchange(&vcpu.State, 0, 0);
        const LONG stage = InterlockedCompareExchange(&vcpu.LaunchStage, 0, 0);
        const bool eligible = knhv::IsNativeStopFreezeCpuEligible(nested_released, native,
            state == VcpuLaunched, stage == LaunchStageGuestActive);
        auto* diagnostic = g_ActiveStopDiagnostic;
        if (!eligible && diagnostic != nullptr &&
            InterlockedCompareExchange(&diagnostic->rejected_cpu, static_cast<LONG>(cpu), -1) == -1) {
            diagnostic->nested = static_cast<u32>(nested); diagnostic->native_released = native;
            diagnostic->state = static_cast<u32>(state); diagnostic->launch_stage = static_cast<u32>(stage);
        }
        return eligible;
    }
    bool Expired() const {
        const u64 start = static_cast<u64>(InterlockedCompareExchange64(&g_FrozenNativeStop.start_tsc, 0, 0));
        return __rdtsc() - start >= kStopFreezeBudget;
    }
    void Pause() const { YieldProcessor(); }
    void Broadcast(u64 epoch) const {
        if (g_ActiveStopDiagnostic != nullptr) g_ActiveStopDiagnostic->broadcast = true;
        // the initial barrier still requires every LP to respond after inspection
        (void)KeIpiGenericCall(FrozenStopOnProcessors, static_cast<ULONG_PTR>(epoch));
    }
    bool Stop(u32 cpu) const {
        auto* diagnostic = g_ActiveStopDiagnostic;
        if (diagnostic != nullptr) {
            diagnostic->callback = true;
            diagnostic->before = Snapshot(g_VcpuData[cpu]);
        }
        (void)StopHvCallback(0);
        if (diagnostic != nullptr) diagnostic->after = Snapshot(g_VcpuData[cpu]);
        return IsNativeProcessorReleased(g_VcpuData[cpu]);
    }
};

ULONG_PTR FrozenStopOnProcessors(ULONG_PTR context) {
    FreezeOps ops;
    PROCESSOR_NUMBER processor{};
    KeGetCurrentProcessorNumberEx(&processor);
    const u32 cpu = processor.Group == 0 ? processor.Number : ~u32{0};
    knhv::RunNativeStopFreezeParticipant(ops, static_cast<u64>(context), cpu);
    return 0;
}

bool StopFreezeCaller(u32 target) {
    if (!StopFreezeTopology(g_ProcessorCount) || target >= g_ProcessorCount || CurrentProcessorIndex() != target) return false;
    for (u32 cpu = 0; cpu < g_ProcessorCount; ++cpu) {
        PROCESSOR_NUMBER processor{};
        if (!NT_SUCCESS(KeGetProcessorNumberFromIndex(cpu, &processor)) || processor.Group != 0 ||
            processor.Number != cpu) return false;
    }
    return true;
}
}  // namespace

bool RunFrozenNativeStop(u32 target) {
    StopDiagnostic* diagnostic = target < 64 ? &g_StopDiagnostics[target] : nullptr;
    const u64 attempt = diagnostic != nullptr ?
        static_cast<u64>(InterlockedIncrement64(&diagnostic->issued)) : 0;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        if (diagnostic != nullptr) InterlockedExchange(&diagnostic->entry_reject, 1);
        return false;
    }
    if (InterlockedCompareExchange(&g_FrozenNativeStop.owner, 1, 0) != 0) {
        if (diagnostic != nullptr) InterlockedExchange(&diagnostic->entry_reject, 2);
        return false;
    }
    if (diagnostic != nullptr) {
        InterlockedExchange(&diagnostic->entry_reject, 0);
        diagnostic->attempt = attempt; diagnostic->epoch = 0; diagnostic->stage = "caller";
        diagnostic->rejected_cpu = -1; diagnostic->nested = diagnostic->state = diagnostic->launch_stage = 0;
        diagnostic->native_released = diagnostic->broadcast = diagnostic->callback = false;
        diagnostic->before = {}; diagnostic->after = {}; diagnostic->preflight = {};
        for (auto& slot : diagnostic->slots) slot = 0;
        InterlockedExchange64(&diagnostic->completed, 0);
    }
    g_ActiveStopDiagnostic = diagnostic;
    FreezeOps ops;
    bool stopped = false;
    const u64 previous = ops.Read(Slot::Epoch);
    if (diagnostic != nullptr && previous == ~u64{0}) diagnostic->stage = "epoch";
    if (previous != ~u64{0} && StopFreezeCaller(target)) {
        const knhv::NativeStopFreezePlan plan{previous + 1, g_ProcessorCount, target,
            knhv::NativeStopFreezeMask(g_ProcessorCount)};
        if (diagnostic != nullptr) { diagnostic->epoch = plan.epoch; diagnostic->stage = "freeze"; }
        InterlockedExchange64(&g_FrozenNativeStop.start_tsc, static_cast<LONG64>(__rdtsc()));
        const bool frozen = knhv::RunEligibleNativeStopFreeze(ops, plan);
        stopped = frozen && StopFreezeCaller(target);
        if (diagnostic != nullptr) {
            diagnostic->stage = stopped ? "complete" : frozen ? "post-caller" :
                diagnostic->callback ? "callback" : diagnostic->broadcast ? "freeze" :
                diagnostic->rejected_cpu >= 0 ? "eligibility" : "begin";
            if (diagnostic->broadcast) for (u32 index = 0; index < kFreezeSlotCount; ++index)
                diagnostic->slots[index] = ops.Read(static_cast<Slot>(index));
        }
    }
    g_ActiveStopDiagnostic = nullptr;
    if (diagnostic != nullptr) InterlockedExchange64(&diagnostic->completed, static_cast<LONG64>(attempt));
    InterlockedExchange(&g_FrozenNativeStop.owner, 0);
    return stopped;
}

knhv::NativeStopReturnDiagnostic* NativeStopReturnDiagnosticForCpu(u32 cpu) {
    auto* diagnostic = g_ActiveStopDiagnostic;
    return cpu < 64 && diagnostic == &g_StopDiagnostics[cpu] && diagnostic->callback &&
        diagnostic->attempt == static_cast<u64>(InterlockedCompareExchange64(&diagnostic->issued, 0, 0)) ?
        &diagnostic->preflight : nullptr;
}

void ResetNativeStopFailureDiagnostics(u32 target) {
    if (target >= 64 || KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    InterlockedExchange64(&g_StopDiagnostics[target].completed, 0);
    InterlockedExchange(&g_StopDiagnostics[target].entry_reject, 0);
}

void PrintNativeStopFailureDiagnostics(u32 target) {
#if KNHV_NATIVE_HOST_MEMORY
    if (target >= 64 || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        InterlockedCompareExchange(&g_FrozenNativeStop.owner, 0, 0) != 0) return;
    const auto issued = InterlockedCompareExchange64(&g_StopDiagnostics[target].issued, 0, 0);
    if (issued == 0 || issued != InterlockedCompareExchange64(&g_StopDiagnostics[target].completed, 0, 0)) {
        KNHV_PASSIVE_PRINT(
            "[KNHV] stop evidence: cpu=%u unavailable=1 attempt=%llu entry_reject=%ld\n",
            target, static_cast<u64>(issued), g_StopDiagnostics[target].entry_reject);
        return;
    }
    const auto diagnostic = g_StopDiagnostics[target];
    if (issued != InterlockedCompareExchange64(&g_StopDiagnostics[target].issued, 0, 0) ||
        issued != InterlockedCompareExchange64(&g_StopDiagnostics[target].completed, 0, 0) ||
        InterlockedCompareExchange(&g_FrozenNativeStop.owner, 0, 0) != 0) return;
    const auto& before = diagnostic.before; const auto& after = diagnostic.after;
    const auto& preflight = diagnostic.preflight;
    static const char* const stages[]{"not-called", "arguments", "owner", "binding", "window",
        "mapping", "proof", "identity", "ready"};
    const auto freeze_value = [&diagnostic](Slot slot) { return diagnostic.slots[static_cast<u32>(slot)]; };
    KNHV_PASSIVE_PRINT(
        "[KNHV] stop evidence: cpu=%u attempt=%llu epoch=%llu stage=%s broadcast=%u callback=%u "
        "reject_cpu=%ld nested=%u native=%u state=%u launch=%u\n",
        target, diagnostic.attempt, diagnostic.epoch, diagnostic.stage,
        diagnostic.broadcast ? 1U : 0U, diagnostic.callback ? 1U : 0U, diagnostic.rejected_cpu,
        diagnostic.nested, diagnostic.native_released ? 1U : 0U, diagnostic.state, diagnostic.launch_stage);
    KNHV_PASSIVE_PRINT(
        "[KNHV] stop freeze: phase=%llu expected=0x%llX arrived=0x%llX eligible=0x%llX "
        "departed=0x%llX returned=%llu released=%llu\n",
        freeze_value(Slot::Phase), freeze_value(Slot::Expected), freeze_value(Slot::Arrived),
        freeze_value(Slot::Eligible), freeze_value(Slot::Departed),
        freeze_value(Slot::CallbackReturned), freeze_value(Slot::NativeReleased));
    KNHV_PASSIVE_PRINT(
        "[KNHV] stop callback: exits=%llu/%llu reason=%u/%u rip=0x%llX/0x%llX "
        "handoff=%u/%u attempt=%llu/%llu proof=%u/%u pages=%u/%u reject=0x%llX/0x%llX\n",
        before.exits, after.exits, before.reason, after.reason, before.rip, after.rip,
        before.handoff, after.handoff, before.handoff_attempt, after.handoff_attempt,
        before.proof, after.proof, before.pages, after.pages, before.reject, after.reject);
    KNHV_PASSIVE_PRINT(
        "[KNHV] stop return: preflight=%s mapping=%u guest_cr3=0x%llX host_cr3=0x%llX "
        "rsp=0x%llX ssp=0x%llX attempt=%llu proof=%u pages=%u\n",
        stages[static_cast<u32>(preflight.stage)], preflight.mapping_status,
        preflight.guest_cr3, preflight.host_cr3, preflight.rsp, preflight.ssp,
        preflight.handoff_attempt, preflight.proof_phase, preflight.plan_pages);
    KNHV_PASSIVE_PRINT(
        "[KNHV] stop proof: proof_reject=0x%X rflags=0x%llX cs=0x%llX ss=0x%llX len=%u "
        "exits=%u reason=%u shadow=%u entry_fail=%u\n",
        preflight.proof_reject, preflight.rflags, preflight.cs, preflight.ss, preflight.instruction_length,
        preflight.exit_count, preflight.reason, preflight.shadow_stack ? 1U : 0U, preflight.entry_failure ? 1U : 0U);
#else
    UNREFERENCED_PARAMETER(target);
#endif
}

bool ReadFrozenNativeStop(u32 cpu, u64& epoch) {
    if (KeGetCurrentIrql() != IPI_LEVEL || InterlockedCompareExchange(&g_FrozenNativeStop.owner, 0, 0) != 1) return false;
    FreezeOps ops;
    return knhv::ReadNativeStopFreezeEpoch(ops, cpu, true, epoch);
}

bool MatchesFrozenNativeStop(u32 cpu, u64 epoch) {
    u64 observed = 0;
    return epoch != 0 && ReadFrozenNativeStop(cpu, observed) && observed == epoch;
}
