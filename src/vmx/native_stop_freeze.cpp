#include "vmm_internal.h"
#include "knhv_native_stop_freeze.h"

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
        const bool nested_released = CanReleaseNativeNestedExecution(vcpu);
        const bool native = IsNativeProcessorReleased(vcpu);
        const bool launched = InterlockedCompareExchange(&vcpu.State, 0, 0) == VcpuLaunched;
        const bool guest_active = InterlockedCompareExchange(&vcpu.LaunchStage, 0, 0) == LaunchStageGuestActive;
        return knhv::IsNativeStopFreezeCpuEligible(nested_released, native, launched, guest_active);
    }
    bool Expired() const {
        const u64 start = static_cast<u64>(InterlockedCompareExchange64(&g_FrozenNativeStop.start_tsc, 0, 0));
        return __rdtsc() - start >= kStopFreezeBudget;
    }
    void Pause() const { YieldProcessor(); }
    void Broadcast(u64 epoch) const {
        // the initial barrier still requires every LP to respond after inspection
        (void)KeIpiGenericCall(FrozenStopOnProcessors, static_cast<ULONG_PTR>(epoch));
    }
    bool Stop(u32 cpu) const {
        (void)StopHvCallback(0);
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
    if (KeGetCurrentIrql() != PASSIVE_LEVEL ||
        InterlockedCompareExchange(&g_FrozenNativeStop.owner, 1, 0) != 0) return false;
    FreezeOps ops;
    bool stopped = false;
    const u64 previous = ops.Read(Slot::Epoch);
    if (previous != ~u64{0} && StopFreezeCaller(target)) {
        const knhv::NativeStopFreezePlan plan{previous + 1, g_ProcessorCount, target,
            knhv::NativeStopFreezeMask(g_ProcessorCount)};
        InterlockedExchange64(&g_FrozenNativeStop.start_tsc, static_cast<LONG64>(__rdtsc()));
        stopped = knhv::RunEligibleNativeStopFreeze(ops, plan) && StopFreezeCaller(target);
    }
    InterlockedExchange(&g_FrozenNativeStop.owner, 0);
    return stopped;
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
