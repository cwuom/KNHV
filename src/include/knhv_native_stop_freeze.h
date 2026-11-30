#pragma once

#include "knhv_abi.h"

namespace knhv {

enum class NativeStopFreezePhase : u64 {
    Idle, Preparing, Gathering, Claimed, Returned, Cancelled, Joined
};

enum class NativeStopFreezeSlot : u32 {
    Phase, Epoch, CpuCount, Target, Expected, Arrived, Eligible, Departed,
    CallbackReturned, NativeReleased, Count
};

struct NativeStopFreezePlan {
    u64 epoch = 0;
    u32 cpu_count = 0, target = 0;
    u64 expected = 0;
};

inline u64 NativeStopFreezeMask(u32 count) {
    return count == 64 ? ~u64{0} : count == 0 || count > 64 ? 0 : (u64{1} << count) - 1;
}

inline bool IsNativeStopFreezePlanValid(const NativeStopFreezePlan& plan) {
    return plan.epoch != 0 && plan.cpu_count != 0 && plan.cpu_count <= 64 &&
        plan.target < plan.cpu_count && plan.expected == NativeStopFreezeMask(plan.cpu_count);
}

inline bool IsNativeStopFreezeCpuEligible(bool nested_released, bool native_released,
    bool launched, bool guest_active) {
    return nested_released && (native_released || (launched && guest_active));
}

template <typename Ops>
NativeStopFreezePlan ReadNativeStopFreezePlan(Ops& ops) {
    return {ops.Read(NativeStopFreezeSlot::Epoch),
        static_cast<u32>(ops.Read(NativeStopFreezeSlot::CpuCount)),
        static_cast<u32>(ops.Read(NativeStopFreezeSlot::Target)),
        ops.Read(NativeStopFreezeSlot::Expected)};
}

template <typename Ops>
bool BeginNativeStopFreeze(Ops& ops, const NativeStopFreezePlan& plan) {
    using Slot = NativeStopFreezeSlot;
    using Phase = NativeStopFreezePhase;
    if (!IsNativeStopFreezePlanValid(plan)) return false;
    const u64 previous = ops.Read(Slot::Phase);
    if (previous != static_cast<u64>(Phase::Idle) && previous != static_cast<u64>(Phase::Joined)) return false;
    if (ops.CompareExchange(Slot::Phase, static_cast<u64>(Phase::Preparing), previous) != previous) return false;
    if (plan.epoch <= ops.Read(Slot::Epoch)) {
        ops.Write(Slot::Phase, previous);
        return false;
    }
    ops.Write(Slot::Epoch, plan.epoch);
    ops.Write(Slot::CpuCount, plan.cpu_count);
    ops.Write(Slot::Target, plan.target);
    ops.Write(Slot::Expected, plan.expected);
    ops.Write(Slot::Arrived, 0);
    ops.Write(Slot::Eligible, 0);
    ops.Write(Slot::Departed, 0);
    ops.Write(Slot::CallbackReturned, 0);
    ops.Write(Slot::NativeReleased, 0);
    ops.Write(Slot::Phase, static_cast<u64>(Phase::Gathering));
    return true;
}

template <typename Ops>
void CancelNativeStopFreezeBeforeClaim(Ops& ops) {
    (void)ops.CompareExchange(NativeStopFreezeSlot::Phase,
        static_cast<u64>(NativeStopFreezePhase::Cancelled),
        static_cast<u64>(NativeStopFreezePhase::Gathering));
}

template <typename Ops>
void WaitNativeStopFreezeRelease(Ops& ops) {
    using Slot = NativeStopFreezeSlot;
    using Phase = NativeStopFreezePhase;
    for (;;) {
        const u64 phase = ops.Read(Slot::Phase);
        if (phase == static_cast<u64>(Phase::Returned) || phase == static_cast<u64>(Phase::Cancelled)) return;
        // the claim CAS owns release until the real stop invocation returns
        if (phase == static_cast<u64>(Phase::Gathering) && ops.Expired()) CancelNativeStopFreezeBeforeClaim(ops);
        ops.Pause();
    }
}

template <typename Ops>
void RunNativeStopFreezeParticipant(Ops& ops, u64 epoch, u32 cpu) {
    using Slot = NativeStopFreezeSlot;
    using Phase = NativeStopFreezePhase;
    const auto plan = ReadNativeStopFreezePlan(ops);
    if (epoch != plan.epoch) return;
    const bool valid = IsNativeStopFreezePlanValid(plan) && cpu < plan.cpu_count && ops.Identity(cpu);
    const u64 bit = valid ? u64{1} << cpu : 0;
    if (!valid || !ops.Eligible(cpu)) CancelNativeStopFreezeBeforeClaim(ops);
    else ops.Or(Slot::Eligible, bit);
    if (valid && (ops.Or(Slot::Arrived, bit) & bit) != 0) CancelNativeStopFreezeBeforeClaim(ops);
    if (valid && cpu == plan.target) {
        while (ops.Read(Slot::Phase) == static_cast<u64>(Phase::Gathering)) {
            if (ops.Expired()) CancelNativeStopFreezeBeforeClaim(ops);
            else if (ops.Read(Slot::Arrived) == plan.expected && ops.Read(Slot::Eligible) == plan.expected) {
                if (!ops.Identity(cpu)) CancelNativeStopFreezeBeforeClaim(ops);
                else if (ops.CompareExchange(Slot::Phase, static_cast<u64>(Phase::Claimed),
                    static_cast<u64>(Phase::Gathering)) == static_cast<u64>(Phase::Gathering)) {
                    const bool released = ops.Stop(cpu);
                    ops.Write(Slot::NativeReleased, released ? 1 : 0);
                    ops.Write(Slot::CallbackReturned, 1);
                    ops.Write(Slot::Phase, static_cast<u64>(Phase::Returned));
                }
            }
            ops.Pause();
        }
    }
    WaitNativeStopFreezeRelease(ops);
    if (valid) ops.Or(Slot::Departed, bit);
}

template <typename Ops>
bool ReadNativeStopFreezeEpoch(Ops& ops, u32 cpu, bool at_ipi, u64& epoch) {
    using Slot = NativeStopFreezeSlot;
    const u64 held = static_cast<u64>(NativeStopFreezePhase::Claimed);
    if (!at_ipi || ops.Read(Slot::Phase) != held) return false;
    const auto plan = ReadNativeStopFreezePlan(ops);
    if (!IsNativeStopFreezePlanValid(plan) || cpu != plan.target || !ops.Identity(cpu) ||
        ops.Read(Slot::Arrived) != plan.expected || ops.Read(Slot::Eligible) != plan.expected ||
        ops.Read(Slot::Departed) != 0 || ops.Read(Slot::CallbackReturned) != 0 ||
        ops.Read(Slot::Phase) != held || ops.Read(Slot::Epoch) != plan.epoch) return false;
    epoch = plan.epoch;
    return true;
}

template <typename Ops>
bool CompleteJoinedNativeStopFreeze(Ops& ops, bool ipi_joined) {
    using Slot = NativeStopFreezeSlot;
    using Phase = NativeStopFreezePhase;
    if (!ipi_joined) return false;
    const auto plan = ReadNativeStopFreezePlan(ops);
    const u64 phase = ops.Read(Slot::Phase);
    const bool returned = phase == static_cast<u64>(Phase::Returned) && IsNativeStopFreezePlanValid(plan) &&
        ops.Read(Slot::CallbackReturned) == 1 && ops.Read(Slot::Departed) == plan.expected;
    if (!returned && phase != static_cast<u64>(Phase::Cancelled)) return false;
    const bool released = returned && ops.Read(Slot::NativeReleased) == 1;
    // the caller may certify join only after the broadcast API itself returns
    ops.Write(Slot::Phase, static_cast<u64>(Phase::Joined));
    return released;
}

template <typename Ops>
bool RunEligibleNativeStopFreeze(Ops& ops, const NativeStopFreezePlan& plan) {
    if (!IsNativeStopFreezePlanValid(plan)) return false;
    // reject known nonresponsive owners before entering the API's internal barrier
    for (u32 cpu = 0; cpu < plan.cpu_count; ++cpu) if (!ops.Eligible(cpu)) return false;
    if (!BeginNativeStopFreeze(ops, plan)) return false;
    ops.Broadcast(plan.epoch);
    return CompleteJoinedNativeStopFreeze(ops, true);
}

}  // namespace knhv
