#pragma once

#include "knhv_abi.h"

namespace knhv {

enum class NativeCpuFreezePhase : u64 { Idle, Preparing, Gathering, Claimed, Returned, Cancelled, Joined };
enum class NativeCpuFreezeSlot : u32 {
    Phase, Epoch, CpuCount, Target, Expected, Arrived, Eligible, Departed,
    CallbackReturned, OperationSucceeded, Count
};
struct NativeCpuFreezePlan {
    u64 epoch = 0;
    u32 cpu_count = 0, target = 0;
    u64 expected = 0;
};
inline u64 NativeCpuFreezeMask(u32 count) {
    return count == 64 ? ~u64{0} : count == 0 || count > 64 ? 0 : (u64{1} << count) - 1;
}
inline bool IsNativeCpuFreezePlanValid(const NativeCpuFreezePlan& plan) {
    return plan.epoch != 0 && plan.cpu_count != 0 && plan.cpu_count <= 64 &&
        plan.target < plan.cpu_count && plan.expected == NativeCpuFreezeMask(plan.cpu_count);
}

template <typename Ops>
NativeCpuFreezePlan ReadNativeCpuFreezePlan(Ops& ops) {
    return {ops.Read(NativeCpuFreezeSlot::Epoch),
        static_cast<u32>(ops.Read(NativeCpuFreezeSlot::CpuCount)),
        static_cast<u32>(ops.Read(NativeCpuFreezeSlot::Target)),
        ops.Read(NativeCpuFreezeSlot::Expected)};
}

template <typename Ops>
bool BeginNativeCpuFreeze(Ops& ops, const NativeCpuFreezePlan& plan) {
    using CpuSlot = NativeCpuFreezeSlot;
    using CpuPhase = NativeCpuFreezePhase;
    if (!IsNativeCpuFreezePlanValid(plan)) return false;
    const u64 previous = ops.Read(CpuSlot::Phase);
    if (previous != static_cast<u64>(CpuPhase::Idle) && previous != static_cast<u64>(CpuPhase::Joined)) return false;
    if (ops.CompareExchange(CpuSlot::Phase, static_cast<u64>(CpuPhase::Preparing), previous) != previous) return false;
    if (plan.epoch <= ops.Read(CpuSlot::Epoch)) {
        ops.Write(CpuSlot::Phase, previous);
        return false;
    }
    ops.Write(CpuSlot::Epoch, plan.epoch);
    ops.Write(CpuSlot::CpuCount, plan.cpu_count);
    ops.Write(CpuSlot::Target, plan.target);
    ops.Write(CpuSlot::Expected, plan.expected);
    ops.Write(CpuSlot::Arrived, 0);
    ops.Write(CpuSlot::Eligible, 0);
    ops.Write(CpuSlot::Departed, 0);
    ops.Write(CpuSlot::CallbackReturned, 0);
    ops.Write(CpuSlot::OperationSucceeded, 0);
    ops.Write(CpuSlot::Phase, static_cast<u64>(CpuPhase::Gathering));
    return true;
}

template <typename Ops>
void CancelNativeCpuFreezeBeforeClaim(Ops& ops) {
    (void)ops.CompareExchange(NativeCpuFreezeSlot::Phase,
        static_cast<u64>(NativeCpuFreezePhase::Cancelled),
        static_cast<u64>(NativeCpuFreezePhase::Gathering));
}

template <typename Ops>
void WaitNativeCpuFreezeRelease(Ops& ops) {
    using CpuSlot = NativeCpuFreezeSlot;
    using CpuPhase = NativeCpuFreezePhase;
    for (;;) {
        const u64 phase = ops.Read(CpuSlot::Phase);
        if (phase == static_cast<u64>(CpuPhase::Returned) || phase == static_cast<u64>(CpuPhase::Cancelled)) return;
        // the claim CAS owns release until the real operation invocation returns
        if (phase == static_cast<u64>(CpuPhase::Gathering) && ops.Expired()) CancelNativeCpuFreezeBeforeClaim(ops);
        ops.Pause();
    }
}

template <typename Ops>
void RunNativeCpuFreezeParticipant(Ops& ops, u64 epoch, u32 cpu) {
    using CpuSlot = NativeCpuFreezeSlot;
    using CpuPhase = NativeCpuFreezePhase;
    const auto plan = ReadNativeCpuFreezePlan(ops);
    if (epoch != plan.epoch) return;
    const bool valid = IsNativeCpuFreezePlanValid(plan) && cpu < plan.cpu_count && ops.Identity(cpu);
    const u64 bit = valid ? u64{1} << cpu : 0;
    if (!valid || !ops.Eligible(cpu)) CancelNativeCpuFreezeBeforeClaim(ops);
    else ops.Or(CpuSlot::Eligible, bit);
    if (valid && (ops.Or(CpuSlot::Arrived, bit) & bit) != 0) CancelNativeCpuFreezeBeforeClaim(ops);
    if (valid && cpu == plan.target) {
        while (ops.Read(CpuSlot::Phase) == static_cast<u64>(CpuPhase::Gathering)) {
            if (ops.Expired()) CancelNativeCpuFreezeBeforeClaim(ops);
            else if (ops.Read(CpuSlot::Arrived) == plan.expected && ops.Read(CpuSlot::Eligible) == plan.expected) {
                if (!ops.Identity(cpu)) CancelNativeCpuFreezeBeforeClaim(ops);
                else if (ops.CompareExchange(CpuSlot::Phase, static_cast<u64>(CpuPhase::Claimed),
                    static_cast<u64>(CpuPhase::Gathering)) == static_cast<u64>(CpuPhase::Gathering)) {
                    const bool succeeded = ops.Operation(cpu);
                    ops.Write(CpuSlot::OperationSucceeded, succeeded ? 1 : 0);
                    ops.Write(CpuSlot::CallbackReturned, 1);
                    ops.Write(CpuSlot::Phase, static_cast<u64>(CpuPhase::Returned));
                }
            }
            ops.Pause();
        }
    }
    WaitNativeCpuFreezeRelease(ops);
    if (valid) ops.Or(CpuSlot::Departed, bit);
}

template <typename Ops>
bool ReadNativeCpuFreezeEpoch(Ops& ops, u32 cpu, bool at_ipi, u64& epoch) {
    using CpuSlot = NativeCpuFreezeSlot;
    const u64 held = static_cast<u64>(NativeCpuFreezePhase::Claimed);
    if (!at_ipi || ops.Read(CpuSlot::Phase) != held) return false;
    const auto plan = ReadNativeCpuFreezePlan(ops);
    if (!IsNativeCpuFreezePlanValid(plan) || cpu != plan.target || !ops.Identity(cpu) ||
        ops.Read(CpuSlot::Arrived) != plan.expected || ops.Read(CpuSlot::Eligible) != plan.expected ||
        ops.Read(CpuSlot::Departed) != 0 || ops.Read(CpuSlot::CallbackReturned) != 0 ||
        ops.Read(CpuSlot::Phase) != held || ops.Read(CpuSlot::Epoch) != plan.epoch) return false;
    epoch = plan.epoch;
    return true;
}

template <typename Ops>
bool CompleteJoinedNativeCpuFreeze(Ops& ops, bool ipi_joined) {
    using CpuSlot = NativeCpuFreezeSlot;
    using CpuPhase = NativeCpuFreezePhase;
    if (!ipi_joined) return false;
    const auto plan = ReadNativeCpuFreezePlan(ops);
    const u64 phase = ops.Read(CpuSlot::Phase);
    const bool returned = phase == static_cast<u64>(CpuPhase::Returned) && IsNativeCpuFreezePlanValid(plan) &&
        ops.Read(CpuSlot::CallbackReturned) == 1 && ops.Read(CpuSlot::Departed) == plan.expected;
    if (!returned && phase != static_cast<u64>(CpuPhase::Cancelled)) return false;
    const bool succeeded = returned && ops.Read(CpuSlot::OperationSucceeded) == 1;
    // the caller may certify join only after the broadcast API itself returns
    ops.Write(CpuSlot::Phase, static_cast<u64>(CpuPhase::Joined));
    return succeeded;
}

template <typename Ops>
bool RunEligibleNativeCpuFreeze(Ops& ops, const NativeCpuFreezePlan& plan) {
    if (!IsNativeCpuFreezePlanValid(plan)) return false;
    // reject known nonresponsive owners before entering the API's internal barrier
    for (u32 cpu = 0; cpu < plan.cpu_count; ++cpu) if (!ops.Eligible(cpu)) return false;
    if (!BeginNativeCpuFreeze(ops, plan)) return false;
    ops.Broadcast(plan.epoch);
    return CompleteJoinedNativeCpuFreeze(ops, true);
}

}  // namespace knhv
