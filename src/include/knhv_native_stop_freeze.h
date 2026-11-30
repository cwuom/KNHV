#pragma once

#include "knhv_native_cpu_freeze.h"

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

inline bool IsNativeStopFreezeCpuEligible(bool nested_released, bool native_released,
    bool launched, bool guest_active) {
    return nested_released && (native_released || (launched && guest_active));
}

namespace native_stop_freeze_detail {
inline NativeCpuFreezePlan Plan(const NativeStopFreezePlan& plan) {
    return {plan.epoch, plan.cpu_count, plan.target, plan.expected};
}
template <typename Ops>
struct Adapter {
    Ops& ops;
    static NativeStopFreezeSlot Slot(NativeCpuFreezeSlot slot) {
        return static_cast<NativeStopFreezeSlot>(static_cast<u32>(slot));
    }
    u64 Read(NativeCpuFreezeSlot slot) { return ops.Read(Slot(slot)); }
    void Write(NativeCpuFreezeSlot slot, u64 value) { ops.Write(Slot(slot), value); }
    u64 CompareExchange(NativeCpuFreezeSlot slot, u64 desired, u64 expected) {
        return ops.CompareExchange(Slot(slot), desired, expected);
    }
    u64 Or(NativeCpuFreezeSlot slot, u64 value) { return ops.Or(Slot(slot), value); }
    bool Identity(u32 cpu) { return ops.Identity(cpu); }
    bool Eligible(u32 cpu) { return ops.Eligible(cpu); }
    bool Expired() { return ops.Expired(); }
    void Pause() { ops.Pause(); }
    void Broadcast(u64 epoch) { ops.Broadcast(epoch); }
    bool Operation(u32 cpu) { return ops.Stop(cpu); }
};
}  // namespace native_stop_freeze_detail

inline u64 NativeStopFreezeMask(u32 count) { return NativeCpuFreezeMask(count); }
inline bool IsNativeStopFreezePlanValid(const NativeStopFreezePlan& plan) {
    return IsNativeCpuFreezePlanValid(native_stop_freeze_detail::Plan(plan));
}

template <typename Ops>
NativeStopFreezePlan ReadNativeStopFreezePlan(Ops& ops) {
    native_stop_freeze_detail::Adapter<Ops> adapter{ops};
    const auto plan = ReadNativeCpuFreezePlan(adapter);
    return {plan.epoch, plan.cpu_count, plan.target, plan.expected};
}

template <typename Ops>
bool BeginNativeStopFreeze(Ops& ops, const NativeStopFreezePlan& plan) {
    native_stop_freeze_detail::Adapter<Ops> adapter{ops};
    return BeginNativeCpuFreeze(adapter, native_stop_freeze_detail::Plan(plan));
}

template <typename Ops>
void CancelNativeStopFreezeBeforeClaim(Ops& ops) {
    native_stop_freeze_detail::Adapter<Ops> adapter{ops};
    CancelNativeCpuFreezeBeforeClaim(adapter);
}

template <typename Ops>
void WaitNativeStopFreezeRelease(Ops& ops) {
    native_stop_freeze_detail::Adapter<Ops> adapter{ops};
    WaitNativeCpuFreezeRelease(adapter);
}

template <typename Ops>
void RunNativeStopFreezeParticipant(Ops& ops, u64 epoch, u32 cpu) {
    native_stop_freeze_detail::Adapter<Ops> adapter{ops};
    RunNativeCpuFreezeParticipant(adapter, epoch, cpu);
}

template <typename Ops>
bool ReadNativeStopFreezeEpoch(Ops& ops, u32 cpu, bool at_ipi, u64& epoch) {
    native_stop_freeze_detail::Adapter<Ops> adapter{ops};
    return ReadNativeCpuFreezeEpoch(adapter, cpu, at_ipi, epoch);
}

template <typename Ops>
bool CompleteJoinedNativeStopFreeze(Ops& ops, bool ipi_joined) {
    native_stop_freeze_detail::Adapter<Ops> adapter{ops};
    return CompleteJoinedNativeCpuFreeze(adapter, ipi_joined);
}

template <typename Ops>
bool RunEligibleNativeStopFreeze(Ops& ops, const NativeStopFreezePlan& plan) {
    native_stop_freeze_detail::Adapter<Ops> adapter{ops};
    return RunEligibleNativeCpuFreeze(adapter, native_stop_freeze_detail::Plan(plan));
}

}  // namespace knhv
