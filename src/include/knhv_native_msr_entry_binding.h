#pragma once

#include "knhv_native_msr_entry_shadow.h"
#include "knhv_nested_entry.h"

namespace knhv {

enum class NativeMsrBindingPhase : u32 { Idle, Sealed, Armed, Consumed, EntryFailed, Retired, Failed };
enum class NativeMsrBindingStep : u32 { None, Seal, Identity, Current02, Address, Count, ClearCount, Readback, FinalCurrent, Complete };
struct NativeEntryMsrBindInput {
    const NestedEntryCoordinator* owner = nullptr;
    const NestedEntryTicket* ticket = nullptr;
    const NativeEntryMsrShadowState* shadow = nullptr;
    const NativeMsrListEntry* entries = nullptr;
    u32 capacity = 0;
    u64 capability_generation = 0;
    u64 vmcs01 = 0;
    u64 vmcs02 = 0;
};
struct NativeEntryMsrBinding {
    NativeEntryMsrShadowState shadow{};
    const NestedEntryCoordinator* owner = nullptr;
    u64 sequence = 0;
    u64 vmcs01 = 0;
    u64 vmcs02 = 0;
    u64 observed_address = 0;
    u64 observed_count = 0;
    u32 failure_field = ~u32{0};
    NativeMsrBindingPhase phase = NativeMsrBindingPhase::Idle;
    NativeMsrBindingStep step = NativeMsrBindingStep::None;
    bool clear_attempted = false;
    bool clear_written = false;
    bool clear_confirmed = false;
    bool failed = false;
};

bool SealNativeEntryMsrBinding(const NativeEntryMsrBindInput& input, NativeEntryMsrBinding& state);
bool ValidateNativeEntryMsrBinding(const NativeEntryMsrBindInput& input, const NativeEntryMsrBinding& state);
bool RetireNativeEntryMsrBinding(NativeEntryMsrBinding& state, u64 current01, bool released02);
bool CanReleaseNativeEntryMsrBinding(const NativeEntryMsrBinding& state);

inline bool FailNativeEntryMsrBinding(NativeEntryMsrBinding& state) {
    state.phase = NativeMsrBindingPhase::Failed;
    state.failed = true;
    return false;
}

template <typename Ops>
bool CheckNativeEntryMsrHardware(Ops& ops, u64 count, NativeEntryMsrBinding& state) {
    state.step = NativeMsrBindingStep::Identity;
    if (!ops.Identity()) return FailNativeEntryMsrBinding(state);
    u64 current = 0;
    state.step = NativeMsrBindingStep::Current02;
    if (!ops.ReadCurrent(current) || current != state.vmcs02) return FailNativeEntryMsrBinding(state);
    state.step = NativeMsrBindingStep::Address;
    state.failure_field = kVmcsFieldVmentryMsrLoadAddress;
    if (!ops.ReadField(state.failure_field, state.observed_address) || state.observed_address != state.shadow.physical)
        return FailNativeEntryMsrBinding(state);
    state.step = NativeMsrBindingStep::Count;
    state.failure_field = kVmcsFieldVmentryMsrLoadCount;
    if (!ops.ReadField(state.failure_field, state.observed_count) || state.observed_count != count)
        return FailNativeEntryMsrBinding(state);
    return true;
}

template <typename Ops>
bool FinishNativeEntryMsrHardware(Ops& ops, NativeEntryMsrBinding& state) {
    u64 current = 0;
    state.step = NativeMsrBindingStep::FinalCurrent;
    if (!ops.ReadCurrent(current) || current != state.vmcs02 || !ops.Identity()) return FailNativeEntryMsrBinding(state);
    state.failure_field = ~u32{0};
    state.step = NativeMsrBindingStep::Complete;
    return true;
}

template <typename Ops>
bool ArmNativeEntryMsrBinding(Ops& ops, NativeEntryMsrBinding& state) {
    if (state.phase != NativeMsrBindingPhase::Sealed) return false;
    if (!CheckNativeEntryMsrHardware(ops, state.shadow.range.count, state) || !FinishNativeEntryMsrHardware(ops, state)) return false;
    state.phase = NativeMsrBindingPhase::Armed;
    return true;
}

template <typename Ops>
bool ObserveNativeEntryMsrBinding(Ops& ops, bool entry_failure, NativeEntryMsrBinding& state) {
    const bool first = state.phase == NativeMsrBindingPhase::Armed;
    if (!first && state.phase != NativeMsrBindingPhase::Consumed) return false;
    if (!CheckNativeEntryMsrHardware(ops, first ? state.shadow.range.count : 0, state)) return false;
    if (entry_failure) {
        if (!first || !FinishNativeEntryMsrHardware(ops, state)) return FailNativeEntryMsrBinding(state);
        state.phase = NativeMsrBindingPhase::EntryFailed;
        return true;
    }
    if (state.shadow.first_guaranteed_failure != 0) return FailNativeEntryMsrBinding(state);
    if (first) {
        state.step = NativeMsrBindingStep::ClearCount;
        state.failure_field = kVmcsFieldVmentryMsrLoadCount;
        state.clear_attempted = true;
        if (!ops.Identity() || !ops.WriteField(state.failure_field, 0)) return FailNativeEntryMsrBinding(state);
        state.clear_written = true;
        state.step = NativeMsrBindingStep::Readback;
        if (!ops.Identity() || !ops.ReadField(state.failure_field, state.observed_count) || state.observed_count != 0)
            return FailNativeEntryMsrBinding(state);
        state.clear_confirmed = true;
    }
    if (!FinishNativeEntryMsrHardware(ops, state)) return false;
    state.phase = NativeMsrBindingPhase::Consumed;
    return true;
}

}  // namespace knhv
