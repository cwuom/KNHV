#pragma once

#include "knhv_native_vmcs02.h"
#include "knhv_native_vm_entry.h"
#include "knhv_nested_entry.h"

namespace knhv {

inline bool ShouldCountNativeEntryBlocked(VmxOpcode opcode, const NestedResult& result) {
    return (opcode == VmxOpcode::Vmlaunch || opcode == VmxOpcode::Vmresume) &&
        (result.status != HvStatus::Success || result.action != NestedAction::EnterL2);
}

inline bool MatchNativeEntryControl(const NativeVmEntryControl& left, const NativeVmEntryControl& right) {
    return left.signature == right.signature && left.size == right.size && left.version == right.version &&
        left.action == right.action && left.phase == right.phase && left.owner == right.owner &&
        left.expected_vmcs == right.expected_vmcs && left.original_vmcs == right.original_vmcs && left.sequence == right.sequence;
}

enum class NativeEntryStartStep : u32 { Prepare, Current, Context, FinalCurrent, Arm, Complete };

struct NativeEntryStartInput {
    NestedEntryCoordinator* owner = nullptr;
    const NestedEntryTicket* ticket = nullptr;
    NativeVmEntryControl* control = nullptr;
    const NativeVmcs02Plan* plan = nullptr;
    u64 owner_cookie = 0;
    u64 vmcs01 = 0;
    u64 vmcs02 = 0;
    u64 capability_generation = 0;
};

struct NativeEntryStartResult {
    NativeEntryStartStep step = NativeEntryStartStep::Prepare;
    bool context_committed = false;
    bool armed = false;
};

inline bool IsNativeEntryStartOwnerValid(const NativeEntryStartInput& input) {
    return input.owner != nullptr && input.ticket != nullptr && input.plan != nullptr &&
        ValidatePreparedNestedEntry(*input.owner, *input.ticket) &&
        input.owner->admission.flags == 0 && input.capability_generation != 0 &&
        input.owner->admission.generation == input.capability_generation &&
        input.plan->image.count != 0 && input.plan->image.count <= kNativeVmcsImageCapacity &&
        IsNativeVmcsFrame(input.vmcs01) && IsNativeVmcsFrame(input.vmcs02) && input.vmcs01 != input.vmcs02;
}

inline bool IsNativeEntryStartPrepared(const NativeEntryStartInput& input) {
    return IsNativeEntryStartOwnerValid(input) && input.control != nullptr &&
        input.control->original_vmcs == input.vmcs01 && input.control->phase == NativeVmEntryPhase::Root01 &&
        input.control->sequence < input.ticket->sequence &&
        IsNativeVmEntryControlValid(*input.control, input.owner_cookie, input.vmcs01);
}

template <typename Ops>
NativeEntryStartResult CommitNativeEntryStart(Ops& ops, const NativeEntryStartInput& input) {
    const auto source = input;
    NativeEntryStartResult result{};
    const auto fail = [&]() {
        if (source.owner != nullptr) source.owner->quarantined = true;
        return result;
    };
    if (!IsNativeEntryStartPrepared(source)) return fail();
    const auto control = *source.control;
    const auto ticket_owner = source.ticket->owner;
    const u64 epoch = source.ticket->epoch, sequence = source.ticket->sequence;
    const u32 cpu = source.ticket->logical_index;
    const auto stable = [&]() {
        return source.ticket->owner == ticket_owner && source.ticket->epoch == epoch && source.ticket->sequence == sequence &&
            source.ticket->logical_index == cpu && MatchNativeEntryControl(*source.control, control) && IsNativeEntryStartPrepared(source);
    };
    if (!ops.Identity() || !stable()) return fail();
    u64 current = 0;
    result.step = NativeEntryStartStep::Current;
    if (!ops.ReadCurrent(current) || current != source.vmcs02 || !stable()) return fail();
    result.step = NativeEntryStartStep::Context;
    if (!ops.CommitContext(source.plan->image)) return fail();
    result.context_committed = true;
    result.step = NativeEntryStartStep::FinalCurrent;
    if (!ops.ReadCurrent(current) || current != source.vmcs02 || !ops.Identity() || !stable()) return fail();
    result.step = NativeEntryStartStep::Arm;
    if (!ArmNativeVmEntryControl(*source.control, current, source.vmcs02, sequence, false)) return fail();
    result.armed = true;
    result.step = NativeEntryStartStep::Complete;
    return result;
}

enum class NativePhysicalFailureStatus : u32 { InvalidInput, BackendFailure, Captured };
enum class NativePhysicalFailureStep : u32 { Prepare, Current, Error, FinalCurrent, Complete };

struct NativePhysicalEntryFailure {
    u64 flags = 0;
    u64 entry_kind = ~u64{0};
    u64 instruction_error = 0;
    u64 observed_vmcs = 0;
    u64 sequence = 0;
    NativePhysicalFailureStatus status = NativePhysicalFailureStatus::InvalidInput;
    NativePhysicalFailureStep step = NativePhysicalFailureStep::Prepare;
    bool error_read = false;
};

template <typename Ops>
NativePhysicalEntryFailure CaptureNativePhysicalEntryFailure(Ops& ops, const NativeVmEntryControl& control,
    u64 owner, u64 flags, u64 kind) {
    NativePhysicalEntryFailure result{};
    const auto source = control;
    result.flags = flags;
    result.entry_kind = kind;
    result.sequence = source.sequence;
    const u64 status = flags & kVmxStatusFlags;
    if ((status != kRflagsCarry && status != kRflagsZero) || kind > 1 ||
        source.phase != NativeVmEntryPhase::Pending02 ||
        (kind == 1 ? source.action != NativeVmEntryAction::Launch02 : source.action != NativeVmEntryAction::Resume02) ||
        !IsNativeVmEntryControlValid(source, owner, source.expected_vmcs)) return result;
    const auto stable = [&]() { return MatchNativeEntryControl(control, source); };
    result.status = NativePhysicalFailureStatus::BackendFailure;
    if (!ops.Identity() || !stable()) return result;
    result.step = NativePhysicalFailureStep::Current;
    if (!ops.ReadCurrent(result.observed_vmcs) || result.observed_vmcs != source.expected_vmcs || !stable()) return result;
    if (status == kRflagsZero) {
        result.step = NativePhysicalFailureStep::Error;
        if (!ops.ReadField(kVmcsFieldInstructionError, result.instruction_error) || result.instruction_error > 0xFFFFFFFFULL || !stable()) return result;
        result.error_read = true;
    }
    result.step = NativePhysicalFailureStep::FinalCurrent;
    u64 current = 0;
    if (!ops.ReadCurrent(current) || current != result.observed_vmcs || !ops.Identity() ||
        !stable() || !IsNativeVmEntryControlValid(source, owner, current)) return result;
    result.step = NativePhysicalFailureStep::Complete;
    result.status = NativePhysicalFailureStatus::Captured;
    return result;
}

}  // namespace knhv
