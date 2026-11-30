#pragma once

#include "knhv_native_l2_continue.h"
#include "knhv_native_vm_entry.h"
#include "knhv_nested_entry.h"

namespace knhv {

enum class NativeContinueStep : u32 { None, Prepare, Current, Perf, Write, Readback, Runtime, Context, Publish };

struct NativeContinueCommitInput {
    NestedEntryCoordinator* owner = nullptr;
    const NestedEntryTicket* ticket = nullptr;
    const NativeVmexitCapture* capture = nullptr;
    const NativeContinuePlan* plan = nullptr;
    NativeVmcsImage* runtime02 = nullptr;
    NativeVmEntryControl* control = nullptr;
    bool* physical_launched = nullptr;
    u64 owner_cookie = 0;
    u64 vmcs02 = 0;
    NativeNmiStepView nmi_step{};
    NativeNmiInjectionView nmi_injection{};
    NativePrivateStopView private_stop{};
};

struct NativeContinueCommitState {
    NativeContinueStep step = NativeContinueStep::Prepare;
    u32 failure_field = ~u32{0};
    u32 written = 0;
    u32 verified = 0;
    u64 live_perf = 0;
    u64 step_serial = 0;
    bool finished = false;
};

bool PrepareNativeContinueCommit(const NativeContinueCommitInput& input, NativeContinueCommitState& state);
bool QuarantineNativeContinue(const NativeContinueCommitInput& input, NativeContinueCommitState& state);
bool UpdateNativeContinueRuntime(const NativeContinueCommitInput& input, NativeContinueCommitState& state);
bool ValidateNativePrivateStopProof(const NativeContinueCommitInput& input);
inline bool ValidateNativePrivateStopCommit(const NativeContinueCommitInput& input) {
    if (input.capture == nullptr || input.plan == nullptr) return false;
    if ((input.capture->raw_reason & 0xFFFFU) != 18)
        return input.plan->private_stop.attempt == 0 && input.private_stop.handoff == nullptr &&
            input.private_stop.capture == nullptr && !input.private_stop.claimed;
    return ValidateNativePrivateStopProof(input);
}

template <typename Ops>
bool WriteNativeContinueField(Ops& ops, const NativeContinueCommitInput& input, NativeContinueCommitState& state,
                             u32 field, u64 value) {
    state.step = NativeContinueStep::Write;
    state.failure_field = field;
    if (!ValidateNativePrivateStopCommit(input) || !ops.WriteField(field, value)) return QuarantineNativeContinue(input, state);
    ++state.written;
    return ValidateNativePrivateStopCommit(input) || QuarantineNativeContinue(input, state);
}

template <typename Ops>
bool VerifyNativeContinueField(Ops& ops, const NativeContinueCommitInput& input, NativeContinueCommitState& state,
                              u32 field, u64 expected) {
    state.step = NativeContinueStep::Readback;
    state.failure_field = field;
    u64 value = 0;
    if (!ValidateNativePrivateStopCommit(input) || !ops.ReadField(field, value) ||
        !ValidateNativePrivateStopCommit(input) || (value & native_vmcs_state_detail::FieldMask(field)) != expected)
        return QuarantineNativeContinue(input, state);
    ++state.verified;
    return true;
}

template <typename Ops>
bool CommitNativeContinue(Ops& ops, const NativeContinueCommitInput& input, NativeContinueCommitState& state) {
    if (!PrepareNativeContinueCommit(input, state)) return false;
    state.step = NativeContinueStep::Current;
    u64 current = 0;
    if (!ValidateNativePrivateStopCommit(input) || !ops.ReadCurrent(current) || current != input.vmcs02 ||
        !ValidateNativePrivateStopCommit(input)) return QuarantineNativeContinue(input, state);
    if (input.plan->refresh_perf) {
        state.step = NativeContinueStep::Perf;
        u64 exit = 0;
        if (!ValidateNativePrivateStopCommit(input) || !ops.ReadField(kVmcsFieldExitControls, exit) ||
            !ValidateNativePrivateStopCommit(input) || (exit & (1U << 12)) != 0 ||
            !ops.ReadMsr(0x38F, state.live_perf) || !ValidateNativePrivateStopCommit(input)) return QuarantineNativeContinue(input, state);
        if (!WriteNativeContinueField(ops, input, state, kVmcsFieldGuestPerfGlobalCtrl, state.live_perf) ||
            !VerifyNativeContinueField(ops, input, state, kVmcsFieldGuestPerfGlobalCtrl, state.live_perf)) return false;
    }
    for (u32 index = 0; index < input.plan->writes.count; ++index) {
        const auto& field = input.plan->writes.fields[index];
        if (!WriteNativeContinueField(ops, input, state, field.field, field.value)) return false;
    }
    for (u32 index = 0; index < input.plan->writes.count; ++index) {
        const auto& field = input.plan->writes.fields[index];
        if (!VerifyNativeContinueField(ops, input, state, field.field, field.value)) return false;
    }
    state.step = NativeContinueStep::Runtime;
    if (!ValidateNativePrivateStopCommit(input) || !UpdateNativeContinueRuntime(input, state) ||
        !ValidateNativePrivateStopCommit(input)) return QuarantineNativeContinue(input, state);
    state.step = NativeContinueStep::Context;
    if (!ValidateNativePrivateStopCommit(input) || !ops.CommitContext(*input.plan) ||
        !ValidateNativePrivateStopCommit(input)) return QuarantineNativeContinue(input, state);
    state.step = NativeContinueStep::Publish;
    if (!ValidateNativePrivateStopCommit(input) || !ops.ReadCurrent(current) || current != input.vmcs02 ||
        !ValidateNativePrivateStopCommit(input) || !ValidatePreparedNestedEntry(*input.owner, *input.ticket) ||
        !ResumeNativeVmEntryControl(*input.control, current, input.ticket->sequence, *input.physical_launched) ||
        !ValidateNativePrivateStopCommit(input))
        return QuarantineNativeContinue(input, state);
    state.step = NativeContinueStep::None;
    state.failure_field = ~u32{0};
    state.finished = true;
    return true;
}

}  // namespace knhv
