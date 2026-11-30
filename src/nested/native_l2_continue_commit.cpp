#include "knhv_native_l2_continue_commit.h"
#include "nested_internal.h"

namespace knhv {
namespace {

bool Allowed(u32 field) {
    switch (field) {
        case kVmcsFieldEntryControls: case kVmcsFieldVmentryIntrInfo:
        case kVmcsFieldVmentryExceptionErrorCode: case kVmcsFieldVmentryInstructionLength:
        case kVmcsFieldGuestRip: case kVmcsFieldGuestRflags:
        case kVmcsFieldGuestInterruptibilityInfo: case kVmcsFieldGuestPendingDebugExceptions: return true;
        default: return false;
    }
}

}  // namespace

bool QuarantineNativeContinue(const NativeContinueCommitInput& input, NativeContinueCommitState& state) {
    if (input.owner != nullptr) input.owner->quarantined = true;
    state.finished = false;
    return false;
}
bool ValidateNativePrivateStopProof(const NativeContinueCommitInput& input) {
    if (input.capture == nullptr || input.plan == nullptr) return false;
    const auto& source = input.private_stop;
    return source.coordinator == input.owner && source.ticket == input.ticket && source.control == input.control &&
        source.stop.owner == input.owner_cookie && source.vmcs02 == input.vmcs02 &&
        input.plan->registers.rcx == source.rcx && input.plan->registers.rdx == source.rdx &&
        IsNativePrivateStopSource(source, *input.capture) &&
        SameNativePrivateStopStamp(input.plan->private_stop, MakeNativePrivateStopStamp(source));
}

bool PrepareNativeContinueCommit(const NativeContinueCommitInput& input, NativeContinueCommitState& state) {
    state.step = NativeContinueStep::Prepare;
    state.failure_field = ~u32{0};
    state.written = state.verified = 0;
    state.live_perf = 0;
    state.step_serial = 0;
    state.finished = false;
    if (input.owner == nullptr || input.ticket == nullptr || input.capture == nullptr || input.plan == nullptr ||
        input.runtime02 == nullptr || input.control == nullptr || input.physical_launched == nullptr ||
        !*input.physical_launched || !input.capture->Succeeded() || input.capture->entry_failure ||
        !input.plan->Succeeded() || input.plan->action != NativeContinueAction::Resume02 ||
        input.plan->writes.count == 0 || input.plan->writes.count > kNativeVmcsImageCapacity ||
        input.plan->context.count == 0 || input.plan->context.count > kNativeVmcsImageCapacity ||
        input.runtime02->count > kNativeVmcsImageCapacity || !ValidatePreparedNestedEntry(*input.owner, *input.ticket) ||
        !IsNativeVmEntryControlValid(*input.control, input.owner_cookie, input.vmcs02) ||
        input.control->phase != NativeVmEntryPhase::Pending02 || input.control->sequence != input.ticket->sequence)
        return QuarantineNativeContinue(input, state);
    if ((input.capture->raw_reason & 0xFFFFU) == 37) {
        if (!IsNativeNmiStepSource(input.nmi_step, *input.capture)) return QuarantineNativeContinue(input, state);
        state.step_serial = input.nmi_step.serial;
    }
    if (!ValidateNativePrivateStopCommit(input)) return QuarantineNativeContinue(input, state);
    if ((input.capture->raw_reason & 0xFFFFU) == 52) {
        if (!IsNativeNmiWakeSource(input.nmi_step, *input.capture) || (input.nmi_step.state->phase != NativeNmiKickPhase::AckBoundary &&
            !IsNativeNmiInjectionSource(input.nmi_injection, input.nmi_step, *input.capture)))
            return QuarantineNativeContinue(input, state);
        state.step_serial = input.nmi_step.serial;
    }
    for (u32 index = 0; index < input.plan->writes.count; ++index) {
        const auto& field = input.plan->writes.fields[index];
        const auto* rule = nested_internal::FindFieldRule(field.field);
        if (!Allowed(field.field) || rule == nullptr || rule->encoding != field.field || rule->writable == 0 ||
            (field.value & ~native_vmcs_state_detail::FieldMask(field.field)) != 0) {
            state.failure_field = field.field;
            return QuarantineNativeContinue(input, state);
        }
    }
    return true;
}

bool UpdateNativeContinueRuntime(const NativeContinueCommitInput& input, NativeContinueCommitState& state) {
    for (u32 index = 0; index < input.plan->context.count; ++index) {
        const auto& field = input.plan->context.fields[index];
        if (!input.runtime02->Put(field.field, field.value)) return false;
    }
    for (u32 index = 0; index < input.plan->writes.count; ++index) {
        const auto& field = input.plan->writes.fields[index];
        if (!input.runtime02->Put(field.field, field.value)) return false;
    }
    return !input.plan->refresh_perf || input.runtime02->Put(kVmcsFieldGuestPerfGlobalCtrl, state.live_perf);
}

}  // namespace knhv
