#include "knhv_native_reflection_commit.h"
#include "nested_internal.h"

namespace knhv {
namespace {

bool Frame(u64 value) { return value != 0 && (value & 0xFFFU) == 0 && (value >> 52) == 0; }

bool Allowed(u32 field, bool physical) {
    const u32 kind = (field >> 10) & 3U;
    if (kind == 2) return true;
    if (!physical && kind == 1 && field != kVmcsFieldInstructionError) return true;
    if (field == kVmcsFieldEntryControls || field == kVmcsFieldVmentryIntrInfo) return true;
    return physical && (field == kVmcsFieldCr0ReadShadow || field == kVmcsFieldCr4ReadShadow);
}

bool ValidateImage(const NativeReflectionCommitInput& input, NativeReflectionCommitState& state,
                   const NativeVmcsImage& image, bool physical) {
    for (u32 index = 0; index < image.count; ++index) {
        const auto& field = image.fields[index];
        const auto* rule = nested_internal::FindFieldRule(field.field);
        if (!Allowed(field.field, physical) || rule == nullptr || rule->encoding != field.field ||
            (physical && rule->writable == 0) || (field.value & ~native_vmcs_state_detail::FieldMask(field.field)) != 0) {
            state.failure_field = field.field;
            return QuarantineNativeReflection(input, state);
        }
        const u32 slot = nested_internal::FieldIndex(rule);
        if (slot >= kNestedVmcsFields) return QuarantineNativeReflection(input, state);
        if (!physical) {
            state.indices[index] = slot;
            state.dirty_groups |= 1ULL << (rule->clean_group & 63U);
        }
    }
    return true;
}

}  // namespace

bool QuarantineNativeReflection(const NativeReflectionCommitInput& input, NativeReflectionCommitState& state) {
    if (input.owner != nullptr) input.owner->quarantined = true;
    state.finished = false;
    return false;
}

bool PrepareNativeReflectionCommit(const NativeReflectionCommitInput& input, NativeReflectionCommitState& state) {
    state.count = 0;
    state.dirty_groups = 0;
    state.step = NativeReflectionCommitStep::Prepare;
    state.failure_field = ~u32{0};
    state.written = 0;
    state.verified = 0;
    state.model_committed = false;
    state.finished = false;
    state.source_serial = 0;
    if (input.owner == nullptr || input.ticket == nullptr || input.capture == nullptr || input.update12 == nullptr ||
        input.reflection == nullptr || !Frame(input.vmcs01) || !Frame(input.vmcs02) || input.vmcs01 == input.vmcs02 ||
        !input.capture->Succeeded() || !input.reflection->Succeeded() || input.update12->count == 0 ||
        input.update12->count > kNativeVmcsImageCapacity || input.reflection->image.count == 0 ||
        input.reflection->image.count > kNativeVmcsImageCapacity ||
        !ValidatePreparedNestedEntry(*input.owner, *input.ticket)) return QuarantineNativeReflection(input, state);
    u64 reason = 0;
    if (!input.update12->Get(kVmcsFieldExitReason, reason) || reason != input.capture->raw_reason ||
        input.capture->entry_failure != ((reason & 0x80000000U) != 0) ||
        (!input.capture->entry_failure && input.owner->vcpu->generation == ~u32{0}))
        return QuarantineNativeReflection(input, state);
    if (!ValidateImage(input, state, *input.update12, false) ||
        !ValidateImage(input, state, input.reflection->image, true)) return false;
    state.count = input.update12->count;
    state.source_serial = input.capture_serial;
    return true;
}

bool ApplyNativeReflectionModel(const NativeReflectionCommitInput& input, NativeReflectionCommitState& state) {
    if (input.update12->count != state.count || !CompleteNestedEntry(*input.owner, *input.ticket,
        input.capture->entry_failure ? NestedEntryCompletion::FailedEntry : NestedEntryCompletion::NormalExit,
        input.capture->raw_reason)) return false;
    auto& vmcs = input.owner->vcpu->vmcs[input.owner->slot];
    for (u32 index = 0; index < state.count; ++index) vmcs.fields[state.indices[index]] = input.update12->fields[index].value;
    vmcs.dirty_groups |= state.dirty_groups;
    state.model_committed = true;
    return true;
}

bool FinishNativeReflectionModel(const NativeReflectionCommitInput& input, NativeReflectionCommitState& state) {
    auto& owner = *input.owner;
    if (!state.model_committed || owner.quarantined || owner.pending || owner.vcpu == nullptr ||
        owner.vcpu->generation != owner.generation || owner.vcpu->reserved != 0 ||
        owner.vcpu->l2_running != (input.capture->entry_failure ? 0 : 1)) return false;
    if (!input.capture->entry_failure && !nested_internal::AdvanceNestedGeneration(owner.vcpu)) return false;
    owner.vcpu->l2_running = 0;
    return true;
}

}  // namespace knhv
