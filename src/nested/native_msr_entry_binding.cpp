#include "knhv_native_msr_entry_binding.h"

namespace knhv {
namespace {

bool Frame(u64 value) { return value != 0 && (value & 0xFFFU) == 0 && (value >> 52) == 0; }
bool Virgin(const NativeEntryMsrBinding& state) {
    return state.owner == nullptr && state.sequence == 0 && state.vmcs01 == 0 && state.vmcs02 == 0 &&
        state.shadow.status == NativeMsrShadowStatus::Idle && state.observed_address == 0 && state.observed_count == 0 &&
        state.step == NativeMsrBindingStep::None && !state.clear_attempted && !state.clear_written &&
        !state.clear_confirmed && !state.failed;
}
bool Source(const NativeMsrShadowIdentity& left, const NativeMsrShadowIdentity& right) {
    return left.capability_generation == right.capability_generation && left.epoch == right.epoch &&
        left.sequence == right.sequence && left.region_gpa == right.region_gpa &&
        left.cpu == right.cpu && left.model_generation == right.model_generation;
}
bool Input(const NativeEntryMsrBindInput& input) {
    if (input.owner == nullptr || input.ticket == nullptr || input.shadow == nullptr ||
        !Frame(input.vmcs01) || !Frame(input.vmcs02) || input.vmcs01 == input.vmcs02 ||
        !ValidatePreparedNestedEntry(*input.owner, *input.ticket)) return false;
    const auto& source = input.shadow->source;
    const auto& owner = *input.owner;
    u64 address = 0, count = 0;
    return input.shadow->status == NativeMsrShadowStatus::Prepared && input.shadow->range.count != 0 &&
        input.shadow->copied_entries == input.shadow->range.count &&
        source.capability_generation == input.capability_generation && source.sequence != ~u64{0} &&
        source.sequence + 1 == input.ticket->sequence && source.epoch == owner.epoch &&
        source.cpu == owner.logical_index && source.model_generation == owner.generation &&
        source.region_gpa == owner.frozen.region_gpa &&
        ReadNestedVmcsField(owner.vcpu, kVmcsFieldVmentryMsrLoadAddress, &address) &&
        ReadNestedVmcsField(owner.vcpu, kVmcsFieldVmentryMsrLoadCount, &count) &&
        address == input.shadow->range.address && count == input.shadow->range.count;
}

}  // namespace

bool SealNativeEntryMsrBinding(const NativeEntryMsrBindInput& input, NativeEntryMsrBinding& state) {
    if (state.phase != NativeMsrBindingPhase::Idle) return false;
    if (!Virgin(state)) return FailNativeEntryMsrBinding(state);
    state.step = NativeMsrBindingStep::Seal;
    state.phase = NativeMsrBindingPhase::Failed;
    state.failed = true;
    NativeMsrEntryArea area{};
    if (!Input(input) || !DescribeNativeEntryMsrShadow(*input.shadow, input.entries, input.capacity, area)) return false;
    state.shadow = *input.shadow;
    state.owner = input.owner;
    state.sequence = input.ticket->sequence;
    state.vmcs01 = input.vmcs01;
    state.vmcs02 = input.vmcs02;
    state.failed = false;
    state.phase = NativeMsrBindingPhase::Sealed;
    return true;
}

bool ValidateNativeEntryMsrBinding(const NativeEntryMsrBindInput& input, const NativeEntryMsrBinding& state) {
    if ((state.phase != NativeMsrBindingPhase::Sealed && state.phase != NativeMsrBindingPhase::Armed &&
         state.phase != NativeMsrBindingPhase::Consumed && state.phase != NativeMsrBindingPhase::EntryFailed) ||
        state.failed || !Input(input) || state.owner != input.owner || state.sequence != input.ticket->sequence ||
        state.vmcs01 != input.vmcs01 || state.vmcs02 != input.vmcs02 ||
        !Source(state.shadow.source, input.shadow->source) || state.shadow.physical != input.shadow->physical ||
        state.shadow.range.address != input.shadow->range.address || state.shadow.range.count != input.shadow->range.count ||
        state.shadow.content_digest != input.shadow->content_digest ||
        state.shadow.first_guaranteed_failure != input.shadow->first_guaranteed_failure) return false;
    // consumed tables have zero hardware count and are not read again on internal resume
    if (state.phase == NativeMsrBindingPhase::Consumed) return state.clear_confirmed;
    NativeMsrEntryArea area{};
    return DescribeNativeEntryMsrShadow(*input.shadow, input.entries, input.capacity, area);
}

bool RetireNativeEntryMsrBinding(NativeEntryMsrBinding& state, u64 current01, bool released02) {
    if (state.phase == NativeMsrBindingPhase::Idle) return Virgin(state);
    if (!released02 || !Frame(state.vmcs01) || !Frame(state.vmcs02) || current01 != state.vmcs01) return false;
    state.phase = NativeMsrBindingPhase::Retired;
    return true;
}

bool CanReleaseNativeEntryMsrBinding(const NativeEntryMsrBinding& state) {
    return state.phase == NativeMsrBindingPhase::Retired ||
        (state.phase == NativeMsrBindingPhase::Idle && Virgin(state));
}

}  // namespace knhv
