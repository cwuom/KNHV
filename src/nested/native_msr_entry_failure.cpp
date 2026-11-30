#include "knhv_native_msr_entry_failure.h"

namespace knhv {
namespace {

constexpr u32 kReason = 0x80000022U;
constexpr u32 kLoads = (1U << 14) | (1U << 15);
constexpr u32 kIa32e = 1U << 9;
constexpr u32 kSecondary = 1U << 31;
constexpr u32 kEpt = 1U << 1;
constexpr u32 kUnrestricted = 1U << 7;
constexpr u64 kPaging = 1ULL << 31;
constexpr u32 kBaselineFields[] = {kVmcsFieldEntryControls, kVmcsFieldGuestCr0,
    kVmcsFieldGuestPat, kVmcsFieldGuestEfer, kVmcsFieldGuestCr4, kVmcsFieldPrimaryControls};
constexpr u32 kBaselineFieldCount = sizeof(kBaselineFields) / sizeof(kBaselineFields[0]);
constexpr u32 kCetFields[] = {kVmcsFieldGuestSCet, kVmcsFieldGuestSsp, kVmcsFieldGuestInterruptSspTable};

bool Metadata(const NativeVmexitCapture& capture, u32 count, u64& qualification) {
    u64 raw = 0;
    return capture.Succeeded() && capture.entry_failure && capture.raw_reason == kReason &&
        capture.guest.count == 0 && capture.metadata.count <= kNativeVmcsImageCapacity &&
        capture.metadata.Get(kVmcsFieldExitReason, raw) && raw == kReason &&
        capture.metadata.Get(kVmcsFieldExitQualification, qualification) && qualification != 0 && qualification <= count;
}

bool Source(const NativeEntryMsrBindInput& source, const NativeEntryMsrBinding* binding,
            const NativeMsrLiveIdentity& expected, const NativeVmcs02Plan& plan) {
    if (binding == nullptr || binding->phase != NativeMsrBindingPhase::EntryFailed ||
        binding->step != NativeMsrBindingStep::Complete || binding->clear_attempted || binding->clear_written ||
        binding->clear_confirmed || !ValidateNativeEntryMsrBinding(source, *binding)) return false;
    const auto& owner = *source.owner;
    const auto& shadow = *source.shadow;
    u64 address = 0, count = 0;
    return MatchNativeMsrLiveIdentity(expected, expected) && expected.origin == NativeMsrLiveOrigin::Normal02 &&
        expected.capability_generation == source.capability_generation && expected.epoch == owner.epoch &&
        expected.sequence == source.ticket->sequence && expected.vmcs == source.vmcs02 &&
        expected.cpu == owner.logical_index && expected.model_generation == owner.generation &&
        binding->observed_address == shadow.physical && binding->observed_count == shadow.range.count &&
        plan.msr_lists.status == NativeMsrListsStatus::Success &&
        plan.msr_lists.ranges[0].address == shadow.range.address && plan.msr_lists.ranges[0].count == shadow.range.count &&
        plan.image.count <= kNativeVmcsImageCapacity && plan.image.Get(kVmcsFieldVmentryMsrLoadAddress, address) &&
        address == shadow.physical && plan.image.Get(kVmcsFieldVmentryMsrLoadCount, count) && count == shadow.range.count;
}

bool Copy(const NativeVmcsImage& source, u32 field, NativeVmcsImage& target) {
    u64 value = 0;
    return source.Get(field, value) && target.Put(field, value);
}

bool GuestMode(const NativeVmcs02Plan& plan) {
    u64 controls = 0, primary = 0, secondary = 0, cr0 = 0, cr4 = 0, efer = 0;
    if (!plan.image.Get(kVmcsFieldEntryControls, controls) || (controls & kLoads) != kLoads ||
        !plan.image.Get(kVmcsFieldPrimaryControls, primary) || !plan.image.Get(kVmcsFieldGuestCr0, cr0) ||
        !plan.image.Get(kVmcsFieldGuestCr4, cr4) || !plan.image.Get(kVmcsFieldGuestEfer, efer)) return false;
    if ((primary & kSecondary) != 0 && !plan.image.Get(kVmcsFieldSecondaryControls, secondary)) return false;
    const bool ia32e = (controls & kIa32e) != 0;
    const bool paging = (cr0 & kPaging) != 0;
    const bool unrestricted = (secondary & kUnrestricted) != 0;
    if (unrestricted && (secondary & kEpt) == 0) return false;
    if (!unrestricted && (cr0 & (kPaging | 1U)) != (kPaging | 1U)) return false;
    if (paging && ((cr0 & 1U) == 0 || ((efer & 0x100U) != 0) != ia32e)) return false;
    if (((efer & 0x400U) != 0) != ia32e) return false;
    return ia32e ? paging && (cr4 & (1U << 5)) != 0 : (cr4 & (1U << 17)) == 0;
}

bool Baseline(const NativeVmcs02Plan& plan, NativeEntryMsrFailure& output) {
    if (!GuestMode(plan)) return false;
    for (const auto field : kBaselineFields) if (!Copy(plan.image, field, output.baseline)) return false;
    u64 controls = 0, primary = 0;
    plan.image.Get(kVmcsFieldEntryControls, controls);
    plan.image.Get(kVmcsFieldPrimaryControls, primary);
    if ((primary & kSecondary) != 0 && !Copy(plan.image, kVmcsFieldSecondaryControls, output.baseline)) return false;
    if (!Copy(plan.image, kVmcsFieldGuestPat, output.guest_msrs) ||
        !Copy(plan.image, kVmcsFieldGuestEfer, output.guest_msrs)) return false;
    if ((controls & (1U << 20)) != 0) {
        for (const auto field : kCetFields)
            if (!Copy(plan.image, field, output.baseline) || !Copy(plan.image, field, output.guest_msrs)) return false;
    }
    return true;
}

bool SameField(const NativeVmcsImage& left, const NativeVmcsImage& right, u32 field) {
    u64 a = 0, b = 0;
    return left.Get(field, a) && right.Get(field, b) && a == b;
}

bool MatchesBaseline(const NativeVmcs02Plan& plan, const NativeVmcsImage& baseline) {
    if (!GuestMode(plan)) return false;
    for (const auto field : kBaselineFields) if (!SameField(plan.image, baseline, field)) return false;
    u64 controls = 0, primary = 0;
    plan.image.Get(kVmcsFieldEntryControls, controls);
    plan.image.Get(kVmcsFieldPrimaryControls, primary);
    u32 fields = kBaselineFieldCount;
    if ((primary & kSecondary) != 0) {
        if (!SameField(plan.image, baseline, kVmcsFieldSecondaryControls)) return false;
        ++fields;
    }
    if ((controls & (1U << 20)) != 0) {
        for (const auto field : kCetFields) {
            if (!SameField(plan.image, baseline, field)) return false;
            ++fields;
        }
    }
    return baseline.count == fields;
}

bool LmeFailure(const NativeMsrListEntry& item, u64 cr0, u64 efer) {
    return item.index == 0xC0000080U && (cr0 & (1ULL << 31)) != 0 && ((item.value ^ efer) & 0x100U) != 0;
}

NativeMsrEntryFailureStatus Fold(const NativeEntryMsrBindInput& source, const NativeMsrShadowPolicy& policy,
                                u64 qualification, u64 cr0, u64& pat, u64& efer, u32& completed) {
    const auto& shadow = *source.shadow;
    if (shadow.first_guaranteed_failure != 0 && qualification > shadow.first_guaranteed_failure)
        return NativeMsrEntryFailureStatus::InvalidPrefix;
    for (u32 index = 0; index < qualification; ++index) {
        const auto& item = source.entries[index];
        const auto kind = ClassifyNativeMsrShadowEntry(policy, shadow.source, item);
        const bool dynamic_failure = kind == NativeMsrShadowEntry::Safe && LmeFailure(item, cr0, efer);
        if (index + 1 == qualification) {
            // a model-specific failure of a supposedly safe write has no proven reconstruction
            return kind == NativeMsrShadowEntry::HardwareFailure || dynamic_failure ?
                NativeMsrEntryFailureStatus::Success : NativeMsrEntryFailureStatus::UnprovenFailure;
        }
        if (kind != NativeMsrShadowEntry::Safe || dynamic_failure) return NativeMsrEntryFailureStatus::InvalidPrefix;
        if (item.index == 0x277) pat = item.value;
        if (item.index == 0xC0000080U) efer = (item.value & ~0x400ULL) | (efer & 0x400U);
        ++completed;
    }
    return NativeMsrEntryFailureStatus::InvalidInput;
}

bool Fail(NativeEntryMsrFailure& output, NativeMsrEntryFailureStatus status) {
    output.status = status;
    output.ready = false;
    output.guest_msrs.count = 0;
    return false;
}

}  // namespace

bool BuildNativeEntryMsrFailure(const NativeEntryMsrFailureInput& input, NativeEntryMsrFailure& output) {
    if (output.status != NativeMsrEntryFailureStatus::Idle) return false;
    if (output.ready || output.qualification != 0 || output.completed_entries != 0 ||
        output.baseline.count != 0 || output.guest_msrs.count != 0 || input.exit == nullptr || input.plan == nullptr)
        return Fail(output, NativeMsrEntryFailureStatus::InvalidInput);
    output.source = input.source;
    output.binding = input.binding;
    output.plan = input.plan;
    output.capture = input.expected;
    output.policy = input.policy;
    if (!Source(input.source, input.binding, input.expected, *input.plan) || input.assembly == nullptr ||
        !IsNativeMsrHostSource(*input.assembly, input.expected, true) ||
        !Metadata(*input.exit, input.source.shadow->range.count, output.qualification))
        return Fail(output, NativeMsrEntryFailureStatus::InvalidSource);
    if (!Baseline(*input.plan, output)) return Fail(output, NativeMsrEntryFailureStatus::InvalidSource);
    u64 cr0 = 0, pat = 0, efer = 0;
    output.baseline.Get(kVmcsFieldGuestCr0, cr0);
    output.baseline.Get(kVmcsFieldGuestPat, pat);
    output.baseline.Get(kVmcsFieldGuestEfer, efer);
    output.failure_msr = input.source.entries[output.qualification - 1].index;
    const auto status = Fold(input.source, input.policy, output.qualification, cr0, pat, efer, output.completed_entries);
    if (status != NativeMsrEntryFailureStatus::Success) return Fail(output, status);
    if (!output.guest_msrs.Put(kVmcsFieldGuestPat, pat) || !output.guest_msrs.Put(kVmcsFieldGuestEfer, efer))
        return Fail(output, NativeMsrEntryFailureStatus::InvalidInput);
    output.status = NativeMsrEntryFailureStatus::Success;
    output.ready = true;
    return true;
}

bool MatchNativeEntryMsrFailure(const NativeEntryMsrFailureView& view,
    const NativeVmexitCapture& capture, const NativeVmcs02Plan& plan) {
    const auto* proof = view.proof;
    u64 qualification = 0;
    if (proof == nullptr || !proof->ready || proof->status != NativeMsrEntryFailureStatus::Success ||
        proof->plan != &plan || !MatchNativeMsrLiveIdentity(proof->capture, view.expected) ||
        !Source(proof->source, proof->binding, view.expected, plan) ||
        !Metadata(capture, proof->source.shadow->range.count, qualification) || qualification != proof->qualification ||
        proof->completed_entries != qualification - 1 || !MatchesBaseline(plan, proof->baseline) ||
        proof->guest_msrs.count > 5 ||
        proof->source.entries[qualification - 1].index != proof->failure_msr) return false;
    u64 cr0 = 0, pat = 0, efer = 0, observed = 0;
    if (!proof->baseline.Get(kVmcsFieldGuestCr0, cr0) || !proof->baseline.Get(kVmcsFieldGuestPat, pat) ||
        !proof->baseline.Get(kVmcsFieldGuestEfer, efer)) return false;
    u32 completed = 0;
    if (Fold(proof->source, proof->policy, qualification, cr0, pat, efer, completed) != NativeMsrEntryFailureStatus::Success ||
        !proof->guest_msrs.Get(kVmcsFieldGuestPat, observed) || observed != pat ||
        !proof->guest_msrs.Get(kVmcsFieldGuestEfer, observed) || observed != efer) return false;
    u64 controls = 0;
    proof->baseline.Get(kVmcsFieldEntryControls, controls);
    if ((controls & (1U << 20)) != 0)
        for (const auto field : kCetFields) if (!SameField(proof->baseline, proof->guest_msrs, field)) return false;
    return true;
}

}  // namespace knhv
