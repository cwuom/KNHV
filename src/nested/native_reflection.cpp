#include "knhv_native_reflection.h"

namespace knhv {
namespace {

constexpr u32 kEntryCet = 1U << 20;
constexpr u32 kEntryPerf = 1U << 13;
constexpr u32 kExitPerf = 1U << 12;
constexpr u32 kMode64 = 1U << 9;
constexpr u32 kForcedEntry = kMode64 | (1U << 2) | (1U << 14) | (1U << 15);
constexpr u32 kNmiExiting = 1U << 3;
constexpr u32 kVirtualNmis = 1U << 5;
constexpr u32 kNmiWindow = 1U << 22;

bool NmiEvent(u64 info) { return (info & 0x80000FFFU) == 0x80000202U; }

struct Builder {
    const NativeReflectionInput& input;
    NativeReflectionPlan& plan;
    bool root_cet = false;

    bool Fail(NativeReflectionStatus status, u32 field) {
        plan.image.count = 0;
        plan.status = status;
        plan.failure_field = field;
        return false;
    }
    bool Read(const NativeVmcsImage& image, u32 field, u64& value) {
        return image.Get(field, value) || Fail(NativeReflectionStatus::ReadFailed, field);
    }
    bool Put(u32 field, u64 value) {
        return plan.image.Put(field, value) || Fail(NativeReflectionStatus::InvalidInput, field);
    }
    bool Host(u32 field, u32 destination) {
        u64 value = 0;
        return Read(input.host->state, field, value) && Put(destination, value);
    }

    bool EntryControls() {
        u64 controls = 0, exit = 0;
        if (!Read(*input.source01, kVmcsFieldEntryControls, controls) ||
            !Read(*input.source01, kVmcsFieldExitControls, exit)) return false;
        if ((exit & kExitPerf) != 0)
            return Fail(NativeReflectionStatus::UnsupportedState, kVmcsFieldGuestPerfGlobalCtrl);
        controls |= kForcedEntry;
        const auto& caps = input.capabilities->entry_controls;
        // VMCS01 loads CET state only while the root itself switches it
        root_cet = (controls & caps.allowed_one & kEntryCet) != 0;
        controls = (controls & ~static_cast<u64>(kEntryCet | kEntryPerf)) | (root_cet ? kEntryCet : 0U);
        if ((input.host->exit_controls & kExitPerf) != 0) controls |= kEntryPerf;
        else if ((exit & kExitPerf) != 0 || (caps.mandatory_one & kEntryPerf) != 0)
            return Fail(NativeReflectionStatus::UnsupportedState, kVmcsFieldGuestPerfGlobalCtrl);
        if ((controls & caps.mandatory_one) != caps.mandatory_one || (controls & ~caps.allowed_one) != 0)
            return Fail(NativeReflectionStatus::InvalidControls, kVmcsFieldEntryControls);
        if ((input.host->exit_controls & (1U << 28)) != 0 && (controls & kEntryCet) == 0)
            return Fail(NativeReflectionStatus::InvalidControls, kVmcsFieldHostSCet);
        return Put(kVmcsFieldEntryControls, controls) && Put(kVmcsFieldVmentryIntrInfo, 0);
    }

    bool Shadow(u32 mask_field, u32 shadow_field, u64 requested) {
        u64 mask = 0, previous = 0;
        return Read(*input.source01, mask_field, mask) && Read(*input.source01, shadow_field, previous) &&
            Put(shadow_field, (previous & ~mask) | (requested & mask));
    }

    bool Registers() {
        u64 host0 = 0, host3 = 0, host4 = 0;
        if (!Read(input.host->state, kVmcsFieldHostCr0, host0) ||
            !Read(input.host->state, kVmcsFieldHostCr3, host3) ||
            !Read(input.host->state, kVmcsFieldHostCr4, host4)) return false;
        const auto& cpu = *input.capabilities;
        const u64 change0 = 0x8005002FULL & cpu.cr0_fixed1 & ~cpu.cr0_fixed0;
        const u64 change4 = cpu.cr4_fixed1 & ~cpu.cr4_fixed0;
        const u64 physical = (1ULL << input.physical_bits) - 1;
        const u64 cr0 = (input.observed.cr0 & ~change0) | (host0 & change0);
        const u64 cr3 = (input.observed.cr3 & ~physical) | (host3 & physical);
        if ((cr3 & ~physical) != 0) return Fail(NativeReflectionStatus::UnsupportedState, kVmcsFieldGuestCr3);
        const u64 cr4 = ((input.observed.cr4 & ~change4) | (host4 & change4)) | (1U << 5);
        return Put(kVmcsFieldGuestCr0, cr0) && Put(kVmcsFieldGuestCr3, cr3) && Put(kVmcsFieldGuestCr4, cr4) &&
            Shadow(kVmcsFieldCr0GuestHostMask, kVmcsFieldCr0ReadShadow, cr0) &&
            Shadow(kVmcsFieldCr4GuestHostMask, kVmcsFieldCr4ReadShadow, cr4) &&
            Host(kVmcsFieldHostRsp, kVmcsFieldGuestRsp) && Host(kVmcsFieldHostRip, kVmcsFieldGuestRip) &&
            Host(kVmcsFieldHostSysenterCs, kVmcsFieldGuestSysenterCs) &&
            Host(kVmcsFieldHostSysenterEsp, kVmcsFieldGuestSysenterEsp) &&
            Host(kVmcsFieldHostSysenterEip, kVmcsFieldGuestSysenterEip) &&
            Put(kVmcsFieldGuestRflags, 2) && Put(kVmcsFieldGuestDr7, 0x400) && Put(kVmcsFieldGuestDebugctl, 0);
    }

    bool Segments() {
        for (u32 index = 0; index < 8; ++index) {
            u64 selector = 0, base = 0;
            if (index != 6 && !Read(input.host->state,
                kVmcsFieldHostEsSelector + (index == 7 ? 12U : index * 2), selector)) return false;
            const u32 base_field = index == 4 ? kVmcsFieldHostFsBase :
                index == 5 ? kVmcsFieldHostGsBase : kVmcsFieldHostTrBase;
            if ((index == 4 || index == 5 || index == 7) && !Read(input.host->state, base_field, base)) return false;
            const u64 limit = index == 7 ? 0x67 : selector != 0 ? 0xFFFFFFFFULL : 0;
            const u64 rights = index == 1 ? 0xA09B : index == 7 ? 0x8B : selector != 0 ? 0xC093 :
                0x10000U | (index == 2 ? 0x4000U : 0);
            if (!Put(kVmcsFieldGuestEsSelector + index * 2, selector) ||
                !Put(kVmcsFieldGuestEsBase + index * 2, base) ||
                !Put(kVmcsFieldGuestEsLimit + index * 2, limit) ||
                !Put(kVmcsFieldGuestEsArBytes + index * 2, rights)) return false;
        }
        return Host(kVmcsFieldHostGdtrBase, kVmcsFieldGuestGdtrBase) &&
            Host(kVmcsFieldHostIdtrBase, kVmcsFieldGuestIdtrBase) &&
            Put(kVmcsFieldGuestGdtrLimit, 0xFFFF) && Put(kVmcsFieldGuestIdtrLimit, 0xFFFF);
    }

    bool Inherit(u32 field, u64& value) {
        if (!input.capture->entry_failure) return Read(input.capture->guest, field, value);
        if (input.capture->raw_reason == 0x80000022U)
            return Read(input.entry_msr_failure.proof->guest_msrs, field, value);
        if (input.capture->raw_reason == 0x80000029U && input.runtime02->msr_lists.ranges[0].count != 0 &&
            (field == kVmcsFieldGuestPat || field == kVmcsFieldGuestEfer))
            return Fail(NativeReflectionStatus::UnsupportedState, field);
        u64 candidate = 0;
        if (!Read(*input.source01, field, value) || !Read(input.runtime02->image, field, candidate)) return false;
        const u64 ignored = field == kVmcsFieldGuestEfer ? 0x500 : 0;
        return ((candidate ^ value) & ~ignored) == 0 || Fail(NativeReflectionStatus::UnsupportedState, field);
    }

    bool Msr(u32 host, u32 guest, u32 control, u64 forced = 0) {
        u64 value = 0;
        if ((input.host->exit_controls & control) != 0) {
            if (!Read(input.host->state, host, value)) return false;
        } else if (!Inherit(guest, value)) return false;
        return Put(guest, value | forced);
    }

    bool Msrs() {
        if (!Msr(kVmcsFieldHostPat, kVmcsFieldGuestPat, 1U << 19) ||
            !Msr(kVmcsFieldHostEfer, kVmcsFieldGuestEfer, 1U << 21, 0x500)) return false;
        if (root_cet &&
            (!Msr(kVmcsFieldHostSCet, kVmcsFieldGuestSCet, 1U << 28) ||
             !Msr(kVmcsFieldHostSsp, kVmcsFieldGuestSsp, 1U << 28) ||
             !Msr(kVmcsFieldHostInterruptSspTable, kVmcsFieldGuestInterruptSspTable, 1U << 28))) return false;
        return (input.host->exit_controls & kExitPerf) == 0 ||
            Host(kVmcsFieldHostPerfGlobalCtrl, kVmcsFieldGuestPerfGlobalCtrl);
    }

    bool Blocking() {
        u64 interruption = 0, blocking = 0;
        const auto& image = input.capture->entry_failure ? *input.source01 : input.capture->guest;
        if (!Read(image, kVmcsFieldGuestInterruptibilityInfo, blocking)) return false;
        if (!input.capture->entry_failure) {
            if (!Read(input.capture->metadata, kVmcsFieldVmExitIntrInfo, interruption)) return false;
            // virtual NMI blocking belongs to L2, while HOST12 inherits actual NMI blocking
            if ((input.runtime02->virtual_pin & kVirtualNmis) != 0) blocking = 0;
            if ((input.capture->raw_reason & 0xFFFFU) == 0 && NmiEvent(interruption))
                blocking |= 8;
        }
        return Put(kVmcsFieldGuestInterruptibilityInfo, blocking & 8U) &&
            Put(kVmcsFieldGuestActivityState, 0) && Put(kVmcsFieldGuestPendingDebugExceptions, 0);
    }
};

}  // namespace

NativeReflectionOwner ClassifyNativeReflectionExit(const NativeVmexitCapture& capture,
    const NativeVmcs02Plan& runtime02, const u8* bitmap12, u64 exception_bitmap12, u64 rcx) {
    return ClassifyNativeReflectionExit(capture, runtime02, bitmap12, exception_bitmap12, rcx, {});
}

NativeReflectionOwner ClassifyNativeReflectionExit(const NativeVmexitCapture& capture,
    const NativeVmcs02Plan& runtime02, const u8* bitmap12, u64 exception_bitmap12, u64 rcx,
    const NativeEntryMsrFailureView& entry_msr_failure) {
    if (exception_bitmap12 > 0xFFFFFFFFULL) return NativeReflectionOwner::BackendFailure;
    return ClassifyNativeReflectionExit(capture, runtime02, bitmap12,
        NativeExceptionPolicy{static_cast<u32>(exception_bitmap12), 0, 0}, rcx, entry_msr_failure);
}

NativeReflectionOwner ClassifyNativeReflectionExit(const NativeVmexitCapture& capture,
    const NativeVmcs02Plan& runtime02, const u8* bitmap12, const NativeExceptionPolicy& exceptions, u64 rcx,
    const NativeEntryMsrFailureView& entry_msr_failure) {
    using Owner = NativeReflectionOwner;
    if (!capture.Succeeded()) return Owner::BackendFailure;
    const u32 reason = capture.raw_reason & 0xFFFFU;
    if (reason == 52) return !capture.entry_failure && (runtime02.virtual_pin & (1U << 6)) != 0 ? Owner::L1 : Owner::BackendFailure;
    if (capture.entry_failure) {
        if (reason != 34) return Owner::L1;
        return MatchNativeEntryMsrFailure(entry_msr_failure, capture, runtime02) ? Owner::L1 : Owner::BackendFailure;
    }
    if (reason == 31 || reason == 32) {
        const bool enabled = (runtime02.virtual_primary & (1U << 28)) != 0;
        if (enabled && bitmap12 == nullptr) return Owner::BackendFailure;
        return NativeMsrBitmapIntercepts(bitmap12, enabled, static_cast<u32>(rcx), reason == 32) ? Owner::L1 : Owner::L0;
    }
    if (reason == 8) {
        return (runtime02.virtual_pin & (kNmiExiting | kVirtualNmis)) == (kNmiExiting | kVirtualNmis) &&
            (runtime02.virtual_primary & kNmiWindow) != 0 ?
            Owner::L1 : Owner::BackendFailure;
    }
    u64 event = 0;
    if (reason == 0) {
        if (!capture.metadata.Get(kVmcsFieldVmExitIntrInfo, event)) return Owner::BackendFailure;
        if ((event & 0x80000700U) == 0x80000200U) {
            return NmiEvent(event) && (runtime02.virtual_pin & kNmiExiting) != 0 ?
                Owner::L1 : Owner::BackendFailure;
        }
        const auto owner = ClassifyNativeExceptionExit(capture, exceptions);
        if (owner == NativeExceptionOwner::L1) return Owner::L1;
        return owner == NativeExceptionOwner::L0DoubleFault ? Owner::L0 : Owner::BackendFailure;
    }
    return Owner::L1;
}

NativeReflectionStatus BuildNativeReflectionPlan(const NativeReflectionInput& input, NativeReflectionPlan& plan) {
    plan.image.count = 0;
    plan.status = NativeReflectionStatus::InvalidInput;
    plan.failure_field = ~u32{0};
    if (input.host == nullptr || input.capture == nullptr || input.source01 == nullptr ||
        input.runtime02 == nullptr || input.capabilities == nullptr || !input.observed.valid ||
        input.host->status != NativeHost12Status::Valid || !input.capture->Succeeded() ||
        input.physical_bits < 32 || input.physical_bits > 52 ||
        input.host->exit_controls != input.runtime02->virtual_exit ||
        (input.host->exit_controls & kMode64) == 0) return plan.status;
    if (input.capture->entry_failure && (input.capture->raw_reason & 0xFFFFU) == 34 &&
        (!MatchNativeEntryMsrFailure(input.entry_msr_failure, *input.capture, *input.runtime02) ||
         input.entry_msr_failure.expected.capability_generation != input.capabilities->generation ||
         input.entry_msr_failure.expected.cpu != input.capabilities->logical_index)) return plan.status;
    Builder builder{input, plan};
    if (builder.EntryControls() && builder.Registers() && builder.Segments() && builder.Msrs() && builder.Blocking())
        plan.status = NativeReflectionStatus::Success;
    return plan.status;
}

}  // namespace knhv
