#include "knhv_native_vmcs02.h"
#include "knhv_native_nmi_window.h"
#include "knhv_native_entry_event.h"
#include "knhv_native_invalidation.h"
#include "knhv_native_vmx_profile.h"

namespace knhv {

bool NativeVmcsImage::Put(u32 field, u64 value) {
    if (count > kNativeVmcsImageCapacity || (field & 0xFFFF9001U) != 0) return false;
    value &= native_vmcs_state_detail::FieldMask(field);
    for (u32 index = 0; index < count; ++index) {
        if (fields[index].field == field) { fields[index].value = value; return true; }
    }
    if (count == kNativeVmcsImageCapacity) return false;
    fields[count++] = {field, value};
    return true;
}

bool NativeVmcsImage::Get(u32 field, u64& value) const {
    if (count > kNativeVmcsImageCapacity) return false;
    for (u32 index = 0; index < count; ++index) {
        if (fields[index].field == field) { value = fields[index].value; return true; }
    }
    return false;
}

bool MergeNativeMsrBitmaps(const u8* child, const u8* root, u8* destination) {
    if (child == nullptr || root == nullptr || destination == nullptr) return false;
    for (u32 index = 0; index < kNestedPageSize; ++index) destination[index] = child[index] | root[index];
    return true;
}

bool NeedsNativeMsrListPreflight(NativeVmcs02Status status, const NativeVmcs02Plan& plan) {
    if (status != NativeVmcs02Status::UnsupportedControl || plan.msr_lists.status != NativeMsrListsStatus::Success)
        return false;
    constexpr u32 counts[] = {kVmcsFieldVmentryMsrLoadCount, kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount};
    for (u32 kind = 0; kind < kNativeMsrListKinds; ++kind) {
        if (plan.msr_lists.ranges[kind].count != 0 && plan.failure_field == counts[kind]) return true;
    }
    return false;
}

bool NativeMsrBitmapIntercepts(const u8* bitmap, bool enabled, u32 msr, bool writing) {
    if (!enabled || bitmap == nullptr) return true;
    u32 bit = msr;
    u32 offset = writing ? 0x800U : 0;
    if (msr >= 0xC0000000U && msr <= 0xC0001FFFU) { bit -= 0xC0000000U; offset += 0x400U; }
    else if (msr > 0x1FFFU) return true;
    return (bitmap[offset + bit / 8] & (1U << (bit & 7U))) != 0;
}

namespace {

constexpr u32 kSecondary = 1U << 31;
constexpr u32 kMsrBitmap = 1U << 28;
constexpr u32 kIoBitmaps = 1U << 25;
constexpr u32 kOffset = 1U << 3;
constexpr u32 kExternalInterruptExiting = 1U;
constexpr u32 kAcknowledgeInterrupt = 1U << 15;
constexpr u32 kNmiExiting = 1U << 3;
constexpr u32 kVirtualNmis = 1U << 5;
constexpr u32 kNmiWindow = 1U << 22;
constexpr u32 kPreemptionTimer = 1U << 6;
constexpr u32 kSavePreemptionTimer = 1U << 22;
constexpr u32 kEpt = 1U << 1;
constexpr u32 kVpid = 1U << 5;
constexpr u32 kUnrestrictedGuest = 1U << 7;
constexpr u32 kXsaves = 1U << 20;
constexpr u32 kScale = 1U << 25;
constexpr u32 kLoadCet = 1U << 20;
constexpr u32 kHostCet = 1U << 28;
constexpr u32 kHostPat = 1U << 19;
constexpr u32 kHostEfer = 1U << 21;
constexpr u32 kInvalidGuestActivity = 4;
constexpr u32 kLoadDebug = 1U << 2;
constexpr u32 kLoadPat = 1U << 14;
constexpr u32 kLoadEfer = 1U << 15;
constexpr u32 kForcedEntry = kLoadDebug | kLoadPat | kLoadEfer;
constexpr u32 kForcedExit = (1U << 2) | (1U << 9) | (0xFU << 18);
constexpr u32 kRootPrimaryProfile = 0x0401E172U | kMsrBitmap | kSecondary | kOffset | kNmiWindow;
constexpr u32 kPrimaryProfile = kNativeNestedPrimaryControlMask;
constexpr u32 kSecondaryProfile = kNativeNestedSecondaryControlMask;
constexpr u32 kEntryProfile = kNativeNestedEntryControlMask;
constexpr u32 kExitProfile = kNativeNestedExitControlMask | kSavePreemptionTimer;

struct Builder {
    const NativeVmcsImage& source;
    const NativeVmcs02Input& input;
    NativeVmcs02Plan& plan;
    NativeVmcs02Status status = NativeVmcs02Status::Success;
    u32 pin = 0, primary = 0, secondary = 0, entry = 0, exit = 0;
    u32 physical_entry = 0;
    u64 virtual_activity = 0;
    NativeEntryEventPlan event{};

    bool Fail(NativeVmcs02Status failure, u32 field) {
        status = failure;
        plan.failure_field = field;
        return false;
    }

    bool Read(u32 field, u64& value, bool root = false) {
        if (root ? source.Get(field, value) : input.read12(input.context, field, value)) return true;
        return Fail(NativeVmcs02Status::SourceReadFailed, field);
    }

    bool Put(u32 field, u64 value) {
        return plan.image.Put(field, value) || Fail(NativeVmcs02Status::InvalidInput, field);
    }

    bool Copy(u32 field, bool root = false) {
        u64 value = 0;
        return Read(field, value, root) && Put(field, value);
    }

    bool Control(u32 field, const VmxControlCapability& caps,
                 const VmxControlCapability& declared, u32 profile, u32& target) {
        u64 value = 0;
        if (!Read(field, value)) return false;
        if (value > 0xFFFFFFFFULL)
            return Fail(NativeVmcs02Status::InvalidControl, field);
        if (field == kVmcsFieldExitControls && (value & kSavePreemptionTimer) != 0 &&
            (pin & kPreemptionTimer) == 0)
            return Fail(NativeVmcs02Status::InvalidControl, field);
        const u32 timer = field == kVmcsFieldPinControls ? kPreemptionTimer :
            field == kVmcsFieldExitControls ? kSavePreemptionTimer : 0;
        if (input.virtual_vmx_msrs == nullptr && (value & timer & ~caps.allowed_one) != 0)
            return Fail(NativeVmcs02Status::UnsupportedControl, field);
        if ((value & declared.mandatory_one) != declared.mandatory_one ||
            (value & ~declared.allowed_one) != 0)
            return Fail(NativeVmcs02Status::InvalidControl, field);
        if ((value & caps.mandatory_one) != caps.mandatory_one ||
            (value & ~caps.allowed_one) != 0)
            return Fail(NativeVmcs02Status::InvalidControl, field);
        if ((value & ~static_cast<u64>(profile)) != 0)
            return Fail(NativeVmcs02Status::UnsupportedControl, field);
        target = static_cast<u32>(value);
        return true;
    }

    bool Page(u64 frame) const {
        return (frame & 0xFFFU) == 0 && (frame >> input.physical_address_bits) == 0;
    }

    bool BitmapPage(u64 frame) const {
        return Page(frame) && ((input.capabilities->vmx_basic & (1ULL << 48)) == 0 || (frame >> 32) == 0);
    }

    bool CheckSource() {
        u64 root_pin = 0;
        if (!Read(kVmcsFieldPinControls, root_pin, true)) return false;
        u64 root_primary = 0, root_secondary = 0, root_exit = 0, root_entry = 0, offset = 0;
        if (!Read(kVmcsFieldPrimaryControls, root_primary, true) ||
            !Read(kVmcsFieldEntryControls, root_entry, true) ||
            !Read(kVmcsFieldExitControls, root_exit, true) ||
            !Read(kVmcsFieldTscOffset, offset, true)) return false;
        if (!IsNativeRootNmiSource(root_pin, root_primary))
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldPinControls);
        if ((root_primary & kSecondary) != 0 && !Read(kVmcsFieldSecondaryControls, root_secondary, true)) return false;
        if ((root_primary & kMsrBitmap) == 0)
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldPrimaryControls);
        if ((root_secondary & (kEpt | kVpid | kScale)) != 0 ||
            (root_primary & ~static_cast<u64>(kRootPrimaryProfile)) != 0 ||
            ((root_primary & kOffset) != 0 && offset != 0))
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldSecondaryControls);
        if ((root_entry & kForcedEntry) != kForcedEntry || (root_exit & kForcedExit) != kForcedExit ||
            (root_exit & ~static_cast<u64>(kNativeNestedExitControlMask)) != 0 || (root_exit & (1U << 12)) != 0)
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldExitControls);
        u64 exceptions = 0;
        if (!Read(kVmcsFieldExceptionBitmap, exceptions, true)) return false;
        if ((exceptions & ~(1ULL << 8)) != 0)
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldExceptionBitmap);
        u64 pf_mask = 0, pf_match = 0;
        if (!Read(kVmcsFieldPageFaultErrorCodeMask, pf_mask, true) ||
            !Read(kVmcsFieldPageFaultErrorCodeMatch, pf_match, true)) return false;
        if (pf_mask != 0 || pf_match != 0)
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldPageFaultErrorCodeMask);
        constexpr u32 lists[] = {kVmcsFieldExitMsrLoadCount, kVmcsFieldExitMsrStoreCount,
                                 kVmcsFieldVmentryMsrLoadCount};
        for (const auto field : lists) {
            u64 count = 0;
            if (!Read(field, count, true)) return false;
            if (count != 0) return Fail(NativeVmcs02Status::UnsupportedControl, field);
        }
        physical_entry = entry | kForcedEntry;
        const bool cet = (root_entry & kLoadCet) != 0;
        if (cet != ((root_exit & kHostCet) != 0))
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldExitControls);
        // a root that leaves CET state shared with its guest cannot switch it for L1 either
        if (!cet && ((entry & kLoadCet) != 0 || (exit & kHostCet) != 0))
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldEntryControls);
        if (cet) physical_entry |= kLoadCet;
        if ((physical_entry & ~input.capabilities->entry_controls.allowed_one) != 0 ||
            ((primary & kSecondary) != 0 &&
             (secondary & ~static_cast<u32>(kVpid) & input.capabilities->secondary_controls.mandatory_one) !=
                 input.capabilities->secondary_controls.mandatory_one))
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldEntryControls);
        return true;
    }

    bool MsrLists() {
        using Status = NativeMsrListsStatus;
        const NativeMsrListsInput lists{input.context, input.read12, input.physical_address_bits,
            input.capabilities->vmx_basic, input.vmx_misc, input.vmx_misc_known};
        switch (ValidateNativeMsrLists(lists, plan.msr_lists)) {
            case Status::Success: break;
            case Status::InvalidControl: return Fail(NativeVmcs02Status::InvalidControl, plan.msr_lists.failure_field);
            case Status::SourceReadFailed: return Fail(NativeVmcs02Status::SourceReadFailed, plan.msr_lists.failure_field);
            case Status::CapabilitiesUnavailable:
                return Fail(NativeVmcs02Status::CapabilitiesUnavailable, plan.msr_lists.failure_field);
            case Status::CapacityExceeded: return Fail(NativeVmcs02Status::UnsupportedControl, plan.msr_lists.failure_field);
            default: return Fail(NativeVmcs02Status::InvalidInput, plan.msr_lists.failure_field);
        }
        constexpr u32 counts[] = {kVmcsFieldVmentryMsrLoadCount, kVmcsFieldExitMsrStoreCount,
                                  kVmcsFieldExitMsrLoadCount};
        if (plan.msr_lists.ranges[0].count != 0 && input.entry_msrs == nullptr)
            return Fail(NativeVmcs02Status::UnsupportedControl, counts[0]);
        const bool software_exit = plan.msr_lists.ranges[1].count != 0 || plan.msr_lists.ranges[2].count != 0;
        if (software_exit) {
            const auto* area = input.exit_msrs;
            const u32 field = plan.msr_lists.ranges[1].count != 0 ? counts[1] : counts[2];
            if (area == nullptr) return Fail(NativeVmcs02Status::UnsupportedControl, field);
            if (!area->ready || area->capability_generation == 0 || area->capability_generation != input.capabilities->generation ||
                area->cpu == ~u32{0} || area->cpu != input.capabilities->logical_index ||
                area->source.status != NativeMsrListsStatus::Success || area->source.max_entries != plan.msr_lists.max_entries)
                return Fail(NativeVmcs02Status::InvalidBinding, field);
            for (u32 kind = 0; kind < kNativeMsrListKinds; ++kind) {
                const auto& a = area->source.ranges[kind];
                const auto& b = plan.msr_lists.ranges[kind];
                if (a.count != b.count || (a.count != 0 && a.address != b.address))
                    return Fail(NativeVmcs02Status::InvalidBinding, counts[kind]);
            }
        }
        const auto& range = plan.msr_lists.ranges[0];
        if (range.count == 0) return true;
        const auto* area = input.entry_msrs;
        if (area == nullptr) return Fail(NativeVmcs02Status::UnsupportedControl, counts[0]);
        const u32 bits = (input.capabilities->vmx_basic & (1ULL << 48)) != 0 ? 32U : input.physical_address_bits;
        const u64 limit = 1ULL << bits;
        if (!area->ready || area->source.address != range.address || area->source.count != range.count ||
            area->capability_generation == 0 || area->capability_generation != input.capabilities->generation ||
            area->cpu == ~u32{0} || area->cpu != input.capabilities->logical_index || area->physical == 0 ||
            (area->physical & 15U) != 0 || area->physical >= limit || static_cast<u64>(range.count) * 16 > limit - area->physical)
            return Fail(NativeVmcs02Status::InvalidBinding, kVmcsFieldVmentryMsrLoadAddress);
        return true;
    }

    bool Controls() {
        const auto& caps = *input.capabilities;
        const auto& declared = input.virtual_vmx_msrs == nullptr ? caps :
            input.virtual_vmx_msrs->capabilities;
        if (!Control(kVmcsFieldPinControls, caps.pin_controls, declared.pin_controls,
                     kNativeNestedPinControlMask | kPreemptionTimer, pin) ||
            !Control(kVmcsFieldPrimaryControls, caps.primary_controls, declared.primary_controls, kPrimaryProfile, primary) ||
            !Control(kVmcsFieldEntryControls, caps.entry_controls, declared.entry_controls, kEntryProfile, entry) ||
            !Control(kVmcsFieldExitControls, caps.exit_controls, declared.exit_controls, kExitProfile, exit)) return false;
        if ((pin & kVirtualNmis) != 0 && (pin & kNmiExiting) == 0)
            return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldPinControls);
        if ((primary & kNmiWindow) != 0 && (pin & kVirtualNmis) == 0)
            return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldPrimaryControls);
        if ((primary & kSecondary) != 0 &&
            !Control(kVmcsFieldSecondaryControls, caps.secondary_controls, declared.secondary_controls, kSecondaryProfile, secondary)) return false;
        if ((secondary & kUnrestrictedGuest) != 0 && (secondary & kEpt) == 0)
            return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldSecondaryControls);
        if ((exit & (1U << 9)) == 0)
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldExitControls);
        if (!CheckSource() || !Timer() || !MsrLists()) return false;
        if ((primary & kMsrBitmap) != 0 &&
            (input.merged_msr_bitmap == 0 || !BitmapPage(input.merged_msr_bitmap)))
            return Fail(NativeVmcs02Status::InvalidBinding, kVmcsFieldMsrBitmap);
        if ((primary & kMsrBitmap) != 0) {
            if (!Read(kVmcsFieldMsrBitmap, plan.virtual_msr_bitmap)) return false;
            if (!BitmapPage(plan.virtual_msr_bitmap))
                return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldMsrBitmap);
        }
        plan.virtual_primary = primary;
        plan.virtual_secondary = secondary;
        plan.virtual_pin = pin;
        plan.virtual_entry = entry;
        plan.virtual_exit = exit;
        return true;
    }

    bool Event() {
        const auto checked = ValidateNativeEntryEvent(input, secondary, event);
        return checked == NativeVmcs02Status::Success || Fail(checked, event.failure_field);
    }

    bool Timer() {
        if ((pin & kPreemptionTimer) == 0) return true;
        if ((input.capabilities->exit_controls.allowed_one & kSavePreemptionTimer) == 0)
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldExitControls);
        u64 value = 0;
        if (!Read(kVmcsFieldVmxPreemptionTimerValue, value)) return false;
        plan.virtual_timer = static_cast<u32>(value);
        return true;
    }

    bool ExitControls() {
        u64 physical_exit = 0;
        if (!Read(kVmcsFieldExitControls, physical_exit, true)) return false;
        if ((plan.virtual_pin & kExternalInterruptExiting) != 0) {
            // root01 does not intercept external IRQs, so L1 owns acknowledgment
            physical_exit = (physical_exit & ~static_cast<u64>(kAcknowledgeInterrupt)) |
                (exit & kAcknowledgeInterrupt);
        }
        // private L0 exits must resume from the hardware remaining count
        if ((pin & kPreemptionTimer) != 0) physical_exit |= kSavePreemptionTimer;
        return Put(kVmcsFieldExitControls, physical_exit);
    }

    bool GuestEfer() {
        const bool preserve = plan.forced_activity_failure && (exit & kHostEfer) == 0;
        if ((entry & kLoadEfer) != 0 && !preserve) return Copy(kVmcsFieldGuestEfer);
        u64 efer = 0, cr0 = 0;
        if (!Read(kVmcsFieldGuestEfer, efer, true) || !Read(kVmcsFieldGuestCr0, cr0)) return false;
        constexpr u64 lma = 1U << 10, lme = 1U << 8;
        const bool ia32e = (entry & (1U << 9)) != 0;
        // without LOAD_EFER, entry changes LMA and changes LME only with paging
        efer = (efer & ~lma) | (ia32e ? lma : 0);
        if ((cr0 & (1ULL << 31)) != 0) efer = (efer & ~lme) | (ia32e ? lme : 0);
        return Put(kVmcsFieldGuestEfer, efer);
    }

    bool Activity() {
        if (input.virtual_vmx_msrs == nullptr) return true;
        if (!Read(kVmcsFieldGuestActivityState, virtual_activity)) return false;
        virtual_activity &= 0xFFFFFFFFULL;
        if (virtual_activity == 0 || virtual_activity > 3) return true;
        const u64 misc = input.virtual_vmx_msrs->values[0x485 - kNativeVmxMsrFirst];
        plan.forced_activity_failure = (misc & (1ULL << (virtual_activity + 5))) == 0;
        return true;
    }

    bool Core() {
        if (!Activity()) return false;
        if ((pin & kPreemptionTimer) != 0 &&
            !Put(kVmcsFieldVmxPreemptionTimerValue, plan.virtual_timer)) return false;
        const auto& range = plan.msr_lists.ranges[0];
        if (!Put(kVmcsFieldVmentryMsrLoadAddress, range.count == 0 ? 0 : input.entry_msrs->physical)) return false;
        if (!Put(kVmcsFieldVmexitMsrStoreAddress, 0) || !Put(kVmcsFieldVmexitMsrLoadAddress, 0)) return false;
        for (const auto field : native_vmcs_state_detail::kCoreFields) {
            if (field == kVmcsFieldEntryControls) { if (!Put(field, physical_entry)) return false; }
            else if (field == kVmcsFieldVmentryMsrLoadCount) { if (!Put(field, range.count)) return false; }
            else if (field == kVmcsFieldExitMsrStoreCount || field == kVmcsFieldExitMsrLoadCount) { if (!Put(field, 0)) return false; }
            else if (field == kVmcsFieldExitControls) { if (!ExitControls()) return false; }
            else if (field == kVmcsFieldGuestEfer) { if (!GuestEfer()) return false; }
            else if (field == kVmcsFieldGuestActivityState && input.virtual_vmx_msrs != nullptr) {
                // invalid guest state reaches the hardware failed-entry path before MSR-list loading
                if (!Put(field, plan.forced_activity_failure ? kInvalidGuestActivity : virtual_activity)) return false;
            }
            else if (field == kVmcsFieldVmentryIntrInfo) { if (!Put(field, event.info)) return false; }
            else if (field == kVmcsFieldVmentryExceptionErrorCode) { if (!Put(field, event.error_code)) return false; }
            else if (field == kVmcsFieldVmentryInstructionLength) { if (!Put(field, event.instruction_length)) return false; }
            else if (field == kVmcsFieldMsrBitmap) {
                if (!Put(field, (primary & kMsrBitmap) != 0 ? input.merged_msr_bitmap : 0)) return false;
            } else if (field == kVmcsFieldExceptionBitmap) {
                u64 root = 0, guest = 0;
                if (!Read(field, root, true) || !Read(field, guest) || !Put(field, root | guest)) return false;
            } else if (field == kVmcsFieldTscOffset && (primary & kOffset) == 0) {
                if (!Put(field, 0)) return false;
            } else {
                const bool inherit = (field == kVmcsFieldGuestPat &&
                    ((entry & kLoadPat) == 0 || (plan.forced_activity_failure && (exit & kHostPat) == 0))) ||
                    ((field == kVmcsFieldGuestDr7 || field == kVmcsFieldGuestDebugctl) && (entry & kLoadDebug) == 0);
                const bool host = ((field >> 10) & 3U) == 3U;
                if (!Copy(field, inherit || host)) return false;
            }
        }
        return true;
    }

    bool Cet() {
        if ((physical_entry & kLoadCet) == 0) return true;
        constexpr u32 guest[] = {kVmcsFieldGuestSCet, kVmcsFieldGuestSsp, kVmcsFieldGuestInterruptSspTable};
        constexpr u32 host[] = {kVmcsFieldHostSCet, kVmcsFieldHostSsp, kVmcsFieldHostInterruptSspTable};
        const bool inherit = (entry & kLoadCet) == 0 ||
            (plan.forced_activity_failure && (exit & kHostCet) == 0);
        // determinate source values preserve the existing failed-entry inheritance proof
        for (const auto field : guest) if (!Copy(field, inherit)) return false;
        for (const auto field : host) if (!Copy(field, true)) return false;
        return true;
    }

    bool Ept() {
        if ((secondary & kEpt) == 0) return true;
        u64 raw = 0;
        if (!Read(kVmcsFieldEptPointer, raw)) return false;
        const u64 capability = input.capabilities->ept_vpid_cap;
        const u64 type = raw & 7U;
        const u64 frame = raw & ~0xFFFULL;
        const bool memory_type = (type == 6 && (capability & kVmxEptVpidCapEptWriteBack) != 0) ||
            (type == 0 && (capability & kVmxEptVpidCapEptUncacheable) != 0);
        if (!memory_type || ((raw >> 3) & 7U) != 3 || !Page(frame) || (raw & 0xF80U) != 0 ||
            ((raw & (1U << 6)) != 0 && (capability & kVmxEptVpidCapEptAccessDirty) == 0))
            return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldEptPointer);
        constexpr u64 needed = kVmxEptVpidCapEptFourLevel | kVmxEptVpidCapInvept |
            kVmxEptVpidCapInveptSingleContext;
        if ((capability & needed) != needed)
            return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldEptPointer);
        plan.ept_pointer = raw;
        return Put(kVmcsFieldEptPointer, raw);
    }

    bool Pdpte() {
        if ((secondary & kEpt) == 0 || (entry & (1U << 9)) != 0) return true;
        u64 cr0 = 0, cr4 = 0;
        if (!plan.image.Get(kVmcsFieldGuestCr0, cr0))
            return Fail(NativeVmcs02Status::SourceReadFailed, kVmcsFieldGuestCr0);
        if (!plan.image.Get(kVmcsFieldGuestCr4, cr4))
            return Fail(NativeVmcs02Status::SourceReadFailed, kVmcsFieldGuestCr4);
        if ((cr0 & (1ULL << 31)) == 0 || (cr4 & (1U << 5)) == 0) return true;
        for (u32 index = 0; index < 4; ++index)
            if (!Copy(kVmcsFieldGuestPdptr0 + index * 2)) return false;
        return true;
    }

    bool Additional() {
        if ((entry & (1U << 13)) != 0 && !Copy(kVmcsFieldGuestPerfGlobalCtrl)) return false;
        u64 targets = 0, link = 0;
        if (!Read(kVmcsFieldCr3TargetCount, targets) || !Read(kVmcsFieldGuestVmcsLinkPointer, link)) return false;
        if (targets > 4) return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldCr3TargetCount);
        if (link != ~u64{0}) return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldGuestVmcsLinkPointer);
        if ((secondary & kVpid) != 0) {
            u64 vpid = 0;
            if (!Read(kVmcsFieldVpid, vpid)) return false;
            if (vpid == 0 || vpid > 0xFFFFU) return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldVpid);
        }
        for (u32 index = 0; index < targets; ++index)
            if (!Copy(kVmcsFieldCr3TargetValue0 + index * 2)) return false;
        if ((primary & kIoBitmaps) != 0) {
            constexpr u32 bitmaps[] = {kVmcsFieldIoBitmapA, kVmcsFieldIoBitmapB};
            for (const auto field : bitmaps) {
                u64 value = 0;
                if (!Read(field, value)) return false;
                if (!BitmapPage(value)) return Fail(NativeVmcs02Status::InvalidControl, field);
                if (!Put(field, value)) return false;
            }
        }
        if ((primary & kSecondary) != 0 && !Put(kVmcsFieldSecondaryControls, NativePhysicalSecondaryControls(secondary))) return false;
        if ((secondary & kXsaves) != 0 && !Copy(kVmcsFieldXssExitingBitmap)) return false;
        if ((secondary & kScale) != 0) {
            u64 multiplier = 0;
            if (!Read(kVmcsFieldTscMultiplier, multiplier)) return false;
            if (multiplier == 0) return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldTscMultiplier);
            if (!Put(kVmcsFieldTscMultiplier, multiplier)) return false;
        }
        return Ept() && Pdpte() && Cet();
    }
};

}  // namespace

NativeVmcs02Status BuildNativeVmcs02Plan(const NativeVmcsImage& source,
    const NativeVmcs02Input& input, NativeVmcs02Plan& plan) {
    plan = {};
    if (input.capabilities == nullptr || input.read12 == nullptr ||
        input.physical_address_bits < 32 || input.physical_address_bits > 52 ||
        source.count == 0 || source.count > kNativeVmcsImageCapacity) return NativeVmcs02Status::InvalidInput;
    if (input.virtual_vmx_msrs != nullptr &&
        !IsNativeVmxMsrBankUsable(input.virtual_vmx_msrs,
            input.capabilities->generation, input.capabilities->logical_index))
        return NativeVmcs02Status::InvalidBinding;
    Builder builder{source, input, plan};
    if (builder.Controls() && builder.Event() && builder.Core() && builder.Additional()) return NativeVmcs02Status::Success;
    plan.image.count = 0;
    plan.ept_pointer = 0;
    plan.forced_activity_failure = false;
    plan.virtual_timer = 0;
    return builder.status;
}

}  // namespace knhv
