#include "knhv_native_vmexit.h"

namespace knhv {
namespace {

constexpr u64 kValid = 1ULL << 31;
constexpr u64 kErrorValid = 1ULL << 11;
constexpr u32 kSavePreemptionTimer = 1U << 22;

bool SoftwareEvent(u64 info, bool interrupt = true) {
    const u32 type = static_cast<u32>((info >> 8) & 7U);
    return (info & kValid) != 0 && (type == 5 || type == 6 || (interrupt && type == 4));
}

bool InstructionLength(u32 reason) {
    if (reason >= 10 && reason <= 32) return true;
    switch (reason) {
        case 36: case 39: case 40: case 46: case 47: case 50: case 51:
        case 53: case 54: case 55: case 57: case 58: case 59: case 60:
        case 61: case 63: case 64: case 65: case 67: case 68: case 69: return true;
        default: return false;
    }
}

bool InstructionInformation(u32 reason) {
    switch (reason) {
        case 19: case 21: case 22: case 23: case 25: case 27: case 46:
        case 47: case 50: case 53: case 57: case 58: case 61: case 63:
        case 64: case 67: case 68: case 69: return true;
        default: return false;
    }
}

bool Fault(u64 info, u64 qualification) {
    if ((info & kValid) == 0 || ((info >> 8) & 7U) != 3) return false;
    switch (info & 0xFFU) {
        case 0: case 5: case 6: case 7: case 10: case 11: case 12: case 13:
        case 14: case 16: case 17: case 19: case 20: case 21: return true;
        case 1: return (qualification & (1U << 13)) != 0;
        default: return false;
    }
}

struct Capture {
    const NativeVmexitSource& source;
    NativeVmexitCapture& result;

    bool Fail(NativeVmexitStatus status, u32 field = ~u32{0}) {
        result.status = status;
        result.failure_field = field;
        result.guest.count = 0;
        result.metadata.count = 0;
        result.physical_entry_known = false;
        return false;
    }

    bool Read(u32 field, u64& value, bool guest = false) {
        if (!source.read_field(source.context, field, value)) return Fail(NativeVmexitStatus::ReadFailed, field);
        ++result.fields_read;
        value &= native_vmcs_state_detail::FieldMask(field);
        return (guest ? result.guest : result.metadata).Put(field, value) ||
            Fail(NativeVmexitStatus::InvalidMetadata, field);
    }

    bool Field(u32 field, bool guest = false) {
        u64 value = 0;
        return Read(field, value, guest);
    }

    bool Current() {
        u64 current = 0;
        if (!source.read_current(source.context, current)) return Fail(NativeVmexitStatus::ReadFailed);
        return current == source.vmcs02_frame || Fail(NativeVmexitStatus::CurrentVmcsMismatch);
    }

    bool EntryControls() {
        u64 value = 0;
        if (!source.read_field(source.context, kVmcsFieldEntryControls, value))
            return Fail(NativeVmexitStatus::ReadFailed, kVmcsFieldEntryControls);
        ++result.fields_read;
        result.physical_entry_controls = static_cast<u32>(value);
        if (((result.physical_entry_controls ^ source.entry_controls) & ~(1U << 9)) != 0)
            return Fail(NativeVmexitStatus::UnsupportedState, kVmcsFieldEntryControls);
        result.physical_entry_known = true;
        return true;
    }

    bool Reason(u32& basic) {
        u64 raw = 0;
        if (!Read(kVmcsFieldExitReason, raw)) return false;
        result.raw_reason = static_cast<u32>(raw);
        result.entry_failure = (raw & kValid) != 0;
        basic = static_cast<u32>(raw) & 0xFFFFU;
        if (result.entry_failure) {
            if ((raw & 0x7FFF0000U) != 0) return Fail(NativeVmexitStatus::InvalidMetadata);
            return basic == 33 || basic == 34 || basic == 41 || Fail(NativeVmexitStatus::UnsupportedReason);
        }
        // undefined reason bits are preserved, while unimplemented SMM/enclave state is refused
        if ((raw & (0x1FULL << 25)) != 0) return Fail(NativeVmexitStatus::UnsupportedReason);
        if ((raw & (1U << 16)) != 0) return Fail(NativeVmexitStatus::InvalidMetadata);
        return (basic <= 69 && basic != 33 && basic != 34 && basic != 35 && basic != 38 &&
            basic != 41 && basic != 42 && basic != 44 && basic != 66 && basic != 5 && basic != 6) ||
            Fail(NativeVmexitStatus::UnsupportedReason);
    }

    bool Guest() {
        for (u32 index = 0; index < 8; ++index) {
            if (!Field(kVmcsFieldGuestEsSelector + index * 2, true) ||
                !Field(kVmcsFieldGuestEsBase + index * 2, true) ||
                !Field(kVmcsFieldGuestEsLimit + index * 2, true) ||
                !Field(kVmcsFieldGuestEsArBytes + index * 2, true)) return false;
        }
        constexpr u32 core[] = {kVmcsFieldGuestGdtrBase, kVmcsFieldGuestGdtrLimit,
            kVmcsFieldGuestIdtrBase, kVmcsFieldGuestIdtrLimit,
            kVmcsFieldGuestCr0, kVmcsFieldGuestCr3, kVmcsFieldGuestCr4,
            kVmcsFieldGuestRsp, kVmcsFieldGuestRip, kVmcsFieldGuestRflags,
            kVmcsFieldGuestSysenterCs, kVmcsFieldGuestSysenterEsp, kVmcsFieldGuestSysenterEip,
            kVmcsFieldGuestActivityState, kVmcsFieldGuestInterruptibilityInfo, kVmcsFieldGuestPendingDebugExceptions};
        for (const auto field : core) if (!Field(field, true)) return false;
        if ((source.exit_controls & (1U << 2)) != 0 &&
            (!Field(kVmcsFieldGuestDr7, true) || !Field(kVmcsFieldGuestDebugctl, true))) return false;
        if ((source.exit_controls & (1U << 18)) != 0 && !Field(kVmcsFieldGuestPat, true)) return false;
        if ((source.exit_controls & (1U << 20)) != 0 && !Field(kVmcsFieldGuestEfer, true)) return false;
        // CET state is exchanged with L1 only while VMCS02 itself loads it
        if ((source.entry_allowed_one & source.entry_controls & (1U << 20)) != 0 &&
            (!Field(kVmcsFieldGuestSCet, true) || !Field(kVmcsFieldGuestSsp, true) ||
             !Field(kVmcsFieldGuestInterruptSspTable, true))) return false;
        if ((source.exit_controls & kSavePreemptionTimer) != 0 &&
            !Field(kVmcsFieldVmxPreemptionTimerValue, true)) return false;
        return Pdpte();
    }

    bool Pdpte() {
        if ((source.secondary_controls & (1U << 1)) == 0) return true;
        u64 cr0 = 0, cr4 = 0, efer = 0;
        if (!result.guest.Get(kVmcsFieldGuestCr0, cr0) || !result.guest.Get(kVmcsFieldGuestCr4, cr4))
            return Fail(NativeVmexitStatus::InvalidMetadata);
        if ((cr0 & (1ULL << 31)) == 0 || (cr4 & (1U << 5)) == 0) return true;
        if (!result.guest.Get(kVmcsFieldGuestEfer, efer)) return Fail(NativeVmexitStatus::UnsupportedState);
        if ((efer & (1U << 10)) != 0) return true;
        for (u32 index = 0; index < 4; ++index)
            if (!Field(kVmcsFieldGuestPdptr0 + 2 * index, true)) return false;
        return true;
    }

    bool Event(u32 info_field, u32 error_field, u64& info) {
        return Read(info_field, info) &&
            ((info & (kValid | kErrorValid)) != (kValid | kErrorValid) || Field(error_field));
    }

    bool IoAddress(u64 qualification, u64 information) {
        const u32 segment = (qualification & (1U << 3)) != 0 ? 0U : static_cast<u32>((information >> 15) & 7U);
        if (segment > 5) return Fail(NativeVmexitStatus::InvalidMetadata, kVmcsFieldVmExitInstructionInfo);
        u64 rights = 0;
        if (!result.guest.Get(kVmcsFieldGuestEsArBytes + segment * 2, rights))
            return Fail(NativeVmexitStatus::InvalidMetadata);
        return (rights & (1U << 16)) != 0 || Field(kVmcsFieldGuestLinearAddress);
    }

    bool Normal(u32 reason) {
        u64 qualification = 0, interruption = 0, vectoring = 0;
        if (!Read(kVmcsFieldExitQualification, qualification) ||
            !Event(kVmcsFieldVmExitIntrInfo, kVmcsFieldVmExitIntrErrorCode, interruption) ||
            !Event(kVmcsFieldVmExitIdtVectoringInfo, kVmcsFieldVmExitIdtVectoringErrorCode, vectoring) || !Guest()) return false;
        const bool delivery = SoftwareEvent(vectoring);
        const bool task_length = reason == 9 && (((qualification >> 30) & 3U) != 3 || delivery);
        const bool length = InstructionLength(reason) || task_length ||
            (reason == 0 && (SoftwareEvent(interruption, false) || (delivery && Fault(interruption, qualification)))) ||
            ((reason == 48 || reason == 62) && delivery);
        if (length && !Field(kVmcsFieldVmExitInstructionLength)) return false;
        if (InstructionInformation(reason) && !Field(kVmcsFieldVmExitInstructionInfo)) return false;
        if ((reason == 48 || reason == 49) && !Field(kVmcsFieldGuestPhysicalAddress)) return false;
        if ((reason == 48 && (qualification & (1U << 7)) != 0) ||
            (reason == 28 && ((qualification >> 4) & 3U) == 3 && (qualification & (1U << 6)) != 0))
            return Field(kVmcsFieldGuestLinearAddress);
        if (reason != 30 || (qualification & (1U << 4)) == 0) return true;
        if ((source.vmx_basic & (1ULL << 54)) == 0) {
            return (qualification & (1U << 3)) != 0 ? IoAddress(qualification, 0) :
                Fail(NativeVmexitStatus::UnsupportedReason);
        }
        u64 information = 0;
        return Read(kVmcsFieldVmExitInstructionInfo, information) && IoAddress(qualification, information);
    }
};

struct Update {
    const NativeVmexitCapture& capture;
    const NativeVmexitUpdateSource& source;
    NativeVmcsImage& image;
    NativeVmexitStatus status = NativeVmexitStatus::Success;

    bool Fail(NativeVmexitStatus failure) { image.count = 0; status = failure; return false; }
    bool Put(u32 field, u64 value) { return image.Put(field, value) || Fail(NativeVmexitStatus::InvalidInput); }
    bool Frozen(u32 field, u64& value) {
        return source.read12(source.context, field, value) || Fail(NativeVmexitStatus::ReadFailed);
    }
    bool Live(u32 field, u64& value) {
        return capture.guest.Get(field, value) || Fail(NativeVmexitStatus::ReadFailed);
    }

    bool Save(u32 field) const {
        if (field == kVmcsFieldVmxPreemptionTimerValue)
            return (source.exit_controls & kSavePreemptionTimer) != 0;
        if (field == kVmcsFieldGuestDr7 || field == kVmcsFieldGuestDebugctl) return (source.exit_controls & (1U << 2)) != 0;
        if (field == kVmcsFieldGuestPat) return (source.exit_controls & (1U << 18)) != 0;
        if (field == kVmcsFieldGuestEfer) return (source.exit_controls & (1U << 20)) != 0;
        if (field == kVmcsFieldGuestSCet || field == kVmcsFieldGuestSsp || field == kVmcsFieldGuestInterruptSspTable)
            return (source.entry_allowed_one & capture.physical_entry_controls & (1U << 20)) != 0;
        return true;
    }

    bool Required() {
        constexpr u32 saved[] = {kVmcsFieldGuestDr7, kVmcsFieldGuestDebugctl, kVmcsFieldGuestPat,
            kVmcsFieldGuestEfer, kVmcsFieldGuestSCet, kVmcsFieldGuestSsp, kVmcsFieldGuestInterruptSspTable,
            kVmcsFieldVmxPreemptionTimerValue};
        u64 value = 0;
        for (const auto field : saved) if (Save(field) && !Live(field, value)) return false;
        return true;
    }

    bool ControlRegister(u32 field, u64& value) {
        const u32 mask_field = field == kVmcsFieldGuestCr0 ? kVmcsFieldCr0GuestHostMask : kVmcsFieldCr4GuestHostMask;
        const u32 shadow_field = field == kVmcsFieldGuestCr0 ? kVmcsFieldCr0ReadShadow : kVmcsFieldCr4ReadShadow;
        u64 mask12 = 0, mask02 = 0, original = 0, shadow = 0;
        if (!Frozen(mask_field, mask12) || !Frozen(field, original)) return false;
        if (!source.runtime02->Get(mask_field, mask02) || !source.runtime02->Get(shadow_field, shadow))
            return Fail(NativeVmexitStatus::ReadFailed);
        if ((mask12 & ~mask02) != 0) return Fail(NativeVmexitStatus::InvalidMetadata);
        value = (value & ~mask02) | (original & mask12) | (shadow & mask02 & ~mask12);
        return true;
    }

    bool Guest() {
        if (!Required()) return false;
        for (u32 index = 0; index < capture.guest.count; ++index) {
            const auto& field = capture.guest.fields[index];
            if (!Save(field.field)) continue;
            u64 value = field.value;
            if ((field.field == kVmcsFieldGuestCr0 || field.field == kVmcsFieldGuestCr4) &&
                !ControlRegister(field.field, value)) return false;
            if (!Put(field.field, value)) return false;
        }
        u64 injected = 0;
        return Frozen(kVmcsFieldVmentryIntrInfo, injected) && Put(kVmcsFieldVmentryIntrInfo, injected & ~kValid);
    }

    bool EntryMode() {
        if ((source.vmx_misc & (1U << 5)) == 0) return true;
        u64 efer = 0, controls = 0;
        if (!Live(kVmcsFieldGuestEfer, efer) || !Frozen(kVmcsFieldEntryControls, controls)) return false;
        return Put(kVmcsFieldEntryControls, (controls & ~(1ULL << 9)) | ((efer & (1U << 10)) >> 1));
    }
};

}  // namespace

NativeVmexitStatus CaptureNativeVmexit(const NativeVmexitSource& source, NativeVmexitCapture& capture) {
    capture.guest.count = 0;
    capture.metadata.count = 0;
    capture.status = NativeVmexitStatus::InvalidInput;
    capture.failure_field = ~u32{0};
    capture.raw_reason = 0;
    capture.fields_read = 0;
    capture.entry_failure = false;
    capture.physical_entry_controls = 0;
    capture.physical_entry_known = false;
    if (source.read_field == nullptr || source.read_current == nullptr || source.vmcs02_frame == 0 ||
        (source.vmcs02_frame & 0xFFFU) != 0 || (source.vmcs02_frame >> 52) != 0) return capture.status;
    Capture reader{source, capture};
    u32 reason = 0;
    if (!reader.Current() || !reader.Reason(reason)) return capture.status;
    if (!capture.entry_failure && !reader.EntryControls()) return capture.status;
    const bool saved = capture.entry_failure ?
        (reason == 41 || reader.Field(kVmcsFieldExitQualification)) : reader.Normal(reason);
    if (saved && reader.Current()) capture.status = NativeVmexitStatus::Success;
    return capture.status;
}

NativeVmexitStatus BuildNativeVmexitUpdate12(const NativeVmexitCapture& capture,
    const NativeVmexitUpdateSource& source, NativeVmcsImage& update12) {
    if (&update12 == &capture.guest || &update12 == &capture.metadata || &update12 == source.runtime02)
        return NativeVmexitStatus::InvalidInput;
    update12.count = 0;
    u64 raw = 0;
    if (!capture.Succeeded() || capture.guest.count > kNativeVmcsImageCapacity ||
        capture.metadata.count > kNativeVmcsImageCapacity ||
        !capture.metadata.Get(kVmcsFieldExitReason, raw) || raw != capture.raw_reason ||
        capture.entry_failure != ((raw & kValid) != 0)) return NativeVmexitStatus::InvalidInput;
    if (!capture.entry_failure) {
        if (source.runtime02 == nullptr || source.read12 == nullptr || capture.guest.count == 0)
            return NativeVmexitStatus::InvalidInput;
        if (!source.vmx_misc_known) return NativeVmexitStatus::UnsupportedState;
    }
    Update builder{capture, source, update12};
    for (u32 index = 0; index < capture.metadata.count; ++index) {
        const auto& field = capture.metadata.fields[index];
        if (!builder.Put(field.field, field.value)) return builder.status;
    }
    if (!capture.entry_failure && (!builder.Guest() || !builder.EntryMode())) return builder.status;
    return NativeVmexitStatus::Success;
}

}  // namespace knhv
