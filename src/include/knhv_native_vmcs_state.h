#pragma once

#include "knhv_native_vmcs_switch.h"
#include "knhv_nested.h"

namespace knhv {

struct NativeVmcsStateResult {
    NativeVmcsSwitchResult switch_result{};
    u32 failure_field = ~u32{0};
    u32 captured_fields = 0;
    u32 verified_fields = 0;
    bool probe_touched = false;

    bool Succeeded() const noexcept {
        return switch_result.Succeeded() && captured_fields != 0 &&
               captured_fields == verified_fields;
    }
};

namespace native_vmcs_state_detail {

// this list covers fields initialized by the native VMCS01 profile, not a runnable L2 image
constexpr u32 kCoreFields[] = {
    kVmcsFieldPrimaryControls, kVmcsFieldEntryControls, kVmcsFieldExitControls,
    kVmcsFieldPinControls, kVmcsFieldExceptionBitmap,
    kVmcsFieldPageFaultErrorCodeMask, kVmcsFieldPageFaultErrorCodeMatch,
    kVmcsFieldCr3TargetCount, kVmcsFieldExitMsrStoreCount,
    kVmcsFieldExitMsrLoadCount, kVmcsFieldVmentryMsrLoadCount,
    kVmcsFieldVmentryIntrInfo, kVmcsFieldVmentryExceptionErrorCode,
    kVmcsFieldVmentryInstructionLength, kVmcsFieldMsrBitmap, kVmcsFieldTscOffset,
    kVmcsFieldCr0GuestHostMask, kVmcsFieldCr4GuestHostMask,
    kVmcsFieldCr0ReadShadow, kVmcsFieldCr4ReadShadow,
    kVmcsFieldGuestEsSelector, kVmcsFieldGuestCsSelector,
    kVmcsFieldGuestSsSelector, kVmcsFieldGuestDsSelector,
    kVmcsFieldGuestFsSelector, kVmcsFieldGuestGsSelector,
    kVmcsFieldGuestLdtrSelector, kVmcsFieldGuestTrSelector,
    kVmcsFieldHostEsSelector, kVmcsFieldHostCsSelector,
    kVmcsFieldHostSsSelector, kVmcsFieldHostDsSelector,
    kVmcsFieldHostFsSelector, kVmcsFieldHostGsSelector, kVmcsFieldHostTrSelector,
    kVmcsFieldGuestVmcsLinkPointer, kVmcsFieldGuestDebugctl,
    kVmcsFieldGuestPat, kVmcsFieldGuestEfer, kVmcsFieldHostPat, kVmcsFieldHostEfer,
    kVmcsFieldGuestEsLimit, kVmcsFieldGuestCsLimit,
    kVmcsFieldGuestSsLimit, kVmcsFieldGuestDsLimit,
    kVmcsFieldGuestFsLimit, kVmcsFieldGuestGsLimit,
    kVmcsFieldGuestLdtrLimit, kVmcsFieldGuestTrLimit,
    kVmcsFieldGuestGdtrLimit, kVmcsFieldGuestIdtrLimit,
    kVmcsFieldGuestEsArBytes, kVmcsFieldGuestCsArBytes,
    kVmcsFieldGuestSsArBytes, kVmcsFieldGuestDsArBytes,
    kVmcsFieldGuestFsArBytes, kVmcsFieldGuestGsArBytes,
    kVmcsFieldGuestLdtrArBytes, kVmcsFieldGuestTrArBytes,
    kVmcsFieldGuestInterruptibilityInfo, kVmcsFieldGuestActivityState,
    kVmcsFieldGuestSmBase, kVmcsFieldGuestSysenterCs, kVmcsFieldHostSysenterCs,
    kVmcsFieldGuestCr0, kVmcsFieldGuestCr3, kVmcsFieldGuestCr4,
    kVmcsFieldGuestEsBase, kVmcsFieldGuestCsBase,
    kVmcsFieldGuestSsBase, kVmcsFieldGuestDsBase,
    kVmcsFieldGuestFsBase, kVmcsFieldGuestGsBase,
    kVmcsFieldGuestLdtrBase, kVmcsFieldGuestTrBase,
    kVmcsFieldGuestGdtrBase, kVmcsFieldGuestIdtrBase,
    kVmcsFieldGuestDr7, kVmcsFieldGuestRsp, kVmcsFieldGuestRip,
    kVmcsFieldGuestRflags, kVmcsFieldGuestPendingDebugExceptions,
    kVmcsFieldGuestSysenterEsp, kVmcsFieldGuestSysenterEip,
    kVmcsFieldHostCr0, kVmcsFieldHostCr3, kVmcsFieldHostCr4,
    kVmcsFieldHostFsBase, kVmcsFieldHostGsBase, kVmcsFieldHostTrBase,
    kVmcsFieldHostGdtrBase, kVmcsFieldHostIdtrBase,
    kVmcsFieldHostSysenterEsp, kVmcsFieldHostSysenterEip,
    kVmcsFieldHostRsp, kVmcsFieldHostRip,
};
constexpr u32 kCoreFieldCount = sizeof(kCoreFields) / sizeof(kCoreFields[0]);
constexpr u32 kOptionalFieldLimit = 9;

struct StateImage {
    u32 fields[kCoreFieldCount + kOptionalFieldLimit]{};
    u64 values[kCoreFieldCount + kOptionalFieldLimit]{};
};

constexpr u64 FieldMask(u32 field) {
    const u32 width = (field >> 13) & 3U;
    return width == 0 ? 0xFFFFULL : width == 2 ? 0xFFFFFFFFULL : ~u64{0};
}

template <typename Ops>
bool CaptureField(Ops& ops, u32 field, StateImage& image, NativeVmcsStateResult& result) {
    u64 value = 0;
    if (!ops.ReadField(field, value)) {
        result.switch_result.failure = NativeVmcsSwitchStep::ReadSourceField;
        result.failure_field = field;
        return false;
    }
    image.fields[result.captured_fields] = field;
    image.values[result.captured_fields++] = value & FieldMask(field);
    return true;
}

template <typename Ops>
bool CaptureState(Ops& ops, StateImage& image, NativeVmcsStateResult& result) {
    for (const auto field : kCoreFields) {
        if (!CaptureField(ops, field, image, result)) return false;
    }
    const u64 primary = image.values[0];
    const u64 entry = image.values[1];
    const u64 exit = image.values[2];
    if ((primary & kVmxPrimaryActivateSecondary) != 0) {
        if (!CaptureField(ops, kVmcsFieldSecondaryControls, image, result)) return false;
        constexpr u64 enable_xsaves = 1ULL << 20;
        if ((image.values[result.captured_fields - 1] & enable_xsaves) != 0 &&
            !CaptureField(ops, kVmcsFieldXssExitingBitmap, image, result)) return false;
    }
    if ((primary & kVmxPrimaryActivateTertiary) != 0 &&
        !CaptureField(ops, kVmcsFieldTertiaryControls, image, result)) return false;
    constexpr u64 entry_load_cet = 1ULL << 20;
    constexpr u64 exit_load_cet = 1ULL << 28;
    if ((entry & entry_load_cet) != 0 &&
        (!CaptureField(ops, kVmcsFieldGuestSCet, image, result) ||
         !CaptureField(ops, kVmcsFieldGuestSsp, image, result) ||
         !CaptureField(ops, kVmcsFieldGuestInterruptSspTable, image, result))) return false;
    return (exit & exit_load_cet) == 0 ||
        (CaptureField(ops, kVmcsFieldHostSCet, image, result) &&
         CaptureField(ops, kVmcsFieldHostSsp, image, result) &&
         CaptureField(ops, kVmcsFieldHostInterruptSspTable, image, result));
}

template <typename Ops>
NativeVmcsSwitchStep CheckState(Ops& ops, u64 probe, const StateImage& image,
                                NativeVmcsStateResult& result) {
    using Step = NativeVmcsSwitchStep;
    u64 current = 0;
    if (!ops.Clear(probe)) return Step::ClearProbe;
    if (!ops.Load(probe)) return Step::LoadProbe;
    if (!ops.ReadCurrent(current)) return Step::ReadProbe;
    if (current != probe) return Step::VerifyProbe;
    for (u32 index = 0; index < result.captured_fields; ++index) {
        if (!ops.WriteField(image.fields[index], image.values[index])) {
            result.failure_field = image.fields[index];
            return Step::WriteProbeField;
        }
    }
    // read after all writes so an aliased or clobbered earlier field is also detected
    for (u32 index = 0; index < result.captured_fields; ++index) {
        u64 actual = 0;
        const u32 field = image.fields[index];
        if (!ops.ReadField(field, actual)) {
            result.failure_field = field;
            return Step::ReadProbeField;
        }
        if ((actual & FieldMask(field)) != image.values[index]) {
            result.failure_field = field;
            return Step::VerifyProbeField;
        }
        ++result.verified_fields;
    }
    return Step::None;
}

}  // namespace native_vmcs_state_detail

// the native VMX owner keeps both registered pages on this CPU for the full check
// source reads must not change the current VMCS; no entry or source write is performed
template <typename Ops>
NativeVmcsStateResult RunNativeVmcsStateCheck(Ops& ops, u64 original, u64 probe) {
    using Step = NativeVmcsSwitchStep;
    NativeVmcsStateResult result{};
    if (original == 0 || probe == 0 || original == probe ||
        ((original | probe) & 0xFFFU) != 0) {
        result.switch_result.failure = Step::ValidatePages;
        return result;
    }
    u64 current = 0;
    if (!ops.ReadCurrent(current)) {
        result.switch_result.failure = Step::ReadOriginal;
        return result;
    }
    if (current != original) {
        result.switch_result.failure = Step::VerifyOriginal;
        return result;
    }
    result.switch_result.original_current = true;
    native_vmcs_state_detail::StateImage image{};
    if (!native_vmcs_state_detail::CaptureState(ops, image, result)) return result;

    result.probe_touched = true;
    const auto failure = native_vmcs_state_detail::CheckState(ops, probe, image, result);
    result.switch_result =
        native_vmcs_switch_detail::RecoverOriginalVmcs(ops, original, probe, failure);
    return result;
}

}  // namespace knhv
