#include "knhv_native_entry_event.h"
#include "knhv_native_vmx_msrs.h"

namespace knhv {
namespace {

constexpr u32 kValid = 1U << 31;
constexpr u32 kDeliverError = 1U << 11;
constexpr u32 kNestedException = 1U << 13;
constexpr u32 kReserved = 0x7FFFD000U;
constexpr u32 kHardwareException = 3;
constexpr u32 kOtherEvent = 7;
constexpr u32 kUnrestrictedGuest = 1U << 7;
constexpr u64 kOptionalErrorCode = 1ULL << 56;
constexpr u64 kNestedExceptionSupported = 1ULL << 58;
constexpr u64 kZeroSoftwareLength = 1ULL << 30;
constexpr u64 kFred = 1ULL << 32;

struct Validator {
    const NativeVmcs02Input& input;
    NativeEntryEventPlan& plan;
    u32 secondary;
    u64 info = 0, code = 0, length = 0;
    u32 type = 0, vector = 0;
    bool fred = false;

    u64 Basic() const {
        return input.capabilities->vmx_basic & (input.virtual_vmx_msrs == nullptr ?
            ~u64{0} : input.virtual_vmx_msrs->capabilities.vmx_basic);
    }
    u64 Primary() const {
        return input.capabilities->primary_controls.allowed_one &
            (input.virtual_vmx_msrs == nullptr ? ~u64{0} :
             input.virtual_vmx_msrs->capabilities.primary_controls.allowed_one);
    }

    bool Fail(NativeVmcs02Status status, u32 field) {
        plan.status = status;
        plan.failure_field = field;
        return false;
    }
    bool Read(u32 field, u64& value, bool wide = false) {
        if (!input.read12(input.context, field, value)) return Fail(NativeVmcs02Status::SourceReadFailed, field);
        return wide || value <= 0xFFFFFFFFULL || Fail(NativeVmcs02Status::InvalidControl, field);
    }
    bool Info() {
        type = static_cast<u32>((info >> 8) & 7U);
        vector = static_cast<u32>(info & 0xFFU);
        if ((info & kReserved) != 0 || type == 1 || (type == 2 && vector != 2) ||
            (type == kHardwareException && vector > 31) ||
            ((info & kNestedException) != 0 && (type != kHardwareException ||
             (Basic() & kNestedExceptionSupported) == 0)))
            return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldVmentryIntrInfo);
        if (type != kOtherEvent) return true;
        if (vector == 0) return (Primary() & (1U << 27)) != 0 ||
            Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldVmentryIntrInfo);
        if (vector > 2) return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldVmentryIntrInfo);
        u64 cr4 = 0;
        if (!Read(kVmcsFieldGuestCr4, cr4, true)) return false;
        fred = (cr4 & kFred) != 0;
        return fred || Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldVmentryIntrInfo);
    }
    bool ErrorCode() {
        bool protected_mode = true;
        if (type == kHardwareException && (secondary & kUnrestrictedGuest) != 0) {
            u64 cr0 = 0;
            if (!Read(kVmcsFieldGuestCr0, cr0, true)) return false;
            protected_mode = (cr0 & 1U) != 0;
        }
        const bool hardware = type == kHardwareException && protected_mode;
        const bool optional = (Basic() & kOptionalErrorCode) != 0;
        const bool vector_code = vector == 8 || (vector >= 10 && vector <= 14) || vector == 17;
        const bool deliver = (info & kDeliverError) != 0;
        if ((deliver && (!hardware || (!optional && !vector_code))) ||
            (!deliver && hardware && !optional && vector_code))
            return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldVmentryIntrInfo);
        if (!deliver) return true;
        return Read(kVmcsFieldVmentryExceptionErrorCode, code) &&
            (code <= 0xFFFFU || Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldVmentryExceptionErrorCode));
    }
    bool Length() {
        if ((type < 4 || type > 6) && !fred) return true;
        if (!Read(kVmcsFieldVmentryInstructionLength, length)) return false;
        if (length > 15) return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldVmentryInstructionLength);
        if (length != 0) return true;
        if (input.virtual_vmx_msrs != nullptr &&
            (input.virtual_vmx_msrs->values[0x485 - kNativeVmxMsrFirst] & kZeroSoftwareLength) == 0)
            return Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldVmentryInstructionLength);
        if (!input.vmx_misc_known) return Fail(NativeVmcs02Status::CapabilitiesUnavailable, kVmcsFieldVmentryInstructionLength);
        return (input.vmx_misc & kZeroSoftwareLength) != 0 ||
            Fail(NativeVmcs02Status::InvalidControl, kVmcsFieldVmentryInstructionLength);
    }
    bool Run() {
        if (!Read(kVmcsFieldVmentryIntrInfo, info)) return false;
        if ((info & kValid) != 0) {
            if (!Info() || !ErrorCode() || !Length()) return false;
            // these transitions need FRED state beyond the current native entry profile
            if (fred) return Fail(NativeVmcs02Status::UnsupportedControl, kVmcsFieldVmentryIntrInfo);
        }
        plan.info = static_cast<u32>(info);
        plan.error_code = static_cast<u32>(code);
        plan.instruction_length = static_cast<u32>(length);
        plan.status = NativeVmcs02Status::Success;
        return true;
    }
};

}  // namespace

NativeVmcs02Status ValidateNativeEntryEvent(const NativeVmcs02Input& input, u32 secondary, NativeEntryEventPlan& plan) {
    plan = {};
    if (input.capabilities == nullptr || input.read12 == nullptr) return plan.status;
    if (input.virtual_vmx_msrs != nullptr &&
        !IsNativeVmxMsrBankUsable(input.virtual_vmx_msrs,
            input.capabilities->generation, input.capabilities->logical_index)) {
        plan.status = NativeVmcs02Status::InvalidBinding;
        return plan.status;
    }
    Validator validator{input, plan, secondary};
    validator.Run();
    return plan.status;
}

}  // namespace knhv
