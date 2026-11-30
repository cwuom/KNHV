#include "nested_internal.h"

#include "knhv_ept.h"
#include "knhv_vmx_arch.h"

namespace knhv {
namespace nested_internal {
namespace {

bool Field(const NestedVcpu* vcpu, u32 encoding, u64* value) {
    return knhv::ReadNestedVmcsField(vcpu, encoding, value);
}

constexpr u64 kEntryEventValid = 1ULL << 31U;

enum class EntryEventType : u64 {
    ExternalInterrupt = 0,
    Reserved = 1,
    Nmi = 2,
    HardwareException = 3,
    SoftwareInterrupt = 4,
    PrivilegedSoftwareException = 5,
    SoftwareException = 6,
    Other = 7,
};

enum class GuestActivity : u64 { Active, Halted, Shutdown, WaitForSipi };

EntryEventType GetEntryEventType(u64 info) {
    return static_cast<EntryEventType>((info >> 8U) & 7U);
}

bool CheckEntryErrorCode(const NestedVcpu* vcpu, u64 info, EntryEventType type,
                         u64 vector) {
    // the modeled entry profile lacks unrestricted guest and IA32_VMX_BASIC[56]
    constexpr u64 deliver_error_code = 1ULL << 11U;
    const bool has_code = (info & deliver_error_code) != 0;
    const bool requires_code = type == EntryEventType::HardwareException &&
        (vector == 8U || (vector >= 10U && vector <= 14U) || vector == 17U);
    if (has_code != requires_code) return false;
    if (!has_code) return true;
    u64 error_code = 0;
    return Field(vcpu, kVmcsFieldVmentryExceptionErrorCode, &error_code) &&
           error_code <= 0xFFFFU;
}

bool CheckEntryEventEncoding(const NestedVcpu* vcpu) {
    u64 info = 0;
    if (!Field(vcpu, kVmcsFieldVmentryIntrInfo, &info)) return false;
    if ((info & kEntryEventValid) == 0) return true;
    // bits 12 through 30 are reserved in this profile, including nested exceptions
    constexpr u64 reserved_bits = 0x7FFFF000ULL;
    const auto type = GetEntryEventType(info);
    const u64 vector = info & 0xFFU;
    if ((info & reserved_bits) != 0 || type == EntryEventType::Reserved ||
        (type == EntryEventType::Nmi && vector != 2U) ||
        (type == EntryEventType::HardwareException && vector >= 32U) ||
        !CheckEntryErrorCode(vcpu, info, type, vector)) {
        return false;
    }
    if (type == EntryEventType::Other) {
        constexpr u32 monitor_trap = 1U << 27U;
        return vector == 0 && (vcpu->capabilities.primary_allowed1 & monitor_trap) != 0;
    }
    if (type != EntryEventType::SoftwareInterrupt &&
        type != EntryEventType::PrivilegedSoftwareException &&
        type != EntryEventType::SoftwareException) {
        return true;
    }
    // the modeled IA32_VMX_MISC profile does not allow zero-length software events
    u64 length = 0;
    return Field(vcpu, kVmcsFieldVmentryInstructionLength, &length) &&
           length >= 1U && length <= 15U;
}

bool CheckControls(const NestedVcpu* vcpu) {
    const u32 encodings[] = {kVmcsFieldPinControls, kVmcsFieldPrimaryControls,
                             kVmcsFieldExitControls, kVmcsFieldEntryControls};
    for (const u32 encoding : encodings) {
        u64 value = 0;
        const FieldRule* rule = FindFieldRule(encoding);
        if (rule == nullptr || !Field(vcpu, encoding, &value) ||
            !ValidateControlValue(vcpu, *rule, value)) return false;
    }
    if (!CheckEntryEventEncoding(vcpu)) return false;
    u64 primary = 0;
    u64 secondary = 0;
    if (!Field(vcpu, kVmcsFieldPrimaryControls, &primary) ||
        !Field(vcpu, kVmcsFieldSecondaryControls, &secondary)) return false;
    if ((primary & (1ULL << 31)) == 0) return true;
    const FieldRule* secondary_rule = FindFieldRule(kVmcsFieldSecondaryControls);
    if (secondary_rule == nullptr ||
        !ValidateControlValue(vcpu, *secondary_rule, secondary)) return false;
    if ((secondary & kNestedSecondaryEnableEpt) != 0) {
        u64 raw = 0;
        EptpConfig config{};
        if (!IsAdmissionFeatureGranted(vcpu, kVmxFeatureEpt,
                                       kVmxEptVpidCapBasicEpt) ||
            !Field(vcpu, kVmcsFieldEptPointer, &raw) ||
            !DecodeEptPointer(raw, &config)) return false;
        config.generation = 1;
        if (!IsEptpConfigValid(&config,
                               vcpu->capabilities.max_physical_address_bits)) {
            return false;
        }
    }
    if ((secondary & kNestedSecondaryEnableVpid) != 0) {
        u64 vpid = 0;
        if (!IsAdmissionFeatureGranted(vcpu, kVmxFeatureVpid, 0) ||
            !Field(vcpu, kVmcsFieldVpid, &vpid) || vpid == 0 ||
            vpid > vcpu->capabilities.vpid_count) return false;
    }
    return (secondary & kNestedSecondaryEnableVmfunc) == 0 ||
           (IsAdmissionFeatureGranted(vcpu, kVmxFeatureSecondaryControls, 0) &&
            (vcpu->capabilities.feature_bits & kCapVirtualTlbFlush) != 0);
}

bool FixedCr(u64 value, u64 fixed0, u64 fixed1) {
    return (value & fixed0) == fixed0 && (value & ~fixed1) == 0;
}

bool CheckStateFields(const NestedVcpu* vcpu, bool host) {
    u64 cr0 = 0;
    u64 cr4 = 0;
    u64 rip = 0;
    u64 rsp = 0;
    if (!Field(vcpu, host ? kVmcsFieldHostCr0 : kVmcsFieldGuestCr0, &cr0) ||
        !Field(vcpu, host ? kVmcsFieldHostCr4 : kVmcsFieldGuestCr4, &cr4) ||
        !Field(vcpu, host ? kVmcsFieldHostRip : kVmcsFieldGuestRip, &rip) ||
        !Field(vcpu, host ? kVmcsFieldHostRsp : kVmcsFieldGuestRsp, &rsp)) {
        return false;
    }
    const auto& caps = vcpu->capabilities;
    return FixedCr(cr0, caps.cr0_fixed0, caps.cr0_fixed1) &&
           FixedCr(cr4, caps.cr4_fixed0, caps.cr4_fixed1) &&
           IsCanonicalAddress(rip, caps.linear_address_bits) &&
           IsCanonicalAddress(rsp, caps.linear_address_bits);
}

bool CanDeliverInActivity(u64 info, GuestActivity activity) {
    const auto type = GetEntryEventType(info);
    const u64 vector = info & 0xFFU;
    const bool machine_check = type == EntryEventType::HardwareException && vector == 18U;
    switch (activity) {
        case GuestActivity::Active: return true;
        case GuestActivity::Halted:
            return type == EntryEventType::ExternalInterrupt || type == EntryEventType::Nmi ||
                   machine_check ||
                   (type == EntryEventType::HardwareException && vector == 1U) ||
                   (type == EntryEventType::Other && vector == 0);
        case GuestActivity::Shutdown: return type == EntryEventType::Nmi || machine_check;
        case GuestActivity::WaitForSipi: return false;
    }
    return false;
}

bool CheckEntryEventDelivery(const NestedVcpu* vcpu, u64 rflags, u64 interruptibility,
                             GuestActivity activity) {
    constexpr u64 virtual_nmis = 1ULL << 5U;
    u64 info = 0;
    if (!Field(vcpu, kVmcsFieldVmentryIntrInfo, &info)) return false;
    if ((info & kEntryEventValid) == 0) return true;
    if (!CanDeliverInActivity(info, activity)) return false;
    const auto type = GetEntryEventType(info);
    if (type != EntryEventType::ExternalInterrupt && type != EntryEventType::Nmi) return true;
    if ((interruptibility & kVmcsGuestInterruptShadow) != 0) return false;
    if (type == EntryEventType::ExternalInterrupt) {
        return (rflags & kGuestRflagsInterruptEnable) != 0;
    }
    if ((interruptibility & kVmcsGuestBlockByNmi) == 0) return true;
    u64 pin_controls = 0;
    return Field(vcpu, kVmcsFieldPinControls, &pin_controls) &&
           (pin_controls & virtual_nmis) == 0;
}

bool CheckGuestEventStateForEntry(const NestedVcpu* vcpu, u64 rflags) {
    constexpr u64 trap_flag = 1ULL << 8U;
    constexpr u64 branch_trap = 1ULL << 1U;
    Vmcs12GuestEventFields fields = {};
    u64 activity_value = 0;
    if (!Field(vcpu, kVmcsFieldGuestInterruptibilityInfo, &fields.interruptibility) ||
        !Field(vcpu, kVmcsFieldGuestPendingDebugExceptions, &fields.pending_debug) ||
        !IsSyntheticVmcsGuestEventEncodingValid(rflags, fields.interruptibility,
                                                fields.pending_debug) ||
        !Field(vcpu, kVmcsFieldGuestActivityState, &activity_value) ||
        activity_value > static_cast<u64>(GuestActivity::WaitForSipi)) {
        return false;
    }
    const auto activity = static_cast<GuestActivity>(activity_value);
    const bool shadow = (fields.interruptibility & kVmcsGuestInterruptShadow) != 0;
    if ((shadow && activity != GuestActivity::Active) ||
        !CheckEntryEventDelivery(vcpu, rflags, fields.interruptibility, activity)) return false;
    if (!shadow && activity != GuestActivity::Halted) return true;
    u64 debugctl = 0;
    if (!Field(vcpu, kVmcsFieldGuestDebugctl, &debugctl)) return false;
    const bool expected_single_step = (rflags & trap_flag) != 0 &&
                                      (debugctl & branch_trap) == 0;
    return ((fields.pending_debug & kVmcsGuestPendingSingleStep) != 0) ==
           expected_single_step;
}

}  // namespace

EntryValidationStatus EvaluateEntryState(const NestedVcpu* vcpu,
                                          const NestedVmcs12& vmcs) {
    if (vcpu == nullptr || CurrentVmcs(vcpu) != &vmcs ||
        !CheckControls(vcpu)) return EntryValidationStatus::InvalidControls;
    if (!CheckStateFields(vcpu, true)) return EntryValidationStatus::InvalidHost;
    u64 rflags = 0;
    if (!CheckStateFields(vcpu, false) ||
        !Field(vcpu, kVmcsFieldGuestRflags, &rflags) ||
        !IsVmcsGuestRflagsEncodingValid(rflags) ||
        !CheckGuestEventStateForEntry(vcpu, rflags)) {
        return EntryValidationStatus::InvalidGuest;
    }
    return EntryValidationStatus::Valid;
}

}  // namespace nested_internal

VmxManagementPermission CheckVmxManagementPermission(
    const VmxManagementContext& context, bool vmxon_instruction) {
    if ((vmxon_instruction && !context.vmxe_enabled) ||
        (!vmxon_instruction && !context.vmxon_active)) {
        return VmxManagementPermission::UndefinedInstruction;
    }
    if (context.cpl != 0) return VmxManagementPermission::GeneralProtection;
    return VmxManagementPermission::Allowed;
}

bool IsVirtualCr4WriteAllowed(bool vmxon_active, u64 requested) {
    return !vmxon_active || (requested & kCr4Vmxe) != 0;
}

}  // namespace knhv

knhv::u64 GetCr4GuestHostMask() { return knhv::kCr4Vmxe; }
