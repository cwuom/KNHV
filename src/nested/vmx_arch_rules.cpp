#include "nested_internal.h"

#include "knhv_ept.h"
#include "knhv_vmx_arch.h"

namespace knhv {
namespace nested_internal {
namespace {

bool Field(const NestedVcpu* vcpu, u32 encoding, u64* value) {
    return knhv::ReadNestedVmcsField(vcpu, encoding, value);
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

}  // namespace

EntryValidationStatus EvaluateEntryState(const NestedVcpu* vcpu,
                                          const NestedVmcs12& vmcs) {
    if (vcpu == nullptr || CurrentVmcs(vcpu) != &vmcs ||
        !CheckControls(vcpu)) return EntryValidationStatus::InvalidControls;
    if (!CheckStateFields(vcpu, true)) return EntryValidationStatus::InvalidHost;
    u64 rflags = 0;
    if (!CheckStateFields(vcpu, false) ||
        !Field(vcpu, kVmcsFieldGuestRflags, &rflags) ||
        !IsVmcsGuestRflagsEncodingValid(rflags)) {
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
    return !vmxon_active || (requested & (1ULL << 13)) != 0;
}

}  // namespace knhv
