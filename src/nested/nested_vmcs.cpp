#include "nested_internal.h"

#include "knhv_vmx_arch.h"

namespace knhv {
namespace nested_internal {
namespace {

constexpr u64 kMask16 = ~0xFFFFULL;
constexpr u64 kMask32 = ~0xFFFFFFFFULL;
constexpr u32 kPrimaryActivateSecondary = 1U << 31;
constexpr u32 kExitReasonEntryFailure = 1U << 31U;
constexpr u64 kEntryEventValid = 1ULL << 31U;

constexpr FieldRule kFieldRules[] = {
    // keep the original positions stable for the existing VMCS12 ABI
    {kVmcsFieldVpid, 2, 1, FieldControlNone, 0, kMask16, 0},
    {kVmcsFieldEptpIndex, 2, 1, FieldControlNone, 0, kMask16, 0},
    {kVmcsFieldIoBitmapA, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldIoBitmapB, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldMsrBitmap, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldEptPointer, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldVpidAddress, 8, 1, FieldControlNone, 1, 0xFFFULL, 0},
    {kVmcsFieldPinControls, 4, 1, FieldControlPin, 0, kMask32, 0},
    {kVmcsFieldPrimaryControls, 4, 1, FieldControlPrimary, 0, kMask32, 0},
    {kVmcsFieldExceptionBitmap, 4, 1, FieldControlNone, 0, kMask32, 0},
    {kVmcsFieldExitControls, 4, 1, FieldControlExit, 0, kMask32, 0},
    {kVmcsFieldEntryControls, 4, 1, FieldControlEntry, 0, kMask32, 0},
    {kVmcsFieldSecondaryControls, 4, 1, FieldControlSecondary, 0, kMask32,
     0},
    {kVmcsFieldInstructionError, 4, 0, FieldControlNone, 0, kMask32, 0},
    {kVmcsFieldExitReason, 4, 0, FieldControlNone, 0, kMask32, 0},
    {kVmcsFieldExitQualification, 8, 0, FieldControlNone, 0, 0, 0},
    {kVmcsFieldGuestCr0, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestCr3, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestCr4, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestRsp, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestRip, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestRflags, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldHostCr0, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostCr3, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostCr4, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostRsp, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostRip, 8, 1, FieldControlNone, 3, 0, 0},
    {0x2800U, 8, 1, FieldControlNone, 1, 0, 0},
    {0x2802U, 8, 1, FieldControlNone, 1, 0, 0},
    {0x2804U, 8, 1, FieldControlNone, 1, 0, 0},
    {0x2806U, 8, 1, FieldControlNone, 1, 0, 0},
    {0x2808U, 8, 1, FieldControlNone, 1, 0, 0},
    {0x4006U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x4008U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x400AU, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x4014U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {kVmcsFieldVmentryIntrInfo, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x4018U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x401AU, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x401CU, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x4404U, 4, 0, FieldControlNone, 0, kMask32, 0},
    {0x4406U, 4, 0, FieldControlNone, 0, kMask32, 0},
    {0x4408U, 4, 0, FieldControlNone, 0, kMask32, 0},
    {0x440AU, 4, 0, FieldControlNone, 0, kMask32, 0},
    {0x440CU, 4, 0, FieldControlNone, 0, kMask32, 0},
    {0x440EU, 4, 0, FieldControlNone, 0, kMask32, 0},
    {0x4800U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x4802U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x4804U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x4806U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x4808U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x480AU, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x4824U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x4826U, 4, 1, FieldControlNone, 0, kMask32, 0},
    {0x6806U, 8, 1, FieldControlNone, 2, 0, 0},
    {0x6808U, 8, 1, FieldControlNone, 2, 0, 0},
    {0x680AU, 8, 1, FieldControlNone, 2, 0, 0},
    {0x680CU, 8, 1, FieldControlNone, 2, 0, 0},
    {0x680EU, 8, 1, FieldControlNone, 2, 0, 0},
    {0x6810U, 8, 1, FieldControlNone, 2, 0, 0},
    {0x681AU, 8, 1, FieldControlNone, 2, 0, 0},
    {0x6822U, 8, 1, FieldControlNone, 2, 0, 0},

    // newly covered architectural fields are appended to preserve positions
    {kVmcsFieldGuestEsSelector, 2, 1, FieldControlNone, 2, kMask16, 0},
    {kVmcsFieldGuestCsSelector, 2, 1, FieldControlNone, 2, kMask16, 0},
    {kVmcsFieldGuestSsSelector, 2, 1, FieldControlNone, 2, kMask16, 0},
    {kVmcsFieldGuestDsSelector, 2, 1, FieldControlNone, 2, kMask16, 0},
    {kVmcsFieldGuestFsSelector, 2, 1, FieldControlNone, 2, kMask16, 0},
    {kVmcsFieldGuestGsSelector, 2, 1, FieldControlNone, 2, kMask16, 0},
    {kVmcsFieldGuestLdtrSelector, 2, 1, FieldControlNone, 2, kMask16, 0},
    {kVmcsFieldGuestTrSelector, 2, 1, FieldControlNone, 2, kMask16, 0},
    {kVmcsFieldHostEsSelector, 2, 1, FieldControlNone, 3, kMask16, 0},
    {kVmcsFieldHostCsSelector, 2, 1, FieldControlNone, 3, kMask16, 0},
    {kVmcsFieldHostSsSelector, 2, 1, FieldControlNone, 3, kMask16, 0},
    {kVmcsFieldHostDsSelector, 2, 1, FieldControlNone, 3, kMask16, 0},
    {kVmcsFieldHostFsSelector, 2, 1, FieldControlNone, 3, kMask16, 0},
    {kVmcsFieldHostGsSelector, 2, 1, FieldControlNone, 3, kMask16, 0},
    {kVmcsFieldHostTrSelector, 2, 1, FieldControlNone, 3, kMask16, 0},
    {kVmcsFieldVmexitMsrStoreAddress, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldVmexitMsrLoadAddress, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldVmentryMsrLoadAddress, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldExecutiveVmcsPointer, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldTscOffset, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldVirtualApicAddress, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldApicAccessAddress, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldEptpListAddress, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldVmreadBitmapAddress, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldVmwriteBitmapAddress, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldXssExitingBitmap, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldTscMultiplier, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldTertiaryControls, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldExitMsrStoreCount, 4, 1, FieldControlNone, 1, kMask32, 0},
    {kVmcsFieldExitMsrLoadCount, 4, 1, FieldControlNone, 1, kMask32, 0},
    {kVmcsFieldGuestPdptr0, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestPdptr1, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestPdptr2, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestPdptr3, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldHostPat, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostEfer, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostPerfGlobalCtrl, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldGuestLdtrLimit, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestTrLimit, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestGdtrLimit, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestIdtrLimit, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestEsArBytes, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestCsArBytes, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestSsArBytes, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestDsArBytes, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestFsArBytes, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestGsArBytes, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestLdtrArBytes, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestTrArBytes, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestSmBase, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldGuestSysenterCs, 4, 1, FieldControlNone, 2, kMask32, 0},
    {kVmcsFieldHostSysenterCs, 4, 1, FieldControlNone, 3, kMask32, 0},
    {kVmcsFieldCr0GuestHostMask, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldCr4GuestHostMask, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldCr0ReadShadow, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldCr4ReadShadow, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldCr3TargetValue0, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldCr3TargetValue1, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldCr3TargetValue2, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldCr3TargetValue3, 8, 1, FieldControlNone, 1, 0, 0},
    {kVmcsFieldIoRcx, 8, 0, FieldControlNone, 0, 0, 0},
    {kVmcsFieldIoRsi, 8, 0, FieldControlNone, 0, 0, 0},
    {kVmcsFieldIoRdi, 8, 0, FieldControlNone, 0, 0, 0},
    {kVmcsFieldIoRip, 8, 0, FieldControlNone, 0, 0, 0},
    {kVmcsFieldGuestLinearAddress, 8, 0, FieldControlNone, 0, 0, 0},
    {kVmcsFieldGuestLdtrBase, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestTrBase, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestGdtrBase, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestIdtrBase, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestSysenterEsp, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestSysenterEip, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestSCet, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestSsp, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldGuestInterruptSspTable, 8, 1, FieldControlNone, 2, 0, 0},
    {kVmcsFieldHostFsBase, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostGsBase, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostTrBase, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostGdtrBase, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostIdtrBase, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostSysenterEsp, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostSysenterEip, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostSCet, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostSsp, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldHostInterruptSspTable, 8, 1, FieldControlNone, 3, 0, 0},
    {kVmcsFieldGuestPhysicalAddress, 8, 0, FieldControlNone, 0, 0, 0},
};

constexpr u32 kFieldRuleCount =
    static_cast<u32>(sizeof(kFieldRules) / sizeof(kFieldRules[0]));
static_assert(kFieldRuleCount <= kNestedVmcsFields, "VMCS12 field storage exhausted");

u64 FieldMask(u8 width) {
    if (width == 2) return 0xFFFFULL;
    if (width == 4) return 0xFFFFFFFFULL;
    return ~0ULL;
}

void WriteStoredField(NestedVmcs12& vmcs, const FieldRule& rule, u64 value) {
    vmcs.fields[FieldIndex(&rule)] = value & FieldMask(rule.width);
    vmcs.dirty_groups |= 1ULL << (rule.clean_group & 63U);
}

}  // namespace

const FieldRule* FindFieldRule(u32 encoding) {
    const bool high = (encoding & 1U) != 0;
    const u32 full_encoding = encoding & ~1U;
    for (u32 index = 0; index < kFieldRuleCount; ++index) {
        if (kFieldRules[index].encoding == full_encoding &&
            (!high || (kFieldRules[index].width == 8 &&
                       (full_encoding & 0x6000U) == 0x2000U))) {
            return &kFieldRules[index];
        }
    }
    return nullptr;
}

u32 FieldIndex(const FieldRule* rule) {
    if (rule == nullptr) return kNestedVmcsFields;
    const u32 index = static_cast<u32>(rule - kFieldRules);
    return index < kNestedVmcsFields ? index : kNestedVmcsFields;
}

bool IsCanonicalAddress(u64 value, u32 address_bits) {
    const u32 bits = address_bits >= 48U && address_bits <= 63U
                         ? address_bits
                         : 48U;
    const u64 low_mask = (1ULL << bits) - 1ULL;
    const u64 sign_bit = 1ULL << (bits - 1U);
    const u64 upper = value & ~low_mask;
    return (value & sign_bit) == 0 ? upper == 0 : upper == ~low_mask;
}

bool IsLinearRangeCanonical(const NestedVcpu* vcpu, u64 linear, u32 length) {
    if (vcpu == nullptr || length == 0) return false;
    const u64 last = static_cast<u64>(length - 1U);
    if (linear > ~0ULL - last) return false;
    return IsCanonicalAddress(linear,
                              vcpu->capabilities.linear_address_bits) &&
           IsCanonicalAddress(linear + last,
                              vcpu->capabilities.linear_address_bits);
}

bool IsPhysicalAddress(u64 value, u32 address_bits) {
    const u32 bits = address_bits >= 1U && address_bits <= 52U
                         ? address_bits
                         : 48U;
    return (value >> bits) == 0;
}

bool IsAlignedPage(u64 value) {
    return (value & (static_cast<u64>(kNestedPageSize) - 1ULL)) == 0;
}

NestedResult MakeResult(HvStatus status, NestedAction action,
                        u32 instruction_error, u32 instruction_length,
                        u64 rflags, u64 value) {
    NestedResult result = {};
    result.status = status;
    result.action = action;
    result.instruction_error = instruction_error;
    result.instruction_length = instruction_length;
    result.rflags = rflags;
    result.value = value;
    return result;
}

NestedResult MakeSuccess(NestedAction action, u32 instruction_length,
                         u64 value) {
    return MakeResult(HvStatus::Success, action, 0U, instruction_length, 0,
                      value);
}

NestedResult MakeVmfail(NestedVcpu* vcpu, HvStatus status,
                        u32 instruction_error, u32 instruction_length) {
    if (status == HvStatus::VmfailValid && CurrentVmcs(vcpu) == nullptr) {
        status = HvStatus::VmfailInvalid;
    }
    const bool valid = status == HvStatus::VmfailValid;
    if (vcpu != nullptr && valid) {
        vcpu->instruction_error = instruction_error;
        NestedVmcs12* current = CurrentVmcs(vcpu);
        if (current != nullptr) {
            SetVmcsReadOnly(current, kVmcsFieldInstructionError,
                            instruction_error);
        }
    }
    const u64 rflags = valid ? kRflagsZero : kRflagsCarry;
    const u32 visible_error = valid ? instruction_error : 0U;
    return MakeResult(status, NestedAction::ResumeL1, visible_error,
                      instruction_length, rflags, 0);
}

NestedResult MakeVmfailByCurrentVmcs(NestedVcpu* vcpu,
                                     u32 instruction_error,
                                     u32 instruction_length) {
    const HvStatus status = CurrentVmcs(vcpu) == nullptr
                                ? HvStatus::VmfailInvalid
                                : HvStatus::VmfailValid;
    return MakeVmfail(vcpu, status, instruction_error, instruction_length);
}

bool AdvanceNestedGeneration(NestedVcpu* vcpu) {
    if (vcpu == nullptr || vcpu->generation == ~static_cast<u32>(0)) {
        return false;
    }
    ++vcpu->generation;
    return vcpu->generation != 0;
}

NestedResult GenerationExhausted(NestedVcpu* vcpu, u32 instruction_length) {
    ResetNestedAdmission(vcpu);
    return MakeResult(HvStatus::RecoveryRequired,
                      NestedAction::QuarantineSession, 0U,
                      instruction_length, 0, 0);
}

NestedVmcs12* FindVmcs(NestedVcpu* vcpu, u64 region_gpa) {
    if (vcpu == nullptr) return nullptr;
    for (u32 index = 0; index < kNestedVmcsSlots; ++index) {
        NestedVmcs12* vmcs = &vcpu->vmcs[index];
        if (vmcs->allocated != 0 && vmcs->region_gpa == region_gpa) {
            return vmcs;
        }
    }
    return nullptr;
}

const NestedVmcs12* FindVmcs(const NestedVcpu* vcpu, u64 region_gpa) {
    return FindVmcs(const_cast<NestedVcpu*>(vcpu), region_gpa);
}

NestedVmcs12* CurrentVmcs(NestedVcpu* vcpu) {
    if (vcpu == nullptr || vcpu->current_vmcs_gpa == ~0ULL) return nullptr;
    return FindVmcs(vcpu, vcpu->current_vmcs_gpa);
}

const NestedVmcs12* CurrentVmcs(const NestedVcpu* vcpu) {
    return CurrentVmcs(const_cast<NestedVcpu*>(vcpu));
}

NestedVmcs12* CurrentSyntheticReflectionTarget(NestedVcpu& vcpu) {
    constexpr u32 profile_mask = kNestedAdmissionDecisionSynthetic |
                                 kNestedAdmissionDecisionManagementOnly;
    if (vcpu.version != kNestedModelVersion || vcpu.size < sizeof(NestedVcpu) ||
        vcpu.vmxon_active == 0 || vcpu.l2_running == 0 || vcpu.generation == 0 ||
        (vcpu.admission.flags & profile_mask) != kNestedAdmissionDecisionSynthetic ||
        !IsNestedAdmissionActive(&vcpu)) {
        return nullptr;
    }
    auto* vmcs = CurrentVmcs(&vcpu);
    return vmcs != nullptr && vmcs->active != 0 && vmcs->state == Vmcs12State::Launched &&
           vmcs->revision == (vcpu.capabilities.vmx_revision & kNestedVmxRevisionMask)
               ? vmcs : nullptr;
}

void SetVmcsReadOnly(NestedVmcs12* vmcs, u32 encoding, u64 value) {
    if (vmcs == nullptr) return;
    const FieldRule* rule = FindFieldRule(encoding);
    if (rule == nullptr || FieldIndex(rule) >= kNestedVmcsFields) return;
    const u32 index = FieldIndex(rule);
    vmcs->fields[index] = (encoding & 1U) != 0
        ? (vmcs->fields[index] & 0xFFFFFFFFULL) | (value << 32)
        : value & FieldMask(rule->width);
}

void StoreVmcs12ExitFields(NestedVmcs12& vmcs, const Vmcs12ExitFields& fields) {
    SetVmcsReadOnly(&vmcs, kVmcsFieldExitReason, fields.reason);
    SetVmcsReadOnly(&vmcs, kVmcsFieldExitQualification, fields.qualification);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitInstructionLength, fields.instruction_length);
    SetVmcsReadOnly(&vmcs, kVmcsFieldGuestLinearAddress, fields.guest_linear);
    SetVmcsReadOnly(&vmcs, kVmcsFieldGuestPhysicalAddress, fields.guest_physical);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitInstructionInfo, fields.instruction_info);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitIntrInfo, fields.interruption_info);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitIntrErrorCode, fields.interruption_error_code);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitIdtVectoringInfo, fields.idt_vectoring_info);
    SetVmcsReadOnly(&vmcs, kVmcsFieldVmExitIdtVectoringErrorCode, fields.idt_vectoring_error_code);

    // a failed entry leaves the injection armed for a retry
    if ((fields.reason & kExitReasonEntryFailure) != 0) return;
    const auto* rule = FindFieldRule(kVmcsFieldVmentryIntrInfo);
    if (rule == nullptr) return;
    const u64 info = vmcs.fields[FieldIndex(rule)];
    if ((info & kEntryEventValid) != 0) {
        WriteStoredField(vmcs, *rule, info & ~kEntryEventValid);
    }
}

bool StoreVmcs12GuestExecutionState(NestedVmcs12& vmcs, u64 rip, u64 rsp, u64 rflags,
                                    const Vmcs12GuestEventFields* events) {
    const auto* rip_rule = FindFieldRule(kVmcsFieldGuestRip);
    const auto* rsp_rule = FindFieldRule(kVmcsFieldGuestRsp);
    const auto* rflags_rule = FindFieldRule(kVmcsFieldGuestRflags);
    if (rip_rule == nullptr || rsp_rule == nullptr || rflags_rule == nullptr) return false;
    const auto* blocking_rule = FindFieldRule(kVmcsFieldGuestInterruptibilityInfo);
    const auto* debug_rule = FindFieldRule(kVmcsFieldGuestPendingDebugExceptions);
    if (blocking_rule == nullptr || debug_rule == nullptr) return false;

    // a partial exit snapshot still has to agree with the event state it preserves
    const Vmcs12GuestEventFields merged = events != nullptr ? *events : Vmcs12GuestEventFields{
        vmcs.fields[FieldIndex(blocking_rule)], vmcs.fields[FieldIndex(debug_rule)]};
    if (!IsSyntheticVmcsGuestEventEncodingValid(rflags, merged.interruptibility,
                                                merged.pending_debug)) {
        return false;
    }
    WriteStoredField(vmcs, *rip_rule, rip);
    WriteStoredField(vmcs, *rsp_rule, rsp);
    WriteStoredField(vmcs, *rflags_rule, rflags);
    if (events != nullptr) {
        WriteStoredField(vmcs, *blocking_rule, events->interruptibility);
        WriteStoredField(vmcs, *debug_rule, events->pending_debug);
    }
    return true;
}

bool ValidateControlValue(const NestedVcpu* vcpu, const FieldRule& rule,
                          u64 value) {
    if (vcpu == nullptr) return false;
    if ((value & rule.reserved_zero_mask) != 0 ||
        (value & rule.reserved_one_mask) != rule.reserved_one_mask) {
        return false;
    }
    const u32 requested = static_cast<u32>(value);
    u32 allowed0 = 0;
    u32 allowed1 = 0xFFFFFFFFU;
    switch (rule.control_kind) {
        case FieldControlPin:
            allowed0 = vcpu->capabilities.pin_allowed0;
            allowed1 = vcpu->capabilities.pin_allowed1;
            break;
        case FieldControlPrimary:
            allowed0 = vcpu->capabilities.primary_allowed0;
            allowed1 = vcpu->capabilities.primary_allowed1;
            break;
        case FieldControlSecondary:
            allowed0 = vcpu->capabilities.secondary_allowed0;
            allowed1 = vcpu->capabilities.secondary_allowed1;
            break;
        case FieldControlExit:
            allowed0 = vcpu->capabilities.exit_allowed0;
            allowed1 = vcpu->capabilities.exit_allowed1;
            break;
        case FieldControlEntry:
            allowed0 = vcpu->capabilities.entry_allowed0;
            allowed1 = vcpu->capabilities.entry_allowed1;
            break;
        default:
            return true;
    }
    const u32 adjusted = (requested | allowed0) & allowed1;
    return adjusted == requested;
}

bool IsAdmissionFeatureGranted(const NestedVcpu* vcpu, u64 required_features,
                               u64 required_ept_vpid_caps) {
    if (vcpu == nullptr ||
        !IsNestedAdmissionFeatureGranted(&vcpu->admission, required_features,
                                         required_ept_vpid_caps)) {
        return false;
    }
    const u64 capabilities = vcpu->capabilities.feature_bits;
    if ((required_features & kVmxFeatureVmx) != 0 &&
        (capabilities & (kCapVmx | kCapNestedVmx)) !=
            (kCapVmx | kCapNestedVmx)) {
        return false;
    }
    if ((required_features & kVmxFeatureEpt) != 0 &&
        (capabilities & kCapEpt) == 0) {
        return false;
    }
    if ((required_features & kVmxFeatureVpid) != 0 &&
        (capabilities & kCapVpid) == 0) {
        return false;
    }
    if ((required_features & kVmxFeatureControlReady) != 0 &&
        (capabilities & kCapVmx) == 0) {
        return false;
    }
    return true;
}

EntryValidationStatus ValidateEntryState(const NestedVcpu* vcpu,
                                          const NestedVmcs12& vmcs) {
    return EvaluateEntryState(vcpu, vmcs);
}

// the VMX memory operand contains a physical GPA, not the region bytes
VmxRegionStatus CheckVmxRegion(NestedVcpu* vcpu, u64 operand_linear,
                               u64* region_gpa, bool check_revision, NativeOperandContext* operands) {
    if (vcpu == nullptr || region_gpa == nullptr) {
        return VmxRegionStatus::InvalidAddress;
    }
    u64 region = 0;
    if (!ReadOperandLinear(*vcpu, operand_linear, &region, sizeof(region), operands)) {
        return operands != nullptr && operands->failed ? VmxRegionStatus::OperandFault : VmxRegionStatus::InvalidAddress;
    }
    if (!IsAlignedPage(region) ||
        !IsPhysicalAddress(region,
                           vcpu->capabilities.max_physical_address_bits) ||
        region > ~0ULL - (kNestedPageSize - 1U) ||
        !IsPhysicalAddress(region + (kNestedPageSize - 1U),
                           vcpu->capabilities.max_physical_address_bits)) {
        return VmxRegionStatus::InvalidAddress;
    }
    // pointer rejection precedes any access to the referenced VMXON region
    if (vcpu->vmxon_active != 0 && region == vcpu->vmxon_gpa) {
        return VmxRegionStatus::VmxonPointer;
    }
    u32 revision = 0;
    if (operands != nullptr) {
        if (!ReadOperandRegion(*operands, region, &revision)) return VmxRegionStatus::OperandFault;
    } else {
        if (vcpu->memory.read == nullptr) return VmxRegionStatus::InvalidAddress;
        if (!vcpu->memory.read(vcpu->memory.context, region, &revision,
                               sizeof(revision))) {
            return VmxRegionStatus::InvalidAddress;
        }
        // validate every byte so a sparse or partially mapped page cannot be
        // mistaken for a usable VMX region
        u8 scratch[64] = {};
        u32 offset = sizeof(revision);
        while (offset < kNestedPageSize) {
            const u32 remaining = kNestedPageSize - offset;
            const u32 chunk = remaining < sizeof(scratch)
                                  ? remaining
                                  : static_cast<u32>(sizeof(scratch));
            if (!vcpu->memory.read(vcpu->memory.context, region + offset, scratch,
                                   chunk)) {
                return VmxRegionStatus::InvalidAddress;
            }
            offset += chunk;
        }
    }
    if (check_revision &&
        ((revision & ~kNestedVmxRevisionMask) != 0 ||
         (revision & kNestedVmxRevisionMask) !=
             (vcpu->capabilities.vmx_revision & kNestedVmxRevisionMask))) {
        return VmxRegionStatus::InvalidRevision;
    }
    *region_gpa = region;
    return VmxRegionStatus::Valid;
}

bool ValidateVmxRegion(NestedVcpu* vcpu, u64 operand_linear,
                       u64* region_gpa) {
    return CheckVmxRegion(vcpu, operand_linear, region_gpa, true) ==
           VmxRegionStatus::Valid;
}

bool ReadNestedVmcsField(const NestedVcpu* vcpu, u32 encoding, u64* value) {
    if (value == nullptr) return false;
    const NestedVmcs12* vmcs = CurrentVmcs(vcpu);
    const FieldRule* rule = FindFieldRule(encoding);
    if (vmcs == nullptr || rule == nullptr || FieldIndex(rule) >= kNestedVmcsFields) {
        return false;
    }
    *value = vmcs->fields[FieldIndex(rule)] & FieldMask(rule->width);
    if ((encoding & 1U) != 0) *value >>= 32;
    return true;
}

bool WriteNestedVmcsField(NestedVcpu* vcpu, u32 encoding, u64 value) {
    if (vcpu == nullptr || (vcpu->reserved & kNestedNativeEntryPending) != 0) return false;
    NestedVmcs12* vmcs = CurrentVmcs(vcpu);
    const FieldRule* rule = FindFieldRule(encoding);
    if (vmcs == nullptr || rule == nullptr || rule->writable == 0 ||
        FieldIndex(rule) >= kNestedVmcsFields) return false;
    if ((encoding & 1U) != 0) {
        value = (vmcs->fields[FieldIndex(rule)] & 0xFFFFFFFFULL) | (value << 32);
    }
    if ((value & rule->reserved_zero_mask) != 0 ||
        (value & rule->reserved_one_mask) != rule->reserved_one_mask ||
        !ValidateControlValue(vcpu, *rule, value)) {
        return false;
    }
    WriteStoredField(*vmcs, *rule, value);
    return true;
}

bool WriteNestedVmcsFieldRaw(NestedVcpu* vcpu, u32 encoding, u64 value) {
    if (vcpu == nullptr || (vcpu->reserved & kNestedNativeEntryPending) != 0) return false;
    NestedVmcs12* vmcs = CurrentVmcs(vcpu);
    const FieldRule* rule = FindFieldRule(encoding);
    if (vmcs == nullptr || rule == nullptr || rule->writable == 0 ||
        FieldIndex(rule) >= kNestedVmcsFields) {
        return false;
    }
    if ((encoding & 1U) != 0) {
        value = (vmcs->fields[FieldIndex(rule)] & 0xFFFFFFFFULL) | (value << 32);
    }
    WriteStoredField(*vmcs, *rule, value);
    return true;
}

void InitializeCapabilitiesInternal(NestedCapabilities* capabilities) {
    if (capabilities == nullptr) return;
    *capabilities = {};
    capabilities->version = kNestedModelVersion;
    capabilities->size = sizeof(NestedCapabilities);
    capabilities->feature_bits = kCapVmx | kCapEpt | kCapVpid |
                                 kCapNestedVmx | kCapVirtualTlbFlush;
    capabilities->vmx_revision = 1U;
    capabilities->max_physical_address_bits = 48U;
    capabilities->linear_address_bits = 48U;
    capabilities->eptp_list_entries = 4U;
    capabilities->vpid_count = 64U;
    capabilities->pin_allowed1 = 0x000000E9U;
    capabilities->primary_allowed1 = kPrimaryActivateSecondary | 0x40000000U;
    capabilities->secondary_allowed1 = kNestedSecondaryEnableEpt |
                                       kNestedSecondaryEnableVpid |
                                       kNestedSecondaryEnableVmfunc;
    capabilities->exit_allowed1 = 0x003F6DFFU;
    capabilities->entry_allowed1 = 0x001811FFU;
    capabilities->cr0_fixed1 = ~0ULL;
    capabilities->cr4_fixed1 = ~0ULL;
}

void InitializeNestedVcpu(NestedVcpu* vcpu,
                          const NestedCapabilities* capabilities,
                          const NestedMemory* memory) {
    if (vcpu == nullptr) return;
    u8* bytes = reinterpret_cast<u8*>(vcpu);
    for (u64 index = 0; index < sizeof(*vcpu); ++index) {
        bytes[index] = 0;
    }
    vcpu->version = kNestedModelVersion;
    vcpu->size = sizeof(NestedVcpu);
    if (capabilities != nullptr &&
        IsVersionedBufferValid(capabilities->version, capabilities->size,
                               sizeof(NestedCapabilities))) {
        vcpu->capabilities = *capabilities;
    } else {
        InitializeCapabilitiesInternal(&vcpu->capabilities);
    }
    if (memory != nullptr) vcpu->memory = *memory;
    vcpu->current_vmcs_gpa = ~0ULL;
    vcpu->generation = 1U;
    // a caller must bind a profile before the model can emulate VMX
    ResetNestedAdmission(vcpu);
    for (u32 index = 0; index < kNestedVmcsSlots; ++index) {
        vcpu->vmcs[index].region_gpa = 0;
        vcpu->vmcs[index].revision =
            vcpu->capabilities.vmx_revision & kNestedVmxRevisionMask;
        vcpu->vmcs[index].state = Vmcs12State::Clear;
        vcpu->vmcs[index].allocated = 0;
        vcpu->vmcs[index].dirty_groups = 0;
    }
}

}  // namespace nested_internal

void InitializeNestedCapabilities(NestedCapabilities* capabilities) {
    nested_internal::InitializeCapabilitiesInternal(capabilities);
}

void InitializeNestedVcpu(NestedVcpu* vcpu,
                          const NestedCapabilities* capabilities,
                          const NestedMemory* memory) {
    nested_internal::InitializeNestedVcpu(vcpu, capabilities, memory);
}

bool BindNestedAdmission(NestedVcpu* vcpu,
                         const NestedAdmissionDecision* decision) {
    if (vcpu == nullptr || decision == nullptr ||
        (vcpu->reserved & kNestedNativeEntryPending) != 0 ||
        !IsNestedAdmissionDecisionValid(decision)) {
        return false;
    }
    vcpu->admission = *decision;
    return true;
}

void ResetNestedAdmission(NestedVcpu* vcpu) {
    if (vcpu == nullptr || (vcpu->reserved & kNestedNativeEntryPending) != 0) return;
    vcpu->admission = {};
}

bool IsNestedAdmissionActive(const NestedVcpu* vcpu) {
    return vcpu != nullptr &&
           IsNestedAdmissionDecisionValid(&vcpu->admission) &&
           vcpu->admission.state ==
               static_cast<u32>(NestedAdmissionState::Admitted);
}

bool ReadNestedVmcsField(const NestedVcpu* vcpu, u32 encoding, u64* value) {
    return nested_internal::ReadNestedVmcsField(vcpu, encoding, value);
}

bool WriteNestedVmcsField(NestedVcpu* vcpu, u32 encoding, u64 value) {
    return nested_internal::WriteNestedVmcsField(vcpu, encoding, value);
}

}  // namespace knhv
