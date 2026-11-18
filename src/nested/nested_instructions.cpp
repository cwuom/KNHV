#include "nested_internal.h"

#include "knhv_ept.h"
#include "knhv_exit.h"

namespace knhv {
namespace {

constexpr u32 kErrorVmxonInVmxOperation = 15U;
constexpr u32 kErrorVmclearInvalidAddress = 2U;
constexpr u32 kErrorVmclearVmxonPointer = 3U;
constexpr u32 kErrorVmptrldInvalidAddress = 9U;
constexpr u32 kErrorVmptrldVmxonPointer = 10U;
constexpr u32 kErrorVmptrldRevision = 11U;
constexpr u32 kErrorVmreadNoCurrent = 12U;
constexpr u32 kErrorVmwriteNoCurrent = 13U;
constexpr u32 kErrorUnsupportedVmcsComponent = 12U;
constexpr u32 kErrorVmwriteReadOnlyVmcsComponent = 13U;
constexpr u32 kErrorVmlaunchNonclear = 4U;
constexpr u32 kErrorVmresumeNonlaunched = 5U;
constexpr u32 kErrorVmEntryInvalidControl = 7U;
constexpr u32 kErrorVmEntryInvalidHost = 8U;
constexpr u32 kErrorInvalidOperand = 1U;
constexpr u32 kErrorInvalidationOperand = 28U;

struct InveptDescriptor {
    u64 ept_pointer;
    u64 reserved;
};

struct InvvpidDescriptor {
    u64 vpid;
    u64 linear_address;
};

u64 InveptTypeCapability(u32 type) {
    switch (type) {
        case kNestedInveptSingleContext:
            return kVmxEptVpidCapInveptSingleContext;
        case kNestedInveptAllContexts:
            return kVmxEptVpidCapInveptAllContext;
        default:
            return 0;
    }
}

u64 InvvpidTypeCapability(u32 type) {
    switch (type) {
        case kNestedInvvpidIndividualAddress:
            return kVmxEptVpidCapInvvpidIndividualAddress;
        case kNestedInvvpidSingleContext:
            return kVmxEptVpidCapInvvpidSingleContext;
        case kNestedInvvpidAllContexts:
            return kVmxEptVpidCapInvvpidAllContext;
        case kNestedInvvpidSingleContextRetainGlobals:
            return kVmxEptVpidCapInvvpidRetainGlobals;
        default:
            return 0;
    }
}

bool IsInvvpidDescriptorValid(const NestedVcpu& vcpu,
                              const InvvpidDescriptor& descriptor,
                              u32 type) {
    if ((descriptor.vpid & ~0xFFFFULL) != 0) return false;
    const u64 vpid = descriptor.vpid & 0xFFFFULL;
    switch (type) {
        case kNestedInvvpidIndividualAddress:
            return vpid != 0 && vpid <= vcpu.capabilities.vpid_count &&
                   nested_internal::IsCanonicalAddress(
                       descriptor.linear_address,
                       vcpu.capabilities.linear_address_bits);
        case kNestedInvvpidSingleContext:
        case kNestedInvvpidSingleContextRetainGlobals:
            return vpid != 0 && vpid <= vcpu.capabilities.vpid_count;
        case kNestedInvvpidAllContexts:
            return true;
        default:
            return false;
    }
}

bool IsEptPointerValid(const NestedVcpu& vcpu, u64 raw) {
    EptpConfig config = {};
    if (!DecodeEptPointer(raw, &config)) return false;
    config.generation = 1;
    return IsEptpConfigValid(&config,
                             vcpu.capabilities.max_physical_address_bits);
}

u32 InstructionLength(const VmxInstruction& instruction) {
    return instruction.instruction_length == 0
               ? 3U
               : instruction.instruction_length;
}

bool HasOnlyFlags(const VmxInstruction& instruction, u32 allowed) {
    return (instruction.flags & ~allowed) == 0;
}

bool HasOnlyLinearOperand(const VmxInstruction& instruction) {
    return instruction.flags == 0 && instruction.descriptor_type == 0 &&
           instruction.encoding == 0 && instruction.destination == 0 &&
           instruction.source == 0 && instruction.descriptor == 0;
}

bool HasOnlyDestinationOperand(const VmxInstruction& instruction) {
    return instruction.flags == 0 && instruction.descriptor_type == 0 &&
           instruction.encoding == 0 && instruction.linear_operand == 0 &&
           instruction.source == 0 && instruction.descriptor == 0;
}

bool HasNoOperands(const VmxInstruction& instruction, bool allow_source) {
    return instruction.flags == 0 && instruction.descriptor_type == 0 &&
           instruction.encoding == 0 && instruction.linear_operand == 0 &&
           instruction.destination == 0 && instruction.descriptor == 0 &&
           (allow_source || instruction.source == 0);
}

bool IsDescriptorOperandShapeValid(const VmxInstruction& instruction) {
    if (!HasOnlyFlags(instruction, kDescriptorIsInline) ||
        instruction.encoding != 0 || instruction.source != 0) {
        return false;
    }
    if ((instruction.flags & kDescriptorIsInline) != 0) {
        return instruction.linear_operand == 0;
    }
    return instruction.destination == 0 && instruction.descriptor == 0;
}

bool IsVmwriteOperandShapeValid(const VmxInstruction& instruction) {
    constexpr u32 kVmwriteFlags = kInstructionOperandIsRegister |
                                  kInstructionSourceIsMemory;
    if (!HasOnlyFlags(instruction, kVmwriteFlags) ||
        ((instruction.flags & kInstructionOperandIsRegister) != 0 &&
         (instruction.flags & kInstructionSourceIsMemory) != 0) ||
        instruction.descriptor_type != 0 || instruction.destination != 0 ||
        instruction.descriptor != 0) {
        return false;
    }
    if ((instruction.flags & kInstructionSourceIsMemory) != 0) {
        return instruction.source == 0;
    }
    return instruction.linear_operand == 0;
}

bool IsVmreadOperandShapeValid(const VmxInstruction& instruction) {
    if (!HasOnlyFlags(instruction, kInstructionOperandIsRegister) ||
        instruction.descriptor_type != 0 || instruction.linear_operand != 0 ||
        instruction.source != 0 || instruction.descriptor != 0) {
        return false;
    }
    return (instruction.flags & kInstructionOperandIsRegister) == 0 ||
           instruction.destination == 0;
}

bool IsVmxInstructionShapeValidInternal(const VmxInstruction& instruction) {
    switch (instruction.opcode) {
        case VmxOpcode::Vmxon:
        case VmxOpcode::Vmclear:
        case VmxOpcode::Vmptrld:
            return HasOnlyLinearOperand(instruction);
        case VmxOpcode::Vmptrst:
            return HasOnlyDestinationOperand(instruction);
        case VmxOpcode::Vmread:
            return IsVmreadOperandShapeValid(instruction);
        case VmxOpcode::Vmwrite:
            return IsVmwriteOperandShapeValid(instruction);
        case VmxOpcode::Invept:
        case VmxOpcode::Invvpid:
            return IsDescriptorOperandShapeValid(instruction);
        case VmxOpcode::Vmfunc:
            return HasNoOperands(instruction, false);
        case VmxOpcode::Vmxoff:
        case VmxOpcode::Vmlaunch:
        case VmxOpcode::Vmresume:
            return HasNoOperands(instruction, false);
        case VmxOpcode::Vmcall:
            return HasNoOperands(instruction, true);
        default:
            // unknown opcodes are kept available for the architectural #UD
            // path after the common ABI checks
            return true;
    }
}

bool InstructionIsValid(const VmxInstruction& instruction) {
    return instruction.version == kNestedModelVersion &&
           instruction.size >= sizeof(VmxInstruction) &&
           instruction.size <= sizeof(VmxInstruction) + 64U &&
           instruction.reserved == 0 && instruction.reserved2 == 0 &&
           (instruction.flags &
            ~(kInstructionOperandIsRegister | kDescriptorIsInline |
              kInstructionSourceIsMemory)) == 0 &&
           InstructionLength(instruction) <= 15U &&
           IsVmxInstructionShapeValidInternal(instruction);
}

NestedResult InvalidInstruction(const VmxInstruction& instruction) {
    return nested_internal::MakeResult(
        HvStatus::InvalidParameter, NestedAction::ResumeL1, 0U,
        InstructionLength(instruction), 0, 0);
}

NestedResult UndefinedInstruction(const VmxInstruction& instruction) {
    return nested_internal::MakeResult(
        HvStatus::VirtualUnsupported,
        NestedAction::InjectUndefinedInstruction, 0U,
        InstructionLength(instruction), 0, 0);
}

bool ReadDescriptor(const NestedVcpu& vcpu, const VmxInstruction& instruction,
                    void* descriptor, u32 length) {
    if ((instruction.flags & kDescriptorIsInline) != 0) {
        if (length != sizeof(InveptDescriptor) &&
            length != sizeof(InvvpidDescriptor)) {
            return false;
        }
        const u64 words[2] = {instruction.descriptor,
                              instruction.destination};
        u8* destination = static_cast<u8*>(descriptor);
        for (u32 index = 0; index < length; ++index) {
            destination[index] = reinterpret_cast<const u8*>(words)[index];
        }
        return true;
    }
    return nested_internal::IsLinearRangeCanonical(
               &vcpu, instruction.linear_operand, length) &&
           nested_internal::ReadLinear(
               vcpu.memory, instruction.linear_operand, descriptor, length,
               static_cast<u32>(NestedMemoryAccess::Read));
}

NestedResult EmulateVmxon(NestedVcpu* vcpu,
                          const VmxInstruction& instruction) {
    const u32 length = InstructionLength(instruction);
    if (vcpu->vmxe_enabled == 0) return UndefinedInstruction(instruction);
    if (vcpu->vmxon_active != 0) {
        return nested_internal::MakeVmfailByCurrentVmcs(
            vcpu, kErrorVmxonInVmxOperation, length);
    }
    if (!nested_internal::IsAdmissionFeatureGranted(
            vcpu, kVmxFeatureVmx, 0)) {
        return nested_internal::MakeResult(
            HvStatus::NestedUnavailable, NestedAction::ResumeL1, 0U, length,
            0, 0);
    }
    u64 region_gpa = 0;
    if (!nested_internal::ValidateVmxRegion(vcpu, instruction.linear_operand,
                                            &region_gpa)) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailInvalid, kErrorInvalidOperand, length);
    }
    vcpu->vmxon_active = 1;
    vcpu->vmxon_gpa = region_gpa;
    vcpu->current_vmcs_gpa = ~0ULL;
    vcpu->l2_running = 0;
    if (!nested_internal::AdvanceNestedGeneration(vcpu)) {
        vcpu->vmxon_active = 0;
        vcpu->vmxon_gpa = 0;
        return nested_internal::GenerationExhausted(vcpu, length);
    }
    return nested_internal::MakeSuccess(NestedAction::ResumeL1, length);
}

NestedResult EmulateVmxoff(NestedVcpu* vcpu,
                           const VmxInstruction& instruction) {
    const u32 length = InstructionLength(instruction);
    if (vcpu->vmxon_active == 0) {
        return UndefinedInstruction(instruction);
    }
    if (vcpu->l2_running != 0) {
        return nested_internal::MakeResult(HvStatus::Busy,
                                           NestedAction::ResumeL1, 0U, length,
                                           0, 0);
    }
    vcpu->vmxon_active = 0;
    vcpu->l2_running = 0;
    vcpu->current_vmcs_gpa = ~0ULL;
    if (!nested_internal::AdvanceNestedGeneration(vcpu)) {
        return nested_internal::GenerationExhausted(vcpu, length);
    }
    return nested_internal::MakeSuccess(NestedAction::ResumeL1, length);
}

NestedVmcs12* AllocateVmcs(NestedVcpu* vcpu, u64 region_gpa) {
    NestedVmcs12* free_vmcs = nullptr;
    for (u32 index = 0; index < kNestedVmcsSlots; ++index) {
        NestedVmcs12* vmcs = &vcpu->vmcs[index];
        if (vmcs->allocated != 0 && vmcs->region_gpa == region_gpa) {
            return vmcs;
        }
        if (free_vmcs == nullptr && vmcs->allocated == 0) free_vmcs = vmcs;
    }
    if (free_vmcs == nullptr) return nullptr;
    *free_vmcs = {};
    free_vmcs->allocated = 1;
    free_vmcs->region_gpa = region_gpa;
    free_vmcs->revision =
        vcpu->capabilities.vmx_revision & kNestedVmxRevisionMask;
    free_vmcs->state = Vmcs12State::Clear;
    ++vcpu->vmcs_count;
    return free_vmcs;
}

NestedResult EmulateVmclear(NestedVcpu* vcpu,
                            const VmxInstruction& instruction) {
    const u32 length = InstructionLength(instruction);
    if (vcpu->l2_running != 0) {
        return nested_internal::MakeResult(HvStatus::Busy,
                                           NestedAction::ResumeL1, 0U, length,
                                           0, 0);
    }
    u64 region_gpa = 0;
    const auto region_status = nested_internal::CheckVmxRegion(
        vcpu, instruction.linear_operand, &region_gpa, false);
    if (region_status != nested_internal::VmxRegionStatus::Valid) {
        return nested_internal::MakeVmfailByCurrentVmcs(
            vcpu, region_status == nested_internal::VmxRegionStatus::VmxonPointer
                      ? kErrorVmclearVmxonPointer : kErrorVmclearInvalidAddress,
            length);
    }
    NestedVmcs12* vmcs = AllocateVmcs(vcpu, region_gpa);
    if (vmcs == nullptr) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::CapabilityMismatch, kErrorInvalidOperand, length);
    }
    vmcs->state = Vmcs12State::Clear;
    vmcs->active = 0;
    if (vcpu->current_vmcs_gpa == region_gpa) vcpu->current_vmcs_gpa = ~0ULL;
    return nested_internal::MakeSuccess(NestedAction::ResumeL1, length);
}

NestedResult EmulateVmptrld(NestedVcpu* vcpu,
                            const VmxInstruction& instruction) {
    const u32 length = InstructionLength(instruction);
    if (vcpu->l2_running != 0) {
        return nested_internal::MakeResult(HvStatus::Busy,
                                           NestedAction::ResumeL1, 0U, length,
                                           0, 0);
    }
    u64 region_gpa = 0;
    const auto region_status = nested_internal::CheckVmxRegion(
        vcpu, instruction.linear_operand, &region_gpa, true);
    if (region_status == nested_internal::VmxRegionStatus::VmxonPointer) {
        return nested_internal::MakeVmfailByCurrentVmcs(
            vcpu, kErrorVmptrldVmxonPointer, length);
    }
    if (region_status != nested_internal::VmxRegionStatus::Valid) {
        return nested_internal::MakeVmfailByCurrentVmcs(
            vcpu, region_status == nested_internal::VmxRegionStatus::InvalidRevision
                      ? kErrorVmptrldRevision : kErrorVmptrldInvalidAddress,
            length);
    }
    NestedVmcs12* vmcs = AllocateVmcs(vcpu, region_gpa);
    if (vmcs == nullptr) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::CapabilityMismatch, kErrorInvalidOperand, length);
    }
    vmcs->active = 1;
    vcpu->current_vmcs_gpa = region_gpa;
    return nested_internal::MakeSuccess(NestedAction::ResumeL1, length);
}

NestedResult EmulateVmptrst(NestedVcpu* vcpu,
                            const VmxInstruction& instruction) {
    const u32 length = InstructionLength(instruction);
    const u64 current = vcpu->current_vmcs_gpa;
    if ((instruction.flags & kInstructionOperandIsRegister) != 0) {
        return nested_internal::MakeSuccess(NestedAction::ResumeL1, length,
                                            current);
    }
    if (!nested_internal::IsLinearRangeCanonical(
            vcpu, instruction.destination, sizeof(current)) ||
        !nested_internal::WriteLinearU64(vcpu->memory, instruction.destination,
                                        current)) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailInvalid, kErrorInvalidOperand, length);
    }
    return nested_internal::MakeSuccess(NestedAction::ResumeL1, length);
}

NestedResult EmulateVmread(NestedVcpu* vcpu,
                           const VmxInstruction& instruction) {
    const u32 length = InstructionLength(instruction);
    if (nested_internal::CurrentVmcs(vcpu) == nullptr) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailInvalid, kErrorVmreadNoCurrent, length);
    }
    u64 value = 0;
    if (!ReadNestedVmcsField(vcpu, instruction.encoding, &value)) {
        return nested_internal::MakeVmfailByCurrentVmcs(
            vcpu, kErrorUnsupportedVmcsComponent, length);
    }
    if ((instruction.flags & kInstructionOperandIsRegister) != 0) {
        return nested_internal::MakeSuccess(NestedAction::ResumeL1, length,
                                            value);
    }
    if (!nested_internal::IsLinearRangeCanonical(
            vcpu, instruction.destination, sizeof(value)) ||
        !nested_internal::WriteLinearU64(vcpu->memory, instruction.destination,
                                        value)) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailInvalid, kErrorInvalidOperand, length);
    }
    return nested_internal::MakeSuccess(NestedAction::ResumeL1, length);
}

NestedResult EmulateVmwrite(NestedVcpu* vcpu,
                            const VmxInstruction& instruction) {
    const u32 length = InstructionLength(instruction);
    if (vcpu->l2_running != 0) {
        return nested_internal::MakeResult(HvStatus::Busy,
                                           NestedAction::ResumeL1, 0U, length,
                                           0, 0);
    }
    if (nested_internal::CurrentVmcs(vcpu) == nullptr) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailInvalid, kErrorVmwriteNoCurrent, length);
    }
    const nested_internal::FieldRule* rule =
        nested_internal::FindFieldRule(instruction.encoding);
    if (rule == nullptr) {
        return nested_internal::MakeVmfailByCurrentVmcs(
            vcpu, kErrorUnsupportedVmcsComponent, length);
    }
    if (rule->writable == 0) {
        return nested_internal::MakeVmfailByCurrentVmcs(
            vcpu, kErrorVmwriteReadOnlyVmcsComponent, length);
    }
    u64 value = instruction.source;
    if ((instruction.flags & kInstructionSourceIsMemory) != 0 &&
        (!nested_internal::IsLinearRangeCanonical(
             vcpu, instruction.linear_operand, sizeof(value)) ||
         !nested_internal::ReadLinear(
             vcpu->memory, instruction.linear_operand, &value, sizeof(value),
             static_cast<u32>(NestedMemoryAccess::Read)))) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailInvalid, kErrorInvalidOperand, length);
    }
    if (!nested_internal::WriteNestedVmcsFieldRaw(
            vcpu, instruction.encoding, value)) {
        return nested_internal::MakeVmfailByCurrentVmcs(
            vcpu, kErrorUnsupportedVmcsComponent, length);
    }
    return nested_internal::MakeSuccess(NestedAction::ResumeL1, length);
}

bool RequiresMsrTransfer(const NestedVcpu* vcpu) {
    const u32 counts[] = {kVmcsFieldVmentryMsrLoadCount,
                           kVmcsFieldExitMsrStoreCount,
                           kVmcsFieldExitMsrLoadCount};
    for (const u32 encoding : counts) {
        u64 count = 0;
        if (!ReadNestedVmcsField(vcpu, encoding, &count) || count != 0) return true;
    }
    return false;
}

NestedResult EmulateVmEntry(NestedVcpu* vcpu,
                            const VmxInstruction& instruction,
                            bool launch) {
    const u32 length = InstructionLength(instruction);
    NestedVmcs12* vmcs = nested_internal::CurrentVmcs(vcpu);
    if (vmcs == nullptr) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailInvalid,
            launch ? kErrorVmlaunchNonclear : kErrorVmresumeNonlaunched,
            length);
    }
    if (launch && vmcs->state != Vmcs12State::Clear) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailValid, kErrorVmlaunchNonclear, length);
    }
    if (!launch && vmcs->state != Vmcs12State::Launched) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailValid, kErrorVmresumeNonlaunched, length);
    }
    if ((vcpu->admission.flags &
         kNestedAdmissionDecisionManagementOnly) != 0) {
        return nested_internal::MakeResult(
            HvStatus::NestedUnavailable, NestedAction::VirtualUnsupported,
            0U, length, kRflagsCarry, 0);
    }
    if (RequiresMsrTransfer(vcpu)) {
        // list transfers need a separate virtual MSR bank before entry is safe
        return nested_internal::MakeResult(
            HvStatus::NestedUnavailable, NestedAction::VirtualUnsupported,
            0U, length, kRflagsCarry, 0);
    }
    const auto validation = nested_internal::ValidateEntryState(vcpu, *vmcs);
    if (vcpu->l2_running != 0 ||
        validation == nested_internal::EntryValidationStatus::InvalidControls ||
        validation == nested_internal::EntryValidationStatus::InvalidHost) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailValid,
            validation == nested_internal::EntryValidationStatus::InvalidHost
                ? kErrorVmEntryInvalidHost : kErrorVmEntryInvalidControl,
            length);
    }
    if (validation == nested_internal::EntryValidationStatus::InvalidGuest) {
        nested_internal::SetVmcsReadOnly(vmcs, kVmcsFieldExitReason,
                                         0x80000021U);
        nested_internal::SetVmcsReadOnly(vmcs, kVmcsFieldExitQualification, 0);
        u64 host_rip = 0;
        ReadNestedVmcsField(vcpu, kVmcsFieldHostRip, &host_rip);
        return nested_internal::MakeSuccess(NestedAction::ReflectVmexit, 0,
                                            host_rip);
    }
    vmcs->state = Vmcs12State::Launched;
    vcpu->l2_running = 1;
    return nested_internal::MakeSuccess(NestedAction::EnterL2, length);
}

NestedResult EmulateInvept(NestedVcpu* vcpu,
                           const VmxInstruction& instruction) {
    const u32 length = InstructionLength(instruction);
    if (!nested_internal::IsAdmissionFeatureGranted(
            vcpu, kVmxFeatureEpt | kVmxFeatureInvept,
            kVmxEptVpidCapInvept)) {
        return nested_internal::MakeResult(
            HvStatus::VirtualUnsupported, NestedAction::VirtualUnsupported,
            0U, length, 0, 0);
    }
    InveptDescriptor descriptor = {};
    const u64 type_capability = InveptTypeCapability(instruction.descriptor_type);
    if (!ReadDescriptor(*vcpu, instruction, &descriptor, sizeof(descriptor)) ||
        descriptor.reserved != 0 ||
        type_capability == 0 ||
        !nested_internal::IsAdmissionFeatureGranted(
            vcpu, kVmxFeatureEpt | kVmxFeatureInvept,
            kVmxEptVpidCapInvept | type_capability) ||
        (instruction.descriptor_type == kNestedInveptSingleContext &&
         !IsEptPointerValid(*vcpu, descriptor.ept_pointer))) {
        return nested_internal::MakeVmfailByCurrentVmcs(
            vcpu, kErrorInvalidationOperand, length);
    }
    return nested_internal::MakeSuccess(NestedAction::ResumeL1, length);
}

NestedResult EmulateInvvpid(NestedVcpu* vcpu,
                            const VmxInstruction& instruction) {
    const u32 length = InstructionLength(instruction);
    if (!nested_internal::IsAdmissionFeatureGranted(
            vcpu, kVmxFeatureVpid | kVmxFeatureInvvpid,
            kVmxEptVpidCapInvvpid)) {
        return nested_internal::MakeResult(
            HvStatus::VirtualUnsupported, NestedAction::VirtualUnsupported,
            0U, length, 0, 0);
    }
    InvvpidDescriptor descriptor = {};
    const u64 type_capability =
        InvvpidTypeCapability(instruction.descriptor_type);
    if (!ReadDescriptor(*vcpu, instruction, &descriptor,
                        sizeof(descriptor)) ||
        type_capability == 0 ||
        !nested_internal::IsAdmissionFeatureGranted(
            vcpu, kVmxFeatureVpid | kVmxFeatureInvvpid,
            kVmxEptVpidCapInvvpid | type_capability) ||
        !IsInvvpidDescriptorValid(*vcpu, descriptor,
                                  instruction.descriptor_type)) {
        return nested_internal::MakeVmfailByCurrentVmcs(
            vcpu, kErrorInvalidationOperand, length);
    }
    return nested_internal::MakeSuccess(NestedAction::ResumeL1, length);
}

NestedResult EmulateVmfunc(NestedVcpu* vcpu,
                           const VmxInstruction& instruction) {
    const u32 length = InstructionLength(instruction);
    if (!nested_internal::IsAdmissionFeatureGranted(
            vcpu, kVmxFeatureSecondaryControls, 0)) {
        return nested_internal::MakeResult(
            HvStatus::VirtualUnsupported, NestedAction::VirtualUnsupported,
            0U, length, 0, 0);
    }
    const NestedVmcs12* vmcs = nested_internal::CurrentVmcs(vcpu);
    u64 secondary = 0;
    if (vmcs == nullptr ||
        !ReadNestedVmcsField(vcpu, kVmcsFieldSecondaryControls, &secondary) ||
        (secondary & kNestedSecondaryEnableVmfunc) == 0) {
        return nested_internal::MakeResult(
            HvStatus::VirtualUnsupported, NestedAction::VirtualUnsupported,
            0U, length, 0, 0);
    }
    if (instruction.source != 0 ||
        instruction.descriptor_type >= vcpu->capabilities.eptp_list_entries) {
        return nested_internal::MakeVmfail(
            vcpu, HvStatus::VmfailValid, kErrorInvalidOperand, length);
    }
    vcpu->eptp_index = instruction.descriptor_type;
    return nested_internal::MakeSuccess(NestedAction::ResumeL1, length);
}

struct ReflectedExitAddresses {
    u64 linear;
    u64 physical;
};

bool NormalizeReflectedEptAddresses(const NestedVcpu& vcpu,
                                    const NestedExitRecord& record,
                                    ReflectedExitAddresses& addresses) {
    constexpr u32 basic_reason_and_entry_failure = 0x8000FFFFU;
    constexpr u64 gla_valid = 1ULL << 7U;
    const auto reason = static_cast<ExitReason>(
        record.reason & basic_reason_and_entry_failure);
    const bool ept_violation = reason == ExitReason::EptViolation;
    const bool has_gpa = ept_violation || reason == ExitReason::EptMisconfiguration;
    const bool has_gla = ept_violation && (record.qualification & gla_valid) != 0;
    addresses = {has_gla ? record.guest_linear : 0,
                 has_gpa ? record.guest_physical : 0};
    return nested_internal::IsCanonicalAddress(
               addresses.linear, vcpu.capabilities.linear_address_bits) &&
           nested_internal::IsPhysicalAddress(
               addresses.physical, vcpu.capabilities.max_physical_address_bits);
}

}  // namespace

bool IsVmxInstructionShapeValid(const VmxInstruction* instruction) {
    return instruction != nullptr &&
           (instruction->flags &
            ~(kInstructionOperandIsRegister | kDescriptorIsInline |
              kInstructionSourceIsMemory)) == 0 &&
           IsVmxInstructionShapeValidInternal(*instruction);
}

NestedResult DispatchNestedInstruction(NestedVcpu* vcpu,
                                       const VmxInstruction* instruction) {
    if (vcpu == nullptr || instruction == nullptr ||
        !InstructionIsValid(*instruction)) {
        if (instruction == nullptr) {
            return nested_internal::MakeResult(
                HvStatus::InvalidParameter, NestedAction::ResumeL1, 0U, 0U,
                0, 0);
        }
        return InvalidInstruction(*instruction);
    }
    const u32 length = InstructionLength(*instruction);
    // an unbound or blocked profile must not reach VMX emulation
    if (!IsNestedAdmissionActive(vcpu)) {
        return nested_internal::MakeResult(
            HvStatus::NestedUnavailable, NestedAction::VirtualUnsupported,
            0U, length, 0, 0);
    }
    if (instruction->opcode == VmxOpcode::Vmxon) {
        return EmulateVmxon(vcpu, *instruction);
    }
    if (instruction->opcode == VmxOpcode::Vmxoff) {
        if (vcpu->vmxon_active == 0) {
            return UndefinedInstruction(*instruction);
        }
        return EmulateVmxoff(vcpu, *instruction);
    }
    if (vcpu->vmxon_active == 0) {
        return UndefinedInstruction(*instruction);
    }

    switch (instruction->opcode) {
        case VmxOpcode::Vmclear:
            return EmulateVmclear(vcpu, *instruction);
        case VmxOpcode::Vmptrld:
            return EmulateVmptrld(vcpu, *instruction);
        case VmxOpcode::Vmptrst:
            return EmulateVmptrst(vcpu, *instruction);
        case VmxOpcode::Vmread:
            return EmulateVmread(vcpu, *instruction);
        case VmxOpcode::Vmwrite:
            return EmulateVmwrite(vcpu, *instruction);
        case VmxOpcode::Vmlaunch:
            return EmulateVmEntry(vcpu, *instruction, true);
        case VmxOpcode::Vmresume:
            return EmulateVmEntry(vcpu, *instruction, false);
        case VmxOpcode::Invept:
            return EmulateInvept(vcpu, *instruction);
        case VmxOpcode::Invvpid:
            return EmulateInvvpid(vcpu, *instruction);
        case VmxOpcode::Vmfunc:
            return EmulateVmfunc(vcpu, *instruction);
        case VmxOpcode::Vmcall:
            return nested_internal::MakeSuccess(NestedAction::ReflectVmexit,
                                                length, instruction->source);
        default:
            return UndefinedInstruction(*instruction);
    }
}

NestedResult ReflectNestedExit(NestedVcpu* vcpu,
                               const NestedExitRecord* exit_record) {
    if (vcpu == nullptr || exit_record == nullptr ||
        exit_record->version != kNestedModelVersion ||
        exit_record->size < sizeof(NestedExitRecord) ||
        exit_record->size > sizeof(NestedExitRecord) + 64U ||
        exit_record->instruction_length > 15U ||
        vcpu->l2_running == 0) {
        return nested_internal::MakeResult(
            HvStatus::InvalidParameter, NestedAction::QuarantineSession, 0U,
            0U, 0, 0);
    }
    if (!IsNestedAdmissionActive(vcpu)) {
        return nested_internal::MakeResult(
            HvStatus::NestedUnavailable, NestedAction::VirtualUnsupported,
            0U, exit_record->instruction_length, 0, 0);
    }
    NestedVmcs12* vmcs = nested_internal::CurrentVmcs(vcpu);
    if (vmcs == nullptr) {
        return nested_internal::MakeResult(
            HvStatus::RecoveryRequired, NestedAction::QuarantineSession, 0U,
            exit_record->instruction_length, 0, 0);
    }
    if (vcpu->generation == ~static_cast<u32>(0)) {
        return nested_internal::GenerationExhausted(
            vcpu, exit_record->instruction_length);
    }
    ReflectedExitAddresses addresses = {};
    if (!NormalizeReflectedEptAddresses(*vcpu, *exit_record, addresses)) {
        return nested_internal::MakeResult(
            HvStatus::InvalidParameter, NestedAction::QuarantineSession, 0U,
            0U, 0, 0);
    }
    nested_internal::SetVmcsReadOnly(vmcs, kVmcsFieldExitReason,
                                     exit_record->reason);
    nested_internal::SetVmcsReadOnly(vmcs, kVmcsFieldExitQualification,
                                     exit_record->qualification);
    nested_internal::SetVmcsReadOnly(vmcs, kVmcsFieldVmExitInstructionLength,
                                     exit_record->instruction_length);
    nested_internal::SetVmcsReadOnly(vmcs, kVmcsFieldGuestLinearAddress,
                                    addresses.linear);
    nested_internal::SetVmcsReadOnly(vmcs, kVmcsFieldGuestPhysicalAddress,
                                    addresses.physical);
    vcpu->l2_running = 0;
    if (!nested_internal::AdvanceNestedGeneration(vcpu)) {
        return nested_internal::GenerationExhausted(
            vcpu, exit_record->instruction_length);
    }
    return nested_internal::MakeSuccess(NestedAction::ReflectVmexit,
                                        exit_record->instruction_length);
}

}  // namespace knhv
