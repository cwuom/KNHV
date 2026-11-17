#include "knhv_vmx_decode.h"

namespace knhv {
namespace {

bool IsOperandFree(VmxOpcode opcode) {
    return opcode == VmxOpcode::Vmlaunch || opcode == VmxOpcode::Vmresume ||
           opcode == VmxOpcode::Vmxoff || opcode == VmxOpcode::Vmcall;
}

bool IsMemoryOnly(VmxOpcode opcode) {
    return opcode == VmxOpcode::Vmxon || opcode == VmxOpcode::Vmclear ||
           opcode == VmxOpcode::Vmptrld || opcode == VmxOpcode::Vmptrst ||
           opcode == VmxOpcode::Invept || opcode == VmxOpcode::Invvpid;
}

bool IsFieldInstruction(VmxOpcode opcode) {
    return opcode == VmxOpcode::Vmread || opcode == VmxOpcode::Vmwrite;
}

u32 NarrowOperand(u64 value, u32 unsupported_value) {
    // high bits must remain unsupported instead of aliasing a valid low value
    return value > 0xFFFFFFFFULL ? unsupported_value : static_cast<u32>(value);
}

VmxExitDecodeStatus DescribeAddress(const VmxExitDecodeInput& input,
                                    VmxExitOperandDetails* operand,
                                    u64* linear) {
    const u32 info = input.instruction_info;
    const u32 size = (info >> 7) & 7U;
    if (size != 1U && size != 2U) {
        return VmxExitDecodeStatus::UnsupportedAddressSize;
    }
    const u32 segment = (info >> 15) & 7U;
    if (segment > static_cast<u32>(VmxOperandSegment::Gs)) {
        return VmxExitDecodeStatus::InvalidMetadata;
    }
    u64 offset = input.exit_qualification;
    if ((info & (1U << 27)) == 0) {
        offset += input.gpr[(info >> 23) & 15U];
    }
    if ((info & (1U << 22)) == 0) {
        offset += input.gpr[(info >> 18) & 15U] << (info & 3U);
    }
    if (size == 1U) offset &= 0xFFFFFFFFULL;
    operand->memory_operand = true;
    operand->address_bits = size == 1U ? 32U : 64U;
    operand->segment = static_cast<VmxOperandSegment>(segment);
    u64 base = 0;
    if (operand->segment == VmxOperandSegment::Fs) base = input.guest_fs_base;
    if (operand->segment == VmxOperandSegment::Gs) base = input.guest_gs_base;
    *linear = base + offset;
    return VmxExitDecodeStatus::Success;
}

void DescribeRegister(const VmxExitDecodeInput& input,
                      VmxExitDecodedInstruction* decoded) {
    const u8 reg1 = static_cast<u8>((input.instruction_info >> 3) & 15U);
    decoded->model.flags = kInstructionOperandIsRegister;
    if (input.opcode == VmxOpcode::Vmread) {
        decoded->destination_register = reg1;
        decoded->writes_register = 1;
    } else {
        decoded->model.source = input.gpr[reg1];
    }
}

}  // namespace

VmxExitDecodeStatus ReadVmxExitMetadata(VmxExitDecodeInput* input,
                                       VmxExitMetadataReadFn read,
                                       void* context) {
    if (input == nullptr || read == nullptr) return VmxExitDecodeStatus::InvalidParameter;
    if (!IsOperandFree(input->opcode) && !IsMemoryOnly(input->opcode) &&
        !IsFieldInstruction(input->opcode)) {
        return VmxExitDecodeStatus::UnsupportedInstruction;
    }
    u64 cs_access_rights = 0;
    if (!read(context, VmxExitMetadataField::GuestCsAccessRights, &cs_access_rights)) {
        return VmxExitDecodeStatus::MetadataReadFailure;
    }
    VmxExitDecodeInput captured = *input;
    captured.guest_cs_access_rights = static_cast<u32>(cs_access_rights);
    captured.instruction_info = 0;
    captured.exit_qualification = 0;
    if (!IsOperandFree(input->opcode)) {
        u64 info = 0;
        if (!read(context, VmxExitMetadataField::InstructionInformation, &info)) {
            return VmxExitDecodeStatus::MetadataReadFailure;
        }
        captured.instruction_info = static_cast<u32>(info);
        const bool register_form = IsFieldInstruction(input->opcode) &&
                                   (info & (1ULL << 10)) != 0;
        if (!register_form &&
            !read(context, VmxExitMetadataField::ExitQualification,
                  &captured.exit_qualification)) {
            return VmxExitDecodeStatus::MetadataReadFailure;
        }
    }
    *input = captured;
    return VmxExitDecodeStatus::Success;
}

VmxExitDecodeStatus DecodeVmxExitInstruction(
    const VmxExitDecodeInput* input, VmxExitDecodedInstruction* decoded) {
    if (decoded == nullptr) return VmxExitDecodeStatus::InvalidParameter;
    *decoded = {};
    if (input == nullptr || input->instruction_length == 0 ||
        input->instruction_length > 15U) {
        return VmxExitDecodeStatus::InvalidParameter;
    }
    const bool field_instruction = IsFieldInstruction(input->opcode);
    const bool invalidation = input->opcode == VmxOpcode::Invept ||
                              input->opcode == VmxOpcode::Invvpid;
    if (!IsOperandFree(input->opcode) && !IsMemoryOnly(input->opcode) &&
        !field_instruction) return VmxExitDecodeStatus::UnsupportedInstruction;
    if ((input->guest_efer & (1ULL << 10)) == 0 ||
        (input->guest_cs_access_rights & (1U << 13)) == 0) {
        return VmxExitDecodeStatus::UnsupportedMode;
    }
    VmxExitDecodedInstruction result{};
    result.model.version = kNestedModelVersion;
    result.model.size = sizeof(result.model);
    result.model.opcode = input->opcode;
    result.model.instruction_length = input->instruction_length;
    if (IsOperandFree(input->opcode)) {
        if (input->opcode == VmxOpcode::Vmcall) result.model.source = input->gpr[0];
        *decoded = result;
        return VmxExitDecodeStatus::Success;
    }
    if (field_instruction || invalidation) {
        result.operand.register2_value = input->gpr[input->instruction_info >> 28];
    }
    if (field_instruction) {
        result.model.encoding = NarrowOperand(result.operand.register2_value,
                                                kVmxUnsupportedFieldEncoding);
    }
    if (invalidation) {
        result.model.descriptor_type = NarrowOperand(
            result.operand.register2_value, kVmxUnsupportedInvalidationType);
    }
    if ((input->instruction_info & (1U << 10)) != 0) {
        // tables 30-9 and 30-14 define bit ten as zero for memory-only exits
        if (!field_instruction) return VmxExitDecodeStatus::InvalidMetadata;
        DescribeRegister(*input, &result);
    } else {
        u64 linear = 0;
        const auto status = DescribeAddress(*input, &result.operand, &linear);
        if (status != VmxExitDecodeStatus::Success) return status;
        if (input->opcode == VmxOpcode::Vmread ||
            input->opcode == VmxOpcode::Vmptrst) {
            result.model.destination = linear;
        } else {
            result.model.linear_operand = linear;
        }
        if (input->opcode == VmxOpcode::Vmwrite) {
            result.model.flags = kInstructionSourceIsMemory;
        }
    }
    *decoded = result;
    return VmxExitDecodeStatus::Success;
}

}  // namespace knhv
