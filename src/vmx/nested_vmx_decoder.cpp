#include "nested_vmx_internal.h"

namespace knhv_native {
namespace {

bool DecodeOpcode(u32 reason, knhv::VmxOpcode* opcode) {
    if (opcode == nullptr) return false;
    switch (reason) {
        case VM_EXIT_REASON_VMXON: *opcode = knhv::VmxOpcode::Vmxon; break;
        case VM_EXIT_REASON_VMXOFF: *opcode = knhv::VmxOpcode::Vmxoff; break;
        case VM_EXIT_REASON_VMCLEAR: *opcode = knhv::VmxOpcode::Vmclear; break;
        case VM_EXIT_REASON_VMPTRLD: *opcode = knhv::VmxOpcode::Vmptrld; break;
        case VM_EXIT_REASON_VMPTRST: *opcode = knhv::VmxOpcode::Vmptrst; break;
        case VM_EXIT_REASON_VMREAD: *opcode = knhv::VmxOpcode::Vmread; break;
        case VM_EXIT_REASON_VMWRITE: *opcode = knhv::VmxOpcode::Vmwrite; break;
        case VM_EXIT_REASON_VMLAUNCH: *opcode = knhv::VmxOpcode::Vmlaunch; break;
        case VM_EXIT_REASON_VMRESUME: *opcode = knhv::VmxOpcode::Vmresume; break;
        case VM_EXIT_REASON_INVEPT: *opcode = knhv::VmxOpcode::Invept; break;
        case VM_EXIT_REASON_INVVPID: *opcode = knhv::VmxOpcode::Invvpid; break;
        case VM_EXIT_REASON_VMCALL: *opcode = knhv::VmxOpcode::Vmcall; break;
        default: return false;
    }
    return true;
}

void SnapshotRegisters(const GuestContext& context,
                       knhv::VmxExitDecodeInput* input) {
    const u64 registers[16] = {
        context.Rax, context.Rcx, context.Rdx, context.Rbx,
        context.GuestRsp, context.Rbp, context.Rsi, context.Rdi,
        context.R8, context.R9, context.R10, context.R11,
        context.R12, context.R13, context.R14, context.R15};
    for (u32 index = 0; index < 16U; ++index) {
        input->gpr[index] = registers[index];
    }
    input->guest_efer = context.GuestEfer;
    input->guest_fs_base = context.GuestFsBase;
    input->guest_gs_base = context.GuestGsBase;
}

bool ReadMetadata(void*, knhv::VmxExitMetadataField field, u64* value) {
    switch (field) {
        case knhv::VmxExitMetadataField::GuestCsAccessRights:
            return VmReadChecked(GUEST_CS_AR_BYTES, value);
        case knhv::VmxExitMetadataField::InstructionInformation:
            return VmReadChecked(VM_EXIT_INSTRUCTION_INFO, value);
        case knhv::VmxExitMetadataField::ExitQualification:
            return VmReadChecked(EXIT_QUALIFICATION, value);
        default: return false;
    }
}

}  // namespace

bool DecodeInstruction(const GuestContext* context, u32 exit_length,
                       u32 exit_reason, DecodedInstruction* decoded) {
    if (decoded == nullptr) return false;
    *decoded = {};
    if (context == nullptr || exit_length == 0 || exit_length > 15U) return false;
    knhv::VmxExitDecodeInput input{};
    if (!DecodeOpcode(exit_reason, &input.opcode)) return false;
    input.instruction_length = exit_length;
    SnapshotRegisters(*context, &input);
    const auto read_status = knhv::ReadVmxExitMetadata(&input, ReadMetadata, nullptr);
    if (read_status != knhv::VmxExitDecodeStatus::Success) {
        decoded->metadata_read_failed =
            read_status == knhv::VmxExitDecodeStatus::MetadataReadFailure;
        return false;
    }
    knhv::VmxExitDecodedInstruction result{};
    if (knhv::DecodeVmxExitInstruction(&input, &result) !=
        knhv::VmxExitDecodeStatus::Success) return false;
    decoded->model = result.model;
    decoded->destination_register = result.destination_register;
    decoded->writes_register = result.writes_register;
    decoded->operand = result.operand;
    return true;
}

}  // namespace knhv_native
