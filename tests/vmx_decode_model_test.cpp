#include "test_support.h"
#include "knhv_vmx_decode.h"

namespace knhv_tests {
namespace {

using Status = knhv::VmxExitDecodeStatus;
using Opcode = knhv::VmxOpcode;
using Segment = knhv::VmxOperandSegment;

knhv::VmxExitDecodeInput Input(Opcode opcode) {
    knhv::VmxExitDecodeInput input{};
    input.opcode = opcode;
    input.instruction_length = 4;
    input.instruction_info = 0x00418100;
    input.exit_qualification = ~0xFULL;
    input.guest_efer = 1ULL << 10;
    input.guest_cs_access_rights = 1U << 13;
    input.gpr[0] = 0x2000;
    input.gpr[10] = knhv::kVmcsFieldGuestRip;
    input.gpr[11] = 0xABC;
    return input;
}

void CheckInstructionFamilies(TestState& state) {
    knhv::VmxExitDecodedInstruction decoded{};
    for (const auto opcode : {Opcode::Vmlaunch, Opcode::Vmresume,
                              Opcode::Vmxoff}) {
        auto input = Input(opcode);
        input.instruction_info = 0xFFFFFFFFU;
        input.exit_qualification = ~0ULL;
        const auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
        Check(state, "VMX metadata decodes operand-free exits without info",
              status == Status::Success && decoded.model.opcode == opcode &&
              decoded.model.flags == 0 && decoded.model.source == 0 &&
              !decoded.operand.memory_operand &&
              knhv::IsVmxInstructionShapeValid(&decoded.model));
    }
    for (const auto opcode : {Opcode::Vmxon, Opcode::Vmclear,
                              Opcode::Vmptrld, Opcode::Vmptrst,
                              Opcode::Invept, Opcode::Invvpid}) {
        auto input = Input(opcode);
        input.instruction_info |= 10U << 28;
        input.gpr[10] = 1;
        const auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
        const auto address = opcode == Opcode::Vmptrst
            ? decoded.model.destination : decoded.model.linear_operand;
        Check(state, "VMX metadata identifies each memory-only instruction",
              status == Status::Success && decoded.model.opcode == opcode &&
              address == 0x1FF0 && decoded.operand.memory_operand &&
              decoded.operand.address_bits == 64 &&
              decoded.operand.segment == Segment::Ds &&
              knhv::IsVmxInstructionShapeValid(&decoded.model));
        if (opcode == Opcode::Invept || opcode == Opcode::Invvpid) {
            Check(state, "VMX metadata obtains invalidation type from Reg2",
                  decoded.model.descriptor_type == 1 &&
                  decoded.operand.register2_value == 1);
        }
    }
    for (const auto opcode : {Opcode::Vmread, Opcode::Vmwrite}) {
        auto input = Input(opcode);
        input.instruction_info = 0xA0000458;
        auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
        Check(state, "VMX metadata register forms distinguish Reg1 and Reg2",
              status == Status::Success && decoded.model.opcode == opcode &&
              decoded.model.encoding == knhv::kVmcsFieldGuestRip &&
              decoded.model.flags == knhv::kInstructionOperandIsRegister &&
              !decoded.operand.memory_operand &&
              knhv::IsVmxInstructionShapeValid(&decoded.model));
        Check(state, "VMX metadata preserves register source or destination",
              opcode == Opcode::Vmread
                  ? decoded.destination_register == 11 && decoded.writes_register
                  : decoded.model.source == 0xABC && !decoded.writes_register);
        input.instruction_info = 0xA0418100;
        status = knhv::DecodeVmxExitInstruction(&input, &decoded);
        Check(state, "VMX metadata memory forms select source or destination",
              status == Status::Success && decoded.operand.memory_operand &&
              decoded.model.encoding == knhv::kVmcsFieldGuestRip &&
              (opcode == Opcode::Vmread
                  ? decoded.model.destination == 0x1FF0 && decoded.model.flags == 0
                  : decoded.model.linear_operand == 0x1FF0 &&
                    decoded.model.flags == knhv::kInstructionSourceIsMemory) &&
              knhv::IsVmxInstructionShapeValid(&decoded.model));
    }
    auto input = Input(Opcode::Vmcall);
    input.instruction_info = 0xFFFFFFFFU;
    Check(state, "VMX metadata preserves the existing VMCALL payload adapter",
          knhv::DecodeVmxExitInstruction(&input, &decoded) == Status::Success &&
          decoded.model.source == 0x2000 && !decoded.operand.memory_operand);
}

void CheckAddressArithmetic(TestState& state) {
    auto input = Input(Opcode::Vmxon);
    knhv::VmxExitDecodedInstruction decoded{};
    input.instruction_info = (2U << 7) | (3U << 15) | (1U << 18) | 3U;
    input.gpr[0] = 0x1000;
    input.gpr[1] = 0x20;
    input.exit_qualification = ~7ULL;
    auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata adds signed displacement and scaled index",
          status == Status::Success && decoded.model.linear_operand == 0x10F8);
    input.instruction_info = (2U << 7) | (3U << 15) | (9U << 18) |
                             (1U << 27) | 2U;
    input.gpr[9] = 0x30;
    input.exit_qualification = 0x10;
    status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata supports index-only extended registers",
          status == Status::Success && decoded.model.linear_operand == 0xD0);
    input.instruction_info = (2U << 7) | (3U << 15) | (15U << 23) |
                             (15U << 18) | (1U << 22) | 3U;
    input.gpr[15] = 0x12345;
    input.exit_qualification = 7;
    status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata ignores undefined index and scale fields",
          status == Status::Success && decoded.model.linear_operand == 0x1234C);
    input.instruction_info |= 1U << 27;
    input.exit_qualification = 0x40001020;
    status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata never adds RIP twice to RIP-relative qualification",
          status == Status::Success &&
          decoded.model.linear_operand == 0x40001020);
    input.instruction_info = (2U << 7) | (3U << 15) | (1U << 18) | 3U;
    input.gpr[0] = ~7ULL;
    input.gpr[1] = 2;
    input.exit_qualification = 0x10;
    status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata address formation wraps at 64 bits",
          status == Status::Success && decoded.model.linear_operand == 0x18);
    input.instruction_info = (1U << 7) | (3U << 15) | (1U << 18) | 2U;
    input.gpr[0] = 0x1FFFFFFF0;
    input.gpr[1] = 0x10;
    input.exit_qualification = 0x12345678FFFFFFE0ULL;
    status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata truncates 32-bit addresses and undefined high bits",
          status == Status::Success && decoded.model.linear_operand == 0x10 &&
          decoded.operand.address_bits == 32);
    input.instruction_info = (input.instruction_info & ~(7U << 15)) | (4U << 15);
    input.guest_fs_base = 0x100000000;
    status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata adds FS base after address-size truncation",
          status == Status::Success &&
          decoded.model.linear_operand == 0x100000010ULL);
    input = Input(Opcode::Vmxon);
    input.instruction_info = (2U << 7) | (3U << 15) | (4U << 23) | (1U << 22);
    input.gpr[4] = 0x9000;
    input.exit_qualification = 8;
    status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata uses the guest RSP register slot",
          status == Status::Success && decoded.model.linear_operand == 0x9008);
}

void CheckSegmentsAndUndefined(TestState& state) {
    auto input = Input(Opcode::Vmxon);
    input.guest_fs_base = 0x70000000;
    input.guest_gs_base = 0xFFFF800000000000ULL;
    input.exit_qualification = 0x20;
    const knhv::u64 expected[] = {0x20, 0x20, 0x20, 0x20,
                                 0x70000020, 0xFFFF800000000020ULL};
    knhv::VmxExitDecodedInstruction decoded{};
    for (knhv::u32 segment = 0; segment < 6; ++segment) {
        input.instruction_info = (2U << 7) | (segment << 15) |
                                 (1U << 22) | (1U << 27);
        const auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
        Check(state, "VMX metadata supports all six 64-bit segment selections",
              status == Status::Success &&
              decoded.model.linear_operand == expected[segment] &&
              decoded.operand.segment == static_cast<Segment>(segment));
    }
    input.instruction_info = (2U << 7) | (2U << 15) | (1U << 22) | (1U << 27);
    input.exit_qualification = 0x0000800000000000ULL;
    auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata preserves SS and noncanonical address for evaluation",
          status == Status::Success && decoded.operand.segment == Segment::Ss &&
          decoded.model.linear_operand == 0x0000800000000000ULL);
    input = Input(Opcode::Vmread);
    input.instruction_info = 0xFFFFFFFFU;
    input.gpr[15] = knhv::kVmcsFieldGuestRip;
    status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata ignores undefined memory fields in register form",
          status == Status::Success && decoded.destination_register == 15 &&
          decoded.model.encoding == knhv::kVmcsFieldGuestRip);
}

void CheckWideOperands(TestState& state) {
    knhv::VmxExitDecodedInstruction decoded{};
    for (const auto opcode : {Opcode::Vmread, Opcode::Vmwrite,
                              Opcode::Invept, Opcode::Invvpid}) {
        auto input = Input(opcode);
        input.instruction_info = (opcode == Opcode::Vmread ||
                                  opcode == Opcode::Vmwrite)
            ? 0xA0000458 : 0xA0418100;
        const bool field = opcode == Opcode::Vmread || opcode == Opcode::Vmwrite;
        input.gpr[10] = field ? 0x10000681EULL : 0x100000001ULL;
        const auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
        Check(state, "VMX metadata preserves full Reg2 and never aliases high bits",
              status == Status::Success &&
              decoded.operand.register2_value == input.gpr[10] &&
              (field ? decoded.model.encoding == 0xFFFFFFFFU
                     : decoded.model.descriptor_type == 0xFFFFFFFFU));
    }
    knhv::NestedVcpu vcpu{};
    knhv::InitializeNestedVcpu(&vcpu, nullptr, nullptr);
    knhv::NestedAdmissionDecision admission{};
    const bool admitted = knhv::BuildSyntheticNestedAdmission(1, &admission) &&
                           knhv::BindNestedAdmission(&vcpu, &admission);
    vcpu.vmxon_active = 1;
    vcpu.vmxe_enabled = 1;
    vcpu.current_vmcs_gpa = 0x2000;
    vcpu.vmcs_count = 1;
    vcpu.vmcs[0].allocated = 1;
    vcpu.vmcs[0].region_gpa = 0x2000;
    vcpu.vmcs[0].state = knhv::Vmcs12State::Clear;
    vcpu.vmcs[0].active = 1;
    auto input = Input(Opcode::Vmwrite);
    input.instruction_info = 0xA0000458;
    auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    auto result = knhv::DispatchNestedInstruction(&vcpu, &decoded.model);
    Check(state, "VMX metadata legal field operands keep register VMWRITE behavior",
          admitted && status == Status::Success &&
          result.status == knhv::HvStatus::Success);
    input.gpr[10] = 0x10000681EULL;
    status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    result = knhv::DispatchNestedInstruction(&vcpu, &decoded.model);
    knhv::u64 value = 0;
    Check(state, "VMX metadata high field bits produce VMfail without field mutation",
          status == Status::Success && result.status == knhv::HvStatus::VmfailValid &&
          result.instruction_error == 12 &&
          knhv::ReadNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestRip, &value) &&
          value == 0xABC);
}

void CheckInvalidMetadata(TestState& state) {
    auto input = Input(Opcode::Vmxon);
    knhv::VmxExitDecodedInstruction decoded{};
    Check(state, "VMX metadata rejects null input",
          knhv::DecodeVmxExitInstruction(nullptr, &decoded) ==
              Status::InvalidParameter);
    Check(state, "VMX metadata rejects null output",
          knhv::DecodeVmxExitInstruction(&input, nullptr) ==
              Status::InvalidParameter);
    for (const auto length : {0U, 16U}) {
        input.instruction_length = length;
        Check(state, "VMX metadata rejects impossible instruction lengths",
              knhv::DecodeVmxExitInstruction(&input, &decoded) ==
                  Status::InvalidParameter);
    }
    input = Input(Opcode::Vmfunc);
    Check(state, "VMX metadata refuses an unhandled exit family",
          knhv::DecodeVmxExitInstruction(&input, &decoded) ==
              Status::UnsupportedInstruction);
    input = Input(Opcode::Vmxon);
    input.guest_efer = 0;
    Check(state, "VMX metadata refuses legacy operand semantics",
          knhv::DecodeVmxExitInstruction(&input, &decoded) == Status::UnsupportedMode);
    input = Input(Opcode::Vmxon);
    input.guest_cs_access_rights = 0;
    Check(state, "VMX metadata refuses compatibility mode",
          knhv::DecodeVmxExitInstruction(&input, &decoded) == Status::UnsupportedMode);
    input = Input(Opcode::Vmxon);
    for (const auto size : {0U, 3U, 7U}) {
        input.instruction_info = (0x00418100U & ~(7U << 7)) | (size << 7);
        Check(state, "VMX metadata rejects unsupported memory address sizes",
              knhv::DecodeVmxExitInstruction(&input, &decoded) ==
                  Status::UnsupportedAddressSize);
    }
    input = Input(Opcode::Vmxon);
    input.instruction_info |= 1U << 10;
    Check(state, "VMX metadata rejects register form on memory-only instructions",
          knhv::DecodeVmxExitInstruction(&input, &decoded) == Status::InvalidMetadata);
    for (const auto segment : {6U, 7U}) {
        input = Input(Opcode::Vmxon);
        input.instruction_info = (input.instruction_info & ~(7U << 15)) |
                                 (segment << 15);
        Check(state, "VMX metadata rejects undefined segment encodings",
              knhv::DecodeVmxExitInstruction(&input, &decoded) ==
                  Status::InvalidMetadata);
    }
    decoded.model.source = 0xBAD;
    input.instruction_length = 0;
    knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata failure clears a previous decoded result",
          decoded.model.source == 0 && decoded.model.size == 0 &&
          !decoded.operand.memory_operand && decoded.writes_register == 0);
}

void CheckUndefinedFieldsAndRegisters(TestState& state) {
    knhv::VmxExitDecodedInstruction decoded{};
    for (const auto opcode : {Opcode::Vmxon, Opcode::Vmclear,
                              Opcode::Vmptrld, Opcode::Vmptrst,
                              Opcode::Invept, Opcode::Invvpid}) {
        auto input = Input(opcode);
        input.instruction_info |= (0x1FU << 2) | (0xFU << 11) |
                                  (0xFU << 18) | 3U;
        if (opcode != Opcode::Invept && opcode != Opcode::Invvpid) {
            input.instruction_info |= 0xFU << 28;
        }
        const auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
        const auto address = opcode == Opcode::Vmptrst
            ? decoded.model.destination : decoded.model.linear_operand;
        Check(state, "VMX metadata ignores every undefined memory-only bit field",
              status == Status::Success && address == 0x1FF0 &&
              decoded.model.opcode == opcode);
    }
    for (knhv::u32 reg1 = 0; reg1 < 16; ++reg1) {
        auto input = Input(Opcode::Vmwrite);
        const knhv::u32 reg2 = (reg1 + 7U) & 15U;
        for (knhv::u32 reg = 0; reg < 16; ++reg) input.gpr[reg] = 0x100U + reg;
        input.instruction_info = (reg2 << 28) | (1U << 10) | (reg1 << 3);
        const auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
        Check(state, "VMX metadata selects all sixteen operand registers",
              status == Status::Success && decoded.model.source == 0x100U + reg1 &&
              decoded.model.encoding == 0x100U + reg2 &&
              decoded.operand.register2_value == 0x100U + reg2);
    }
    auto input = Input(Opcode::Vmwrite);
    input.instruction_info = 0xA0000420;
    input.gpr[4] = 0xFFFFFFFF12345678ULL;
    auto status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata preserves a full 64-bit register source",
          status == Status::Success &&
          decoded.model.source == 0xFFFFFFFF12345678ULL);
    input = Input(Opcode::Vmxon);
    input.instruction_info = (2U << 7) | (4U << 15) | (1U << 22) | (1U << 27);
    input.exit_qualification = 0x20;
    input.guest_fs_base = ~0xFULL;
    status = knhv::DecodeVmxExitInstruction(&input, &decoded);
    Check(state, "VMX metadata segment-base addition wraps without invented fault",
          status == Status::Success && decoded.model.linear_operand == 0x10);
}

struct MetadataSource {
    knhv::u32 info = 0x00418100;
    knhv::u64 qualification = 0x10;
    knhv::u32 fail_call = 99;
    knhv::u32 calls = 0;
    knhv::VmxExitMetadataField fields[3]{};
};

bool ReadMetadata(void* context, knhv::VmxExitMetadataField field,
                  knhv::u64* value) {
    auto* source = static_cast<MetadataSource*>(context);
    if (source == nullptr || value == nullptr || source->calls >= 3) return false;
    const auto call = source->calls++;
    source->fields[call] = field;
    if (call == source->fail_call) return false;
    switch (field) {
        case knhv::VmxExitMetadataField::GuestCsAccessRights:
            *value = 1U << 13; return true;
        case knhv::VmxExitMetadataField::InstructionInformation:
            *value = source->info; return true;
        case knhv::VmxExitMetadataField::ExitQualification:
            *value = source->qualification; return true;
        default: return false;
    }
}

void CheckMetadataCapture(TestState& state) {
    using Field = knhv::VmxExitMetadataField;
    for (const auto opcode : {Opcode::Vmlaunch, Opcode::Vmresume,
                              Opcode::Vmxoff, Opcode::Vmcall}) {
        auto input = Input(opcode);
        MetadataSource source;
        source.fail_call = 1;
        const auto status = knhv::ReadVmxExitMetadata(&input, ReadMetadata, &source);
        Check(state, "VMX metadata operand-free capture never reads undefined info",
              status == Status::Success && source.calls == 1 &&
              source.fields[0] == Field::GuestCsAccessRights &&
              input.instruction_info == 0 && input.exit_qualification == 0);
    }
    for (const auto opcode : {Opcode::Vmread, Opcode::Vmwrite}) {
        auto input = Input(opcode);
        MetadataSource source;
        source.info = 0xA0000458;
        source.fail_call = 2;
        const auto status = knhv::ReadVmxExitMetadata(&input, ReadMetadata, &source);
        Check(state, "VMX metadata register capture never reads qualification",
              status == Status::Success && source.calls == 2 &&
              source.fields[1] == Field::InstructionInformation &&
              input.exit_qualification == 0 && input.instruction_info == 0xA0000458);
    }
    auto input = Input(Opcode::Vmxon);
    MetadataSource source;
    auto status = knhv::ReadVmxExitMetadata(&input, ReadMetadata, &source);
    knhv::VmxExitDecodedInstruction decoded{};
    Check(state, "VMX metadata memory capture feeds the pure decoder",
          status == Status::Success && source.calls == 3 &&
          source.fields[2] == Field::ExitQualification &&
          knhv::DecodeVmxExitInstruction(&input, &decoded) == Status::Success &&
          decoded.model.linear_operand == 0x2010);
    for (knhv::u32 failure = 0; failure < 3; ++failure) {
        source = {};
        source.fail_call = failure;
        input = Input(Opcode::Vmxon);
        input.instruction_info = 0xDEAD;
        input.exit_qualification = 0xABCD;
        input.guest_cs_access_rights = 0x1234;
        status = knhv::ReadVmxExitMetadata(&input, ReadMetadata, &source);
        Check(state, "VMX metadata read failure stops capture without partial commit",
              status == Status::MetadataReadFailure && source.calls == failure + 1 &&
              input.instruction_info == 0xDEAD && input.exit_qualification == 0xABCD &&
              input.guest_cs_access_rights == 0x1234);
    }
    Check(state, "VMX metadata capture rejects a missing reader",
          knhv::ReadVmxExitMetadata(&input, nullptr, &source) ==
              Status::InvalidParameter);
    Check(state, "VMX metadata capture rejects a null input",
          knhv::ReadVmxExitMetadata(nullptr, ReadMetadata, &source) ==
              Status::InvalidParameter);
    input.opcode = Opcode::Vmfunc;
    source = {};
    Check(state, "VMX metadata capture rejects unknown families before any read",
          knhv::ReadVmxExitMetadata(&input, ReadMetadata, &source) ==
              Status::UnsupportedInstruction && source.calls == 0);
}

}  // namespace

void RunVmxDecodeModelContract(TestState& state) {
    CheckInstructionFamilies(state);
    CheckAddressArithmetic(state);
    CheckSegmentsAndUndefined(state);
    CheckWideOperands(state);
    CheckInvalidMetadata(state);
    CheckUndefinedFieldsAndRegisters(state);
    CheckMetadataCapture(state);
}

}  // namespace knhv_tests
