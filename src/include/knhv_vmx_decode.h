#pragma once

#include "knhv_nested.h"

namespace knhv {

constexpr u32 kVmxUnsupportedFieldEncoding = 0xFFFFFFFFU;
constexpr u32 kVmxUnsupportedInvalidationType = 0xFFFFFFFFU;

enum class VmxExitDecodeStatus : u32 {
    Success,
    InvalidParameter,
    UnsupportedInstruction,
    UnsupportedMode,
    UnsupportedAddressSize,
    InvalidMetadata,
    MetadataReadFailure,
};

enum class VmxOperandSegment : u32 { Es, Cs, Ss, Ds, Fs, Gs };

enum class VmxExitMetadataField : u32 {
    GuestCsAccessRights,
    InstructionInformation,
    ExitQualification,
};

using VmxExitMetadataReadFn = bool (*)(void* context,
                                      VmxExitMetadataField field, u64* value);

struct VmxExitDecodeInput {
    VmxOpcode opcode;
    u32 instruction_length;
    u32 instruction_info;
    u64 exit_qualification;
    // architectural register numbering places guest RSP in slot four
    u64 gpr[16];
    u64 guest_efer;
    u32 guest_cs_access_rights;
    u64 guest_fs_base;
    u64 guest_gs_base;
};

struct VmxExitOperandDetails {
    u64 register2_value;
    u32 address_bits;
    VmxOperandSegment segment;
    bool memory_operand;
};

struct VmxExitDecodedInstruction {
    VmxInstruction model;
    VmxExitOperandDetails operand;
    u8 destination_register;
    u8 writes_register;
};

// this decodes a 64-bit guest snapshot without fetching instruction bytes
// qualification already includes next RIP for RIP-relative memory operands
// address formation wraps; canonical and operand faults belong to evaluation
// no guest memory, privilege, VMX admission or instruction completion is applied
VmxExitDecodeStatus DecodeVmxExitInstruction(
    const VmxExitDecodeInput* input, VmxExitDecodedInstruction* decoded);

// only a complete capture updates input; a reader failure belongs to L0
// undefined information and unused qualification fields are never read
VmxExitDecodeStatus ReadVmxExitMetadata(VmxExitDecodeInput* input,
                                       VmxExitMetadataReadFn read,
                                       void* context);

}  // namespace knhv
