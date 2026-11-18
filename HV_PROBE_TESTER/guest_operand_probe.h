#pragma once

#include "knhv_nested.h"

namespace knhv::probe {

struct GuestOperandProbeResult {
    bool page_end_roundtrip;
    bool split_rejected;
    bool page_end_preserved;
};

inline VmxInstruction MakeInstruction(VmxOpcode opcode) {
    VmxInstruction instruction = {};
    instruction.version = kNestedModelVersion;
    instruction.size = static_cast<u32>(sizeof(instruction));
    instruction.instruction_length = 3U;
    instruction.opcode = opcode;
    return instruction;
}

template <typename Send>
GuestOperandProbeResult CheckGuestOperands(Send&& send, u64 guest_bytes,
                                           u64 expected_vmcs_gpa) {
    GuestOperandProbeResult checks = {};
    if (guest_bytes == 0 || guest_bytes % kNestedPageSize != 0) return checks;
    const u64 tail = guest_bytes - sizeof(u64);
    NestedResult result = {};
    const auto invoke = [&](const VmxInstruction& instruction, HvStatus status) {
        return send(instruction, result) && result.status == status &&
               result.action == NestedAction::ResumeL1;
    };
    const auto read_tail = [&] {
        // use the VMCS scratch field to observe memory through the existing ABI
        auto write = MakeInstruction(VmxOpcode::Vmwrite);
        write.flags = kInstructionSourceIsMemory;
        write.encoding = kVmcsFieldGuestRip;
        write.linear_operand = tail;
        auto read = MakeInstruction(VmxOpcode::Vmread);
        read.flags = kInstructionOperandIsRegister;
        read.encoding = write.encoding;
        return invoke(write, HvStatus::Success) &&
               invoke(read, HvStatus::Success) && result.value == expected_vmcs_gpa;
    };

    auto store = MakeInstruction(VmxOpcode::Vmptrst);
    store.destination = tail;
    checks.page_end_roundtrip = invoke(store, HvStatus::Success) && read_tail();
    if (!checks.page_end_roundtrip) return checks;

    store.destination = guest_bytes - sizeof(u32);
    constexpr u64 vmx_flags = (1ULL << 0) | (1ULL << 6);
    checks.split_rejected = invoke(store, HvStatus::VmfailInvalid) &&
                            (result.rflags & vmx_flags) == 1U;
    if (checks.split_rejected) checks.page_end_preserved = read_tail();
    return checks;
}

}  // namespace knhv::probe
