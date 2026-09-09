#include "nested_vmx_internal.h"

namespace knhv_native {
namespace {

using s8 = __int8;
using s32 = __int32;
using s64 = __int64;

struct PrefixState {
    u32 count;
    bool operand_override;
    bool address_override;
    bool rep;
    bool lock;
    bool segment;
    bool rex;
    u8 rex_r;
    u8 rex_x;
    u8 rex_b;
};

struct OperandState {
    u8 reg;
    u8 rm;
    bool register_form;
    bool rip_relative;
    u64 address;
    u32 next;
};

bool ReadCode(const GuestContext* context, u8* bytes, u32 length) {
    if (context == nullptr || bytes == nullptr || length == 0 ||
        length > 15U || !IsCanonical(context->GuestRip)) {
        return false;
    }
    const u64 last = static_cast<u64>(length - 1U);
    if (context->GuestRip > ~0ULL - last ||
        !IsCanonical(context->GuestRip + last)) {
        return false;
    }
    __try {
        RtlCopyMemory(bytes, reinterpret_cast<const void*>(context->GuestRip),
                      length);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return true;
}

u64 ReadRegister(const GuestContext* context, u8 index) {
    if (context == nullptr) return 0;
    switch (index) {
        case 0: return context->Rax;
        case 1: return context->Rcx;
        case 2: return context->Rdx;
        case 3: return context->Rbx;
        case 4: return context->GuestRsp;
        case 5: return context->Rbp;
        case 6: return context->Rsi;
        case 7: return context->Rdi;
        case 8: return context->R8;
        case 9: return context->R9;
        case 10: return context->R10;
        case 11: return context->R11;
        case 12: return context->R12;
        case 13: return context->R13;
        case 14: return context->R14;
        case 15: return context->R15;
        default: return 0;
    }
}

bool IsLegacyPrefix(u8 value) {
    switch (value) {
        case 0x2E:
        case 0x36:
        case 0x3E:
        case 0x26:
        case 0x64:
        case 0x65:
        case 0x66:
        case 0x67:
        case 0xF0:
        case 0xF2:
        case 0xF3:
            return true;
        default:
            return false;
    }
}

bool ParsePrefixes(const u8* bytes, u32 length, PrefixState* state) {
    if (bytes == nullptr || state == nullptr || length == 0) return false;
    *state = {};
    u32 offset = 0;
    while (offset < length) {
        const u8 value = bytes[offset];
        if (IsLegacyPrefix(value)) {
            switch (value) {
                case 0x66: state->operand_override = true; break;
                case 0x67: state->address_override = true; break;
                case 0xF2:
                case 0xF3: state->rep = true; break;
                case 0xF0: state->lock = true; break;
                default: state->segment = true; break;
            }
            ++offset;
            continue;
        }
        if (value >= 0x40 && value <= 0x4F) {
            state->rex = true;
            state->rex_r = static_cast<u8>((value >> 2) & 1U);
            state->rex_x = static_cast<u8>((value >> 1) & 1U);
            state->rex_b = static_cast<u8>(value & 1U);
            ++offset;
            continue;
        }
        break;
    }
    state->count = offset;
    return offset < length;
}

bool ReadDisp8(const u8* bytes, u32 length, u32* offset, s64* displacement) {
    if (bytes == nullptr || offset == nullptr || displacement == nullptr ||
        *offset >= length) {
        return false;
    }
    *displacement = static_cast<s8>(bytes[*offset]);
    ++*offset;
    return true;
}

bool ReadDisp32(const u8* bytes, u32 length, u32* offset, s64* displacement) {
    if (bytes == nullptr || offset == nullptr || displacement == nullptr ||
        length < sizeof(u32) || *offset > length - sizeof(u32)) {
        return false;
    }
    u32 value = 0;
    RtlCopyMemory(&value, bytes + *offset, sizeof(value));
    *displacement = static_cast<s32>(value);
    *offset += sizeof(value);
    return true;
}

bool AddSigned(u64 base, s64 displacement, u64* result) {
    if (result == nullptr) return false;
    if (displacement >= 0) {
        const u64 add = static_cast<u64>(displacement);
        if (base > ~0ULL - add) return false;
        *result = base + add;
        return true;
    }
    const u64 subtract = static_cast<u64>(-(displacement + 1)) + 1ULL;
    if (base < subtract) return false;
    *result = base - subtract;
    return true;
}

bool ParseModRm(const u8* bytes, u32 length, u32 offset,
                const PrefixState& prefixes, const GuestContext* context,
                u32 instruction_length, OperandState* operand) {
    if (bytes == nullptr || context == nullptr || operand == nullptr ||
        offset >= length || prefixes.address_override) {
        return false;
    }
    const u8 modrm = bytes[offset++];
    const u8 mod = static_cast<u8>(modrm >> 6);
    const u8 reg = static_cast<u8>(((modrm >> 3) & 7U) |
                                   (prefixes.rex_r << 3));
    const u8 rm_low = static_cast<u8>(modrm & 7U);
    const u8 rm = static_cast<u8>(rm_low | (prefixes.rex_b << 3));
    operand->reg = reg;
    operand->rm = rm;
    operand->register_form = mod == 3;
    operand->rip_relative = false;
    operand->address = 0;
    if (operand->register_form) {
        operand->next = offset;
        return true;
    }

    bool has_base = true;
    u8 base_register = rm;
    bool has_index = false;
    u8 index_register = 0;
    u32 scale = 1;
    if (rm_low == 4) {
        if (offset >= length) return false;
        const u8 sib = bytes[offset++];
        const u8 index_low = static_cast<u8>((sib >> 3) & 7U);
        const u8 base_low = static_cast<u8>(sib & 7U);
        scale = 1U << ((sib >> 6) & 3U);
        has_index = index_low != 4 || prefixes.rex_x != 0;
        index_register = static_cast<u8>(index_low | (prefixes.rex_x << 3));
        base_register = static_cast<u8>(base_low | (prefixes.rex_b << 3));
        has_base = !(base_low == 5 && mod == 0 && prefixes.rex_b == 0);
    } else if (rm_low == 5 && mod == 0 && prefixes.rex_b == 0) {
        has_base = false;
        operand->rip_relative = true;
    }

    s64 displacement = 0;
    if (mod == 1 && !ReadDisp8(bytes, length, &offset, &displacement)) {
        return false;
    }
    if (mod == 2 && !ReadDisp32(bytes, length, &offset, &displacement)) {
        return false;
    }
    if (mod == 0 && !has_base && !operand->rip_relative &&
        !ReadDisp32(bytes, length, &offset, &displacement)) {
        return false;
    }
    u64 address = 0;
    if (operand->rip_relative) {
        u64 next_rip = 0;
        if (!AddSigned(context->GuestRip,
                       static_cast<s64>(instruction_length), &next_rip) ||
            !IsCanonical(next_rip) ||
            !AddSigned(next_rip, displacement, &address)) {
            return false;
        }
    } else {
        if (has_base) address = ReadRegister(context, base_register);
        if (has_index) {
            const u64 index = ReadRegister(context, index_register);
            if (index > (~0ULL / scale)) return false;
            const u64 scaled = index * scale;
            if (address > ~0ULL - scaled) return false;
            address += scaled;
        }
        if (!AddSigned(address, displacement, &address)) return false;
    }
    if (!IsCanonical(address)) return false;
    operand->address = address;
    operand->next = offset;
    return true;
}

bool PrefixesMatch(const PrefixState& prefixes, bool operand_override,
                   bool rep, bool allow_rex) {
    return prefixes.operand_override == operand_override &&
           prefixes.rep == rep && !prefixes.address_override &&
           !prefixes.segment && !prefixes.lock &&
           (allow_rex || !prefixes.rex);
}

void InitializeModel(knhv::VmxOpcode opcode, u32 length,
                     knhv::VmxInstruction* instruction) {
    *instruction = {};
    instruction->version = knhv::kNestedModelVersion;
    instruction->size = sizeof(*instruction);
    instruction->opcode = opcode;
    instruction->instruction_length = length;
}

bool Finish(const OperandState& operand, u32 length) {
    return operand.next == length;
}

bool DecodeVmxInstruction(const GuestContext* context, u32 exit_length,
                          u32 exit_reason, const u8* bytes,
                          const PrefixState& prefixes,
                          DecodedInstruction* decoded) {
    if (context == nullptr || bytes == nullptr || decoded == nullptr ||
        exit_length == 0 || exit_length > 15U) {
        return false;
    }
    u32 offset = prefixes.count;
    if (offset >= exit_length || bytes[offset++] != 0x0F) return false;

    OperandState operand = {};
    switch (exit_reason) {
        case VM_EXIT_REASON_VMXON:
        case VM_EXIT_REASON_VMCLEAR:
        case VM_EXIT_REASON_VMPTRLD:
        case VM_EXIT_REASON_VMPTRST:
        case VM_EXIT_REASON_VMREAD:
        case VM_EXIT_REASON_VMWRITE:
        case VM_EXIT_REASON_INVEPT:
        case VM_EXIT_REASON_INVVPID:
            break;
        case VM_EXIT_REASON_VMCALL:
        case VM_EXIT_REASON_VMLAUNCH:
        case VM_EXIT_REASON_VMRESUME:
        case VM_EXIT_REASON_VMXOFF:
            if (offset >= exit_length || bytes[offset++] != 0x01 ||
                offset >= exit_length) {
                return false;
            }
            break;
        default:
            return false;
    }

    if (exit_reason == VM_EXIT_REASON_VMCALL ||
        exit_reason == VM_EXIT_REASON_VMLAUNCH ||
        exit_reason == VM_EXIT_REASON_VMRESUME ||
        exit_reason == VM_EXIT_REASON_VMXOFF) {
        const u8 expected = exit_reason == VM_EXIT_REASON_VMCALL
                                ? 0xC1
                                : exit_reason == VM_EXIT_REASON_VMLAUNCH
                                      ? 0xC2
                                      : exit_reason == VM_EXIT_REASON_VMRESUME
                                            ? 0xC3
                                            : 0xC4;
        if (bytes[offset++] != expected || offset != exit_length ||
            !PrefixesMatch(prefixes, false, false, false)) {
            return false;
        }
        const knhv::VmxOpcode opcode =
            exit_reason == VM_EXIT_REASON_VMCALL
                ? knhv::VmxOpcode::Vmcall
                : exit_reason == VM_EXIT_REASON_VMLAUNCH
                      ? knhv::VmxOpcode::Vmlaunch
                      : exit_reason == VM_EXIT_REASON_VMRESUME
                            ? knhv::VmxOpcode::Vmresume
                            : knhv::VmxOpcode::Vmxoff;
        InitializeModel(opcode, exit_length, &decoded->model);
        if (opcode == knhv::VmxOpcode::Vmcall) {
            decoded->model.source = context->Rax;
        }
        decoded->destination_register = 0;
        decoded->writes_register = 0;
        return true;
    }

    if (exit_reason == VM_EXIT_REASON_VMXON ||
        exit_reason == VM_EXIT_REASON_VMCLEAR ||
        exit_reason == VM_EXIT_REASON_VMPTRLD ||
        exit_reason == VM_EXIT_REASON_VMPTRST) {
        if (offset >= exit_length || bytes[offset++] != 0xC7) return false;
        const bool vmxon = exit_reason == VM_EXIT_REASON_VMXON;
        const bool vmclear = exit_reason == VM_EXIT_REASON_VMCLEAR;
        const bool vmptrld = exit_reason == VM_EXIT_REASON_VMPTRLD;
        const bool expected_operand = vmclear;
        const bool expected_rep = vmxon;
        if (!PrefixesMatch(prefixes, expected_operand, expected_rep, true) ||
            !ParseModRm(bytes, exit_length, offset, prefixes, context,
                         exit_length, &operand) ||
            (bytes[offset] >> 3 & 7U) != (exit_reason == VM_EXIT_REASON_VMPTRST
                                               ? 7U
                                               : 6U) ||
            operand.register_form || !Finish(operand, exit_length)) {
            return false;
        }
        const knhv::VmxOpcode opcode = vmxon
                                           ? knhv::VmxOpcode::Vmxon
                                           : vmclear
                                                 ? knhv::VmxOpcode::Vmclear
                                                 : vmptrld
                                                       ? knhv::VmxOpcode::Vmptrld
                                                       : knhv::VmxOpcode::Vmptrst;
        InitializeModel(opcode, exit_length, &decoded->model);
        if (opcode == knhv::VmxOpcode::Vmptrst) {
            decoded->model.destination = operand.address;
        } else {
            decoded->model.linear_operand = operand.address;
        }
        decoded->destination_register = 0;
        decoded->writes_register = 0;
        return true;
    }

    if (exit_reason == VM_EXIT_REASON_VMREAD ||
        exit_reason == VM_EXIT_REASON_VMWRITE) {
        if (offset >= exit_length ||
            bytes[offset++] != (exit_reason == VM_EXIT_REASON_VMREAD ? 0x78
                                                                      : 0x79) ||
            !PrefixesMatch(prefixes, false, false, true) ||
            !ParseModRm(bytes, exit_length, offset, prefixes, context,
                         exit_length, &operand) ||
            !Finish(operand, exit_length)) {
            return false;
        }
        const u64 field = ReadRegister(context, operand.reg);
        if (field > 0xFFFFFFFFULL) return false;
        InitializeModel(exit_reason == VM_EXIT_REASON_VMREAD
                            ? knhv::VmxOpcode::Vmread
                            : knhv::VmxOpcode::Vmwrite,
                        exit_length, &decoded->model);
        decoded->model.encoding = static_cast<u32>(field);
        decoded->destination_register = operand.rm;
        decoded->writes_register = 0;
        if (exit_reason == VM_EXIT_REASON_VMREAD) {
            if (operand.register_form) {
                decoded->model.flags = knhv::kInstructionOperandIsRegister;
                decoded->writes_register = 1;
            } else {
                decoded->model.destination = operand.address;
            }
        } else if (operand.register_form) {
            decoded->model.flags = knhv::kInstructionOperandIsRegister;
            decoded->model.source = ReadRegister(context, operand.rm);
        } else {
            decoded->model.flags = knhv::kInstructionSourceIsMemory;
            decoded->model.linear_operand = operand.address;
        }
        return true;
    }

    if (exit_reason == VM_EXIT_REASON_INVEPT ||
        exit_reason == VM_EXIT_REASON_INVVPID) {
        if (offset >= exit_length || bytes[offset++] != 0x38 ||
            offset >= exit_length ||
            bytes[offset++] != (exit_reason == VM_EXIT_REASON_INVEPT ? 0x80
                                                                      : 0x81) ||
            !PrefixesMatch(prefixes, true, false, true) ||
            !ParseModRm(bytes, exit_length, offset, prefixes, context,
                         exit_length, &operand) ||
            operand.register_form || !Finish(operand, exit_length)) {
            return false;
        }
        const u64 type = ReadRegister(context, operand.reg);
        if (type > 0xFFFFFFFFULL) return false;
        InitializeModel(exit_reason == VM_EXIT_REASON_INVEPT
                            ? knhv::VmxOpcode::Invept
                            : knhv::VmxOpcode::Invvpid,
                        exit_length, &decoded->model);
        decoded->model.descriptor_type = static_cast<u32>(type);
        decoded->model.linear_operand = operand.address;
        decoded->destination_register = 0;
        decoded->writes_register = 0;
        return true;
    }

    return false;
}

}  // namespace

bool DecodeInstruction(const GuestContext* context, u32 exit_length,
                       u32 exit_reason, DecodedInstruction* decoded) {
    if (decoded == nullptr || context == nullptr || exit_length == 0 ||
        exit_length > 15U) {
        return false;
    }
    *decoded = {};
    u8 bytes[15] = {};
    if (!ReadCode(context, bytes, exit_length)) return false;
    PrefixState prefixes = {};
    if (!ParsePrefixes(bytes, exit_length, &prefixes)) return false;
    return DecodeVmxInstruction(context, exit_length, exit_reason, bytes,
                                prefixes, decoded);
}

}  // namespace knhv_native
