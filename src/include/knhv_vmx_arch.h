#pragma once

#include "knhv_abi.h"

namespace knhv {

enum class VmxManagementPermission : u32 {
    Allowed,
    UndefinedInstruction,
    GeneralProtection,
};

struct VmxManagementContext {
    u32 cpl;
    bool vmxon_active;
    bool vmxe_enabled;
};

// mode validation belongs to the caller; VMCALL and VMFUNC use other rules
VmxManagementPermission CheckVmxManagementPermission(
    const VmxManagementContext& context, bool vmxon_instruction);
bool IsVirtualCr4WriteAllowed(bool vmxon_active, u64 requested);

constexpr u64 ResolveVirtualCr4(u64 actual, u64 mask, u64 shadow) {
    return (actual & ~mask) | (shadow & mask);
}

}  // namespace knhv
