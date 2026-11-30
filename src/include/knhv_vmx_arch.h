#pragma once

#include "knhv_abi.h"

knhv::u64 GetCr4GuestHostMask();

namespace knhv {

constexpr u64 kCr4Vmxe = 1ULL << 13;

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

inline u64 NativeCr4ReadShadow(u64 requested) { return requested & GetCr4GuestHostMask(); }

constexpr u64 kVmcsGuestBlockBySti = 1ULL << 0U;
constexpr u64 kVmcsGuestBlockByMovSs = 1ULL << 1U;
constexpr u64 kVmcsGuestBlockByNmi = 1ULL << 3U;
constexpr u64 kVmcsGuestInterruptShadow = kVmcsGuestBlockBySti | kVmcsGuestBlockByMovSs;
constexpr u64 kVmcsGuestPendingSingleStep = 1ULL << 14U;
constexpr u64 kGuestRflagsInterruptEnable = 1ULL << 9U;

constexpr bool IsSyntheticVmcsGuestEventEncodingValid(
    u64 rflags, u64 interruptibility, u64 pending_debug) {
    // the synthetic profile models blocking and debug state without SMM, SGX or RTM
    constexpr u64 blocking_mask = kVmcsGuestInterruptShadow | kVmcsGuestBlockByNmi;
    constexpr u64 debug_mask = 0xFULL | (1ULL << 12U) | kVmcsGuestPendingSingleStep;
    return (interruptibility & ~blocking_mask) == 0 &&
           (interruptibility & kVmcsGuestInterruptShadow) != kVmcsGuestInterruptShadow &&
           ((interruptibility & kVmcsGuestBlockBySti) == 0 ||
            (rflags & kGuestRflagsInterruptEnable) != 0) &&
           (pending_debug & ~debug_mask) == 0;
}

}  // namespace knhv
