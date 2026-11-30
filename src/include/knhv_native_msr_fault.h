#pragma once

#include "knhv_native_vmcs02.h"

namespace knhv {

struct NativeMsrFaultInput {
    u64 rflags = 0, blocking = 0, debugctl = 0, cr0 = 0;
    u32 entry_info = 0, exit_info = 0, vectoring_info = 0;
    bool snapshot_known = false;
};
struct NativeMsrFaultPlan {
    u64 rflags = 0, pending_debug = 0;
    u32 entry_info = 0;
    bool valid = false;
};

inline bool BuildNativeMsrFault(const NativeMsrFaultInput& input, NativeMsrFaultPlan& plan) {
    plan = {};
    constexpr u32 valid = 1U << 31;
    if (!input.snapshot_known || ((input.entry_info | input.exit_info | input.vectoring_info) & valid) != 0) return false;
    plan.rflags = input.rflags | (1U << 16);
    plan.pending_debug = (input.blocking & 3U) != 0 && (input.rflags & (1U << 8)) != 0 &&
        (input.debugctl & 2U) == 0 ? 1U << 14 : 0;
    plan.entry_info = 0x8000030D | ((input.cr0 & 1U) != 0 ? 1U << 11 : 0);
    plan.valid = true;
    return true;
}

template <typename Ops>
bool CommitNativeMsrFault(Ops& ops, u64 vmcs01, const NativeMsrFaultPlan& plan) {
    if (!plan.valid || vmcs01 == 0 || (vmcs01 & 0xFFFU) != 0 || (vmcs01 >> 52) != 0) return false;
    u64 current = 0;
    if (!ops.ReadCurrent(current) || current != vmcs01) return false;
    const NativeVmcsFieldValue writes[] = {
        {kVmcsFieldGuestRflags, plan.rflags}, {kVmcsFieldGuestPendingDebugExceptions, plan.pending_debug},
        {kVmcsFieldVmentryExceptionErrorCode, 0}, {kVmcsFieldVmentryInstructionLength, 0},
        {kVmcsFieldVmentryIntrInfo, plan.entry_info},
    };
    for (const auto& field : writes) if (!ops.WriteField(field.field, field.value)) return false;
    for (const auto& field : writes) {
        u64 value = 0;
        if (!ops.ReadField(field.field, value) || value != field.value) return false;
    }
    return ops.ReadCurrent(current) && current == vmcs01 && ops.CommitContext(plan);
}

}  // namespace knhv
