#pragma once

#include "knhv_native_vmcs02.h"
#include "knhv_vmx_arch.h"

namespace knhv {

struct NativeVmxCompletionInput {
    u64 rip = 0, rsp = 0, rflags = 0, debugctl = 0, blocking = 0, pending_debug = 0;
    u64 efer = 0, cs_access = 0, status_flags = 0;
    u32 instruction_length = 0, linear_bits = 48;
    bool update_vmx_status = true;
};

struct NativeVmxCompletionPlan {
    u64 rip = 0, rsp = 0, rflags = 0, blocking = 0, pending_debug = 0;
    bool valid = false;
};

inline bool BuildNativeVmxCompletion(const NativeVmxCompletionInput& input, NativeVmxCompletionPlan& plan) {
    plan = {};
    if (input.instruction_length == 0 || input.instruction_length > 15 ||
        (input.update_vmx_status && input.status_flags != 0 &&
         input.status_flags != kRflagsCarry && input.status_flags != kRflagsZero) ||
        (input.linear_bits != 48 && input.linear_bits != 57)) return false;
    u64 next = input.rip + input.instruction_length;
    if ((input.efer & (1U << 10)) != 0 && (input.cs_access & (1U << 13)) != 0) {
        const auto canonical = [&input](u64 address) {
            const u64 top = address >> (input.linear_bits - 1);
            return top == 0 || top == (~u64{0} >> (input.linear_bits - 1));
        };
        const u64 upper = next >> input.linear_bits;
        const u64 upper_ones = ~u64{0} >> input.linear_bits;
        // the next fetch may fault even though the completed instruction was valid
        if (!canonical(input.rip) || (upper != 0 && upper != upper_ones)) return false;
    } else next &= 0xFFFFFFFFULL;
    plan.rip = next;
    plan.rsp = input.rsp;
    plan.rflags = (input.update_vmx_status ? MergeVmxStatusFlags(input.rflags, input.status_flags) :
        input.rflags) & ~(1ULL << 16);
    plan.blocking = input.blocking & ~kVmcsGuestInterruptShadow;
    plan.pending_debug = input.pending_debug;
    if ((input.rflags & (1U << 8)) != 0 && (input.debugctl & 2U) == 0)
        plan.pending_debug |= kVmcsGuestPendingSingleStep;
    plan.valid = true;
    return true;
}

template <typename Ops>
bool CommitNativeVmxCompletion(Ops& ops, u64 vmcs01, const NativeVmxCompletionPlan& plan) {
    if (!plan.valid || vmcs01 == 0 || (vmcs01 & 0xFFFU) != 0 || (vmcs01 >> 52) != 0) return false;
    u64 current = 0;
    if (!ops.ReadCurrent(current) || current != vmcs01) return false;
    const NativeVmcsFieldValue writes[] = {
        {kVmcsFieldGuestRip, plan.rip}, {kVmcsFieldGuestRflags, plan.rflags},
        {kVmcsFieldGuestRsp, plan.rsp},
        {kVmcsFieldGuestInterruptibilityInfo, plan.blocking},
        {kVmcsFieldGuestPendingDebugExceptions, plan.pending_debug},
    };
    for (const auto& field : writes) if (!ops.WriteField(field.field, field.value)) return false;
    for (const auto& field : writes) {
        u64 value = 0;
        if (!ops.ReadField(field.field, value) || value != field.value) return false;
    }
    return ops.ReadCurrent(current) && current == vmcs01 && ops.CommitContext(plan);
}

}  // namespace knhv
