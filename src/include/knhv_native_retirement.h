#pragma once

#include "knhv_native_vmx_completion.h"
#include "knhv_native_vm_entry.h"

namespace knhv {

enum class NativeRetirementAction : u32 { Skip, Vmcs01, NativeUnload, Invalid };
enum class NativeRetirementExit : u32 { Cpuid = 10, Vmcall = 18, ControlRegister = 28, ReadMsr = 31, WriteMsr = 32, Xsetbv = 55 };
struct NativeRetirementRequest {
    bool advance = false, completed = false, halt = false, abort = false;
    u32 reason = 0;
    NativeVmEntryPhase phase = NativeVmEntryPhase::Root01;
};

struct NativeRetirementIdentity {
    u64 owner = 0, vmcs01 = 0, frame = 0, sequence = 0;
    u32 cpu = ~u32{0}, reason = 0, exit_count = 0;
};
struct NativeRetirementSnapshot {
    NativeRetirementIdentity identity{};
    NativeVmxCompletionPlan before{};
    u64 cs_access = 0;
    bool valid = false;
};

inline bool MatchNativeRetirementSnapshot(const NativeRetirementSnapshot& snapshot, const NativeRetirementIdentity& expected) {
    const auto& source = snapshot.identity;
    return snapshot.valid && snapshot.before.valid && expected.owner != 0 && (expected.owner & 7U) == 0 &&
        IsNativeVmcsFrame(expected.vmcs01) && expected.frame != 0 && (expected.frame & 63U) == 0 &&
        expected.cpu < kVmxCapabilityMaxProcessors && source.owner == expected.owner && source.vmcs01 == expected.vmcs01 &&
        source.frame == expected.frame && source.sequence == expected.sequence && source.cpu == expected.cpu &&
        source.reason == expected.reason && source.exit_count == expected.exit_count;
}

template <typename Ops>
bool CommitNativeOrdinaryRetirement(Ops& ops, u64 vmcs01, const NativeVmxCompletionInput& supplied,
    const NativeRetirementSnapshot& source) {
    const auto snapshot = source;
    auto input = supplied;
    input.update_vmx_status = false;
    input.blocking = snapshot.before.blocking;
    input.pending_debug = snapshot.before.pending_debug;
    input.cs_access = snapshot.cs_access;
    NativeVmxCompletionPlan plan{};
    u64 current = 0;
    if (!snapshot.valid || !snapshot.before.valid || snapshot.identity.vmcs01 != vmcs01 || !IsNativeVmcsFrame(vmcs01) ||
        !BuildNativeVmxCompletion(input, plan) || !ops.ReadCurrent(current) || current != vmcs01) return false;
    const NativeVmcsFieldValue writes[] = {
        {kVmcsFieldGuestRip, plan.rip}, {kVmcsFieldGuestRflags, plan.rflags}, {kVmcsFieldGuestRsp, plan.rsp},
        {kVmcsFieldGuestInterruptibilityInfo, plan.blocking}, {kVmcsFieldGuestPendingDebugExceptions, plan.pending_debug}};
    const u64 before[] = {snapshot.before.rip, snapshot.before.rflags, snapshot.before.rsp,
        snapshot.before.blocking, snapshot.before.pending_debug};
    for (u32 index = 0; index < 5; ++index)
        if (writes[index].value != before[index] && !ops.WriteField(writes[index].field, writes[index].value)) return false;
    // unchanged fields are still verified so skipped writes cannot hide an alias or stale snapshot
    for (const auto& field : writes) {
        u64 value = 0;
        if (!ops.ReadField(field.field, value) || value != field.value) return false;
    }
    return ops.ReadCurrent(current) && current == vmcs01 && ops.CommitContext(plan);
}

inline NativeRetirementAction SelectNativeRetirement(const NativeRetirementRequest& request) {
    using Action = NativeRetirementAction;
    if (!request.advance || request.completed || request.halt) return Action::Skip;
    if (request.phase != NativeVmEntryPhase::Root01) return Action::Invalid;
    const auto reason = static_cast<NativeRetirementExit>(request.reason);
    if (request.abort) return reason == NativeRetirementExit::Vmcall ? Action::NativeUnload : Action::Invalid;
    switch (reason) {
        case NativeRetirementExit::Cpuid: case NativeRetirementExit::Vmcall:
        case NativeRetirementExit::ControlRegister: case NativeRetirementExit::ReadMsr:
        case NativeRetirementExit::WriteMsr: case NativeRetirementExit::Xsetbv: return Action::Vmcs01;
        default: return Action::Invalid;
    }
}

template <typename Ops>
bool CaptureAndCommitNativeCompletion(Ops& ops, u64 vmcs01, const NativeVmxCompletionInput& supplied) {
    auto input = supplied;
    u64 current = 0;
    NativeVmxCompletionPlan plan{};
    return IsNativeVmcsFrame(vmcs01) && ops.ReadCurrent(current) && current == vmcs01 &&
        ops.ReadField(kVmcsFieldGuestInterruptibilityInfo, input.blocking) &&
        ops.ReadField(kVmcsFieldGuestPendingDebugExceptions, input.pending_debug) &&
        ops.ReadField(kVmcsFieldGuestEfer, input.efer) &&
        ops.ReadField(kVmcsFieldGuestCsArBytes, input.cs_access) &&
        BuildNativeVmxCompletion(input, plan) && CommitNativeVmxCompletion(ops, vmcs01, plan);
}

}  // namespace knhv
