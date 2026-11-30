#include "nested_vmx_internal.h"
#include "knhv_native_vmx_completion.h"
#include "knhv_native_retirement.h"

namespace knhv_native {
namespace {

struct CompletionOps {
    VcpuContext& vcpu;
    GuestContext& context;
    bool require_msrs = false;
    const knhv::NativeRetirementSnapshot* source = nullptr;

    bool SourceMatches() const {
        if (source == nullptr) return true;
        const auto* control = NativeEntryControl(vcpu);
        if (control == nullptr || context.HaltVm != 0 || context.AbortVm != 0) return false;
        const knhv::NativeRetirementIdentity expected{reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys,
            reinterpret_cast<u64>(&context), control->sequence, CurrentProcessorIndex(), vcpu.LastExitReasonBasic,
            static_cast<u32>(vcpu.VmExitCount)};
        return knhv::MatchNativeRetirementSnapshot(*source, expected) && source->before.rip == context.GuestRip;
    }

    bool ReadCurrent(u64& frame) {
        return SourceMatches() && ReadNativeRoot01Current(vcpu, frame) && (!require_msrs || HasNativeVmxMsrData(vcpu));
    }
    bool ReadField(u32 field, u64& value) { return VmReadChecked(field, &value); }
    bool WriteField(u32 field, u64 value) { return VmWriteChecked(field, value); }
    bool CommitContext(const knhv::NativeVmxCompletionPlan& plan) {
        if (!SourceMatches()) return false;
        context.GuestRip = plan.rip;
        context.GuestRsp = plan.rsp;
        context.Rflags = plan.rflags;
        return true;
    }
};

knhv::NativeVmxCompletionInput CompletionInput(const GuestContext& context, u32 length,
    u64 status_flags, bool update_vmx_status) {
    knhv::NativeVmxCompletionInput input{};
    input.rip = context.GuestRip;
    input.rsp = context.GuestRsp;
    input.rflags = context.Rflags;
    input.debugctl = context.GuestDebugctl;
    input.efer = context.GuestEfer;
    input.instruction_length = length;
    input.status_flags = status_flags;
    input.linear_bits = g_LinearAddressBits;
    input.update_vmx_status = update_vmx_status;
    return input;
}

bool CompleteNativeInstruction(VcpuContext& vcpu, GuestContext& context, u32 length,
    u64 status_flags, bool update_vmx_status, bool require_msrs) {
    CompletionOps ops{vcpu, context, require_msrs};
    const auto input = CompletionInput(context, length, status_flags, update_vmx_status);
    const bool completed = knhv::CaptureAndCommitNativeCompletion(ops, vcpu.VmcsPhys, input);
    if (!completed) {
        context.AbortVm = 0;
        context.HaltVm = 1;
        if (vcpu.NativeEntry != nullptr) vcpu.NativeEntry->coordinator.quarantined = true;
    }
    return completed;
}

}  // namespace

bool CompleteNativeVmxInstruction(VcpuContext& vcpu, GuestContext& context, u32 length, u64 status_flags) {
    return CompleteNativeInstruction(vcpu, context, length, status_flags, true, false);
}

bool CompleteNativeMsrInstruction(VcpuContext& vcpu, GuestContext& context, u32 length) {
    return CompleteNativeInstruction(vcpu, context, length, 0, false, true);
}

}  // namespace knhv_native

bool CompleteNativeOrdinaryInstruction(VcpuContext& vcpu, GuestContext& context, u32 length,
    const knhv::NativeRetirementSnapshot& snapshot) {
    if (context.HaltVm != 0 || context.AbortVm != 0) return false;
    knhv_native::CompletionOps ops{vcpu, context, false, &snapshot};
    const auto input = knhv_native::CompletionInput(context, length, 0, false);
    if (knhv::CommitNativeOrdinaryRetirement(ops, vcpu.VmcsPhys, input, snapshot)) return true;
    context.HaltVm = 1;
    if (vcpu.NativeEntry != nullptr) vcpu.NativeEntry->coordinator.quarantined = true;
    return false;
}
