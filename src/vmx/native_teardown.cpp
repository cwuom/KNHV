#include "vmm_internal.h"
#include "knhv_native_teardown.h"
#include "knhv_native_call.h"

namespace {
using namespace knhv;
struct MarkerOps {
    VcpuContext& vcpu;
    GuestContext& context;
    NativeDeferredUnloadInput source;
    NativeVmxCompletionPlan deferred{};
    bool Identity(bool consumed, bool resumed) const {
        const auto& id = source.identity;
        const auto* control = NativeEntryControl(vcpu);
        u64 current = 0, guest_rsp = 0;
        NativeCallLayout call{};
        const u64 restore = *reinterpret_cast<const u64*>(reinterpret_cast<const u8*>(&context) + VMEXIT_NATIVE_RESTORE_OFFSET);
        return BuildNativeCallLayout(context.GuestRsp, g_LinearAddressBits, call) &&
            IsNativeCallSource(source.original.rip, source.retired_rip, source.original.instruction_length,
                reinterpret_cast<u64>(HvNativeCallInstruction), reinterpret_cast<u64>(HvNativeCallContinuation)) &&
            CurrentProcessorIndex() == id.cpu && reinterpret_cast<u64>(&vcpu) == id.owner &&
            reinterpret_cast<u64>(&context) == id.frame && vcpu.VmcsPhys == id.vmcs01 &&
            context.HaltVm == 0 && context.AbortVm == (resumed ? 0U : 1U) &&
            context.Rcx == HYPERVISOR_MAGIC && context.Rdx == VMCALL_UNLOAD && (context.GuestCs & 3U) == 0 &&
            source.original.rip <= ~u64{0} - source.original.instruction_length &&
            source.retired_rip == source.original.rip + source.original.instruction_length &&
            context.GuestRip == source.retired_rip && context.GuestRsp == source.original.rsp &&
            context.Rflags == (resumed ? deferred.rflags : source.original.rflags) &&
            restore == (resumed ? 0 : reinterpret_cast<u64>(&vcpu.NativeRestoreState)) &&
            vcpu.LastGuestRip == source.original.rip && vcpu.LastGuestRsp == source.original.rsp && vcpu.LastRflags == source.original.rflags &&
            context.GuestCr4 == vcpu.LastGuestCr4 &&
            vcpu.LastExitInstructionLength == source.original.instruction_length && vcpu.LastExitReasonBasic == id.reason &&
            vcpu.LastExitEntryFailure == 0 && static_cast<u32>(vcpu.VmExitCount) == id.exit_count &&
            InterlockedCompareExchange(&vcpu.NativeTeardownSafe, 0, 0) == 1 &&
            InterlockedCompareExchange(&vcpu.TeardownRequest, 0, 0) == (consumed ? 0 : 1) &&
            InterlockedCompareExchange(&vcpu.State, 0, 0) == VcpuTearingDown &&
            InterlockedCompareExchange(&vcpu.LaunchStage, 0, 0) == LaunchStageTeardown &&
            InterlockedCompareExchange(&vcpu.VmcsCurrent, 0, 0) == VmcsCurrentStateActive &&
            control != nullptr && control->phase == NativeVmEntryPhase::Root01 && control->sequence == id.sequence &&
            IsNativeVmEntryControlValid(*control, id.owner, id.vmcs01) && VmxOk(HvVmPtrSt(&current)) && current == id.vmcs01 &&
            VmReadChecked(GUEST_RSP, &guest_rsp) && guest_rsp == source.original.rsp;
    }
    bool ExecutionReady() const { return CanReleaseNativeNestedExecution(vcpu); }
    NativeHandoffMappingDisposition MappingsReady() const {
        if constexpr (KNHV_NATIVE_HOST_MEMORY) {
            const auto ready = ValidateNativeTeardownMappings(vcpu, context);
            if (ready != NativeHandoffMappingDisposition::Ready)
                InterlockedOr(&vcpu.NativeTeardownRejectMask, HvNativeTeardownRejectMapping);
            return ready;
        } else {
            return NativeHandoffMappingDisposition::Ready;
        }
    }
    NativeTeardownReadiness Readiness() const {
        if (InterlockedCompareExchange64(&g_HvRootNmiCaptureFailures, 0, 0) != 0 || vcpu.VmxHostIdt == nullptr)
            return NativeTeardownReadiness::Invalid;
        return InspectNativeTeardownNmi(*::NativeRootNmiControl(vcpu), *NativeNmiDeliveryState(vcpu),
            *NativeNmiKickState(vcpu), *NativeNmiInjectionState(vcpu),
            MakeNativeNmiBinding(vcpu, source.identity.cpu, source.identity.sequence), MakeNativeNmiKickBase(vcpu, source.identity.cpu));
    }
    bool ReadCurrent(u64& value) const { return VmxOk(HvVmPtrSt(&value)); }
    bool ReadField(u32 field, u64& value) const { return VmReadChecked(field, &value); }
    bool WriteField(u32 field, u64 value) const { return VmWriteChecked(field, value); }
    bool CommitContext(const NativeVmxCompletionPlan& plan) {
        if (!Identity(false, false)) return false;
        context.GuestRip = plan.rip; context.GuestRsp = plan.rsp; context.Rflags = plan.rflags;
        return true;
    }
    bool Defer() {
        if (!CommitNativeDeferredUnload(*this, source, deferred)) return false;
        *reinterpret_cast<u64*>(reinterpret_cast<u8*>(&context) + VMEXIT_NATIVE_RESTORE_OFFSET) = 0;
        context.AbortVm = 0;
        vcpu.LastExitAction = kExitActionResume;
        InterlockedIncrement(&vcpu.VmResumeAttempts);
        WriteHvTrace(&vcpu, source.identity.cpu, HvTraceEventPreVmresume);
        return true;
    }
    bool Consume() const { return MarkCurrentVcpuTearingDown(); }
    bool RestoreRequest() const {
        const bool restored = InterlockedCompareExchange(&vcpu.TeardownRequest, 1, 0) == 0;
        MemoryBarrier();
        return restored;
    }
};
}  // namespace

extern "C" u64 PrepareCurrentVcpuTeardown(GuestContext* context) {
    using namespace knhv;
    const u32 cpu = CurrentProcessorIndex();
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount || context == nullptr) return 0;
    auto& vcpu = g_VcpuData[cpu];
    if (vcpu.HostStackTop < VMEXIT_FRAME_SIZE || reinterpret_cast<u64>(context) != vcpu.HostStackTop - VMEXIT_FRAME_SIZE) return 0;
    const auto* control = NativeEntryControl(vcpu);
    if (control == nullptr || vcpu.LastExitInstructionLength == 0 || vcpu.LastExitInstructionLength > 15) return 0;
    NativeDeferredUnloadInput source{};
    source.identity = {reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys, reinterpret_cast<u64>(context), control->sequence,
        cpu, vcpu.LastExitReasonBasic, static_cast<u32>(vcpu.VmExitCount)};
    source.original.rip = vcpu.LastGuestRip; source.original.rsp = vcpu.LastGuestRsp; source.original.rflags = vcpu.LastRflags;
    source.original.debugctl = context->GuestDebugctl; source.original.instruction_length = static_cast<u32>(vcpu.LastExitInstructionLength);
    source.original.linear_bits = g_LinearAddressBits; source.original.update_vmx_status = false;
    source.retired_rip = context->GuestRip;
    MarkerOps ops{vcpu, *context, source};
    const auto handoff = MakeNativeHandoffBinding(vcpu, cpu, source.identity.sequence, vcpu.NativeHandoff.attempt);
    if (!ops.Identity(false, false) || !BindNativeHandoffRoot(vcpu.NativeHandoff, handoff))
        return static_cast<u64>(NativeTeardownDecision::Invalid);
    const auto decision = CommitNativeTeardownMarker(ops);
    if (decision == NativeTeardownDecision::Proceed &&
        !CaptureNativeHandoff(ops, vcpu.NativeHandoff, handoff, context->GuestCr4))
        return static_cast<u64>(NativeTeardownDecision::Invalid);
    return static_cast<u64>(decision);
}
