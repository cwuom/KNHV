#include "vmm_internal.h"
#include "knhv_native_teardown.h"
#include "knhv_native_call.h"
#include "knhv_native_ssp_program.h"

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
    if (decision == NativeTeardownDecision::Proceed && !ConsumeNativeReturnPreflight(vcpu, *context))
        return static_cast<u64>(NativeTeardownDecision::Invalid);
    if (decision == NativeTeardownDecision::Proceed &&
        !CaptureNativeHandoff(ops, vcpu.NativeHandoff, handoff, context->GuestCr4))
        return static_cast<u64>(NativeTeardownDecision::Invalid);
    if (decision == NativeTeardownDecision::Proceed && g_CetVmcsEnabled) {
        if (!IsNativeSspBridgeOwner(vcpu, cpu) || !NativeCetBootstrapIsLive(vcpu))
            return static_cast<u64>(NativeTeardownDecision::Invalid);
        NativeSspBridgeState(vcpu)->source = source;
    }
    return static_cast<u64>(decision);
}

namespace {
bool SourceContext(const VcpuContext& vcpu, const GuestContext& context, const NativeSspBridgeControl& bridge) {
    const auto& source = bridge.source;
    const auto restore = *reinterpret_cast<const u64*>(reinterpret_cast<const u8*>(&context) + VMEXIT_NATIVE_RESTORE_OFFSET);
    return context.HaltVm == 0 && context.AbortVm == 1 && context.Rcx == HYPERVISOR_MAGIC && context.Rdx == VMCALL_UNLOAD &&
        (context.GuestCs & 3U) == 0 && restore == reinterpret_cast<u64>(&vcpu.NativeRestoreState) &&
        context.GuestRip == source.retired_rip && context.GuestRsp == source.original.rsp &&
        context.Rflags == source.original.rflags && context.GuestCr4 == vcpu.LastGuestCr4 &&
        vcpu.LastGuestRip == source.original.rip && vcpu.LastGuestRsp == source.original.rsp &&
        vcpu.LastRflags == source.original.rflags && vcpu.LastExitInstructionLength == source.original.instruction_length &&
        vcpu.LastExitReasonBasic == VM_EXIT_REASON_VMCALL && vcpu.LastExitEntryFailure == 0 &&
        static_cast<u32>(vcpu.VmExitCount) == source.identity.exit_count;
}

struct SspProgramOps {
    VcpuContext& vcpu;
    GuestContext& context;
    NativeSspBridgeControl& bridge;
    bool Identity() const {
        const u32 cpu = CurrentProcessorIndex();
        const auto& id = bridge.source.identity;
        const auto handoff = MakeNativeHandoffBinding(vcpu, cpu, bridge.sequence, bridge.attempt);
        const auto* entry = NativeEntryControl(vcpu);
        u64 current = 0;
        return g_VcpuData != nullptr && cpu < g_ProcessorCount && &g_VcpuData[cpu] == &vcpu &&
            IsNativeSspBridgeOwner(vcpu, cpu) && bridge.Cancel() <= 1 &&
            (bridge.Phase() == NativeSspBridgePhase::Preparing || bridge.Phase() == NativeSspBridgePhase::Cancelling) &&
            id.owner == bridge.owner && id.frame == bridge.frame && id.vmcs01 == bridge.vmcs01 &&
            id.cpu == cpu && id.sequence == bridge.sequence && id.reason == VM_EXIT_REASON_VMCALL &&
            id.exit_count == bridge.arm_exit_count && reinterpret_cast<u64>(&context) == bridge.frame &&
            bridge.current_state_ptr == reinterpret_cast<u64>(&vcpu.VmcsCurrent) &&
            bridge.last_clear_flags_ptr == reinterpret_cast<u64>(&vcpu.LastVmclearFlags) &&
            native_handoff_detail::CanDeferSealed(vcpu.NativeHandoff, handoff) && SourceContext(vcpu, context, bridge) &&
            InterlockedCompareExchange(&vcpu.NativeTeardownSafe, 0, 0) == 1 &&
            InterlockedCompareExchange(&vcpu.TeardownRequest, 0, 0) == 0 &&
            InterlockedCompareExchange(&vcpu.State, 0, 0) == VcpuTearingDown &&
            InterlockedCompareExchange(&vcpu.LaunchStage, 0, 0) == LaunchStageTeardown &&
            InterlockedCompareExchange(&vcpu.TeardownQuiesced, 0, 0) == 0 &&
            InterlockedCompareExchange(&vcpu.VmcsCurrent, 0, 0) == VmcsCurrentStateActive && entry != nullptr &&
            entry->phase == NativeVmEntryPhase::Root01 && entry->sequence == bridge.sequence &&
            IsNativeVmEntryControlValid(*entry, bridge.owner, bridge.vmcs01) &&
            VmxOk(HvVmPtrSt(&current)) && current == bridge.vmcs01;
    }
    bool Read(u32 field, u64& value) const { return VmReadChecked(field, &value); }
    bool Write(u32 field, u64 value) const { return VmWriteChecked(field, value); }
    bool Allows(u32 field, u64 value) const {
        u64 basic = 0, capability = 0, fixed0 = 0, fixed1 = 0;
        if (field == kVmcsFieldGuestCr0 || field == kVmcsFieldGuestCr4) {
            const bool cr0 = field == kVmcsFieldGuestCr0;
            return ReadMsrSafe(cr0 ? MSR_IA32_VMX_CR0_FIXED0 : MSR_IA32_VMX_CR4_FIXED0, &fixed0) &&
                ReadMsrSafe(cr0 ? MSR_IA32_VMX_CR0_FIXED1 : MSR_IA32_VMX_CR4_FIXED1, &fixed1) &&
                (value & fixed0) == fixed0 && (value & ~fixed1) == 0;
        }
        u32 legacy = 0, truth = 0;
        if (field == kVmcsFieldPinControls) { legacy = MSR_IA32_VMX_PINBASED_CTLS; truth = MSR_IA32_VMX_TRUE_PINBASED_CTLS; }
        else if (field == kVmcsFieldPrimaryControls) { legacy = MSR_IA32_VMX_PROCBASED_CTLS; truth = MSR_IA32_VMX_TRUE_PROCBASED_CTLS; }
        else if (field == kVmcsFieldEntryControls) { legacy = MSR_IA32_VMX_ENTRY_CTLS; truth = MSR_IA32_VMX_TRUE_ENTRY_CTLS; }
        else if (field == kVmcsFieldExitControls) { legacy = MSR_IA32_VMX_EXIT_CTLS; truth = MSR_IA32_VMX_TRUE_EXIT_CTLS; }
        else return true;
        return value <= 0xFFFFFFFFULL && ReadMsrSafe(MSR_IA32_VMX_BASIC, &basic) &&
            ReadMsrSafe(ControlMsr(basic, legacy, truth), &capability) &&
            (value & static_cast<u32>(capability)) == static_cast<u32>(capability) &&
            (value & ~static_cast<u64>(static_cast<u32>(capability >> 32))) == 0;
    }
};

struct SspCancelOps {
    MarkerOps marker;
    SspProgramOps program;
    bool restored = false;
    bool Identity(bool consumed, bool resumed) const {
        return restored ? marker.Identity(consumed, resumed) : consumed && !resumed && program.Identity();
    }
    bool CancelledBeforeEntry() const {
        const auto& bridge = program.bridge;
        return bridge.Phase() == NativeSspBridgePhase::Cancelling && bridge.observed_reason == 0 &&
            (bridge.status == 2 || (bridge.status == 3 && (bridge.early_flags == 1 || bridge.early_flags == 0x40))) &&
            InterlockedCompareExchange(&program.vcpu.VmcsCurrent, 0, 0) == VmcsCurrentStateActive;
    }
    bool RestoreOrdinaryVmcsAndContext() {
        if (!RestoreNativeSspProgram(program, program.bridge) || !marker.Identity(true, false)) return false;
        restored = true;
        return true;
    }
    bool ExecutionReady() const { return marker.ExecutionReady(); }
    NativeTeardownReadiness Readiness() const { return marker.Readiness(); }
    bool RestoreRequest() const { return marker.RestoreRequest(); }
    bool Defer() { return marker.Defer(); }
};

VcpuContext* BridgeOwner(GuestContext* context) {
    const u32 cpu = CurrentProcessorIndex();
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount || context == nullptr) return nullptr;
    auto& vcpu = g_VcpuData[cpu];
    return IsNativeSspBridgeOwner(vcpu, cpu) &&
        reinterpret_cast<u64>(context) == NativeSspBridgeState(vcpu)->frame ? &vcpu : nullptr;
}
}  // namespace

extern "C" u64 PrepareNativeSspHandoff(GuestContext* context, u64 commit_rsp) {
    auto* vcpu = BridgeOwner(context);
    if (vcpu == nullptr || !g_CetVmcsEnabled || !NativeCetBootstrapIsLive(*vcpu)) return 0;
    auto& bridge = *NativeSspBridgeState(*vcpu);
    MarkerOps marker{*vcpu, *context, bridge.source};
    if (bridge.async_state != 0 || !marker.Identity(true, false) || commit_rsp != bridge.frame - 0x40) return 0;
    bridge.sequence = bridge.source.identity.sequence; bridge.attempt = vcpu->NativeHandoff.attempt;
    bridge.commit_rsp = commit_rsp; bridge.exit_rsp = commit_rsp; bridge.guest_rsp = commit_rsp;
    bridge.guest_rip = reinterpret_cast<u64>(HvNativeSspBridgeGuest); bridge.desired_ssp = context->GuestSsp;
    bridge.arm_exit_count = bridge.source.identity.exit_count;
    bridge.status = 0; bridge.field_count = 0; bridge.captured = 0; bridge.modified = 0;
    bridge.restored = 0; bridge.verified = 0; bridge.early_flags = 0;
    bridge.observed_reason = 0; bridge.observed_rip = 0; bridge.observed_rsp = 0;
    bridge.observed_ssp = 0; bridge.observed_blocking = 0;
    MemoryBarrier();
    if (InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(&bridge.async_state), 1, 0) != 0) return 0;
    const auto readiness = marker.Readiness();
    if (readiness == NativeTeardownReadiness::Invalid) return 0;
    if (readiness == NativeTeardownReadiness::Pending ||
        ((context->GuestSCet & IA32_CET_ENABLE_MASK) != 0 && !NativeReturnPreflightAuthorizesCet(*vcpu, *context))) {
        InterlockedOr64(reinterpret_cast<volatile LONG64*>(&bridge.async_state), 1LL << 32);
        return 2;
    }
    SspProgramOps ops{*vcpu, *context, bridge};
    const auto result = PrepareNativeSspProgram(ops, bridge, reinterpret_cast<u64>(HvNativeSspBridgeExit));
    if (result == NativeSspProgramStatus::Ready) return 1;
    if (result != NativeSspProgramStatus::Deferred) return 0;
    InterlockedOr64(reinterpret_cast<volatile LONG64*>(&bridge.async_state), 1LL << 32);
    return 2;
}

extern "C" u64 CancelNativeSspHandoff(GuestContext* context) {
    auto* vcpu = BridgeOwner(context);
    if (vcpu == nullptr) return 0;
    auto& bridge = *NativeSspBridgeState(*vcpu);
    for (;;) {
        const auto state = static_cast<u64>(InterlockedCompareExchange64(
            reinterpret_cast<volatile LONG64*>(&bridge.async_state), 0, 0));
        const auto phase = static_cast<NativeSspBridgePhase>(static_cast<u32>(state));
        const bool cancelled = (phase == NativeSspBridgePhase::Preparing || phase == NativeSspBridgePhase::Arming) &&
            (state >> 32) == 1 && bridge.status == 2;
        const bool early = phase == NativeSspBridgePhase::EarlyFailed && bridge.status == 3 &&
            (bridge.early_flags == 1 || bridge.early_flags == 0x40);
        if (!cancelled && !early) return 0;
        const u64 next = (state & 0xFFFFFFFF00000000ULL) | static_cast<u32>(NativeSspBridgePhase::Cancelling);
        if (static_cast<u64>(InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(&bridge.async_state),
            static_cast<LONG64>(next), static_cast<LONG64>(state))) == state) break;
    }
    SspCancelOps ops{{*vcpu, *context, bridge.source}, {*vcpu, *context, bridge}};
    const auto id = MakeNativeHandoffBinding(*vcpu, bridge.cpu, bridge.sequence, bridge.attempt);
    const auto result = CommitNativeSealedTeardownDeferral(ops, vcpu->NativeHandoff, id);
    if (result != NativeTeardownDecision::Defer) return 0;
    bridge.status = 0;
    MemoryBarrier();
    InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&bridge.async_state), 0);
    return 2;
}

extern "C" void FailNativeSspHandoff(GuestContext* context) {
    auto* vcpu = BridgeOwner(context);
    if (vcpu == nullptr) return;
    auto& bridge = *NativeSspBridgeState(*vcpu);
    InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&bridge.async_state),
        static_cast<LONG64>(NativeSspBridgePhase::Failed));
    context->AbortVm = 0; context->HaltVm = 1;
    vcpu->LastExitReasonRaw = static_cast<u32>(bridge.observed_reason);
    vcpu->LastExitEntryFailure = (bridge.observed_reason & (1ULL << 31)) != 0 ? 1 : 0;
    ClearVmcsDiagnosticValidity(vcpu, HvVmcsValidityGuestState);
    HvCaptureFatalSnapshotPreVmxoff(context);
}
