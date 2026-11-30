#include "nested_vmx_internal.h"
#include "knhv_native_reflection_context.h"
#include "knhv_native_perf_control.h"

namespace knhv_native {
void SyncNativeContextShadows(VcpuContext& vcpu, const GuestContext& context) {
    vcpu.GuestGsBase = context.GuestGsBase;
    vcpu.GuestKernelGsBase = context.GuestKernelGsBase;
    vcpu.GuestXcr0 = context.GuestXcr0;
    vcpu.GuestXss = context.GuestXss;
    vcpu.GuestDr7 = context.GuestDr7;
    vcpu.GuestDebugctl = context.GuestDebugctl;
}
}  // namespace knhv_native

namespace {

bool ReadExitField(void*, u32 field, u64& value) {
    return VmxOk(HvVmReadChecked(field, &value));
}

bool ReadExitCurrent(void*, u64& frame) {
    return VmxOk(HvVmPtrSt(&frame));
}

struct ReflectionOps {
    VcpuContext& vcpu;
    GuestContext* context = nullptr;

    bool ReadCurrent(u64& frame) { return ReadExitCurrent(nullptr, frame); }
    bool ReadField(u32 field, u64& value) { return ReadExitField(nullptr, field, value); }
    bool WriteField(u32 field, u64 value) { return VmxOk(HvVmWrite(field, value)); }
    bool ReadMsr(u32 msr, u64& value) {
        return HvRootReadMsr(msr, &value);
    }
    bool Restore01() { return knhv_native::RestoreNativeNestedVmcs01(vcpu); }
    bool RestoreControl(u64 current, u64 sequence) {
        auto* control = NativeEntryControl(vcpu);
        return control != nullptr && knhv::RestoreNativeVmEntryControl(*control, current, sequence);
    }
    bool CommitContext(const knhv::NativeVmcsImage& image) {
        if (context == nullptr || !ApplyContext(image, *context)) return false;
        auto& entry = *vcpu.NativeEntry;
        if (!knhv_native::ApplyCapturedNativeHostMsrs01(vcpu, *context)) return false;
        u64 entry_controls = 0;
        if (!image.Get(knhv::kVmcsFieldEntryControls, entry_controls)) return false;
        vcpu.NativeEntry->perf_entry_active = (entry_controls & (1U << 13)) != 0;
        entry.track_live01 = true;
        knhv_native::SyncNativeContextShadows(vcpu, *context);
        return true;
    }
    static bool ApplyContext(const knhv::NativeVmcsImage& image, GuestContext& context) {
        return knhv::ApplyNativeReflectionContext(image, context);
    }
};

struct ContinueOps : ReflectionOps {
    bool ReadCurrent(u64& frame) { return HasNativeVmxMsrData(vcpu) && ReflectionOps::ReadCurrent(frame); }
    bool CommitContext(const knhv::NativeContinuePlan& plan) {
        if (!knhv_native::VerifyNativeExitMsrLists02(vcpu, knhv::NativeExitMsrScope::Resume)) return false;
        if (context == nullptr || !ApplyContext(plan.context, *context)) return false;
        if (!knhv_native::ApplyCapturedNativeKgs02(vcpu, *context)) return false;
        context->Rax = plan.registers.rax;
        context->Rdx = plan.registers.rdx;
        context->GuestXss = plan.registers.xss;
        knhv_native::SyncNativeContextShadows(vcpu, *context);
        return true;
    }
};

bool CaptureOwnedExit(VcpuContext& vcpu, const knhv::NativeVmEntryControl& control, const GuestContext& context) {
    auto& entry = *vcpu.NativeEntry;
    if (control.original_vmcs != vcpu.VmcsPhys ||
        !knhv::IsNativeVmEntryControlValid(control, reinterpret_cast<u64>(&vcpu), vcpu.NativeVmcs02Phys) ||
        control.sequence != entry.ticket.sequence || !entry.vmcs02_active || !entry.continuation_valid ||
        ((control.action == knhv::NativeVmEntryAction::Resume02) != entry.physical_launched) ||
        entry.memory.active || !entry.programming.Succeeded() || entry.coordinator.vcpu != vcpu.NestedState ||
        vcpu.NativeVmcs02Verified != 1 || vcpu.NativeL2ProbeStatus == 1 ||
        !knhv::IsVmxCapabilitySampleUsable(&vcpu.NestedCapabilitySample) ||
        !knhv::ValidatePreparedNestedEntry(entry.coordinator, entry.ticket)) return false;
    u64 exit_controls = 0, entry_controls = 0;
    if (!entry.plan02.image.Get(knhv::kVmcsFieldExitControls, exit_controls) ||
        !entry.plan02.image.Get(knhv::kVmcsFieldEntryControls, entry_controls)) return false;
    const knhv::NativeVmexitSource source{nullptr, ReadExitField, ReadExitCurrent,
        vcpu.NativeVmcs02Phys, vcpu.NestedCapabilitySample.vmx_basic, static_cast<u32>(exit_controls),
        static_cast<u32>(vcpu.NestedCapabilitySample.entry_controls.allowed_one), static_cast<u32>(entry_controls),
        entry.plan02.virtual_secondary};
    if (knhv::CaptureNativeVmexit(source, entry.exit_capture) != knhv::NativeVmexitStatus::Success) return false;
    if (!knhv::ObserveNativeVmEntryExit(entry.physical_launched, entry.exit_capture.raw_reason)) return false;
    if (!knhv_native::ObserveNativeEntryMsrs02(vcpu)) return false;
    if (!entry.exit_capture.entry_failure) {
        if (!entry.exit_capture.physical_entry_known ||
            !entry.runtime02.Put(knhv::kVmcsFieldEntryControls, entry.exit_capture.physical_entry_controls) ||
            !entry.runtime02.Put(knhv::kVmcsFieldVmentryIntrInfo, 0)) return false;
        for (u32 index = 0; index < entry.exit_capture.guest.count; ++index) {
            const auto& field = entry.exit_capture.guest.fields[index];
            if (!entry.runtime02.Put(field.field, field.value)) return false;
        }
    }
    return knhv_native::CaptureNativeMsrLive02(vcpu, context, true) &&
        knhv_native::VerifyNativeExitMsrLists02(vcpu, knhv::NativeExitMsrScope::Capture) &&
        knhv_native::CaptureNativeEntryMsrFailure02(vcpu);
}

bool PrepareUpdate12(VcpuContext& vcpu) {
    auto& entry = *vcpu.NativeEntry;
    const knhv::NativeVmexitCapture* capture = nullptr;
    if (!knhv_native::SelectNativeReflectionCapture(vcpu, capture)) return false;
    const auto& capabilities = entry.host_capabilities;
    const knhv::NativeVmexitUpdateSource update_source{&entry.coordinator.frozen, knhv_native::ReadVmcs12Image,
        &entry.runtime02, entry.plan02.virtual_exit,
        static_cast<u32>(vcpu.NestedCapabilitySample.entry_controls.allowed_one),
        capabilities.vmx_misc, capabilities.vmx_misc_known};
    entry.exit_update_status = knhv::BuildNativeVmexitUpdate12(*capture, update_source, entry.exit_update12);
    return entry.exit_update_status == knhv::NativeVmexitStatus::Success;
}

knhv::NativeReflectionOwner ExitOwner(VcpuContext& vcpu, const GuestContext& context) {
    const auto& entry = *vcpu.NativeEntry;
    if (knhv::IsNativeNmiWakeSource(knhv_native::NativeNmiStepSource02(vcpu), entry.exit_capture))
        return knhv::NativeReflectionOwner::L0;
    const knhv::NativeVmexitCapture* capture = nullptr;
    if (!knhv_native::SelectNativeReflectionCapture(vcpu, capture)) return knhv::NativeReflectionOwner::BackendFailure;
    knhv::NativeExceptionPolicy exceptions{};
    if (!knhv_native::ReadNativeExceptionPolicy(vcpu, exceptions)) return knhv::NativeReflectionOwner::BackendFailure;
    knhv::NativeEntryMsrFailureView failure{};
    if (entry.exit_capture.raw_reason == 0x80000022U && !knhv_native::GetNativeEntryMsrFailureView02(vcpu, failure))
        return knhv::NativeReflectionOwner::BackendFailure;
    return knhv::ClassifyNativeReflectionExit(*capture, entry.plan02, entry.msr_bitmap12, exceptions, context.Rcx, failure);
}

bool ReflectOwnedExit(VcpuContext& vcpu, GuestContext& context) {
    auto& entry = *vcpu.NativeEntry;
    const knhv::NativeVmexitCapture* capture = nullptr;
    if (!knhv_native::SelectNativeReflectionCapture(vcpu, capture)) return false;
    if (ExitOwner(vcpu, context) != knhv::NativeReflectionOwner::L1 || !PrepareUpdate12(vcpu)) return false;
    if (!entry.exit_capture.entry_failure && !knhv_native::ExecuteNativeExitStore02(vcpu, context)) return false;
    knhv::NativeEntryMsrFailureView failure{};
    if (entry.exit_capture.raw_reason == 0x80000022U && !knhv_native::GetNativeEntryMsrFailureView02(vcpu, failure)) return false;
    const knhv::NativeReflectionInput input{&entry.host_validation, capture, &entry.source01,
        &entry.plan02, &vcpu.NestedCapabilitySample, {__readcr0(), __readcr3(), __readcr4(), true},
        entry.host_capabilities.capabilities.physical_bits, failure};
    if (knhv::BuildNativeReflectionPlan(input, entry.reflection) != knhv::NativeReflectionStatus::Success) return false;
    if (!knhv_native::PrepareNativeExitLoad01(vcpu)) return false;
    ReflectionOps ops{vcpu, &context};
    const knhv::NativeReflectionCommitInput transaction{&entry.coordinator, &entry.ticket, capture,
        &entry.exit_update12, &entry.reflection, vcpu.VmcsPhys, vcpu.NativeVmcs02Phys, entry.live02_serial};
    return knhv::CommitNativeReflection(ops, transaction, entry.reflection_commit) &&
        knhv_native::MarkNativeNmiInjectionTransferred02(vcpu, context) &&
        knhv_native::MarkNativeNmiKickReflected02(vcpu, context);
}

bool ContinueOwnedExit(VcpuContext& vcpu, GuestContext& context, const knhv::NativePrivateStopView& private_stop = {}) {
    auto& entry = *vcpu.NativeEntry;
    const bool private_call = (entry.exit_capture.raw_reason & 0xFFFFU) == 18;
    if (private_call && !knhv::IsNativePrivateStopSource(private_stop, entry.exit_capture)) return false;
    if (!knhv_native::PrepareNativeNmiInjection02(vcpu, context)) return false;
    if (private_call && !knhv::IsNativePrivateStopSource(private_stop, entry.exit_capture)) return false;
    u64 exceptions = 0;
    if (!knhv_native::ReadVmcs12Image(&entry.coordinator.frozen, knhv::kVmcsFieldExceptionBitmap, exceptions)) return false;
    const auto& capabilities = entry.host_capabilities;
    const knhv::NativeContinueInput input{&entry.exit_capture, &entry.plan02, &entry.runtime02,
        {context.Rax, context.Rdx, context.Rcx, context.GuestXss}, exceptions, capabilities.xss_arch_mask,
        g_XsavesEnabled ? g_GuestXssWriteMask & g_XsavesMask : 0, capabilities.xss_available,
        knhv_native::NativeVirtualVmxMsrData(vcpu), vcpu.NestedCapabilitySample.generation, vcpu.NestedCapabilitySample.logical_index,
        knhv_native::NativeNmiStepSource02(vcpu), knhv_native::NativeNmiInjectionSource02(vcpu), private_stop};
    if (knhv::BuildNativeContinuePlan(input, entry.continuation) != knhv::NativeContinueStatus::Success) return false;
    if (entry.continuation.action == knhv::NativeContinueAction::ReflectGp) {
        return knhv::BuildNativeContinueGpExit(entry.continuation, entry.exit_capture) && ReflectOwnedExit(vcpu, context);
    }
    ContinueOps ops{{vcpu, &context}};
    const knhv::NativeContinueCommitInput transaction{&entry.coordinator, &entry.ticket, &entry.exit_capture,
        &entry.continuation, &entry.runtime02, NativeEntryControl(vcpu), &entry.physical_launched,
        reinterpret_cast<u64>(&vcpu), vcpu.NativeVmcs02Phys, knhv_native::NativeNmiStepSource02(vcpu),
        knhv_native::NativeNmiInjectionSource02(vcpu), private_stop};
    return knhv::CommitNativeContinue(ops, transaction, entry.continuation_commit) &&
        knhv_native::MarkNativeNmiInjectionArmed02(vcpu, context) &&
        knhv_native::CompleteNativeNmiStep02(vcpu, context);
}

bool DispatchOwnedExit(VcpuContext& vcpu, GuestContext& context) {
    if ((vcpu.NativeEntry->exit_capture.raw_reason & 0xFFFFU) == 18) {
        const auto source = knhv_native::NativePrivateStopSource02(vcpu, context);
        const auto private_stop = knhv::ClassifyNativePrivateStop(source, vcpu.NativeEntry->exit_capture);
        if (private_stop == knhv::NativePrivateStopDisposition::Authorized) return ContinueOwnedExit(vcpu, context, source);
        if (private_stop == knhv::NativePrivateStopDisposition::Invalid) return false;
    }
    const auto owner = ExitOwner(vcpu, context);
    if (owner == knhv::NativeReflectionOwner::L1) return ReflectOwnedExit(vcpu, context);
    return owner == knhv::NativeReflectionOwner::L0 && ContinueOwnedExit(vcpu, context);
}

}  // namespace

bool CapturePendingNativeNestedExit(VcpuContext* vcpu, GuestContext* context) {
    if (vcpu == nullptr || context == nullptr) return false;
    const auto* control = NativeEntryControl(*vcpu);
    if (control == nullptr || control->phase == knhv::NativeVmEntryPhase::Root01) return false;
    const bool prefix_failed = context->HaltVm != 0 || context->AbortVm != 0;
    context->AbortVm = 0;
    context->HaltVm = 1;
    if (control->phase == knhv::NativeVmEntryPhase::Aborted02) return true;
    if (vcpu->NativeEntry != nullptr) {
        auto& entry = *vcpu->NativeEntry;
        entry.entry_msr_failure.ready = false;
        entry.live02 = {};
        entry.exit_assembly = {};
        entry.exit_capture.status = knhv::NativeVmexitStatus::InvalidInput;
        entry.exit_capture.guest.count = 0;
        entry.exit_capture.metadata.count = 0;
        entry.exit_update12.count = 0;
        entry.exit_update_status = knhv::NativeVmexitStatus::InvalidInput;
        entry.reflection.status = knhv::NativeReflectionStatus::InvalidInput;
        entry.reflection.image.count = 0;
        InterlockedExchange(&vcpu->LastEventSnapshotValid, 0);
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&vcpu->VmcsDiagnosticValidity), 0);
        const bool captured = !prefix_failed && CaptureOwnedExit(*vcpu, *control, *context);
        if (captured) {
            entry.tsc_aux_commit = {};
            entry.exit_store = {};
            entry.exit_store_source = {};
            entry.host_runtime01 = {};
            entry.exit_load = {};
            entry.exit_load_source = {};
            entry.exit_load_target = 0;
        }
        const u32 physical_reason = entry.exit_capture.raw_reason;
        if (captured && knhv_native::ObserveNativeNmiInjection02(*vcpu, *context) &&
            knhv_native::ObserveNativeNmiKick02(*vcpu, *context) && DispatchOwnedExit(*vcpu, *context)) {
            vcpu->LastExitReasonRaw = physical_reason;
            vcpu->LastExitReasonBasic = physical_reason & 0xFFFFU;
            vcpu->LastExitEntryFailure = (physical_reason & 0x80000000U) != 0 ? 1U : 0U;
            InterlockedIncrement(&vcpu->VmExitCount);
            InterlockedIncrement(&vcpu->VmResumeAttempts);
            InterlockedExchange(&vcpu->NestedLastStatus, static_cast<LONG>(knhv::HvStatus::Success));
            const auto action = control->phase == knhv::NativeVmEntryPhase::Root01 ?
                knhv::NestedAction::ReflectVmexit : knhv::NestedAction::EnterL2;
            InterlockedExchange(&vcpu->NestedLastAction, static_cast<LONG>(action));
            context->HaltVm = 0;
        } else entry.coordinator.quarantined = true;
    }
    return true;
}

bool RefreshNativeReflectionPerf(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr || !vcpu.NativeEntry->perf_entry_active) return true;
    ReflectionOps ops{vcpu};
    if (knhv::RefreshNativePerfControl(ops, true, vcpu.VmcsPhys)) return true;
    vcpu.NativeEntry->coordinator.quarantined = true;
    return false;
}
