#include "nested_vmx_internal.h"
#include "knhv_native_nmi_transfer.h"

namespace {
using namespace knhv;
NativeNmiKickBinding Binding(const VcpuContext& vcpu) {
    const auto& entry = *vcpu.NativeEntry;
    auto binding = MakeNativeNmiKickBase(vcpu, vcpu.NestedCapabilitySample.logical_index);
    binding.epoch = entry.coordinator.epoch;
    binding.sequence = entry.ticket.sequence;
    binding.generation = vcpu.NestedCapabilitySample.generation;
    binding.model_generation = entry.coordinator.generation;
    return binding;
}
struct KickOps {
    VcpuContext& vcpu;
    GuestContext& context;
    NativeNmiKickBinding binding;
    bool Identity() const {
        const auto& entry = *vcpu.NativeEntry;
        const auto* control = NativeEntryControl(vcpu);
        return CurrentProcessorIndex() == binding.cpu && reinterpret_cast<u64>(&context) == binding.frame &&
            context.AbortVm == 0 && HasNativeVmxMsrData(vcpu) && entry.vmcs02_active && entry.continuation_valid &&
            entry.programming.Succeeded() && !entry.memory.active && entry.coordinator.vcpu == vcpu.NestedState &&
            ValidatePreparedNestedEntry(entry.coordinator, entry.ticket) &&
            native_nmi_kick_detail::Match(Binding(vcpu), binding) && control != nullptr &&
            control->phase == NativeVmEntryPhase::Pending02 && control->sequence == binding.sequence &&
            control->original_vmcs == binding.vmcs01 && IsNativeVmEntryControlValid(*control, binding.owner, binding.vmcs02) &&
            IsNativeRootNmiControlValid(*::NativeRootNmiControl(vcpu), binding.owner, binding.idt, binding.cpu);
    }
    u64 Pending() const {
        return static_cast<u64>(InterlockedCompareExchange64(
            reinterpret_cast<volatile LONG64*>(&::NativeRootNmiControl(vcpu)->pending), 0, 0));
    }
    u64 Claim() const {
        return static_cast<u64>(InterlockedExchange64(
            reinterpret_cast<volatile LONG64*>(&::NativeRootNmiControl(vcpu)->pending), 0));
    }
    bool ReadCurrent(u64& value) const { return VmxOk(HvVmPtrSt(&value)); }
    bool Read(u32 field, u64& value) const { return VmxOk(HvVmReadChecked(field, &value)); }
    bool Write(u32 field, u64 value) const { return VmxOk(HvVmWrite(field, value)); }
    bool ContinuationComplete(u64 sequence, u64 serial) const {
        const auto& entry = *vcpu.NativeEntry;
        const auto* control = NativeEntryControl(vcpu);
        return Identity() && entry.continuation_commit.finished && entry.continuation_commit.step_serial == serial &&
            entry.live02_serial == serial && serial != 0 &&
            entry.physical_launched && control->action == NativeVmEntryAction::Resume02 && control->sequence == sequence;
    }
    bool ReflectionComplete(u64 sequence, u64 serial) const {
        const auto& entry = *vcpu.NativeEntry;
        const auto* control = NativeEntryControl(vcpu);
        return CurrentProcessorIndex() == binding.cpu && reinterpret_cast<u64>(&context) == binding.frame &&
            entry.reflection_commit.finished && entry.live02_serial == serial && serial != 0 &&
            entry.exit_capture.Succeeded() && !entry.exit_capture.entry_failure && NativeNmiKickState(vcpu) != nullptr &&
            IsNativeNmiBoundaryReason(*NativeNmiKickState(vcpu), entry.exit_capture) &&
            entry.coordinator.vcpu == vcpu.NestedState && !entry.coordinator.pending &&
            !entry.coordinator.quarantined && native_nmi_kick_detail::Match(Binding(vcpu), binding) &&
            binding.model_generation != ~u32{0} && vcpu.NestedState->generation == binding.model_generation + 1 &&
            control != nullptr && control->phase == NativeVmEntryPhase::Root01 && control->sequence == sequence &&
            IsNativeVmEntryControlValid(*control, binding.owner, binding.vmcs01);
    }
    bool TransferReflectionComplete(u64 sequence, u64 serial) const {
        const auto& entry = *vcpu.NativeEntry;
        const auto* control = NativeEntryControl(vcpu);
        const auto* capture = ::NativeRootNmiControl(vcpu);
        if (CurrentProcessorIndex() != binding.cpu || reinterpret_cast<u64>(&context) != binding.frame || context.AbortVm != 0 ||
            !HasNativeVmxMsrData(vcpu) || !entry.reflection_commit.finished || entry.reflection_commit.source_serial != serial ||
            entry.live02_serial != serial || serial == 0 || entry.exit_capture.metadata.count > kNativeVmcsImageCapacity ||
            entry.vmcs02_active || entry.continuation_valid ||
            entry.physical_launched || entry.memory.active || entry.coordinator.vcpu != vcpu.NestedState ||
            entry.coordinator.pending || entry.coordinator.quarantined || entry.ticket.sequence != sequence ||
            !native_nmi_kick_detail::Match(Binding(vcpu), binding) || binding.model_generation == ~u32{0} ||
            vcpu.NestedState->generation != binding.model_generation + 1 || vcpu.NestedState->l2_running != 0 ||
            control == nullptr || control->phase != NativeVmEntryPhase::Root01 || control->sequence != sequence ||
            !IsNativeVmEntryControlValid(*control, binding.owner, binding.vmcs01) || capture == nullptr ||
            !IsNativeRootNmiControlValid(*capture, binding.owner, binding.idt, binding.cpu)) return false;
        for (u32 index = 0; index < entry.exit_capture.metadata.count; ++index) {
            const auto& field = entry.exit_capture.metadata.fields[index];
            u64 value = 0;
            if (!ReadNestedVmcsField(vcpu.NestedState, field.field, &value) || value != field.value) return false;
        }
        return true;
    }
};
bool Fail(VcpuContext& vcpu) {
    if (vcpu.NativeEntry != nullptr) vcpu.NativeEntry->coordinator.quarantined = true;
    return false;
}
}  // namespace

namespace knhv_native {
bool ReadNativeExceptionPolicy(const VcpuContext& vcpu, NativeExceptionPolicy& policy) {
    if (vcpu.NativeEntry == nullptr) return false;
    auto* frozen = const_cast<NestedVmcs12*>(&vcpu.NativeEntry->coordinator.frozen);
    u64 bitmap = 0, mask = 0, match = 0;
    if (!ReadVmcs12Image(frozen, kVmcsFieldExceptionBitmap, bitmap) || bitmap > 0xFFFFFFFFULL ||
        !ReadVmcs12Image(frozen, kVmcsFieldPageFaultErrorCodeMask, mask) || mask > 0xFFFFFFFFULL ||
        !ReadVmcs12Image(frozen, kVmcsFieldPageFaultErrorCodeMatch, match) || match > 0xFFFFFFFFULL) return false;
    policy = {static_cast<u32>(bitmap), static_cast<u32>(mask), static_cast<u32>(match)};
    return true;
}

bool ConfigureNativeNmiKick02(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr || NativeNmiKickState(vcpu) == nullptr || NativeNmiInjectionState(vcpu) == nullptr) return false;
    const auto& entry = *vcpu.NativeEntry;
    const auto& caps = vcpu.NestedCapabilitySample;
    u64 pin = 0, exit = 0, primary = 0, current = 0;
    if (CurrentProcessorIndex() != caps.logical_index || !HasNativeVmxMsrData(vcpu) ||
        !ValidatePreparedNestedEntry(entry.coordinator, entry.ticket) || !entry.programming.Succeeded() ||
        !entry.plan02.image.Get(kVmcsFieldPinControls, pin) || !entry.plan02.image.Get(kVmcsFieldExitControls, exit) ||
        !entry.plan02.image.Get(kVmcsFieldPrimaryControls, primary) || primary > 0xFFFFFFFFULL ||
        pin > 0xFFFFFFFFULL || exit > 0xFFFFFFFFULL || !VmxOk(HvVmPtrSt(&current)) || current != vcpu.NativeVmcs02Phys)
        return Fail(vcpu);
    return ConfigureNativeNmiKick(*NativeNmiKickState(vcpu), Binding(vcpu), static_cast<u32>(pin), static_cast<u32>(exit),
        (caps.pin_controls.allowed_one << 32) | caps.pin_controls.mandatory_one,
        (caps.exit_controls.allowed_one << 32) | caps.exit_controls.mandatory_one, entry.plan02.virtual_exit) &&
        ConfigureNativeNmiStep(*NativeNmiKickState(vcpu), Binding(vcpu), static_cast<u32>(primary),
            (caps.primary_controls.allowed_one << 32) | caps.primary_controls.mandatory_one) &&
        ConfigureNativeNmiInjection(*NativeNmiInjectionState(vcpu), Binding(vcpu)) || Fail(vcpu);
}

NativeNmiStepView NativeNmiStepSource02(const VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr) return {};
    return {NativeNmiKickState(vcpu), Binding(vcpu), vcpu.NativeEntry->live02_serial};
}

NativeNmiInjectionView NativeNmiInjectionSource02(const VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr) return {};
    return {NativeNmiInjectionState(vcpu), Binding(vcpu), vcpu.NativeEntry->live02_serial};
}

bool PrepareNativeNmiInjection02(VcpuContext& vcpu, GuestContext& context) {
    auto* injection = NativeNmiInjectionState(vcpu);
    const auto wake = NativeNmiStepSource02(vcpu);
    if (injection == nullptr || wake.state == nullptr || !native_nmi_injection_detail::Bound(*injection, wake.binding)) return Fail(vcpu);
    if (wake.state->phase != NativeNmiKickPhase::TimerBoundary)
        return injection->phase == NativeNmiInjectionPhase::Idle || Fail(vcpu);
    KickOps ops{vcpu, context, wake.binding};
    return ReserveNativeNmiInjection(ops, *injection, wake, vcpu.NativeEntry->exit_capture) == NativeNmiInjectionResult::Claimed || Fail(vcpu);
}

bool MarkNativeNmiInjectionArmed02(VcpuContext& vcpu, GuestContext& context) {
    auto* injection = NativeNmiInjectionState(vcpu);
    if (injection == nullptr || vcpu.NativeEntry == nullptr) return Fail(vcpu);
    if (injection->phase == NativeNmiInjectionPhase::Idle) return true;
    KickOps ops{vcpu, context, Binding(vcpu)};
    return MarkNativeNmiInjectionArmed(ops, *injection, NativeNmiStepSource02(vcpu), vcpu.NativeEntry->exit_capture) || Fail(vcpu);
}

bool ObserveNativeNmiInjection02(VcpuContext& vcpu, GuestContext& context) {
    auto* injection = NativeNmiInjectionState(vcpu);
    if (injection == nullptr || vcpu.NativeEntry == nullptr) return Fail(vcpu);
    KickOps ops{vcpu, context, Binding(vcpu)};
    NativeNmiTransferPolicy policy{};
    u64 vectoring = 0;
    const auto& entry = *vcpu.NativeEntry;
    if (injection->phase == NativeNmiInjectionPhase::Armed && !entry.exit_capture.entry_failure &&
        entry.exit_capture.metadata.Get(kVmcsFieldVmExitIdtVectoringInfo, vectoring) && (vectoring & (1U << 31)) != 0) {
        if (!ReadNativeExceptionPolicy(vcpu, policy.exceptions)) return Fail(vcpu);
        policy.secondary = entry.plan02.virtual_secondary;
    }
    const auto result = ObserveNativeNmiInjection(ops, *injection, ops.binding, entry.exit_capture, entry.live02_serial, policy);
    return (result == NativeNmiInjectionResult::Idle || result == NativeNmiInjectionResult::Delivered ||
        result == NativeNmiInjectionResult::Transfer) || Fail(vcpu);
}

bool MarkNativeNmiInjectionTransferred02(VcpuContext& vcpu, GuestContext& context) {
    auto* injection = NativeNmiInjectionState(vcpu);
    if (injection == nullptr || vcpu.NativeEntry == nullptr) return Fail(vcpu);
    if (injection->phase == NativeNmiInjectionPhase::Idle) return true;
    NativeNmiTransferPolicy policy{};
    if (!ReadNativeExceptionPolicy(vcpu, policy.exceptions)) return Fail(vcpu);
    const auto& entry = *vcpu.NativeEntry;
    policy.secondary = entry.plan02.virtual_secondary;
    KickOps ops{vcpu, context, Binding(vcpu)};
    return MarkNativeNmiInjectionTransferred(ops, *injection, ops.binding, entry.exit_capture, entry.live02_serial, policy) || Fail(vcpu);
}

bool CompleteNativeNmiStep02(VcpuContext& vcpu, GuestContext& context) {
    auto* state = NativeNmiKickState(vcpu);
    if (state == nullptr || vcpu.NativeEntry == nullptr) return Fail(vcpu);
    if (state->phase == NativeNmiKickPhase::Idle) return true;
    KickOps ops{vcpu, context, Binding(vcpu)};
    return CompleteNativeNmiWake(ops, *state, NativeNmiStepSource02(vcpu), vcpu.NativeEntry->exit_capture) || Fail(vcpu);
}

bool ObserveNativeNmiKick02(VcpuContext& vcpu, GuestContext& context) {
    if (vcpu.NativeEntry == nullptr || NativeNmiKickState(vcpu) == nullptr) return Fail(vcpu);
    auto& entry = *vcpu.NativeEntry;
    entry.nmi_capture = {};
    const auto binding = Binding(vcpu);
    KickOps ops{vcpu, context, binding};
    const auto result = ObserveNativeNmiKick(ops, *NativeNmiKickState(vcpu), binding, entry.exit_capture, entry.live02_serial);
    if (result == NativeNmiKickResult::Failed) return Fail(vcpu);
    if (result != NativeNmiKickResult::Reflect) return true;
    return BuildNativeNmiKickReflection(*NativeNmiKickState(vcpu), binding, entry.exit_capture,
        entry.live02_serial, entry.nmi_capture) || Fail(vcpu);
}

bool SelectNativeReflectionCapture(const VcpuContext& vcpu, const NativeVmexitCapture*& capture) {
    if (vcpu.NativeEntry == nullptr || NativeNmiKickState(vcpu) == nullptr) return false;
    const auto& state = *NativeNmiKickState(vcpu);
    const auto& entry = *vcpu.NativeEntry;
    capture = &entry.exit_capture;
    if (state.phase == NativeNmiKickPhase::Idle) return true;
    if (!MatchNativeNmiKickProjection(state, Binding(vcpu), entry.exit_capture, entry.live02_serial, entry.nmi_capture)) return false;
    capture = &entry.nmi_capture;
    return true;
}

bool MarkNativeNmiKickReflected02(VcpuContext& vcpu, GuestContext& context) {
    auto* state = NativeNmiKickState(vcpu);
    if (state == nullptr || vcpu.NativeEntry == nullptr) return Fail(vcpu);
    if (state->phase == NativeNmiKickPhase::Idle) return true;
    KickOps ops{vcpu, context, Binding(vcpu)};
    return MarkNativeNmiKickReflected(ops, *state, ops.binding, vcpu.NativeEntry->live02_serial) || Fail(vcpu);
}
}  // namespace knhv_native

bool PrepareNativeNmiKick02(VcpuContext& vcpu, GuestContext& context) {
    if (vcpu.NativeEntry == nullptr || NativeNmiKickState(vcpu) == nullptr || NativeNmiInjectionState(vcpu) == nullptr) return Fail(vcpu);
    KickOps ops{vcpu, context, Binding(vcpu)};
    const auto& injection = *NativeNmiInjectionState(vcpu);
    if (!knhv::native_nmi_injection_detail::Bound(injection, ops.binding)) return Fail(vcpu);
    if (injection.phase == knhv::NativeNmiInjectionPhase::Armed)
        return knhv::PrepareNativeNmiAckFence(ops, *NativeNmiKickState(vcpu), knhv_native::NativeNmiInjectionSource02(vcpu)) !=
            knhv::NativeNmiKickResult::Failed || Fail(vcpu);
    if (injection.phase != knhv::NativeNmiInjectionPhase::Idle) return Fail(vcpu);
    return knhv::PrepareNativeNmiKick(ops, *NativeNmiKickState(vcpu), ops.binding) != knhv::NativeNmiKickResult::Failed || Fail(vcpu);
}

bool ObserveNativeNmiKickHost01(VcpuContext& vcpu, GuestContext& context) {
    auto* state = NativeNmiKickState(vcpu);
    if (state == nullptr) return false;
    if (state->phase == knhv::NativeNmiKickPhase::Idle) return true;
    if (state->phase == knhv::NativeNmiKickPhase::Armed || state->phase == knhv::NativeNmiKickPhase::Stepping ||
        state->phase == knhv::NativeNmiKickPhase::AckArmed || state->phase == knhv::NativeNmiKickPhase::MtfArmed ||
        state->phase == knhv::NativeNmiKickPhase::MtfAckArmed) {
        if (vcpu.NativeEntry == nullptr || NativeEntryControl(vcpu) == nullptr) return Fail(vcpu);
        KickOps ops{vcpu, context, Binding(vcpu)};
        return ops.Identity() && knhv::CanDeferNativeNmiHostConfirmation(*state, ops.binding, *NativeEntryControl(vcpu)) || Fail(vcpu);
    }
    if (state->phase != knhv::NativeNmiKickPhase::Reflected || vcpu.NativeEntry == nullptr) return Fail(vcpu);
    if (context.HaltVm != 0 || context.AbortVm != 0) return Fail(vcpu);
    KickOps ops{vcpu, context, Binding(vcpu)};
    return knhv::ConfirmNativeNmiKickHostEntry(ops, *state, ops.binding) || Fail(vcpu);
}

bool ObserveNativeNmiTransferHost01(VcpuContext& vcpu, GuestContext& context) {
    auto* state = NativeNmiInjectionState(vcpu);
    if (state == nullptr) return false;
    if (state->phase == knhv::NativeNmiInjectionPhase::Idle) return true;
    if (vcpu.NativeEntry == nullptr || context.HaltVm != 0 || context.AbortVm != 0) return Fail(vcpu);
    KickOps ops{vcpu, context, Binding(vcpu)};
    if (state->phase == knhv::NativeNmiInjectionPhase::Armed) return ops.Identity() || Fail(vcpu);
    knhv::NativeNmiTransferPolicy policy{};
    if (!knhv_native::ReadNativeExceptionPolicy(vcpu, policy.exceptions)) return Fail(vcpu);
    const auto& entry = *vcpu.NativeEntry;
    policy.secondary = entry.plan02.virtual_secondary;
    const auto result = knhv::ConfirmNativeNmiTransferHostEntry(ops, *state, ops.binding,
        entry.exit_capture, entry.live02_serial, policy);
    return result == knhv::NativeNmiInjectionResult::Transferred || Fail(vcpu);
}
