#include "vmm_internal.h"

namespace {
struct DeliveryOps {
    VcpuContext& vcpu;
    GuestContext& context;
    knhv::NativeNmiBinding binding;

    bool Identity() const {
        const auto* control = NativeEntryControl(vcpu);
        u64 current = 0;
        return CurrentProcessorIndex() == binding.cpu && reinterpret_cast<u64>(&context) == binding.frame &&
            context.HaltVm == 0 && context.AbortVm == 0 && control != nullptr &&
            control->phase == knhv::NativeVmEntryPhase::Root01 && control->sequence == binding.sequence &&
            knhv::IsNativeVmEntryControlValid(*control, binding.owner, binding.vmcs01) &&
            knhv::IsNativeRootNmiControlValid(*NativeRootNmiControl(vcpu), binding.owner, binding.idt_base, binding.cpu) &&
            VmxOk(HvVmPtrSt(&current)) && current == binding.vmcs01;
    }
    u64 Pending() const {
        return static_cast<u64>(InterlockedCompareExchange64(
            reinterpret_cast<volatile LONG64*>(&NativeRootNmiControl(vcpu)->pending), 0, 0));
    }
    u64 Claim() const {
        return static_cast<u64>(InterlockedExchange64(
            reinterpret_cast<volatile LONG64*>(&NativeRootNmiControl(vcpu)->pending), 0));
    }
    bool Read(u32 field, u64& value) const { return VmxOk(HvVmReadChecked(field, &value)); }
    bool Write(u32 field, u64 value) const { return VmxOk(HvVmWrite(field, value)); }
};
}  // namespace

bool ObserveNativeRootNmiExit(VcpuContext& vcpu, GuestContext& context) {
    auto* state = NativeNmiDeliveryState(vcpu);
    const auto* control = NativeEntryControl(vcpu);
    if (state == nullptr || control == nullptr) return false;
    const auto binding = MakeNativeNmiBinding(vcpu, CurrentProcessorIndex(), control->sequence);
    if (!knhv::native_nmi_detail::Owner(*state, binding)) return false;
    if (state->phase == knhv::NativeNmiDeliveryPhase::Idle) return state->armed_attempt == 0;
    DeliveryOps ops{vcpu, context, binding};
    u64 reason = 0;
    if (!ops.Identity() || !ops.Read(knhv::kVmcsFieldExitReason, reason)) {
        state->phase = knhv::NativeNmiDeliveryPhase::Failed;
        return false;
    }
    const auto result = knhv::ObserveNativeNmiDelivery(ops, *state, binding, static_cast<u32>(reason));
    return result != knhv::NativeNmiDeliveryResult::Failed;
}

bool QueueNativeRootNmiExit(VcpuContext& vcpu, GuestContext& context, u32 reason, u32 interruption) {
    const auto* control = NativeEntryControl(vcpu);
    auto* state = NativeNmiDeliveryState(vcpu);
    if (control == nullptr || state == nullptr || control->phase != knhv::NativeVmEntryPhase::Root01 ||
        !knhv::IsNativeRootAsyncExit(reason)) return false;
    const auto binding = MakeNativeNmiBinding(vcpu, CurrentProcessorIndex(), control->sequence);
    DeliveryOps ops{vcpu, context, binding};
    u64 pin = 0, primary = 0;
    if (!knhv::native_nmi_detail::Owner(*state, binding) || !knhv::IsNativeNmiWindowReady(*state) ||
        !ops.Identity() || !ops.Read(knhv::kVmcsFieldPinControls, pin) ||
        !ops.Read(knhv::kVmcsFieldPrimaryControls, primary) ||
        !knhv::IsNativeRootNmiSource(pin, primary) || (pin & knhv::kNativeRootNmiPins) != knhv::kNativeRootNmiPins)
        return false;
    if ((reason & 0xFFFFU) == 8) return knhv::IsNativeRootNmiWindowExit(reason, primary, *state);
    if (!knhv::IsNativeRootPhysicalNmi(reason, interruption)) return false;
    auto* capture = NativeRootNmiControl(vcpu);
    InterlockedOr64(reinterpret_cast<volatile LONG64*>(&capture->pending), 1);
    InterlockedIncrement64(reinterpret_cast<volatile LONG64*>(&capture->received));
    return true;
}

extern "C" void PrepareNativeRootNmiEntry(GuestContext* context) {
    if (context == nullptr || context->HaltVm != 0 || context->AbortVm != 0) return;
    const u32 cpu = CurrentProcessorIndex();
    if (g_VcpuData == nullptr || cpu >= g_ProcessorCount) {
        context->HaltVm = 1;
        return;
    }
    auto& vcpu = g_VcpuData[cpu];
    auto* state = NativeNmiDeliveryState(vcpu);
    const auto* control = NativeEntryControl(vcpu);
    if (state == nullptr || control == nullptr) {
        context->HaltVm = 1;
        return;
    }
    // VMCS02 keeps its event ownership until its dedicated delivery path is connected
    if (control->phase != knhv::NativeVmEntryPhase::Root01) {
        if (state->phase != knhv::NativeNmiDeliveryPhase::Idle ||
            control->phase != knhv::NativeVmEntryPhase::Pending02 || !PrepareNativeNmiKick02(vcpu, *context)) context->HaltVm = 1;
        return;
    }
    const auto binding = MakeNativeNmiBinding(vcpu, cpu, control->sequence);
    DeliveryOps ops{vcpu, *context, binding};
    const auto result = knhv::PrepareNativeNmiWindow(ops, *state, binding);
    if (result == knhv::NativeNmiDeliveryResult::Failed || result == knhv::NativeNmiDeliveryResult::Incomplete)
        context->HaltVm = 1;
}
