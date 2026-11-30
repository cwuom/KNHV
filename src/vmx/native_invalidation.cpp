#include "nested_vmx_internal.h"
#include "native_host_memory_internal.h"

namespace knhv_native {
namespace {
using namespace knhv;

NativeInvalidationBinding Binding(const VcpuContext& vcpu, const GuestContext& context) {
    const auto& owner = vcpu.NativeEntry->coordinator;
    const auto& model = *vcpu.NestedState;
    return {reinterpret_cast<u64>(&vcpu), reinterpret_cast<u64>(&context), vcpu.VmcsPhys,
        vcpu.NestedCapabilitySample.generation, owner.epoch, owner.sequence,
        model.vmxon_gpa, model.current_vmcs_gpa, vcpu.NestedCapabilitySample.logical_index, model.generation};
}

struct InvalidationOps {
    VcpuContext& vcpu;
    OperandState& memory;
    const NativeInvalidationInput& source;
    bool Identity(const NativeInvalidationBinding& binding) const {
        const auto* control = NativeEntryControl(vcpu);
        const auto& entry = *vcpu.NativeEntry;
        const auto& model = *vcpu.NestedState;
        return memory.active && memory.memory_operand && memory.length == 16 && memory.owner_context != nullptr && memory.owner_context->HaltVm == 0 &&
            memory.owner_context->AbortVm == 0 && memory.window != nullptr && memory.window->vcpu == &vcpu &&
            memory.window->ready == 1 && memory.window->probe_status == 2 && memory.window->cpu == binding.cpu &&
            CurrentProcessorIndex() == binding.cpu && reinterpret_cast<u64>(&vcpu) == binding.owner &&
            reinterpret_cast<u64>(memory.owner_context) == binding.frame && vcpu.VmcsPhys == binding.vmcs01 &&
            HasNativeVmxMsrData(vcpu) && vcpu.NestedCapabilitySample.logical_index == binding.cpu &&
            vcpu.NestedCapabilitySample.generation == binding.capability_generation &&
            vcpu.NestedCapabilitySample.ept_vpid_cap == source.ept_vpid_cap &&
            model.capabilities.max_physical_address_bits == source.physical_bits && model.capabilities.linear_address_bits == source.linear_bits &&
            entry.coordinator.vcpu == &model && entry.coordinator.logical_index == binding.cpu &&
            IsNestedEntryQuiescent(entry.coordinator) && entry.coordinator.epoch == binding.epoch && entry.coordinator.sequence == binding.sequence &&
            !entry.vmcs02_active && !entry.physical_launched && model.vmxon_active != 0 && model.vmxe_enabled != 0 &&
            model.generation == binding.model_generation && model.vmxon_gpa == binding.vmxon && model.current_vmcs_gpa == binding.current_vmcs12 &&
            memory.opcode == source.request.opcode && control != nullptr && control->phase == NativeVmEntryPhase::Root01 &&
            control->sequence == binding.sequence && IsNativeVmEntryControlValid(*control, binding.owner, binding.vmcs01);
    }
    bool ReadCurrent(u64& frame) const { return VmxOk(HvVmPtrSt(&frame)); }
    bool ReadField(u32 field, u64& value) const { return VmxOk(HvVmReadChecked(field, &value)); }
    bool Invept(u32 type, const u64* descriptor) const { return VmxOk(HvInvept(type, descriptor)); }
};
}  // namespace

knhv::NativeInvalidationDisposition InvalidateNativeTranslations(void* context, const knhv::NativeInvalidationRequest& request) {
    using namespace knhv;
    if (context == nullptr) return NativeInvalidationDisposition::BackendFailure;
    auto& memory = *static_cast<OperandState*>(context);
    memory.result = {};
    if (memory.window == nullptr || memory.window->vcpu == nullptr || memory.owner_context == nullptr)
        return NativeInvalidationDisposition::BackendFailure;
    auto& vcpu = *memory.window->vcpu;
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr || &vcpu.NativeEntry->memory != &memory)
        return NativeInvalidationDisposition::BackendFailure;
    const NativeInvalidationInput input{Binding(vcpu, *memory.owner_context), request, vcpu.NestedCapabilitySample.ept_vpid_cap,
        vcpu.NestedState->capabilities.max_physical_address_bits, vcpu.NestedState->capabilities.linear_address_bits};
    InvalidationOps ops{vcpu, memory, input};
    const auto disposition = ExecuteNativeInvalidation(ops, input, memory.invalidation);
    if (disposition == NativeInvalidationDisposition::BackendFailure) vcpu.NativeEntry->coordinator.quarantined = true;
    else memory.result.outcome = NativeGuestOutcome::Success;
    return disposition;
}
}  // namespace knhv_native
