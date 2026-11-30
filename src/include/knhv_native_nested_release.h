#pragma once

#include "knhv_nested_entry.h"

namespace knhv {
enum class NativeNestedReleaseDisposition : u32 { Released, Active, Invalid };
struct NativeNestedReleaseInput {
    const NestedVcpu* model = nullptr;
    const NestedEntryCoordinator* coordinator = nullptr;
    u32 logical_index = ~u32{0};
    bool abort_released = true, msr_binding_released = true;
    bool continuation = false, memory_active = false, vmcs02_active = false, physical_launched = false;
};

namespace native_nested_release_detail {
inline bool Virgin(const NestedVcpu& model) {
    const auto* bytes = reinterpret_cast<const u8*>(&model);
    for (u64 index = 0; index < sizeof(model); ++index) if (bytes[index] != 0) return false;
    return true;
}

inline bool Slots(const NestedVcpu& model) {
    u32 allocated = 0;
    bool current_found = model.current_vmcs_gpa == ~u64{0};
    for (const auto& slot : model.vmcs) {
        if (slot.allocated > 1 || slot.active > 1 || (slot.active != 0 && slot.allocated == 0) ||
            slot.reserved[0] != 0 || slot.reserved[1] != 0 ||
            static_cast<u32>(slot.state) > static_cast<u32>(Vmcs12State::Launched)) return false;
        allocated += slot.allocated;
        if (slot.allocated == 1 && slot.active == 1 && slot.region_gpa == model.current_vmcs_gpa) current_found = true;
    }
    return allocated == model.vmcs_count && current_found;
}

inline NativeNestedReleaseDisposition Owner(const NativeNestedReleaseInput& state) {
    using Disposition = NativeNestedReleaseDisposition;
    const auto* owner = state.coordinator;
    const bool bound = owner != nullptr && owner->vcpu != nullptr;
    if (owner != nullptr && (owner->pending || owner->quarantined ||
        (bound ? owner->vcpu != state.model || owner->epoch == 0 || owner->logical_index != state.logical_index ||
            state.logical_index == ~u32{0} : owner->epoch != 0 || owner->sequence != 0 || owner->logical_index != ~u32{0})))
        return Disposition::Invalid;
    if (state.model == nullptr) return bound ? Disposition::Invalid : Disposition::Released;
    const auto& model = *state.model;
    if (model.version == 0 && model.size == 0)
        return !bound && Virgin(model) ? Disposition::Released : Disposition::Invalid;
    const auto& caps = model.capabilities;
    if (model.version != kNestedModelVersion || model.size != sizeof(model) || caps.version != kNestedModelVersion ||
        caps.size != sizeof(caps) || caps.max_physical_address_bits < 32 || caps.max_physical_address_bits > 52 ||
        (caps.linear_address_bits != 48 && caps.linear_address_bits != 57) || model.generation == 0 ||
        model.vmxon_active > 1 || model.vmxe_enabled > 1 || model.l2_running != 0 || model.reserved != 0 ||
        model.vmcs_count > kNestedVmcsSlots || !Slots(model)) return Disposition::Invalid;
    // VMXOFF retains VMCS records and the old VMXON address; neither is a live owner
    if (model.vmxon_active == 0)
        return model.current_vmcs_gpa == ~u64{0} ? Disposition::Released : Disposition::Invalid;
    if (!bound || model.vmxe_enabled != 1 || (model.vmxon_gpa & (kNestedPageSize - 1U)) != 0 ||
        (model.vmxon_gpa >> caps.max_physical_address_bits) != 0) return Disposition::Invalid;
    return Disposition::Active;
}
}  // namespace native_nested_release_detail

inline NativeNestedReleaseDisposition ClassifyNativeNestedRelease(const NativeNestedReleaseInput& state) {
    if (!state.abort_released || !state.msr_binding_released || state.continuation || state.memory_active ||
        state.vmcs02_active || state.physical_launched)
        return NativeNestedReleaseDisposition::Invalid;
    return native_nested_release_detail::Owner(state);
}

inline bool ResetReleasedNativeNestedModel(NestedVcpu& model, const NativeNestedReleaseInput& state) {
    if (state.model != &model || ClassifyNativeNestedRelease(state) != NativeNestedReleaseDisposition::Released) return false;
    // a valid inactive header keeps the retained coordinator binding safe for reinitialization
    InitializeNestedVcpu(&model, nullptr, nullptr);
    return true;
}
}  // namespace knhv
