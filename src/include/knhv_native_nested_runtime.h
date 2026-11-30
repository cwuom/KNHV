#pragma once

#include "knhv_native_vm_entry.h"
#include "knhv_native_vmcs02.h"
#include "knhv_native_vmx_msrs.h"
#include "knhv_nested_entry.h"
#include "knhv_nested_runtime.h"

namespace knhv {

constexpr u32 kNativeNestedHostMemory = 1U << 0;
constexpr u32 kNativeNestedWindowProbed = 1U << 1;
constexpr u32 kNativeNestedVmcsVerified = 1U << 2;
constexpr u32 kNativeNestedBuffersRegistered = 1U << 3;
constexpr u32 kNativeNestedNmiReusable = 1U << 4;
constexpr u32 kNativeNestedRootProfile = 1U << 5;
constexpr u32 kNativeNestedCapabilityIdentity = 1U << 6;
constexpr u32 kNativeNestedProjectionValid = 1U << 7;
constexpr u32 kNativeNestedRequiredResources = 0xFFU;

inline const NativeVmxMsrBank* SelectNativeNestedVmxMsrs(const NativeVmxMsrBank& raw,
    const NativeVmxMsrBank& projected, u64 generation, u32 cpu, bool engine_bound) {
    if (IsNativeVmxMsrBankUsable(&projected, generation, cpu)) return &projected;
    return !engine_bound && IsNativeVmxMsrBankUsable(&raw, generation, cpu) ? &raw : nullptr;
}

inline bool ReadNativeNestedRootTemplate(void* context, u32 field, u64& value) {
    if (field == kVmcsFieldVmentryIntrInfo || field == kVmcsFieldVmentryExceptionErrorCode ||
        field == kVmcsFieldVmentryInstructionLength) { value = 0; return true; }
    return context != nullptr && static_cast<const NativeVmcsImage*>(context)->Get(field, value);
}

inline NativeVmcs02Status BuildNativeNestedRootPlan(const NativeVmcsImage& source,
    NativeVmcs02Input input, NativeVmcs02Plan& plan) {
    input.context = const_cast<NativeVmcsImage*>(&source);
    input.read12 = ReadNativeNestedRootTemplate;
    return BuildNativeVmcs02Plan(source, input, plan);
}

struct NativeNestedEngineSource {
    const NestedEntryCoordinator* coordinator = nullptr;
    const NativeVmEntryControl* control = nullptr;
    const NativeVmxMsrBank* profile = nullptr;
    u64 owner = 0, frame = 0, vmcs01 = 0, vmcs02 = 0, current_vmcs = 0, generation = 0;
    u32 cpu = ~u32{0}, current_cpu = ~u32{0}, resources = 0;
};

struct NativeNestedEngineBinding {
    const NestedEntryCoordinator* coordinator = nullptr;
    const NestedVcpu* model = nullptr;
    u64 owner = 0, frame = 0, vmcs01 = 0, vmcs02 = 0, generation = 0, epoch = 0;
    u32 cpu = ~u32{0};
    bool ready = false;
};

inline bool BindNativeNestedEngine(const NativeNestedEngineSource& source, NativeNestedEngineBinding& binding) {
    if (binding.ready) return false;
    binding = {};
    if (source.coordinator == nullptr || source.control == nullptr || source.profile == nullptr ||
        source.resources != kNativeNestedRequiredResources || source.owner == 0 || (source.owner & 7U) != 0 ||
        source.frame == 0 || (source.frame & 63U) != 0 || source.cpu >= kVmxCapabilityMaxProcessors ||
        source.current_cpu != source.cpu || source.current_vmcs != source.vmcs01 ||
        !IsNativeVmcsFrame(source.vmcs01) || !IsNativeVmcsFrame(source.vmcs02) || source.vmcs01 == source.vmcs02 ||
        !IsNativeVmxMsrBankUsable(source.profile, source.generation, source.cpu)) return false;
    const auto& owner = *source.coordinator;
    if (owner.vcpu == nullptr || owner.epoch == 0 || owner.logical_index != source.cpu ||
        !IsNestedEntryQuiescent(owner) || owner.vcpu->vmxon_active != 0 ||
        !IsNestedAdmissionActive(owner.vcpu) || source.control->phase != NativeVmEntryPhase::Root01 ||
        !IsNativeVmEntryControlValid(*source.control, source.owner, source.vmcs01)) return false;
    binding.coordinator = &owner;
    binding.model = owner.vcpu;
    binding.owner = source.owner;
    binding.frame = source.frame;
    binding.vmcs01 = source.vmcs01;
    binding.vmcs02 = source.vmcs02;
    binding.generation = source.generation;
    binding.epoch = owner.epoch;
    binding.cpu = source.cpu;
    binding.ready = true;
    return true;
}

inline bool IsNativeNestedEngineLive(const NativeNestedEngineBinding& binding, const NativeVmxMsrBank& profile,
    u64 owner_cookie, u64 published_generation) {
    if (!binding.ready || published_generation == 0 || binding.generation != published_generation ||
        binding.owner != owner_cookie || binding.coordinator == nullptr || binding.model == nullptr ||
        !IsNativeVmxMsrBankUsable(&profile, published_generation, binding.cpu)) return false;
    const auto& owner = *binding.coordinator;
    return !owner.quarantined && owner.vcpu == binding.model && owner.epoch == binding.epoch &&
        owner.logical_index == binding.cpu && IsNestedAdmissionActive(binding.model) &&
        binding.model->admission.flags == 0 && binding.model->admission.generation == binding.epoch;
}

inline bool AreNativeNestedProfilesEqual(const NativeVmxMsrBank& left, const NativeVmxMsrBank& right) {
    if (!IsNativeVmxMsrBankUsable(&left, left.capabilities.generation, left.capabilities.logical_index) ||
        !IsNativeVmxMsrBankUsable(&right, right.capabilities.generation, right.capabilities.logical_index) ||
        left.capabilities.generation != right.capabilities.generation || left.present != right.present ||
        left.capabilities.feature_control != right.capabilities.feature_control ||
        left.capabilities.vmx_basic != right.capabilities.vmx_basic) return false;
    for (u32 index = 0; index < kNativeVmxMsrCount; ++index)
        if (left.values[index] != right.values[index]) return false;
    return true;
}

// the caller proves whole-bank equality because samples contain only the capability summary
inline bool BuildNativeNestedProjectedRuntimeProfile(const VmxCapabilityMatrix& observed,
    const VmxCapabilitySample* projected, u32 sample_count, NestedRuntimeProfile& profile) {
    profile = {};
    if (!IsVmxCapabilityMatrixValid(&observed) || observed.expected_count == 0 ||
        observed.sample_count != observed.expected_count || observed.valid_count != observed.expected_count ||
        observed.generation == 0 || sample_count != observed.expected_count) return false;
    VmxCapabilityMatrix matrix{};
    if (!BuildVmxCapabilityMatrix(projected, sample_count, observed.expected_count, &matrix) ||
        !IsVmxCapabilityMatrixValid(&matrix) || matrix.generation != observed.generation ||
        (matrix.feature_union & ~observed.feature_intersection) != 0 ||
        (matrix.ept_vpid_union & ~observed.ept_vpid_intersection) != 0) return false;
    NestedRuntimeProfile candidate{};
    if (!BuildNestedRuntimeProfile(&matrix, true, &candidate)) return false;
    profile = candidate;
    return true;
}

inline bool IsNativeNestedPreparedGrant(const NativeNestedEngineBinding& binding, const NativeVmxMsrBank& profile,
    u64 owner_cookie, u64 grant_generation, u64 grant_sequence,
    const NestedEntryCoordinator& coordinator, const NestedEntryTicket& ticket) {
    return grant_generation != 0 && grant_generation == binding.generation && grant_sequence != 0 &&
        grant_sequence == ticket.sequence && binding.coordinator == &coordinator &&
        binding.epoch == ticket.epoch && binding.cpu == ticket.logical_index &&
        ValidatePreparedNestedEntry(coordinator, ticket) &&
        IsNativeNestedEngineLive(binding, profile, owner_cookie, grant_generation);
}

}  // namespace knhv
