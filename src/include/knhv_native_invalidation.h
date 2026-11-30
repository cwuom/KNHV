#pragma once

#include "knhv_ept.h"
#include "knhv_nested.h"
#include "knhv_vmx_capability.h"

namespace knhv {
constexpr u32 kNativePhysicalVpidMask = 1U << 5;
inline constexpr u32 NativePhysicalSecondaryControls(u32 controls) { return controls & ~kNativePhysicalVpidMask; }

enum class NativeInvalidationDisposition : u32 { Completed, InvalidOperand, BackendFailure };
enum class NativeInvalidationStep : u32 { Idle, Validate, Current, Controls, Operand, Execute, Final, Complete };
struct NativeInvalidationRequest {
    VmxOpcode opcode{};
    u32 type = 0;
    u64 first = 0, second = 0;
};
struct NativeInvalidationBinding {
    u64 owner = 0, frame = 0, vmcs01 = 0, capability_generation = 0, epoch = 0, sequence = 0;
    u64 vmxon = 0, current_vmcs12 = 0;
    u32 cpu = ~u32{0}, model_generation = 0;
};
struct NativeInvalidationInput {
    NativeInvalidationBinding binding{};
    NativeInvalidationRequest request{};
    u64 ept_vpid_cap = 0;
    u32 physical_bits = 0, linear_bits = 0;
};
struct NativeInvalidationResult {
    NativeInvalidationDisposition disposition = NativeInvalidationDisposition::BackendFailure;
    NativeInvalidationStep step = NativeInvalidationStep::Idle;
    bool attempted = false, executed = false, untagged = false;
};

inline u64 NativeInvalidationTypeCapability(VmxOpcode opcode, u32 type) {
    if (opcode == VmxOpcode::Invept) {
        if (type == 1) return kVmxEptVpidCapInveptSingleContext;
        return type == 2 ? kVmxEptVpidCapInveptAllContext : 0;
    }
    if (opcode == VmxOpcode::Invvpid && type <= 3) return 1ULL << (40 + type);
    return 0;
}

inline bool IsNativeInvalidationOperandValid(const NativeInvalidationInput& input) {
    if (input.physical_bits < 36 || input.physical_bits > 52 || (input.linear_bits != 48 && input.linear_bits != 57)) return false;
    const auto& request = input.request;
    const u64 type = NativeInvalidationTypeCapability(request.opcode, request.type);
    const u64 feature = request.opcode == VmxOpcode::Invept ? kVmxEptVpidCapInvept : kVmxEptVpidCapInvvpid;
    if (type == 0 || (input.ept_vpid_cap & (type | feature)) != (type | feature)) return false;
    if (request.opcode == VmxOpcode::Invept) {
        if (request.second != 0) return false;
        if (request.type == 2) return true;
        EptpConfig config{};
        if (!DecodeEptPointer(request.first & ~0x80ULL, &config)) return false;
        config.generation = 1;
        const u64 walk = config.walk_length == 4 ? kVmxEptVpidCapEptFourLevel : kVmxEptVpidCapEptFiveLevel;
        const u64 memory = config.memory_type == kEptMemoryTypeWb ? kVmxEptVpidCapEptWriteBack : kVmxEptVpidCapEptUncacheable;
        return IsEptpConfigValid(&config, input.physical_bits) && (input.ept_vpid_cap & (walk | memory)) == (walk | memory) &&
            ((request.first & 0x80U) == 0 || (input.ept_vpid_cap & kVmxEptVpidCapSupervisorShadowStack) != 0) &&
            ((config.flags & kEptpFlagAccessDirty) == 0 || (input.ept_vpid_cap & kVmxEptVpidCapEptAccessDirty) != 0);
    }
    if ((request.first >> 16) != 0 || (request.type != 2 && request.first == 0)) return false;
    if (request.type != 0) return true;
    const u64 high = request.second >> input.linear_bits;
    return high == ((request.second & (1ULL << (input.linear_bits - 1))) == 0 ? 0 : (1ULL << (64 - input.linear_bits)) - 1);
}

template <typename Ops>
NativeInvalidationDisposition ExecuteNativeInvalidation(Ops& ops, const NativeInvalidationInput& input, NativeInvalidationResult& result) {
    using Disposition = NativeInvalidationDisposition;
    using Step = NativeInvalidationStep;
    if (result.step != Step::Idle) return Disposition::BackendFailure;
    result.step = Step::Validate;
    const auto source = input;
    const auto& binding = source.binding;
    if (binding.owner == 0 || (binding.owner & 7U) != 0 || binding.frame == 0 || (binding.frame & 63U) != 0 ||
        binding.vmcs01 == 0 || (binding.vmcs01 & (kNestedPageSize - 1U)) != 0 || (binding.vmcs01 >> 52) != 0 ||
        binding.epoch == 0 || binding.capability_generation == 0 ||
        binding.cpu >= kVmxCapabilityMaxProcessors || source.physical_bits < 36 || source.physical_bits > 52 ||
        (source.linear_bits != 48 && source.linear_bits != 57) ||
        (source.request.opcode != VmxOpcode::Invept && source.request.opcode != VmxOpcode::Invvpid)) return Disposition::BackendFailure;
    u64 current = 0, primary = 0, secondary = 0;
    result.step = Step::Current;
    if (!ops.Identity(binding) || !ops.ReadCurrent(current) || current != binding.vmcs01) return Disposition::BackendFailure;
    result.step = Step::Controls;
    if (!ops.ReadField(kVmcsFieldPrimaryControls, primary) || primary > 0xFFFFFFFFULL ||
        ((primary & (1U << 31)) != 0 && (!ops.ReadField(kVmcsFieldSecondaryControls, secondary) || secondary > 0xFFFFFFFFULL)) ||
        (secondary & ((1U << 1) | kNativePhysicalVpidMask)) != 0 || !ops.Identity(binding)) return Disposition::BackendFailure;
    result.step = Step::Operand;
    const bool valid = IsNativeInvalidationOperandValid(source);
    if (valid && source.request.opcode == VmxOpcode::Invept) {
        alignas(16) const u64 descriptor[]{source.request.type == 1 ? source.request.first : 0, 0};
        result.step = Step::Execute;
        result.attempted = true;
        if (!ops.Invept(source.request.type, descriptor)) return Disposition::BackendFailure;
        result.executed = true;
    } else if (valid) {
        // all physical guests use VPID0, which this VM exit has already invalidated
        if (NativePhysicalSecondaryControls(kNativePhysicalVpidMask) != 0) return Disposition::BackendFailure;
        result.untagged = true;
    }
    result.step = Step::Final;
    if (!ops.ReadCurrent(current) || current != binding.vmcs01 || !ops.Identity(binding)) return Disposition::BackendFailure;
    result.disposition = valid ? Disposition::Completed : Disposition::InvalidOperand;
    result.step = Step::Complete;
    return result.disposition;
}
}  // namespace knhv
