#include "knhv_synthetic_exit.h"

#include "nested_internal.h"

namespace knhv {
namespace {

constexpr u64 kSyntheticVmcs02Id = ~0ULL;

bool PrepareSyntheticExit(const NestedVcpu& vcpu, const NestedVmcs12& slot,
                           InterruptState& interrupt, NestedExecutionContext& prepared) {
    Vmcs12Model vmcs = {};
    if (!ReadVmcs12Model(&vcpu, &slot, &vmcs) ||
        (vmcs.secondary_controls & kNestedSecondaryEnableVpid) != 0) return false;

    Vmcs02Policy policy = {};
    policy.size = sizeof(policy);
    policy.version = kVmcs02ModelVersion;
    policy.generation = vcpu.generation;
    policy.host_cr0 = vcpu.capabilities.cr0_fixed0;
    policy.host_cr4 = vcpu.capabilities.cr4_fixed0;
    const bool ept_enabled = (vmcs.secondary_controls & kNestedSecondaryEnableEpt) != 0;
    Vmcs02EptBinding ept = {};
    if (ept_enabled) {
        constexpr u64 page_offset = kNestedPageSize - 1U;
        // use a distinct numerical root for the software image
        const u64 l1_root = vmcs.ept_pointer & ~page_offset;
        const u64 l0_root = l1_root == kNestedPageSize ? 2U * kNestedPageSize : kNestedPageSize;
        policy.ept_pointer = l0_root | (vmcs.ept_pointer & page_offset);
        ept.size = sizeof(ept);
        ept.version = kVmcs02EptBindingContractVersion;
        ept.generation = policy.generation;
        ept.l1_ept_pointer = vmcs.ept_pointer;
        ept.composed_ept_pointer = policy.ept_pointer;
        ept.flags = kVmcs02EptBindingRequireMemoryTypeMatch;
    }
    Vmcs02Image image = {};
    const auto status = ept_enabled
        ? BuildVmcs02ModelWithEpt(&vmcs, &vcpu.capabilities, &policy, &ept, &image)
        : BuildVmcs02Model(&vmcs, &vcpu.capabilities, &policy, &image);
    if (status != Vmcs02BuildStatus::Success) return false;

    NestedTimeState time = {};
    InitializeNestedTimeState(policy.generation, &time);
    interrupt = {};
    interrupt.size = sizeof(interrupt);
    interrupt.version = kInterruptContractVersion;
    interrupt.generation = policy.generation;
    interrupt.next_sequence = 1;
    return PrepareNestedExecution(&vmcs, &vcpu.capabilities, &policy, &image,
        ept_enabled ? &ept : nullptr, nullptr, nullptr, &time, &interrupt,
        slot.region_gpa, kSyntheticVmcs02Id, &prepared) == NestedExecutionStatus::Success;
}

NestedExecutionStatus ReflectSyntheticExit(NestedVcpu& vcpu, const NestedVmcs12& slot,
                                            u64 l0_generation, InterruptState& interrupt,
                                            const HvSyntheticExitV2In& request) {
    NestedExecutionContext prepared = {};
    NestedExecutionTracker tracker;
    if (!PrepareSyntheticExit(vcpu, slot, interrupt, prepared) ||
        !tracker.InitializeForSyntheticReflection(prepared, l0_generation, vcpu)) {
        return NestedExecutionStatus::InvalidParameter;
    }
    const auto begin = tracker.Begin();
    if (begin != NestedExecutionStatus::Success) return begin;

    auto packet = request.packet;
    packet.l0_generation = l0_generation;
    packet.vcpu_id = vcpu.admission.generation;
    packet.vmcs12_id = prepared.vmcs12_id;
    packet.vmcs02_id = prepared.vmcs02_id;
    ExitPolicy policy = {};
    policy.size = sizeof(policy);
    policy.version = kExitContractVersion;
    policy.level = 1;
    policy.flags = kExitPolicyReflectEpt | kExitPolicyReflectVmx;
    policy.allowed_classes = kExitClassMemory | kExitClassNestedVmx | kExitClassIo;
    policy.max_instruction_length = kExitMaxInstructionLength;
    policy.generation = prepared.generation;
    const auto recorded = tracker.Record(packet, policy, request.sequence);
    if (recorded == NestedExecutionStatus::QuarantineRequired) ResetNestedAdmission(&vcpu);
    if (recorded != NestedExecutionStatus::Success) return recorded;
    return tracker.CommitSyntheticReflection(vcpu, request.sequence);
}

bool IsReflectRequestValid(const HvSyntheticExitV2In& request) {
    const auto& packet = request.packet;
    constexpr u32 unsupported_flags = kNestedExitPacketFlagHostOwned |
        kNestedExitPacketFlagEntryFailure | kNestedExitPacketFlagHasEptpId |
        kNestedExitPacketFlagHasVpidId;
    return request.operation == SyntheticExitOperation::Reflect && request.sequence != 0 &&
           packet.size == sizeof(packet) && packet.version == kNestedExitPacketVersion &&
           packet.l1_generation != 0 &&
           packet.l0_generation == 0 && packet.vcpu_id == 0 &&
           packet.vmcs12_id == 0 && packet.vmcs02_id == 0 &&
           (packet.flags & unsupported_flags) == 0;
}

}  // namespace

HvStatus SyntheticSessionAdmissionStatus(const NestedVcpu* vcpu) {
    if (vcpu == nullptr) return HvStatus::NestedUnavailable;
    return IsNestedAdmissionActive(vcpu) ? HvStatus::Success : HvStatus::Quarantined;
}

void DispatchSyntheticExitV2(NestedVcpu& vcpu, u64 l0_generation, u64& last_sequence,
                             InterruptState& interrupt_scratch, const HvSyntheticExitV2In& request,
                             HvSyntheticExitV2Out& response) {
    response = {};
    response.version = kAbiV2Version;
    response.size = sizeof(response);
    response.request_id = request.request_id;
    response.session = request.session;
    response.status = NestedExecutionStatus::InvalidParameter;
    if (request.version != kAbiV2Version || request.size != sizeof(request) ||
        request.reserved != 0 || request.session.reserved != 0 || l0_generation == 0 ||
        request.session.client_id == 0 || request.session.generation == 0) return;
    if (request.session.client_id != vcpu.admission.generation) {
        response.status = NestedExecutionStatus::GenerationMismatch;
        return;
    }
    response.last_sequence = last_sequence;
    const auto* slot = nested_internal::CurrentSyntheticReflectionTarget(vcpu);
    if (request.operation == SyntheticExitOperation::Query) {
        if (request.sequence != 0 || request.packet.l1_generation != 0) return;
        response.status = slot == nullptr ? NestedExecutionStatus::StateConflict
                                          : NestedExecutionStatus::Success;
        response.generation = slot == nullptr ? 0 : vcpu.generation;
        return;
    }
    if (!IsReflectRequestValid(request)) return;
    response.generation = vcpu.generation;
    if (request.sequence <= last_sequence || slot == nullptr) {
        response.status = NestedExecutionStatus::StateConflict;
        return;
    }
    if (request.packet.l1_generation != vcpu.generation) {
        response.status = NestedExecutionStatus::GenerationMismatch;
        return;
    }
    response.status = ReflectSyntheticExit(vcpu, *slot, l0_generation, interrupt_scratch, request);
    if (response.status == NestedExecutionStatus::Success) {
        last_sequence = request.sequence;
        response.last_sequence = last_sequence;
        response.generation = vcpu.generation;
    }
}

}  // namespace knhv
