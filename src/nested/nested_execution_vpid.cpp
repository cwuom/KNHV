#include "knhv_nested_execution.h"

namespace knhv {

NestedExecutionStatus NestedExecutionTracker::PrepareVpid(
    const NestedVpidExecutionInputs& inputs, const VpidLease& lease, VpidResidency& residency) {
    if (context_.generation != 0 || !residency.MatchesActiveLease(lease)) {
        return NestedExecutionStatus::StateConflict;
    }
    NestedExecutionContext prepared{};
    const auto status = PrepareNestedExecution(&inputs.vmcs12, &inputs.capabilities, &inputs.policy,
        &inputs.image, inputs.ept_binding, &lease, &inputs.vpid_binding, &inputs.time,
        &inputs.interrupt, inputs.vmcs12_id, inputs.vmcs02_id, &prepared);
    if (status != NestedExecutionStatus::Success) return status;
    if (!InitializeContext(prepared, inputs.l0_generation, inputs.vcpu_id,
            inputs.capabilities.max_physical_address_bits, inputs.capabilities.linear_address_bits)) {
        return NestedExecutionStatus::InvalidParameter;
    }
    vpid_lease_ = &lease;
    vpid_residency_ = &residency;
    return NestedExecutionStatus::Success;
}

NestedExecutionStatus NestedExecutionTracker::AcquireVpidUse(
    const NestedExecutionContext& next, u32 logical_cpu_index, VpidCpuReference& reference) {
    if (vpid_residency_ == nullptr || vpid_reference_ != nullptr ||
        !vpid_residency_->Acquire(*vpid_lease_, logical_cpu_index, reference)) {
        return NestedExecutionStatus::StateConflict;
    }
    vpid_reference_ = &reference;
    vpid_cpu_index_ = logical_cpu_index;
    PublishExitConsumption(next);
    return NestedExecutionStatus::Success;
}

NestedExecutionStatus NestedExecutionTracker::BeginOnCpu(u32 logical_cpu_index,
                                                          VpidCpuReference& reference) {
    auto next = context_;
    const auto status = BeginNestedExecution(&next, context_.generation);
    return status == NestedExecutionStatus::Success
        ? AcquireVpidUse(next, logical_cpu_index, reference) : status;
}

NestedExecutionStatus NestedExecutionTracker::ResumeOnCpu(
    u64 sequence, u32 logical_cpu_index, VpidCpuReference& reference) {
    NestedExecutionContext next{};
    const auto status = StagePendingExit(sequence, ExitAction::ResumeGuest, next);
    return status == NestedExecutionStatus::Success
        ? AcquireVpidUse(next, logical_cpu_index, reference) : status;
}

bool NestedExecutionTracker::MatchesVpidUse(
    u32 logical_cpu_index, const VpidCpuReference& reference) const {
    return vpid_reference_ == &reference && logical_cpu_index == vpid_cpu_index_;
}

bool NestedExecutionTracker::ReleaseVpidUse() {
    if (vpid_reference_ == nullptr) return true;
    if (!vpid_residency_->Release(*vpid_reference_)) return false;
    vpid_reference_ = nullptr;
    return true;
}

NestedExecutionStatus NestedExecutionTracker::RecordOnCpu(
    const NestedExitPacketV2& packet, const ExitPolicy& policy, u64 sequence,
    u32 logical_cpu_index, VpidCpuReference& reference) {
    if (!MatchesVpidUse(logical_cpu_index, reference)) return NestedExecutionStatus::StateConflict;
    return RecordExit(packet, policy, sequence);
}

NestedExecutionStatus NestedExecutionTracker::ConfirmVpidQuiescent(
    u32 logical_cpu_index, VpidCpuReference& reference) {
    if (!MatchesVpidUse(logical_cpu_index, reference)) return NestedExecutionStatus::StateConflict;
    auto next = context_;
    if (next.state != static_cast<u32>(NestedExecutionState::Quarantined)) {
        const auto status = QuarantineNestedExecution(&next, next.generation);
        if (status != NestedExecutionStatus::Success) return status;
    }
    if (!ReleaseVpidUse()) return NestedExecutionStatus::StateConflict;
    PublishExitConsumption(next);
    return NestedExecutionStatus::Success;
}

}  // namespace knhv
