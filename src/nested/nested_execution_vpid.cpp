#include "knhv_nested_execution.h"

namespace knhv {

NestedExecutionStatus NestedExecutionTracker::PrepareVpid(
    const NestedVpidExecutionInputs& inputs, const VpidLease& lease, VpidResidency& residency) {
    return PrepareVpidWithRoot(inputs, lease, residency, nullptr, nullptr);
}

NestedExecutionStatus NestedExecutionTracker::PrepareVpid(
    const NestedVpidExecutionInputs& inputs, const VpidLease& lease, VpidResidency& residency,
    EptGenerationRundown& rundown, const EptExecutionBinding& root) {
    return PrepareVpidWithRoot(inputs, lease, residency, &rundown, &root);
}

NestedExecutionStatus NestedExecutionTracker::PrepareVpidWithRoot(
    const NestedVpidExecutionInputs& inputs, const VpidLease& lease, VpidResidency& residency,
    EptGenerationRundown* rundown, const EptExecutionBinding* root) {
    if (context_.generation != 0 || !residency.MatchesActiveLease(lease)) {
        return NestedExecutionStatus::StateConflict;
    }
    if ((inputs.ept_binding == nullptr) != (root == nullptr)) {
        return NestedExecutionStatus::InvalidParameter;
    }
    if (root != nullptr &&
        (root->owner_id != lease.owner_id || root->generation != inputs.ept_binding->generation ||
         root->ept_pointer != inputs.ept_binding->composed_ept_pointer ||
         !rundown->MatchesExecutionBinding(*root))) {
        return NestedExecutionStatus::InvalidParameter;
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
    ept_rundown_ = rundown;
    if (root != nullptr) ept_binding_ = *root;
    return NestedExecutionStatus::Success;
}

NestedExecutionStatus NestedExecutionTracker::AcquireExecutionUse(
    const NestedExecutionContext& next, u32 logical_cpu_index, VpidCpuReference& reference,
    EptGenerationReference* ept_reference) {
    if (vpid_residency_ == nullptr || vpid_reference_ != nullptr ||
        (ept_rundown_ == nullptr) != (ept_reference == nullptr)) {
        return NestedExecutionStatus::StateConflict;
    }
    // an EPT refusal must leave the VPID CPU history untouched
    if (ept_reference != nullptr && !ept_rundown_->AcquireForExecution(ept_binding_, *ept_reference)) {
        return NestedExecutionStatus::StateConflict;
    }
    if (!vpid_residency_->Acquire(*vpid_lease_, logical_cpu_index, reference)) {
        if (ept_reference != nullptr) ept_rundown_->Release(*ept_reference);
        return NestedExecutionStatus::StateConflict;
    }
    vpid_reference_ = &reference;
    vpid_cpu_index_ = logical_cpu_index;
    ept_reference_ = ept_reference;
    PublishExitConsumption(next);
    return NestedExecutionStatus::Success;
}

NestedExecutionStatus NestedExecutionTracker::BeginOnCpu(u32 logical_cpu_index,
                                                          VpidCpuReference& reference) {
    return BeginOnCpu(logical_cpu_index, reference, nullptr);
}

NestedExecutionStatus NestedExecutionTracker::BeginOnCpu(
    u32 logical_cpu_index, VpidCpuReference& reference, EptGenerationReference& ept_reference) {
    return BeginOnCpu(logical_cpu_index, reference, &ept_reference);
}

NestedExecutionStatus NestedExecutionTracker::BeginOnCpu(
    u32 logical_cpu_index, VpidCpuReference& reference, EptGenerationReference* ept_reference) {
    auto next = context_;
    const auto status = BeginNestedExecution(&next, context_.generation);
    return status == NestedExecutionStatus::Success
        ? AcquireExecutionUse(next, logical_cpu_index, reference, ept_reference) : status;
}

NestedExecutionStatus NestedExecutionTracker::ResumeOnCpu(
    u64 sequence, u32 logical_cpu_index, VpidCpuReference& reference) {
    return ResumeOnCpu(sequence, logical_cpu_index, reference, nullptr);
}

NestedExecutionStatus NestedExecutionTracker::ResumeOnCpu(
    u64 sequence, u32 logical_cpu_index, VpidCpuReference& reference,
    EptGenerationReference& ept_reference) {
    return ResumeOnCpu(sequence, logical_cpu_index, reference, &ept_reference);
}

NestedExecutionStatus NestedExecutionTracker::ResumeOnCpu(
    u64 sequence, u32 logical_cpu_index, VpidCpuReference& reference,
    EptGenerationReference* ept_reference) {
    NestedExecutionContext next{};
    const auto status = StagePendingExit(sequence, ExitAction::ResumeGuest, next);
    return status == NestedExecutionStatus::Success
        ? AcquireExecutionUse(next, logical_cpu_index, reference, ept_reference) : status;
}

bool NestedExecutionTracker::MatchesVpidUse(
    u32 logical_cpu_index, const VpidCpuReference& reference) const {
    return vpid_reference_ == &reference && logical_cpu_index == vpid_cpu_index_;
}

bool NestedExecutionTracker::ReleaseExecutionUse() {
    if (vpid_reference_ == nullptr) return true;
    // validate both while serialized so a failed release leaves the other resource pinned
    if (!vpid_residency_->CanRelease(*vpid_reference_) ||
        (ept_reference_ != nullptr && !ept_rundown_->CanRelease(*ept_reference_))) return false;
    vpid_residency_->Release(*vpid_reference_);
    if (ept_reference_ != nullptr) ept_rundown_->Release(*ept_reference_);
    vpid_reference_ = nullptr;
    ept_reference_ = nullptr;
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
    if (!ReleaseExecutionUse()) return NestedExecutionStatus::StateConflict;
    PublishExitConsumption(next);
    return NestedExecutionStatus::Success;
}

}  // namespace knhv
