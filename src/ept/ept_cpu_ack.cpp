#include "knhv_ept_cpu_ack.h"

namespace knhv {
namespace {

constexpr u64 kLastInvalidationOperationId = ~u64{0};

u32 CountBits(u64 value) {
    u32 count = 0;
    while (value != 0) {
        value &= value - 1ULL;
        ++count;
    }
    return count;
}

bool IsInvalidationIdentityValid(const EptInvalidationIdentity& identity) {
    return identity.owner_id != 0 && identity.binding_epoch != 0 &&
           identity.operation_id != 0 && identity.topology_epoch != 0 &&
           (identity.scope == EptInvalidationScope::EptContext ||
            identity.scope == EptInvalidationScope::EptAndVpidContext);
}

bool SameBinding(const EptInvalidationIdentity& left,
                 const EptInvalidationIdentity& right) {
    return left.owner_id == right.owner_id &&
           left.binding_epoch == right.binding_epoch;
}

bool SameInvalidation(const EptInvalidationIdentity& left,
                      const EptInvalidationIdentity& right) {
    return SameBinding(left, right) && left.operation_id == right.operation_id &&
           left.topology_epoch == right.topology_epoch && left.scope == right.scope;
}

bool IsActiveGeneration(const EptGeneration& generation) {
    return generation.version == kEptContractVersion &&
           generation.size >= sizeof(generation) &&
           generation.size <= kEptMaxStructSize && generation.reserved == 0 &&
           generation.generation != 0 &&
           generation.state == static_cast<u32>(EptGenerationState::Active);
}

}  // namespace

bool InitializeEptCpuAckSet(u64 generation, const u32* logical_cpu_indices,
                            u32 cpu_count, EptCpuAckSet* ack_set) {
    if (ack_set == nullptr || logical_cpu_indices == nullptr ||
        generation == 0 || cpu_count == 0 ||
        cpu_count > kEptCpuAckMaxProcessors) {
        return false;
    }
    u64 targets[kEptCpuAckWordCount] = {};
    for (u32 index = 0; index < cpu_count; ++index) {
        const u32 cpu = logical_cpu_indices[index];
        if (cpu >= kEptCpuAckMaxProcessors) return false;
        const u32 word = cpu / kEptCpuAckWordBits;
        const u64 bit = 1ULL << (cpu % kEptCpuAckWordBits);
        if ((targets[word] & bit) != 0) return false;
        targets[word] |= bit;
    }
    ack_set->generation = generation;
    ack_set->target_count = cpu_count;
    ack_set->acknowledged_count = 0;
    for (u32 word = 0; word < kEptCpuAckWordCount; ++word) {
        ack_set->targets[word] = targets[word];
        ack_set->acknowledged[word] = 0;
    }
    return true;
}

bool IsEptCpuAckSetValid(const EptCpuAckSet* ack_set) {
    if (ack_set == nullptr || ack_set->generation == 0 ||
        ack_set->target_count == 0 ||
        ack_set->target_count > kEptCpuAckMaxProcessors ||
        ack_set->acknowledged_count > ack_set->target_count) {
        return false;
    }
    u32 target_count = 0;
    u32 acknowledged_count = 0;
    for (u32 word = 0; word < kEptCpuAckWordCount; ++word) {
        if ((ack_set->acknowledged[word] & ~ack_set->targets[word]) != 0) {
            return false;
        }
        target_count += CountBits(ack_set->targets[word]);
        acknowledged_count += CountBits(ack_set->acknowledged[word]);
    }
    return target_count == ack_set->target_count &&
           acknowledged_count == ack_set->acknowledged_count;
}

bool AcknowledgeEptCpu(EptCpuAckSet* ack_set, u64 generation,
                       u32 logical_cpu_index) {
    if (!IsEptCpuAckSetValid(ack_set) ||
        ack_set->generation != generation ||
        logical_cpu_index >= kEptCpuAckMaxProcessors) {
        return false;
    }
    const u32 word = logical_cpu_index / kEptCpuAckWordBits;
    const u64 bit = 1ULL << (logical_cpu_index % kEptCpuAckWordBits);
    if ((ack_set->targets[word] & bit) == 0 ||
        (ack_set->acknowledged[word] & bit) != 0) {
        return false;
    }
    ack_set->acknowledged[word] |= bit;
    ++ack_set->acknowledged_count;
    return true;
}

bool IsEptCpuAckSetComplete(const EptCpuAckSet* ack_set, u64 generation) {
    if (!IsEptCpuAckSetValid(ack_set) ||
        ack_set->generation != generation) {
        return false;
    }
    for (u32 word = 0; word < kEptCpuAckWordCount; ++word) {
        if (ack_set->acknowledged[word] != ack_set->targets[word]) {
            return false;
        }
    }
    return true;
}

bool PublishEptGenerationWithCpuAcks(EptGeneration* pending,
                                     const EptCpuAckSet* ack_set) {
    if (pending == nullptr || pending->version != kEptContractVersion ||
        pending->size < sizeof(*pending) ||
        pending->size > kEptMaxStructSize || pending->reserved != 0 ||
        pending->state != static_cast<u32>(EptGenerationState::Pending) ||
        pending->parent_generation == 0 ||
        pending->observed_cpu_acks > pending->required_cpu_acks ||
        !IsEptCpuAckSetComplete(ack_set, pending->generation) ||
        pending->required_cpu_acks != ack_set->target_count) {
        return false;
    }
    u64 next = 0;
    if (!NextEptGeneration(pending->parent_generation, &next) ||
        pending->generation != next) {
        return false;
    }
    EptGeneration staged = *pending;
    staged.observed_cpu_acks = ack_set->acknowledged_count;
    if (!PublishEptGeneration(&staged)) return false;
    *pending = staged;
    return true;
}

bool EptGenerationRundown::IsAdmissionOpen() const {
    return state_ == State::Open && active_ != nullptr &&
           active_->generation == generation_ && IsActiveGeneration(*active_);
}

bool EptGenerationRundown::Acquire(EptGenerationReference& reference) {
    if (!IsAdmissionOpen() || reference.issued_ || references_ == ~0ULL) {
        return false;
    }
    reference.owner_ = this;
    reference.issued_ = true;
    ++references_;
    return true;
}

bool EptGenerationRundown::MatchesExecutionBinding(const EptExecutionBinding& binding) const {
    return IsAdmissionOpen() && ept_pointer_ != 0 && binding.ept_pointer == ept_pointer_ &&
           binding.generation == generation_ && binding.owner_id == owner_id_ &&
           binding.binding_epoch == binding_epoch_;
}

bool EptGenerationRundown::AcquireForExecution(const EptExecutionBinding& binding,
                                               EptGenerationReference& reference) {
    if (!MatchesExecutionBinding(binding) || !Acquire(reference)) return false;
    reference.for_execution_ = true;
    ++execution_references_;
    return true;
}

bool EptGenerationRundown::CanRelease(const EptGenerationReference& reference) const {
    return reference.owner_ == this && references_ != 0 &&
           (!reference.for_execution_ || execution_references_ != 0);
}

bool EptGenerationRundown::Release(EptGenerationReference& reference) {
    if (!CanRelease(reference)) return false;
    if (reference.for_execution_) --execution_references_;
    reference.owner_ = nullptr;
    --references_;
    return true;
}

bool EptGenerationRundown::BeginDrain() {
    if (!IsAdmissionOpen()) return false;
    state_ = State::Draining;
    return true;
}

bool EptGenerationRundown::BeginReplacementDrain() {
    if (ept_pointer_ == 0 || !IsAdmissionOpen()) return false;
    state_ = State::ReplacementDraining;
    return true;
}

bool EptGenerationRundown::TryRetire(u64* retired_generation) {
    if (retired_generation == nullptr ||
        !TryRetireFor(owner_id_, binding_epoch_, generation_)) {
        return false;
    }
    *retired_generation = generation_;
    return true;
}

bool EptGenerationRundown::TryRetireFor(u64 owner_id, u64 binding_epoch,
                                       u64 generation) {
    if (state_ != State::Published || references_ != 0 ||
        owner_id != owner_id_ || binding_epoch != binding_epoch_ ||
        generation != generation_) {
        return false;
    }
    state_ = State::Retired;
    return true;
}

bool EptInvalidationUpdate::TrackGeneration(
    EptGeneration& current, EptGenerationRundown& rundown,
    u64 owner_id, u64 binding_epoch) {
    return TrackGenerationWithRoot(current, rundown, owner_id, binding_epoch, 0);
}

bool EptInvalidationUpdate::TrackGenerationWithRoot(
    EptGeneration& current, EptGenerationRundown& rundown,
    u64 owner_id, u64 binding_epoch, u64 ept_pointer) {
    if (operation_ == Operation::Closed || rundown_ != nullptr ||
        (execution_root_required_ && ept_pointer == 0) ||
        rundown.state_ != EptGenerationRundown::State::Empty ||
        owner_id == 0 || binding_epoch == 0 || !IsActiveGeneration(current) ||
        (active_generation_ != nullptr && active_generation_ != &current) ||
        pending_.state == static_cast<u32>(EptGenerationState::Pending)) {
        return false;
    }
    if (active_generation_ != nullptr &&
        (current.generation != active_generation_number_ ||
         owner_id != identity_.owner_id || binding_epoch != identity_.binding_epoch)) {
        return false;
    }
    rundown.active_ = &current;
    rundown.owner_id_ = owner_id;
    rundown.binding_epoch_ = binding_epoch;
    rundown.generation_ = current.generation;
    rundown.ept_pointer_ = ept_pointer;
    rundown.state_ = EptGenerationRundown::State::Open;
    rundown_ = &rundown;
    rundown_required_ = true;
    execution_root_required_ = ept_pointer != 0;
    return true;
}

bool EptInvalidationUpdate::TrackExecutableGeneration(
    EptGeneration& current, EptGenerationRundown& rundown, const EptExecutionBinding& binding) {
    EptpConfig config{};
    if (binding.generation != current.generation ||
        !DecodeEptPointer(binding.ept_pointer, &config) || config.root_physical == 0) return false;
    return TrackGenerationWithRoot(current, rundown, binding.owner_id,
                                   binding.binding_epoch, binding.ept_pointer);
}

bool EptInvalidationUpdate::Begin(EptGeneration& current,
                                  const EptInvalidationIdentity& identity,
                                  const u32* logical_cpu_indices, u32 cpu_count) {
    return BeginOperation(current, identity, logical_cpu_indices, cpu_count,
                          Operation::Replace);
}

bool EptInvalidationUpdate::BeginRetirement(
    EptGeneration& current, const EptInvalidationIdentity& identity,
    const u32* logical_cpu_indices, u32 cpu_count) {
    return BeginOperation(current, identity, logical_cpu_indices, cpu_count,
                          Operation::Retire);
}

bool EptInvalidationUpdate::BeginOperation(
    EptGeneration& current, const EptInvalidationIdentity& identity,
    const u32* logical_cpu_indices, u32 cpu_count, Operation operation) {
    if (operation_ == Operation::Closed || !IsInvalidationIdentityValid(identity) ||
        (operation == Operation::Replace && identity.operation_id == kLastInvalidationOperationId) ||
        pending_.state == static_cast<u32>(EptGenerationState::Pending)) {
        return false;
    }
    if (rundown_required_) {
        if (rundown_ == nullptr || rundown_->active_ != &current ||
            rundown_->generation_ != current.generation ||
            rundown_->owner_id_ != identity.owner_id ||
            rundown_->binding_epoch_ != identity.binding_epoch || rundown_->execution_references_ != 0) {
            return false;
        }
        using State = EptGenerationRundown::State;
        const bool draining_for_retirement =
            operation == Operation::Retire && rundown_->state_ == State::Draining;
        if (rundown_->state_ != State::Open && rundown_->state_ != State::ReplacementDraining &&
            !draining_for_retirement) return false;
    }
    if (active_generation_ != nullptr &&
        (active_generation_ != &current || !SameBinding(identity_, identity) ||
         current.generation != active_generation_number_ ||
         identity.operation_id <= identity_.operation_id ||
         identity.topology_epoch < identity_.topology_epoch)) {
        return false;
    }
    EptGeneration staged = {};
    if (operation == Operation::Retire) {
        if (rundown_ == nullptr || rundown_->references_ != 0 ||
            !IsActiveGeneration(current)) return false;
        staged = current;
        staged.state = static_cast<u32>(EptGenerationState::Pending);
        staged.observed_cpu_acks = 0;
    } else if (!BeginEptGeneration(&current, &staged)) {
        return false;
    }
    if (!InitializeEptCpuAckSet(staged.generation, logical_cpu_indices, cpu_count, &acks_)) {
        return false;
    }
    staged.required_cpu_acks = acks_.target_count;
    active_generation_ = &current;
    active_generation_number_ = current.generation;
    pending_ = staged;
    identity_ = identity;
    operation_ = operation;
    if (rundown_ != nullptr && rundown_->state_ == EptGenerationRundown::State::Open) {
        rundown_->state_ = EptGenerationRundown::State::Frozen;
    }
    return true;
}

bool EptInvalidationUpdate::Acknowledge(const EptInvalidationReceipt& receipt) {
    return Acknowledge(receipt, 0);
}

bool EptInvalidationUpdate::Acknowledge(const EptInvalidationReceipt& receipt,
                                       u64 invalidated_ept_pointer) {
    const u64 expected_ept_pointer = rundown_ != nullptr ? rundown_->ept_pointer_ : 0;
    return invalidated_ept_pointer == expected_ept_pointer &&
           pending_.state == static_cast<u32>(EptGenerationState::Pending) &&
           receipt.succeeded && SameInvalidation(identity_, receipt.identity) &&
           AcknowledgeEptCpu(&acks_, receipt.generation, receipt.logical_cpu_index);
}

bool EptInvalidationUpdate::IsPendingFor(const EptInvalidationIdentity& identity,
                                         const EptGeneration* current) const {
    return current != nullptr && current == active_generation_ &&
           pending_.state == static_cast<u32>(EptGenerationState::Pending) &&
           SameInvalidation(identity_, identity) &&
           current->generation == active_generation_number_ &&
           IsActiveGeneration(*current);
}

bool EptInvalidationUpdate::Cancel(const EptInvalidationIdentity& identity,
                                   const EptGeneration* current) {
    if (identity.operation_id == kLastInvalidationOperationId || !IsPendingFor(identity, current)) {
        return false;
    }
    // keep the last operation identity so the retry cannot consume old receipts
    pending_ = {};
    acks_ = {};
    if (rundown_ != nullptr && rundown_->state_ == EptGenerationRundown::State::Frozen) {
        rundown_->state_ = EptGenerationRundown::State::Open;
    }
    return true;
}

bool EptInvalidationUpdate::Publish(const EptInvalidationIdentity& identity,
                                    EptGeneration* current) {
    if (operation_ != Operation::Replace || !IsPendingFor(identity, current) ||
        !PublishEptGenerationWithCpuAcks(&pending_, &acks_)) {
        return false;
    }
    *current = pending_;
    active_generation_number_ = current->generation;
    ReleaseRundownForRetirement();
    return true;
}

bool EptInvalidationUpdate::CompleteRetirement(
    const EptInvalidationIdentity& identity, EptGeneration* current) {
    if (operation_ != Operation::Retire || !IsPendingFor(identity, current) ||
        rundown_ == nullptr || rundown_->references_ != 0 ||
        !IsEptCpuAckSetComplete(&acks_, pending_.generation)) {
        return false;
    }
    pending_.state = static_cast<u32>(EptGenerationState::Retired);
    pending_.observed_cpu_acks = acks_.acknowledged_count;
    *current = pending_;
    operation_ = Operation::Closed;
    ReleaseRundownForRetirement();
    return true;
}

void EptInvalidationUpdate::ReleaseRundownForRetirement() {
    if (rundown_ == nullptr) return;
    // the detached generation retains its own references until reclamation
    rundown_->active_ = nullptr;
    rundown_->state_ = EptGenerationRundown::State::Published;
    rundown_ = nullptr;
}

}  // namespace knhv
