#pragma once

#include "knhv_ept.h"

namespace knhv {

constexpr u32 kEptCpuAckMaxProcessors = kEptHookMaxCpuAcks;
constexpr u32 kEptCpuAckWordBits = 64U;
constexpr u32 kEptCpuAckWordCount =
    kEptCpuAckMaxProcessors / kEptCpuAckWordBits;
static_assert(kEptCpuAckMaxProcessors % kEptCpuAckWordBits == 0,
              "CPU ACK storage must cover every logical processor");

// callers serialize access and freeze CPU residency and enrollment before
// capturing targets, keeping that freeze through publication and retirement
// these software receipts do not prove that a CPU executed physical INVEPT
struct EptCpuAckSet {
    u64 generation;
    u32 target_count;
    u32 acknowledged_count;
    u64 targets[kEptCpuAckWordCount];
    u64 acknowledged[kEptCpuAckWordCount];
};

bool InitializeEptCpuAckSet(u64 generation, const u32* logical_cpu_indices,
                            u32 cpu_count, EptCpuAckSet* ack_set);
bool IsEptCpuAckSetValid(const EptCpuAckSet* ack_set);
bool AcknowledgeEptCpu(EptCpuAckSet* ack_set, u64 generation,
                       u32 logical_cpu_index);
bool IsEptCpuAckSetComplete(const EptCpuAckSet* ack_set, u64 generation);
// the caller supplies an already-bound target set for this low-level check
bool PublishEptGenerationWithCpuAcks(EptGeneration* pending,
                                     const EptCpuAckSet* ack_set);

enum class EptInvalidationScope : u32 {
    EptContext = 1U,
    EptAndVpidContext = 2U,
};

struct EptInvalidationIdentity {
    u64 owner_id;
    // unique within an owner for the lifetime of the EPT and VPID binding
    u64 binding_epoch;
    u64 operation_id;
    u64 topology_epoch;
    EptInvalidationScope scope;
};

struct EptInvalidationReceipt {
    EptInvalidationIdentity identity;
    u64 generation;
    u32 logical_cpu_index;
    bool succeeded;
};

class EptGenerationRundown;

// issue each object once so a delayed release cannot consume a later reference
class EptGenerationReference {
public:
    EptGenerationReference() = default;
    EptGenerationReference(const EptGenerationReference&) = delete;
    EptGenerationReference& operator=(const EptGenerationReference&) = delete;

private:
    friend class EptGenerationRundown;
    EptGenerationRundown* owner_ = nullptr;
    bool issued_ = false;
};

// serialize the rundown with the associated update and keep it alive from
// tracking through retirement, even when no references are outstanding
class EptGenerationRundown {
public:
    EptGenerationRundown() = default;
    EptGenerationRundown(const EptGenerationRundown&) = delete;
    EptGenerationRundown& operator=(const EptGenerationRundown&) = delete;

    bool Acquire(EptGenerationReference& reference);
    bool Release(EptGenerationReference& reference);
    // close admission before waiting for existing readers to release their references
    bool BeginDrain();
    bool TryRetire(u64* retired_generation);
    // use the backing record's identity when selecting a generation to reclaim
    bool TryRetireFor(u64 owner_id, u64 binding_epoch, u64 generation);

private:
    friend class EptInvalidationUpdate;
    enum class State { Empty, Open, Draining, Frozen, Published, Retired };
    bool IsAdmissionOpen() const;

    EptGeneration* active_ = nullptr;
    u64 owner_id_ = 0;
    u64 binding_epoch_ = 0;
    u64 generation_ = 0;
    u64 references_ = 0;
    State state_ = State::Empty;
};

// keep one update per binding lifetime and advance non-reused operation IDs
// serialize access and keep the CPU enrollment frozen while an update is pending
// keep the active generation object at a stable address for this binding
class EptInvalidationUpdate {
public:
    EptInvalidationUpdate() = default;
    EptInvalidationUpdate(const EptInvalidationUpdate&) = delete;
    EptInvalidationUpdate& operator=(const EptInvalidationUpdate&) = delete;

    bool TrackGeneration(EptGeneration& current, EptGenerationRundown& rundown,
                         u64 owner_id, u64 binding_epoch);
    bool Begin(EptGeneration& current,
               const EptInvalidationIdentity& identity,
               const u32* logical_cpu_indices, u32 cpu_count);
    // use BeginDrain before waiting for readers, then begin terminal invalidation
    // the largest operation ID is reserved for terminal invalidation and cannot be cancelled
    bool BeginRetirement(EptGeneration& current,
                         const EptInvalidationIdentity& identity,
                         const u32* logical_cpu_indices, u32 cpu_count);
    bool Acknowledge(const EptInvalidationReceipt& receipt);
    bool Publish(const EptInvalidationIdentity& identity, EptGeneration* current);
    bool CompleteRetirement(const EptInvalidationIdentity& identity,
                             EptGeneration* current);
    // cancel only while the active mappings are intact and a fresh operation ID remains
    // an explicit drain keeps admission closed after cancellation
    bool Cancel(const EptInvalidationIdentity& identity, const EptGeneration* current);

private:
    enum class Operation { Replace, Retire, Closed };
    bool BeginOperation(EptGeneration& current,
                        const EptInvalidationIdentity& identity,
                        const u32* logical_cpu_indices, u32 cpu_count,
                        Operation operation);
    bool IsPendingFor(const EptInvalidationIdentity& identity,
                      const EptGeneration* current) const;
    void ReleaseRundownForRetirement();

    EptGeneration* active_generation_ = nullptr;
    u64 active_generation_number_ = 0;
    EptGenerationRundown* rundown_ = nullptr;
    bool rundown_required_ = false;
    Operation operation_ = Operation::Replace;
    EptInvalidationIdentity identity_ = {};
    EptGeneration pending_ = {};
    EptCpuAckSet acks_ = {};
};

}  // namespace knhv
