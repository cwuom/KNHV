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

// keep one update per binding lifetime and advance non-reused operation IDs
// serialize access and keep the CPU enrollment frozen until publication
// keep the active generation object at a stable address for this binding
class EptInvalidationUpdate {
public:
    EptInvalidationUpdate() = default;
    EptInvalidationUpdate(const EptInvalidationUpdate&) = delete;
    EptInvalidationUpdate& operator=(const EptInvalidationUpdate&) = delete;

    bool Begin(EptGeneration& current,
               const EptInvalidationIdentity& identity,
               const u32* logical_cpu_indices, u32 cpu_count);
    bool Acknowledge(const EptInvalidationReceipt& receipt);
    bool Publish(const EptInvalidationIdentity& identity, EptGeneration* current);

private:
    EptGeneration* active_generation_ = nullptr;
    EptInvalidationIdentity identity_ = {};
    EptGeneration pending_ = {};
    EptCpuAckSet acks_ = {};
};

}  // namespace knhv
