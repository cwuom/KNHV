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
bool PublishEptGenerationWithCpuAcks(EptGeneration* pending,
                                     const EptCpuAckSet* ack_set);

}  // namespace knhv
