#include "knhv_ept_cpu_ack.h"

namespace knhv {
namespace {

u32 CountBits(u64 value) {
    u32 count = 0;
    while (value != 0) {
        value &= value - 1ULL;
        ++count;
    }
    return count;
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

}  // namespace knhv
