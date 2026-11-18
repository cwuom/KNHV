#pragma once

#include "knhv_nested_execution.h"

namespace knhv {

enum class SyntheticExitOperation : u32 { Query, Reflect };

#pragma pack(push, 8)

struct HvSyntheticExitV2In {
    u32 version;
    u32 size;
    u64 request_id;
    HvSessionKey session;
    SyntheticExitOperation operation;
    u32 reserved;
    u64 sequence;
    NestedExitPacketV2 packet;
};

struct HvSyntheticExitV2Out {
    u32 version;
    u32 size;
    u64 request_id;
    HvSessionKey session;
    NestedExecutionStatus status;
    u32 reserved;
    u64 generation;
    u64 last_sequence;
};

#pragma pack(pop)

// a null vCPU represents a session without an initialized software model
HvStatus SyntheticSessionAdmissionStatus(const NestedVcpu* vcpu);

// the device authenticates the session and serializes the vCPU and sequence
void DispatchSyntheticExitV2(NestedVcpu& vcpu, u64 l0_generation,
                             u64& last_sequence, InterruptState& interrupt_scratch,
                             const HvSyntheticExitV2In& request,
                             HvSyntheticExitV2Out& response);

}  // namespace knhv

static_assert(sizeof(knhv::HvSyntheticExitV2In) == 224, "synthetic exit input ABI changed");
static_assert(sizeof(knhv::HvSyntheticExitV2Out) == 56, "synthetic exit output ABI changed");
