#pragma once

#include "knhv_guest_memory.h"

namespace knhv {

constexpr u32 kSyntheticGuestDataBytes = 64U * 1024U;
constexpr u32 kSyntheticPagingLevels = 4U;
constexpr u32 kSyntheticEntriesPerTable = kNestedPageSize / sizeof(u64);

enum class SyntheticFailureStage : u32 { None, Translation, PhysicalAccess };

struct SyntheticOperandFailure {
    u64 request_id;
    u64 address;
    GuestMemoryResult memory;
    SyntheticFailureStage stage;
    NestedMemoryAccess access;
};

// the session owns this storage and serializes all use and revocation
struct SyntheticGuestBacking {
    u8 data[kSyntheticGuestDataBytes];
    u64 tables[kSyntheticPagingLevels][kSyntheticEntriesPerTable];
    SyntheticOperandFailure last_instruction_failure;
    bool initialized;
    bool observing_instruction;
};

void InitializeSyntheticGuestBacking(SyntheticGuestBacking& backing,
                                     u32 revision);
NestedMemory BindSyntheticGuestBacking(SyntheticGuestBacking& backing);
// the caller must serialize dispatch with all uses of the session backing
NestedResult DispatchSyntheticInstruction(SyntheticGuestBacking& backing,
                                          NestedVcpu& vcpu,
                                          const VmxInstruction& instruction,
                                          u64 request_id);
GuestMemoryResult WalkSyntheticGuestOperand(
    SyntheticGuestBacking& backing, u64 linear, GuestAccess access,
    GuestLinearTranslation* translation);

}  // namespace knhv
