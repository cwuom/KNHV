#pragma once

#include "knhv_guest_memory.h"

#include <cstddef>

namespace knhv {

constexpr u32 kSyntheticGuestDataBytes = 64U * 1024U;
constexpr u32 kSyntheticGuestSlots = 4U;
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

// the allocator gives each session an integral number of complete pages
struct SyntheticGuestPages {
    u8 data[kSyntheticGuestDataBytes];
    u64 tables[kSyntheticPagingLevels][kSyntheticEntriesPerTable];
};
static_assert(offsetof(SyntheticGuestPages, tables) == kSyntheticGuestDataBytes);
static_assert(sizeof(SyntheticGuestPages) ==
              kSyntheticGuestDataBytes + kSyntheticPagingLevels * kNestedPageSize);

// the session lock serializes every use and revocation of this binding
struct SyntheticGuestBacking {
    SyntheticGuestPages* pages;
    HvSessionKey owner;
    GuestAddressSpace operand_space;
    SyntheticOperandFailure last_instruction_failure;
    u32 slot;
    bool observing_instruction;
};

bool InitializeSyntheticGuestBacking(SyntheticGuestBacking& backing,
                                     SyntheticGuestPages& pages,
                                     const HvSessionKey& owner, u32 slot, u32 revision);
void ResetSyntheticGuestBacking(SyntheticGuestBacking& backing);
NestedMemory BindSyntheticGuestBacking(SyntheticGuestBacking& backing);
// the caller must serialize dispatch with all uses of the session backing
NestedResult DispatchSyntheticInstruction(SyntheticGuestBacking& backing,
                                          NestedVcpu& vcpu,
                                          const HvSessionKey& owner,
                                          const VmxInstruction& instruction,
                                          u64 request_id);
GuestMemoryResult WalkSyntheticGuestOperand(
    SyntheticGuestBacking& backing, u64 linear, GuestAccess access,
    GuestLinearTranslation* translation);

}  // namespace knhv
