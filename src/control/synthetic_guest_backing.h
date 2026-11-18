#pragma once

#include "knhv_guest_memory.h"

namespace knhv {

constexpr u32 kSyntheticGuestDataBytes = 64U * 1024U;
constexpr u32 kSyntheticPagingLevels = 4U;
constexpr u32 kSyntheticEntriesPerTable = kNestedPageSize / sizeof(u64);

// the session owns this storage and serializes all use and revocation
struct SyntheticGuestBacking {
    u8 data[kSyntheticGuestDataBytes];
    u64 tables[kSyntheticPagingLevels][kSyntheticEntriesPerTable];
    bool initialized;
};

void InitializeSyntheticGuestBacking(SyntheticGuestBacking& backing,
                                     u32 revision);
NestedMemory BindSyntheticGuestBacking(SyntheticGuestBacking& backing);
GuestMemoryResult WalkSyntheticGuestOperand(
    SyntheticGuestBacking& backing, u64 linear, GuestAccess access,
    GuestLinearTranslation* translation);

}  // namespace knhv
