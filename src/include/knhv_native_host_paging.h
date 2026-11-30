#pragma once

#include "knhv_nested.h"

namespace knhv {

constexpr u32 kNativePagingEntries = 512;
constexpr u64 kNativePagingAddressMask = 0x000FFFFFFFFFF000ULL;
constexpr u64 kNativePagingNx = 1ULL << 63;

enum class NativePagingStatus : u32 {
    Success, InvalidInput, SourceReadFailed, InvalidSource, CapacityExceeded, Deadline
};

constexpr u32 kNativeHostInitialTableCapacity = 8192;
constexpr u32 kNativeHostMaxTableCapacity = 65536;
constexpr u32 kNativeHostScratchTableCount = 3;

inline u32 NextNativeHostTableCapacity(u32 capacity, NativePagingStatus status) {
    if (status != NativePagingStatus::CapacityExceeded || capacity < kNativeHostInitialTableCapacity ||
        capacity >= kNativeHostMaxTableCapacity || (capacity & (capacity - 1U)) != 0) return 0;
    return capacity * 2U;
}

inline bool NativeHostCloneTableAvailable(u32 used, u32 capacity) {
    return capacity > kNativeHostScratchTableCount && capacity <= kNativeHostMaxTableCapacity &&
        used < capacity - kNativeHostScratchTableCount;
}

struct NativePagingInput {
    u64 source_root;
    u32 physical_bits;
    u32 self_slot;
    bool nx_enabled;
    bool supports_1gb;
};

struct NativePagingResult {
    NativePagingStatus status = NativePagingStatus::InvalidInput;
    u64 root = 0;
    u32 tables = 0;
    u32 leaves_4k = 0;
    u32 leaves_2m = 0;
    u32 leaves_1g = 0;
    u32 failure_level = 0;
    u32 failure_path = 0;
    u32 failure_index = 0;
    u64 failure_entry = 0;
};

struct NativeHostTranslation {
    u64 physical = 0;
    u32 cache_index = 0;
    bool writable = false;
    bool executable = false;
    bool supervisor = false;
};

inline bool NativeRecursiveTableVa(u32 self, u32 level, u32 path, u64& address) {
    address = 0;
    if (self < 256 || self >= 512 || level == 0 || level > 4 ||
        (level == 4 ? path != 0 : path >= (1U << ((4U - level) * 9U)))) return false;
    u32 slots[4] = {self, self, self, self};
    for (u32 index = 0; index < 4U - level; ++index) {
        slots[3U - index] = (path >> (index * 9U)) & 0x1FFU;
    }
    const u64 raw = (static_cast<u64>(slots[0]) << 39U) |
        (static_cast<u64>(slots[1]) << 30U) | (static_cast<u64>(slots[2]) << 21U) |
        (static_cast<u64>(slots[3]) << 12U);
    address = raw | 0xFFFF000000000000ULL;
    return true;
}

namespace native_host_paging_detail {

inline bool ValidFrame(u64 frame, u32 bits) {
    return bits >= 32 && bits <= 52 && frame != 0 && (frame & 0xFFFU) == 0 && (frame >> bits) == 0;
}

inline bool ValidEntry(u64 entry, u32 level, const NativePagingInput& input) {
    const u64 physical_mask = ((1ULL << input.physical_bits) - 1U) & kNativePagingAddressMask;
    if ((entry & kNativePagingAddressMask & ~physical_mask) != 0 ||
        (!input.nx_enabled && (entry & kNativePagingNx) != 0)) return false;
    if ((entry & 0x80U) == 0 || level == 1) return true;
    if (level == 4 || (level == 3 && !input.supports_1gb)) return false;
    const u32 shift = level == 3 ? 30U : 21U;
    const u64 reserved = ((1ULL << shift) - 1U) & ~0x1FFFULL;
    return (entry & reserved) == 0;
}

template <typename Ops>
struct CloneState {
    Ops& ops;
    const NativePagingInput& input;
    NativePagingResult result{};
    u64 root = 0;

    bool Fail(NativePagingStatus status, u32 level, u32 path, u32 index, u64 entry) {
        result.status = status;
        result.failure_level = level;
        result.failure_path = path;
        result.failure_index = index;
        result.failure_entry = entry;
        return false;
    }

    bool Allocate(u64& frame, u64*& table) {
        if (!ops.WithinBudget()) { result.status = NativePagingStatus::Deadline; return false; }
        if (!ops.AllocateTable(frame, table)) {
            result.status = NativePagingStatus::CapacityExceeded;
            return false;
        }
        if (table == nullptr || !ValidFrame(frame, input.physical_bits) || frame == input.source_root) {
            result.status = NativePagingStatus::InvalidInput;
            return false;
        }
        ++result.tables;
        return true;
    }

    bool Copy(u32 level, u32 path, u64* target) {
        const u32 first = level == 4 ? 256U : 0U;
        for (u32 index = first; index < kNativePagingEntries; ++index) {
            if ((index & 63U) == 0 && !ops.WithinBudget()) {
                return Fail(NativePagingStatus::Deadline, level, path, index, 0);
            }
            u64 entry = 0;
            if (!ops.ReadSourceEntry(level, path, index, entry)) {
                return Fail(NativePagingStatus::SourceReadFailed, level, path, index, 0);
            }
            if ((entry & 1U) == 0) continue;
            if (!ValidEntry(entry, level, input)) {
                return Fail(NativePagingStatus::InvalidSource, level, path, index, entry);
            }
            const u64 source_frame = entry & kNativePagingAddressMask;
            if (level == 4 && source_frame == input.source_root) {
                target[index] = (entry & ~(kNativePagingAddressMask | 0x18ULL)) | root;
            } else if (level == 1 || (entry & 0x80U) != 0) {
                target[index] = entry;
                if (level == 1) ++result.leaves_4k;
                else if (level == 2) ++result.leaves_2m;
                else ++result.leaves_1g;
            } else {
                u64 frame = 0;
                u64* child = nullptr;
                if (!Allocate(frame, child)) return Fail(result.status, level, path, index, entry);
                if (!Copy(level - 1U, (path << 9U) | index, child)) return false;
                // owned table frames have a verified WB kernel alias and use host PAT slot zero
                target[index] = (entry & ~(kNativePagingAddressMask | 0x18ULL)) | frame;
            }
        }
        return true;
    }
};

}  // namespace native_host_paging_detail

template <typename Ops>
NativePagingResult CloneNativeHostPaging(Ops& ops, const NativePagingInput& input) {
    using namespace native_host_paging_detail;
    if (!ValidFrame(input.source_root, input.physical_bits) || input.self_slot < 256 ||
        input.self_slot >= 512) return {};
    CloneState<Ops> state{ops, input};
    u64 self_entry = 0;
    if (!ops.ReadSourceEntry(4, 0, input.self_slot, self_entry)) {
        state.Fail(NativePagingStatus::SourceReadFailed, 4, 0, input.self_slot, 0);
        return state.result;
    }
    if ((self_entry & 1U) == 0 || (self_entry & kNativePagingAddressMask) != input.source_root) {
        state.Fail(NativePagingStatus::InvalidSource, 4, 0, input.self_slot, self_entry);
        return state.result;
    }
    u64* root = nullptr;
    if (!state.Allocate(state.root, root)) {
        state.Fail(state.result.status, 4, 0, input.self_slot, self_entry);
    } else if (state.Copy(4, 0, root)) {
        state.result.status = NativePagingStatus::Success;
        state.result.root = state.root;
    }
    return state.result;
}

template <typename Ops>
bool WalkNativeHostPaging(Ops& ops, u64 root, u32 bits, u64 linear, NativeHostTranslation& result) {
    result = {};
    using namespace native_host_paging_detail;
    if (!ValidFrame(root, bits) ||
        (linear >> 48U) != (((linear >> 47U) & 1U) != 0 ? 0xFFFFU : 0U)) return false;
    NativeHostTranslation staged{};
    staged.writable = true;
    staged.executable = true;
    const NativePagingInput input{root, bits, 256, true, true};
    for (u32 level = 4; level != 0; --level) {
        const u32 shift = 12U + (level - 1U) * 9U;
        const u32 index = static_cast<u32>((linear >> shift) & 0x1FFU);
        u64 entry = 0;
        if (!ops.ReadTargetEntry(root, index, entry) || (entry & 1U) == 0 || !ValidEntry(entry, level, input)) {
            return false;
        }
        staged.writable &= (entry & 2U) != 0;
        staged.executable &= (entry & kNativePagingNx) == 0;
        staged.supervisor |= (entry & 4U) == 0;
        if (level == 1 || (entry & 0x80U) != 0) {
            const u64 offset_mask = (1ULL << shift) - 1U;
            staged.physical = (entry & kNativePagingAddressMask & ~offset_mask) | (linear & offset_mask);
            const u32 pat_shift = level == 1 ? 7U : 12U;
            staged.cache_index = static_cast<u32>((entry >> 3U) & 3U) |
                static_cast<u32>(((entry >> pat_shift) & 1U) << 2U);
            result = staged;
            return true;
        }
        root = entry & kNativePagingAddressMask;
    }
    return false;
}

}  // namespace knhv
