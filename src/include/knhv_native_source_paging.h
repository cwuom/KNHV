#pragma once

#include "knhv_native_host_paging.h"

namespace knhv {
enum class NativeSourcePagingStatus : u32 {
    Success, InvalidInput, Identity, BackendFailure, Unmapped, Unsupported, Cache
};
struct NativeSourcePagingInput {
    u64 root = 0, cr0 = 0, cr4 = 0, efer = 0, pat = 0;
    u32 physical_bits = 0, self_slot = 0;
    bool supports_1gb = false;
};
struct NativeSourceWalk {
    NativeHostTranslation translation{};
    u64 frames[4]{}, entries[4]{}, self_entry = 0;
    u32 count = 0, leaf_level = 0;
};

namespace native_source_paging_detail {
inline NativeSourcePagingStatus Validate(const NativeSourcePagingInput& input, u64 linear) {
    if (!native_host_paging_detail::ValidFrame(input.root, input.physical_bits) ||
        input.self_slot < 256 || input.self_slot >= kNativePagingEntries ||
        (linear >> 48) != (((linear >> 47) & 1U) != 0 ? 0xFFFFU : 0U))
        return NativeSourcePagingStatus::InvalidInput;
    for (u32 index = 0; index < 8; ++index) {
        const u64 type = (input.pat >> (index * 8)) & 0xFFU;
        if (type > 7 || type == 2 || type == 3) return NativeSourcePagingStatus::InvalidInput;
    }
    constexpr u64 unsupported_cr4 = (1ULL << 12) | (1ULL << 24) | (1ULL << 27) | (1ULL << 28);
    if ((input.cr0 & 0x80000001ULL) != 0x80000001ULL || (input.cr0 & (3ULL << 29)) != 0 ||
        (input.cr4 & (1U << 5)) == 0 || (input.cr4 & unsupported_cr4) != 0 ||
        (input.efer & 0x500U) != 0x500U) return NativeSourcePagingStatus::Unsupported;
    return (input.pat & 0xFFU) == 6 ? NativeSourcePagingStatus::Success : NativeSourcePagingStatus::Cache;
}

template <class Ops>
NativeSourcePagingStatus Read(Ops& ops, u32 level, u32 path, u64 frame, u32 index, u64& entry) {
    if (!ops.Identity()) return NativeSourcePagingStatus::Identity;
    const bool read = ops.ReadEntry(level, path, frame, index, entry);
    if (!ops.Identity()) return NativeSourcePagingStatus::Identity;
    return read ? NativeSourcePagingStatus::Success : NativeSourcePagingStatus::BackendFailure;
}
inline bool SameTranslation(const NativeHostTranslation& a, const NativeHostTranslation& b) {
    return a.physical == b.physical && a.cache_index == b.cache_index && a.writable == b.writable &&
        a.executable == b.executable && a.supervisor == b.supervisor;
}
}

template <class Ops>
NativeSourcePagingStatus WalkNativeSourcePaging(Ops& ops, const NativeSourcePagingInput& input,
    u64 linear, NativeSourceWalk& out) {
    out = {};
    const auto valid = native_source_paging_detail::Validate(input, linear);
    if (valid != NativeSourcePagingStatus::Success) return valid;
    NativeSourceWalk staged;
    const NativePagingInput profile{input.root, input.physical_bits, input.self_slot,
        (input.efer & (1U << 11)) != 0, input.supports_1gb};
    const auto self = native_source_paging_detail::Read(ops, 4, 0, input.root, input.self_slot, staged.self_entry);
    if (self != NativeSourcePagingStatus::Success) return self;
    if ((staged.self_entry & 1U) == 0) return NativeSourcePagingStatus::Unmapped;
    if (!native_host_paging_detail::ValidEntry(staged.self_entry, 4, profile) ||
        (staged.self_entry & 0x87U) != 3 || (staged.self_entry & kNativePagingAddressMask) != input.root)
        return NativeSourcePagingStatus::Unsupported;
    if ((staged.self_entry & 0x18U) != 0) return NativeSourcePagingStatus::Cache;

    u64 frame = input.root;
    u32 path = 0;
    staged.translation.writable = true;
    staged.translation.executable = true;
    for (u32 level = 4; level != 0; --level) {
        const u32 shift = 12U + (level - 1U) * 9U;
        const u32 index = static_cast<u32>((linear >> shift) & 0x1FFU);
        u64 entry = 0;
        const auto read = native_source_paging_detail::Read(ops, level, path, frame, index, entry);
        if (read != NativeSourcePagingStatus::Success) return read;
        if ((entry & 1U) == 0) return NativeSourcePagingStatus::Unmapped;
        if (!native_host_paging_detail::ValidEntry(entry, level, profile)) return NativeSourcePagingStatus::Unsupported;
        staged.frames[staged.count] = frame;
        staged.entries[staged.count++] = entry;
        staged.translation.writable &= (entry & 2U) != 0;
        staged.translation.executable &= (entry & kNativePagingNx) == 0;
        staged.translation.supervisor |= (entry & 4U) == 0;
        if (level == 1 || (entry & 0x80U) != 0) {
            const u64 offset = (1ULL << shift) - 1U;
            staged.translation.physical = (entry & kNativePagingAddressMask & ~offset) | (linear & offset);
            const u32 pat_bit = level == 1 ? 7U : 12U;
            staged.translation.cache_index = static_cast<u32>((entry >> 3U) & 3U) |
                static_cast<u32>(((entry >> pat_bit) & 1U) << 2U);
            staged.leaf_level = level;
            out = staged;
            return NativeSourcePagingStatus::Success;
        }
        if ((entry & 0x18U) != 0) return NativeSourcePagingStatus::Cache;
        frame = entry & kNativePagingAddressMask;
        if (!native_host_paging_detail::ValidFrame(frame, input.physical_bits)) return NativeSourcePagingStatus::Unsupported;
        path = (path << 9U) | index;
    }
    return NativeSourcePagingStatus::Unmapped;
}
inline bool SameNativeSourceWalk(const NativeSourceWalk& a, const NativeSourceWalk& b) {
    if (a.count == 0 || a.count > 4 || a.leaf_level == 0 || a.leaf_level > 3 ||
        a.count + a.leaf_level != 5 || a.count != b.count || a.leaf_level != b.leaf_level ||
        !native_source_paging_detail::SameTranslation(a.translation, b.translation) ||
        (a.self_entry & ~0x60ULL) != (b.self_entry & ~0x60ULL)) return false;
    for (u32 index = 0; index < a.count; ++index) {
        if (a.frames[index] != b.frames[index] ||
            (a.entries[index] & ~0x60ULL) != (b.entries[index] & ~0x60ULL)) return false;
    }
    return true;
}
}  // namespace knhv
