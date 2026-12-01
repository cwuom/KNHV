#pragma once

#include "knhv_native_source_paging.h"
#include "knhv_native_launch_stack.h"

namespace knhv {
constexpr u32 kNativeLaunchSourceTableCapacity = 32;
constexpr u32 kNativeLaunchSourceStackPages = 64;
constexpr u64 kNativeLaunchSourceStackBytes = 0x40000;
constexpr u32 kNativeLaunchSourceRangeCapacity = 4;
constexpr u32 kNativeLaunchSourceRangePages = 3;

struct NativeLaunchSourceRangeInput {
    u64 base = 0;
    u32 bytes = 0, flags = 0;
};
struct NativeLaunchSourceRange {
    NativeLaunchSourceRangeInput input{};
    void* mdl = nullptr;
    u64 pfns[kNativeLaunchSourceRangePages]{};
    u32 pages = 0;
    bool locked = false;
};
enum class NativeLaunchSourceFailure : u32 {
    None, Input, Identity, StackBounds, TableCapacity, Allocate,
    Probe, PhysicalMismatch, Map, Walk, Permission, Cache, Busy
};
struct NativeLaunchSourcePage {
    u64 frame = 0, address = 0;
    u32 level = 0, path = 0;
    bool verified = false;
};
struct NativeLaunchSourceState {
    NativeSourcePagingInput paging{};
    u64 owner = 0, vmcs = 0, source_cr3 = 0;
    u64 prepared_attempt = 0, frozen_epoch = 0;
    u64 stack_low = 0, stack_high = 0;
    void* stack_mdl = nullptr;
    void* stack_alias = nullptr;
    u64 stack_pfns[kNativeLaunchSourceStackPages]{};
    NativeLaunchSourcePage tables[kNativeLaunchSourceTableCapacity]{};
    NativeSourceWalk scratch{};
    u32 cpu = 0, table_count = 0, stack_pages = 0;
    NativeLaunchSourceFailure failure = NativeLaunchSourceFailure::None;
    bool stack_locked = false, ready = false, preparing = false;
    NativeLaunchSourceRange ranges[kNativeLaunchSourceRangeCapacity]{};
    u64 range_epoch = 0;
    u32 range_count = 0;
    u64 thread = 0, process = 0;
};
namespace native_launch_source_detail {
inline bool FindTable(const NativeLaunchSourceState& source, u32 level, u32 path,
    u64 frame, const NativeLaunchSourcePage*& result) {
    result = nullptr;
    u64 address = 0;
    if (source.table_count > kNativeLaunchSourceTableCapacity ||
        !NativeRecursiveTableVa(source.paging.self_slot, level, path, address) ||
        !native_host_paging_detail::ValidFrame(frame, source.paging.physical_bits)) return false;
    for (u32 index = 0; index < source.table_count; ++index) {
        const auto& page = source.tables[index];
        if (page.level != level || page.path != path) continue;
        if (result != nullptr || !page.verified || page.frame != frame || page.address != address) return false;
        result = &page;
    }
    return true;
}
inline bool RangeInputValid(const NativeLaunchSourceRangeInput& input) {
    return input.base >= 0xFFFF800000000000ULL && input.bytes != 0 && input.bytes <= 0x2000 &&
        input.base <= ~u64{0} - (input.bytes - 1U) && (input.flags == 3 || input.flags == 5);
}
inline u32 RangePages(const NativeLaunchSourceRangeInput& input) {
    return static_cast<u32>(((input.base & 0xFFFU) + input.bytes + 0xFFFU) >> 12U);
}
inline bool SameRange(const NativeLaunchSourceRangeInput& a, const NativeLaunchSourceRangeInput& b) {
    return a.base == b.base && a.bytes == b.bytes && a.flags == b.flags;
}
template <class Ops>
bool CheckRange(Ops& ops, const NativeSourcePagingInput& paging, const NativeLaunchSourceRange& range) {
    if (!RangeInputValid(range.input) || range.mdl == nullptr || !range.locked ||
        range.pages == 0 || range.pages > kNativeLaunchSourceRangePages ||
        range.pages != RangePages(range.input) || paging.physical_bits < 32 || paging.physical_bits > 52) return false;
    const u64 first = range.input.base & ~0xFFFULL;
    for (u32 index = 0; index < range.pages; ++index) {
        NativeSourceWalk walk{};
        if (WalkNativeSourcePaging(ops, paging, first + index * 4096ULL, walk) != NativeSourcePagingStatus::Success)
            return false;
        const auto& mapping = walk.translation;
        if (!mapping.supervisor || ((range.input.flags & 2U) != 0 && !mapping.writable) ||
            ((range.input.flags & 4U) != 0 && !mapping.executable) ||
            ((paging.pat >> (mapping.cache_index * 8U)) & 0xFFU) != 6 || range.pfns[index] == 0 ||
            range.pfns[index] >= (1ULL << (paging.physical_bits - 12U)) ||
            mapping.physical != (range.pfns[index] << 12U)) return false;
    }
    return ops.Identity();
}
} // namespace native_launch_source_detail
}  // namespace knhv
