#pragma once

#include "knhv_native_host_paging.h"

namespace knhv {
constexpr u32 kNativeHandoffWrite = 1;
constexpr u32 kNativeHandoffExecute = 2;
constexpr u32 kNativeHandoffMaxRanges = 12;
constexpr u32 kNativeHandoffMaxPages = 256;

enum class NativeHandoffMappingStatus : u32 {
    Success, InvalidInput, Unsupported, BackendFailure, Unmapped, Permission, Cache, PhysicalMismatch, Changed, Identity
};
enum class NativeHandoffMappingDisposition : u32 { Ready, Unavailable, Invalid };
constexpr NativeHandoffMappingDisposition ClassifyNativeHandoffMapping(NativeHandoffMappingStatus status) {
    using Disposition = NativeHandoffMappingDisposition;
    switch (status) {
        case NativeHandoffMappingStatus::Success: return Disposition::Ready;
        case NativeHandoffMappingStatus::Unsupported:
        case NativeHandoffMappingStatus::Unmapped:
        case NativeHandoffMappingStatus::Permission:
        case NativeHandoffMappingStatus::Cache:
        case NativeHandoffMappingStatus::PhysicalMismatch:
        case NativeHandoffMappingStatus::Changed: return Disposition::Unavailable;
        default: return Disposition::Invalid;
    }
}
struct NativeHandoffSpace {
    u64 cr0 = 0, cr3 = 0, cr4 = 0, efer = 0, pat = 0;
    bool supports_1gb = false;
    u64 s_cet = 0;
};
struct NativeHandoffMappingInput {
    NativeHandoffSpace host{}, guest{};
    u32 physical_bits = 0;
};
struct NativeHandoffRange { u64 linear = 0, length = 0; u32 flags = 0; };
struct NativeHandoffMappingResult {
    NativeHandoffMappingStatus status = NativeHandoffMappingStatus::InvalidInput;
    u32 range_index = 0, checked_pages = 0;
    u64 linear = 0;
};

namespace native_handoff_mapping_detail {
using Status = NativeHandoffMappingStatus;

inline bool Supported(const NativeHandoffSpace& space, u32 bits) {
    constexpr u64 unsupported_cr4 = (1ULL << 12) | (1ULL << 24) | (1ULL << 27) | (1ULL << 28);
    if (bits < 32 || bits > 52 || (space.cr0 & 0x80000001ULL) != 0x80000001ULL ||
        (space.cr0 & (3ULL << 29)) != 0 || (space.cr4 & (1U << 5)) == 0 || (space.cr4 & unsupported_cr4) != 0 ||
        (space.efer & 0xD00U) != 0xD00U || (space.pat & 0xFFU) != 6 ||
        ((space.cr4 & (1ULL << 23)) != 0 && space.s_cet != 0) ||
        (space.cr3 >> bits) != 0 || !native_host_paging_detail::ValidFrame(space.cr3 & kNativePagingAddressMask, bits)) return false;
    // PCID consumes all twelve low bits; the uncached table profiles are not implemented here
    return (space.cr4 & (1U << 17)) != 0 || (space.cr3 & 0xFFFU) == 0;
}

template <typename Ops>
Status Walk(Ops& ops, const NativeHandoffSpace& space, u32 bits, bool owned, u64 linear, NativeHostTranslation& output) {
    output = {};
    NativeHostTranslation staged{};
    staged.writable = true; staged.executable = true;
    const NativePagingInput input{space.cr3 & kNativePagingAddressMask, bits, 256, true, space.supports_1gb};
    u64 frame = input.source_root;
    for (u32 level = 4; level != 0; --level) {
        const u32 shift = 12U + (level - 1U) * 9U;
        u64 entry = 0;
        if (!ops.ReadTable(owned, frame, static_cast<u32>((linear >> shift) & 0x1FFU), entry)) return Status::BackendFailure;
        if ((entry & 1U) == 0) return Status::Unmapped;
        if (!native_host_paging_detail::ValidEntry(entry, level, input)) return Status::Unsupported;
        staged.writable &= (entry & 2U) != 0;
        staged.executable &= (entry & kNativePagingNx) == 0;
        staged.supervisor |= (entry & 4U) == 0;
        if (level == 1 || (entry & 0x80U) != 0) {
            const u64 offset = (1ULL << shift) - 1U;
            staged.physical = (entry & kNativePagingAddressMask & ~offset) | (linear & offset);
            const u32 pat_bit = level == 1 ? 7U : 12U;
            staged.cache_index = static_cast<u32>((entry >> 3U) & 3U) | static_cast<u32>(((entry >> pat_bit) & 1U) << 2U);
            output = staged;
            return Status::Success;
        }
        if ((entry & 0x18U) != 0) return Status::Cache;
        frame = entry & kNativePagingAddressMask;
    }
    return Status::Unmapped;
}

inline bool Same(const NativeHostTranslation& a, const NativeHostTranslation& b) {
    return a.physical == b.physical && a.cache_index == b.cache_index && a.writable == b.writable &&
        a.executable == b.executable && a.supervisor == b.supervisor;
}

inline Status Pair(const NativeHostTranslation& host, const NativeHostTranslation& guest,
    const NativeHandoffMappingInput& input, u32 flags) {
    if (!host.supervisor || !guest.supervisor || ((flags & kNativeHandoffWrite) != 0 && (!host.writable || !guest.writable)) ||
        ((flags & kNativeHandoffExecute) != 0 && (!host.executable || !guest.executable))) return Status::Permission;
    if (((input.host.pat >> (host.cache_index * 8U)) & 0xFFU) != 6 ||
        ((input.guest.pat >> (guest.cache_index * 8U)) & 0xFFU) != 6) return Status::Cache;
    return host.physical == guest.physical ? Status::Success : Status::PhysicalMismatch;
}

template <typename Ops>
Status Page(Ops& ops, const NativeHandoffMappingInput& input, u64 linear, u32 flags) {
    NativeHostTranslation host{}, guest{}, host_again{}, guest_again{};
    auto status = Walk(ops, input.host, input.physical_bits, true, linear, host);
    if (status == Status::Success) status = Walk(ops, input.guest, input.physical_bits, false, linear, guest);
    if (status == Status::Success) status = Pair(host, guest, input, flags);
    if (status == Status::Success) status = Walk(ops, input.host, input.physical_bits, true, linear, host_again);
    if (status == Status::Success) status = Walk(ops, input.guest, input.physical_bits, false, linear, guest_again);
    if (status != Status::Success) return status;
    // A/D changes are irrelevant to this snapshot; software remapping is not frozen by these reads
    return Same(host, host_again) && Same(guest, guest_again) ? Status::Success : Status::Changed;
}
}  // namespace native_handoff_mapping_detail

template <typename Ops>
NativeHandoffMappingResult CheckNativeHandoffMappings(Ops& ops, const NativeHandoffMappingInput& supplied,
    const NativeHandoffRange* ranges, u32 count) {
    using namespace native_handoff_mapping_detail;
    NativeHandoffMappingResult result{};
    const auto input = supplied;
    if (ranges == nullptr || count == 0 || count > kNativeHandoffMaxRanges || input.physical_bits < 32 || input.physical_bits > 52)
        return result;
    if (input.host.pat != input.guest.pat || !Supported(input.host, input.physical_bits) || !Supported(input.guest, input.physical_bits)) {
        result.status = Status::Unsupported; return result;
    }
    for (u32 index = 0; index < count; ++index) {
        const auto range = ranges[index];
        if (range.length == 0 || range.linear > ~u64{0} - range.length || range.linear < 0xFFFF800000000000ULL ||
            (range.flags & ~(kNativeHandoffWrite | kNativeHandoffExecute)) != 0) return result;
    }
    result.status = Status::Identity;
    if (!ops.Identity()) return result;
    for (u32 index = 0; index < count; ++index) {
        const auto range = ranges[index];
        result.range_index = index;
        u64 remaining = range.length;
        result.linear = range.linear;
        while (remaining != 0) {
            if (result.checked_pages == kNativeHandoffMaxPages) { result.status = Status::InvalidInput; return result; }
            if (!ops.Identity()) { result.status = Status::Identity; return result; }
            result.status = Page(ops, input, result.linear, range.flags);
            if (result.status != Status::Success) return result;
            const u64 chunk = remaining < 0x1000U - (result.linear & 0xFFFU) ? remaining : 0x1000U - (result.linear & 0xFFFU);
            remaining -= chunk; result.linear += chunk; ++result.checked_pages;
        }
    }
    result.status = ops.Identity() ? Status::Success : Status::Identity;
    return result;
}
}  // namespace knhv
