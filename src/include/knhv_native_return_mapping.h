#pragma once

#include "knhv_native_handoff_mapping.h"
#include "knhv_native_call.h"

namespace knhv {
using NativeReturnMappingStatus = NativeHandoffMappingStatus;
struct NativeReturnMappingInput {
    NativeHandoffMappingInput paging{};
    u64 entry_rsp = 0, live_ssp = 0;
    u32 linear_bits = 48;
    bool shadow_stack = false;
};
struct NativeReturnMappingWalkProof {
    NativeHostTranslation translation{};
    u64 frames[4]{}, entries[4]{};
    u32 count = 0, leaf_level = 0;
};
struct NativeReturnMappingPageProof {
    u64 linear = 0;
    bool shadow = false;
    NativeReturnMappingWalkProof host{}, guest{};
};
struct NativeReturnMappingPlan {
    NativeCallLayout call{};
    u64 pages[4]{};
    u32 page_count = 0;
    NativeReturnMappingPageProof proofs[4]{};
    u64 near_return = 0, shadow_return = 0;
};

namespace native_return_mapping_detail {
using Status = NativeReturnMappingStatus;

inline Status AddRange(NativeReturnMappingPlan& plan, u64 first, u64 length, bool shadow) {
    u64 page = first & ~0xFFFULL;
    const u64 last = (first + length - 1) & ~0xFFFULL;
    for (;;) {
        u32 index = 0;
        while (index < plan.page_count && plan.pages[index] != page) ++index;
        if (index < plan.page_count) {
            if (plan.proofs[index].shadow != shadow) return Status::Permission;
        } else {
            if (index == 4) return Status::InvalidInput;
            plan.pages[index] = plan.proofs[index].linear = page;
            plan.proofs[index].shadow = shadow;
            ++plan.page_count;
        }
        if (page == last) return Status::Success;
        page += 0x1000;
    }
}

inline Status Prepare(const NativeReturnMappingInput& input, NativeReturnMappingPlan& plan) {
    constexpr u64 cet = 1ULL << 23;
    const auto& paging = input.paging;
    if ((input.linear_bits != 48 && input.linear_bits != 57) || paging.physical_bits < 32 ||
        paging.physical_bits > 52 || input.entry_rsp < kNativeCallStackBytes ||
        !BuildNativeCallLayout(input.entry_rsp - kNativeCallStackBytes, input.linear_bits, plan.call) ||
        input.shadow_stack != ((paging.guest.cr4 & cet) != 0 && (paging.guest.s_cet & 1U) != 0))
        return Status::InvalidInput;
    if (input.shadow_stack && ((input.live_ssp & 7U) != 0 || input.live_ssp < 24 ||
        input.live_ssp > ~u64{0} - 8 ||
        !IsNativeCallUpperAddress(input.live_ssp - 24, input.linear_bits) ||
        !IsNativeCallUpperAddress(input.live_ssp + 7, input.linear_bits))) return Status::InvalidInput;
    // CPU canonicality alone does not make a 57-bit address usable by four-level paging
    if (!IsNativeCallUpperAddress(plan.call.stack_base, 48) || !IsNativeCallUpperAddress(plan.call.mapping_end - 1, 48) ||
        (input.shadow_stack && (!IsNativeCallUpperAddress(input.live_ssp - 24, 48) ||
            !IsNativeCallUpperAddress(input.live_ssp + 7, 48)))) return Status::Unsupported;
    auto guest_profile = paging.guest;
    // shadow permissions are checked below instead of the ordinary handoff CET restriction
    guest_profile.s_cet = 0;
    if (paging.host.pat != paging.guest.pat || (paging.host.cr0 & (1U << 16)) == 0 ||
        (paging.guest.cr0 & (1U << 16)) == 0 ||
        !native_handoff_mapping_detail::Supported(paging.host, paging.physical_bits) ||
        !native_handoff_mapping_detail::Supported(guest_profile, paging.physical_bits)) return Status::Unsupported;
    auto status = AddRange(plan, plan.call.stack_base, kNativeCallMappedBytes, false);
    if (status == Status::Success && input.shadow_stack) status = AddRange(plan, input.live_ssp - 24, 32, true);
    return status;
}

template <class Ops>
struct Reader {
    Ops& ops;
    NativeReturnMappingWalkProof& proof;
    Status failure = Status::Success;
    bool ReadTable(bool owned, u64 frame, u32 index, u64& value) {
        if (!ops.Identity()) { failure = Status::Identity; return false; }
        const bool read = ops.ReadTable(owned, frame, index, value);
        if (!ops.Identity()) { failure = Status::Identity; return false; }
        if (!read || proof.count == 4) { failure = Status::BackendFailure; return false; }
        proof.frames[proof.count] = frame;
        proof.entries[proof.count++] = value;
        return true;
    }
};

template <class Ops>
Status Walk(Ops& ops, const NativeReturnMappingInput& input, bool owned, u64 linear,
    bool shadow, NativeReturnMappingWalkProof& proof) {
    Reader<Ops> reader{ops, proof};
    const auto& space = owned ? input.paging.host : input.paging.guest;
    const auto status = native_handoff_mapping_detail::Walk(reader, space,
        input.paging.physical_bits, owned, linear, proof.translation);
    if (reader.failure != Status::Success) return reader.failure;
    if (status != Status::Success) return status;
    proof.leaf_level = 5U - proof.count;
    if (!shadow) return Status::Success;
    const u64 leaf = proof.entries[proof.count - 1];
    if (!proof.translation.supervisor || (leaf & 0x42U) != 0x40U) return Status::Permission;
    for (u32 i = 0; i + 1 < proof.count; ++i)
        if ((proof.entries[i] & 2U) == 0) return Status::Permission;
    return ((space.pat >> (proof.translation.cache_index * 8U)) & 0xFFU) == 6 ? Status::Success : Status::Cache;
}

inline bool Same(const NativeReturnMappingWalkProof& a, const NativeReturnMappingWalkProof& b) {
    if (a.count != b.count || a.leaf_level != b.leaf_level ||
        !native_handoff_mapping_detail::Same(a.translation, b.translation)) return false;
    for (u32 i = 0; i < a.count; ++i)
        if (a.frames[i] != b.frames[i] || (a.entries[i] & ~0x60ULL) != (b.entries[i] & ~0x60ULL)) return false;
    return true;
}

template <class Ops>
Status Page(Ops& ops, const NativeReturnMappingInput& input, NativeReturnMappingPageProof& proof) {
    auto status = Status::Success;
    if (!proof.shadow) status = Walk(ops, input, true, proof.linear, false, proof.host);
    if (status == Status::Success) status = Walk(ops, input, false, proof.linear, proof.shadow, proof.guest);
    if (status == Status::Success && !proof.shadow)
        status = native_handoff_mapping_detail::Pair(proof.host.translation, proof.guest.translation, input.paging, kNativeHandoffWrite);
    NativeReturnMappingWalkProof host_again{}, guest_again{};
    if (status == Status::Success && !proof.shadow) status = Walk(ops, input, true, proof.linear, false, host_again);
    if (status == Status::Success) status = Walk(ops, input, false, proof.linear, proof.shadow, guest_again);
    if (status != Status::Success) return status;
    return Same(proof.host, host_again) && Same(proof.guest, guest_again) ? Status::Success : Status::Changed;
}

inline bool Physical(const NativeReturnMappingPlan& plan, u64 linear, u64& physical) {
    for (u32 i = 0; i < plan.page_count; ++i) {
        if (plan.pages[i] != (linear & ~0xFFFULL)) continue;
        physical = plan.proofs[i].guest.translation.physical | (linear & 0xFFFU);
        return true;
    }
    return false;
}
template <class Ops>
Status ReadWord(Ops& ops, const NativeReturnMappingPlan& plan, u64 linear, u64& value) {
    u64 physical = 0;
    if (!Physical(plan, linear, physical)) return Status::InvalidInput;
    if (!ops.Identity()) return Status::Identity;
    const bool read = ops.ReadPhysical(physical, value);
    if (!ops.Identity()) return Status::Identity;
    return read ? Status::Success : Status::BackendFailure;
}
template <class Ops>
Status ReturnWords(Ops& ops, const NativeReturnMappingInput& input, NativeReturnMappingPlan& plan) {
    auto status = ReadWord(ops, plan, input.entry_rsp, plan.near_return);
    if (status != Status::Success) return status;
    if (!IsNativeCallUpperAddress(plan.near_return, 48)) return Status::InvalidInput;
    if (input.shadow_stack) {
        status = ReadWord(ops, plan, input.live_ssp, plan.shadow_return);
        if (status != Status::Success) return status;
        if (plan.shadow_return != plan.near_return) return Status::PhysicalMismatch;
    }
    u64 near_again = 0, shadow_again = 0;
    status = ReadWord(ops, plan, input.entry_rsp, near_again);
    if (status == Status::Success && input.shadow_stack) status = ReadWord(ops, plan, input.live_ssp, shadow_again);
    if (status != Status::Success) return status;
    return plan.near_return == near_again && plan.shadow_return == shadow_again ? Status::Success : Status::Changed;
}
}  // namespace native_return_mapping_detail

template <class Ops>
NativeReturnMappingStatus CheckNativeReturnMappings(Ops& ops, const NativeReturnMappingInput& supplied,
    NativeReturnMappingPlan& output) {
    using namespace native_return_mapping_detail;
    const auto input = supplied;
    NativeReturnMappingPlan plan{};
    auto status = Prepare(input, plan);
    if (status != Status::Success) return status;
    if (!ops.Identity()) return Status::Identity;
    for (u32 i = 0; i < plan.page_count; ++i) {
        status = Page(ops, input, plan.proofs[i]);
        if (status != Status::Success) return status;
    }
    for (u32 i = 0; i < plan.page_count; ++i) {
        if (!plan.proofs[i].shadow) continue;
        for (u32 j = 0; j < plan.page_count; ++j)
            if (!plan.proofs[j].shadow && plan.proofs[i].guest.translation.physical == plan.proofs[j].guest.translation.physical)
                return Status::PhysicalMismatch;
    }
    status = ReturnWords(ops, input, plan);
    if (status != Status::Success) return status;
    // consistency reads supplement the caller's frozen identity, never establish its lifetime
    if (!ops.Identity()) return Status::Identity;
    output = plan;
    return Status::Success;
}
}  // namespace knhv
