#pragma once

#include "knhv_native_return_mapping.h"
#include "knhv_native_return_proof.h"

namespace knhv {
enum class NativeReturnValidationStatus { Ready, Defer, Invalid };

namespace native_return_validation_detail {
inline bool Shape(const NativeReturnMappingPlan& plan) {
    if (plan.page_count == 0 || plan.page_count > 4) return false;
    for (u32 i = 0; i < 4; ++i)
        if (plan.proofs[i].host.count > 4 || plan.proofs[i].guest.count > 4) return false;
    for (u32 i = 0; i < plan.page_count; ++i) {
        const auto& page = plan.proofs[i];
        const auto& guest = page.guest;
        if (guest.count == 0 || guest.leaf_level == 0 || guest.leaf_level > 3 ||
            guest.count + guest.leaf_level != 5 || (plan.pages[i] & 0xFFFU) != 0 ||
            page.linear != plan.pages[i]) return false;
        if (!page.shadow) {
            if (page.host.count == 0) return false;
        } else {
            if (page.host.count != 0 || (guest.entries[guest.count - 1] & 0x42U) != 0x40U) return false;
            for (u32 j = 0; j + 1 < guest.count; ++j)
                if ((guest.entries[j] & 2U) == 0) return false;
        }
    }
    return true;
}
inline bool SameWalk(const NativeReturnMappingWalkProof& a, const NativeReturnMappingWalkProof& b) {
    if (a.count > 4 || b.count > 4 || a.count != b.count || a.leaf_level != b.leaf_level ||
        !native_handoff_mapping_detail::Same(a.translation, b.translation)) return false;
    for (u32 i = 0; i < 4; ++i) {
        const u64 mask = i < a.count ? ~0x60ULL : ~u64{0};
        if (a.frames[i] != b.frames[i] || (a.entries[i] & mask) != (b.entries[i] & mask)) return false;
    }
    return true;
}
inline bool SamePlan(const NativeReturnMappingPlan& a, const NativeReturnMappingPlan& b) {
    const auto& x = a.call;
    const auto& y = b.call;
    if (!Shape(a) || !Shape(b) || a.page_count != b.page_count || a.near_return != b.near_return ||
        a.shadow_return != b.shadow_return || x.stack_base != y.stack_base || x.iret_frame != y.iret_frame ||
        x.spill != y.spill || x.used_end != y.used_end || x.caller_return != y.caller_return ||
        x.mapping_end != y.mapping_end || x.return_rsp != y.return_rsp) return false;
    for (u32 i = 0; i < 4; ++i) {
        const auto& left = a.proofs[i];
        const auto& right = b.proofs[i];
        if (a.pages[i] != b.pages[i] || left.linear != right.linear || left.shadow != right.shadow ||
            !SameWalk(left.host, right.host) || !SameWalk(left.guest, right.guest)) return false;
    }
    return true;
}
inline bool Input(const NativeReturnMappingInput& input, const NativeReturnProofSnapshot& before,
    const NativeReturnProofSnapshot& current) {
    const auto& guest = input.paging.guest;
    return input.entry_rsp == before.rsp && input.live_ssp == before.ssp &&
        input.linear_bits == current.linear_bits && input.shadow_stack == current.shadow_stack &&
        guest.cr0 == current.cr0 && guest.cr3 == current.cr3 && guest.cr4 == current.cr4 &&
        guest.efer == current.efer && guest.pat == current.pat && guest.s_cet == current.s_cet;
}
inline bool SameSnapshot(const NativeReturnProofSnapshot& a, const NativeReturnProofSnapshot& b) {
    return a.rip == b.rip && a.rsp == b.rsp && a.ssp == b.ssp && a.cr0 == b.cr0 && a.cr3 == b.cr3 &&
        a.cr4 == b.cr4 && a.efer == b.efer && a.pat == b.pat && a.s_cet == b.s_cet && a.cs == b.cs &&
        a.ss == b.ss && a.rflags == b.rflags && a.exit_count == b.exit_count && a.reason == b.reason &&
        a.instruction_length == b.instruction_length && a.linear_bits == b.linear_bits &&
        a.shadow_stack == b.shadow_stack && a.entry_failure == b.entry_failure;
}
template <class Ops>
bool Words(Ops& ops, const NativeReturnMappingPlan& plan, u64 first, const u64* expected, u32 count) {
    for (u32 i = 0; i < count; ++i) {
        u64 value = 0;
        if (native_return_mapping_detail::ReadWord(ops, plan, first + i * 8ULL, value) !=
            NativeReturnMappingStatus::Success || value != expected[i]) return false;
    }
    return true;
}
}  // namespace native_return_validation_detail

template <class Ops>
NativeReturnValidationStatus ValidateNativeReturnFrame(Ops& ops, const NativeReturnProof& proof,
    const NativeReturnProofBinding& supplied_binding, const NativeReturnProofSnapshot& supplied_current,
    const NativeReturnMappingInput& supplied_input, const NativeReturnMappingPlan& captured,
    u64 expected_unload, u64 expected_far_return) {
    using namespace native_return_validation_detail;
    using Status = NativeReturnValidationStatus;
    const auto binding = supplied_binding;
    const auto current = supplied_current;
    const auto input = supplied_input;
    const auto before = proof.preflight;
    const bool ready = IsNativeReturnProofReady(proof, binding, current, expected_unload);
    if ((!ready && !CanDeferNativeReturnProof(proof, binding, current, expected_unload)) ||
        !IsNativeCallUpperAddress(expected_far_return, 48) || !Shape(captured) ||
        !Input(input, before, current) || !ops.Identity()) return Status::Invalid;
    NativeReturnMappingPlan fresh{};
    if (CheckNativeReturnMappings(ops, input, fresh) != NativeReturnMappingStatus::Success ||
        !SamePlan(captured, fresh)) return Status::Invalid;
    const u64 ordinary[] = {expected_far_return, current.cs, current.rflags, captured.call.return_rsp, current.ss};
    if (!Words(ops, fresh, current.rsp, ordinary, 5)) return Status::Invalid;
    if (current.shadow_stack) {
        const u64 shadow[] = {before.ssp, expected_far_return, current.cs};
        if (!Words(ops, fresh, current.ssp, shadow, 3)) return Status::Invalid;
    }
    if (!ops.Identity() || !SameSnapshot(before, proof.preflight)) return Status::Invalid;
    // a newly cancelled proof can defer only after all fresh physical checks succeeded
    if (CanDeferNativeReturnProof(proof, binding, current, expected_unload)) return Status::Defer;
    return ready && IsNativeReturnProofReady(proof, binding, current, expected_unload) ? Status::Ready : Status::Invalid;
}
}  // namespace knhv
