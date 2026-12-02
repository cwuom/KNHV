#pragma once

#include "knhv_native_call.h"

namespace knhv {
enum class NativeReturnProofPhase : u32 { Empty, Prepared, Cancelled, Consumed };
enum NativeReturnProofReject : u32 {
    NativeReturnProofRejectNone = 0,
    NativeReturnProofRejectPhase = 1U << 0,
    NativeReturnProofRejectBinding = 1U << 1,
    NativeReturnProofRejectEntryFailure = 1U << 2,
    NativeReturnProofRejectReason = 1U << 3,
    NativeReturnProofRejectInstructionLength = 1U << 4,
    NativeReturnProofRejectRip = 1U << 5,
    NativeReturnProofRejectCs = 1U << 6,
    NativeReturnProofRejectSs = 1U << 7,
    NativeReturnProofRejectRflags = 1U << 8,
    NativeReturnProofRejectInterruptFlag = 1U << 9,
    NativeReturnProofRejectShadowMode = 1U << 10,
    NativeReturnProofRejectExitCount = 1U << 11,
    NativeReturnProofRejectStack = 1U << 12,
    NativeReturnProofRejectShadowStack = 1U << 13
};
struct NativeReturnProofBinding {
    u64 owner = 0, frame = 0, vmcs01 = 0, epoch = 0, attempt = 0, sequence = 0;
    u32 cpu = 0;
};
struct NativeReturnProofSnapshot {
    u64 rip = 0, rsp = 0, ssp = 0, cr0 = 0, cr3 = 0, cr4 = 0;
    u64 efer = 0, pat = 0, s_cet = 0, cs = 0, ss = 0, rflags = 0;
    u32 exit_count = 0, reason = 18, instruction_length = 3, linear_bits = 48;
    bool shadow_stack = false, entry_failure = false;
};
struct NativeReturnProof {
    NativeReturnProofBinding binding{};
    NativeReturnProofSnapshot preflight{};
    NativeReturnProofPhase phase = NativeReturnProofPhase::Empty;
};
namespace native_return_proof_detail {
inline bool ValidBinding(const NativeReturnProofBinding& id) {
    return id.owner != 0 && (id.owner & 7U) == 0 && id.frame != 0 && (id.frame & 63U) == 0 &&
        id.vmcs01 != 0 && (id.vmcs01 & 0xFFFU) == 0 && id.epoch != 0 && id.attempt != 0 && id.cpu < 64;
}
inline bool SameBinding(const NativeReturnProofBinding& a, const NativeReturnProofBinding& b) {
    return ValidBinding(b) && a.owner == b.owner && a.frame == b.frame && a.vmcs01 == b.vmcs01 &&
        a.epoch == b.epoch && a.attempt == b.attempt && a.sequence == b.sequence && a.cpu == b.cpu;
}
inline u32 SourceRejections(const NativeReturnProofSnapshot& source, u64 expected) {
    u32 reject = NativeReturnProofRejectNone;
    constexpr u64 interrupted = (1ULL << 8) | (1ULL << 14) | (1ULL << 16) | (1ULL << 17);
    if (source.entry_failure) reject |= NativeReturnProofRejectEntryFailure;
    if (source.reason != 18) reject |= NativeReturnProofRejectReason;
    if (source.instruction_length != 3) reject |= NativeReturnProofRejectInstructionLength;
    if (source.rip != expected || !IsNativeCallUpperAddress(expected, source.linear_bits))
        reject |= NativeReturnProofRejectRip;
    if (source.cs == 0 || source.cs > 0xFFFF || (source.cs & 3U) != 0) reject |= NativeReturnProofRejectCs;
    if (source.ss > 0xFFFF || (source.ss & 3U) != 0) reject |= NativeReturnProofRejectSs;
    if ((source.rflags & 2U) == 0 || (source.rflags & interrupted) != 0) reject |= NativeReturnProofRejectRflags;
    if ((source.rflags & (1ULL << 9)) != 0) reject |= NativeReturnProofRejectInterruptFlag;
    if (source.shadow_stack != ((source.cr4 & (1ULL << 23)) != 0 && (source.s_cet & 1U) != 0))
        reject |= NativeReturnProofRejectShadowMode;
    return reject;
}
inline bool Source(const NativeReturnProofSnapshot& source, u64 expected) {
    return SourceRejections(source, expected) == NativeReturnProofRejectNone;
}
inline bool Matches(const NativeReturnProof& proof, const NativeReturnProofBinding& id,
    const NativeReturnProofSnapshot& source, u64 expected) {
    const auto& before = proof.preflight;
    NativeCallLayout layout{};
    if (!SameBinding(proof.binding, id) || !Source(source, expected) ||
        !BuildNativeCallLayout(before.rsp - kNativeCallStackBytes, before.linear_bits, layout)) return false;
    // ENDBR updates IBT tracker state while the control bitmap remains unchanged
    constexpr u64 stable_cet = ~0xC00ULL;
    return source.rsp == layout.stack_base && source.ssp == before.ssp - (before.shadow_stack ? 24U : 0U) &&
        source.cr0 == before.cr0 && source.cr3 == before.cr3 && source.cr4 == before.cr4 &&
        source.efer == before.efer && source.pat == before.pat &&
        (source.s_cet & stable_cet) == (before.s_cet & stable_cet) &&
        source.cs == before.cs && source.ss == before.ss && source.linear_bits == before.linear_bits &&
        source.shadow_stack == before.shadow_stack;
}
}  // namespace native_return_proof_detail

inline u32 NativeReturnProofRejections(const NativeReturnProof& proof, const NativeReturnProofBinding& id,
    const NativeReturnProofSnapshot& source, u64 expected) {
    u32 reject = native_return_proof_detail::SourceRejections(source, expected);
    NativeCallLayout layout{};
    if (proof.phase == NativeReturnProofPhase::Prepared) reject |= NativeReturnProofRejectPhase;
    if (!native_return_proof_detail::ValidBinding(id)) reject |= NativeReturnProofRejectBinding;
    if (source.exit_count == 0 || source.exit_count == ~u32{0}) reject |= NativeReturnProofRejectExitCount;
    if (source.rsp < kNativeCallStackBytes ||
        !BuildNativeCallLayout(source.rsp - kNativeCallStackBytes, source.linear_bits, layout))
        reject |= NativeReturnProofRejectStack;
    if (source.shadow_stack && ((source.ssp & 7U) != 0 || source.ssp < 24 || source.ssp > ~u64{0} - 8 ||
        !IsNativeCallUpperAddress(source.ssp - 24, source.linear_bits) ||
        !IsNativeCallUpperAddress(source.ssp + 8, source.linear_bits))) reject |= NativeReturnProofRejectShadowStack;
    return reject;
}
inline bool PrepareNativeReturnProof(NativeReturnProof& proof, const NativeReturnProofBinding& id,
    const NativeReturnProofSnapshot& source, u64 expected) {
    if (NativeReturnProofRejections(proof, id, source, expected) != NativeReturnProofRejectNone) return false;
    proof.binding = id;
    proof.preflight = source;
    proof.phase = NativeReturnProofPhase::Prepared;
    return true;
}
inline void ObserveNativeReturnProof(NativeReturnProof& proof, u32 count, u32 reason, u64 rip, u64 expected) {
    if (proof.phase == NativeReturnProofPhase::Prepared &&
        (count != proof.preflight.exit_count + 1U || reason != 18 || rip != expected))
        proof.phase = NativeReturnProofPhase::Cancelled;
}
inline bool IsNativeReturnProofReady(const NativeReturnProof& proof, const NativeReturnProofBinding& id,
    const NativeReturnProofSnapshot& source, u64 expected) {
    return proof.phase == NativeReturnProofPhase::Prepared &&
        source.exit_count == proof.preflight.exit_count + 1U &&
        native_return_proof_detail::Matches(proof, id, source, expected);
}
inline bool CanDeferNativeReturnProof(const NativeReturnProof& proof, const NativeReturnProofBinding& id,
    const NativeReturnProofSnapshot& source, u64 expected) {
    return proof.phase == NativeReturnProofPhase::Cancelled && source.exit_count > proof.preflight.exit_count &&
        native_return_proof_detail::Matches(proof, id, source, expected);
}
inline bool ConsumeNativeReturnProof(NativeReturnProof& proof, const NativeReturnProofBinding& id,
    const NativeReturnProofSnapshot& source, u64 expected) {
    if (!IsNativeReturnProofReady(proof, id, source, expected)) return false;
    proof.phase = NativeReturnProofPhase::Consumed;
    return true;
}
}  // namespace knhv
