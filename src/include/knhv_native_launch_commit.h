#pragma once

#include "knhv_native_call.h"
#include "knhv_native_launch_stack.h"

namespace knhv {
constexpr u32 kNativeLaunchCpuidLeaf = 0x4B4E5350;
constexpr u64 kNativeLaunchFrameBytes = 0x188;
constexpr u64 kNativeLaunchMaxExitCount = 0x7FFFFFFF;
enum class NativeLaunchPhase : u64 {
    Idle, Bound, Armed, ExitObserved, ResumeReady, Rejected,
    NativeReturned, GuestReturned, Joined, Cancelled, Failed, Recovering
};
enum class NativeLaunchResult : u64 { None, NativeFailure, Guest };
enum class NativeLaunchObservation : u32 { Ignored, Observed, Rejected };
struct NativeLaunchBinding {
    u64 owner = 0, vmcs = 0, root_frame = 0, epoch = 0, attempt = 0;
    u32 cpu = 0, cpu_count = 0, work_generation = 0;
};
struct NativeLaunchFrameSource {
    u64 frame = 0, thunk = 0, cpuid = 0, continuation = 0;
    u64 flags = 0, baseline_exits = 0, root_sequence = 0;
    u32 linear_bits = 48;
};
struct NativeLaunchExitSource {
    u64 root_frame = 0, rip = 0, rsp = 0, rbp = 0;
    u64 exit_count = 0, root_sequence = 0;
    u32 reason = 0, instruction_length = 0, leaf = 0, subleaf = 0;
};
struct NativeLaunchRecord {
    NativeLaunchPhase phase = NativeLaunchPhase::Idle;
    NativeLaunchResult result = NativeLaunchResult::None;
    NativeLaunchBinding binding{};
    NativeLaunchStackGuard stack{};
    NativeLaunchFrameSource source{};
    u64 observed_exit = 0;
};
struct NativeLaunchCpuEligibility {
    bool target = false, prepared = false, native_released = false;
    bool guest_active = false, vmcs_active = false, reusable = false, diagnostics_clean = false;
};
inline bool IsNativeLaunchCpuEligible(const NativeLaunchCpuEligibility& state) {
    if (!state.reusable || !state.diagnostics_clean) return false;
    if (state.target) return state.prepared && state.vmcs_active && !state.native_released && !state.guest_active;
    return !state.prepared && ((state.native_released && !state.vmcs_active && !state.guest_active) ||
        (state.guest_active && state.vmcs_active && !state.native_released));
}

inline bool IsNativeLaunchBindingValid(const NativeLaunchBinding& binding) {
    return binding.owner != 0 && binding.root_frame != 0 && (binding.root_frame & 0xFU) == 0 &&
        binding.vmcs != 0 && (binding.vmcs & 0xFFFU) == 0 && (binding.vmcs >> 52) == 0 &&
        binding.epoch != 0 && binding.attempt != 0 && binding.work_generation != 0 &&
        binding.cpu_count != 0 && binding.cpu_count <= 64 && binding.cpu < binding.cpu_count;
}
inline bool IsNativeLaunchOwner(const NativeLaunchRecord& record, const NativeLaunchBinding& expected) {
    const auto& actual = record.binding;
    return record.phase != NativeLaunchPhase::Idle && IsNativeLaunchBindingValid(expected) &&
        actual.owner == expected.owner && actual.vmcs == expected.vmcs && actual.root_frame == expected.root_frame &&
        actual.epoch == expected.epoch && actual.attempt == expected.attempt && actual.cpu == expected.cpu &&
        actual.cpu_count == expected.cpu_count && actual.work_generation == expected.work_generation;
}
inline bool BeginNativeLaunch(NativeLaunchRecord& record, const NativeLaunchBinding& binding, bool native_ready) {
    if (!native_ready || !IsNativeLaunchBindingValid(binding) ||
        (record.phase != NativeLaunchPhase::Idle && record.phase != NativeLaunchPhase::Joined &&
         record.phase != NativeLaunchPhase::Cancelled) ||
        binding.epoch <= record.binding.epoch || binding.attempt <= record.binding.attempt) return false;
    record = {};
    record.binding = binding;
    record.phase = NativeLaunchPhase::Bound;
    return true;
}
// a freeze cancelled before its claim never ran the frame, so the same prepared attempt may gather again
inline bool RebindUnclaimedNativeLaunch(NativeLaunchRecord& record, const NativeLaunchBinding& binding,
                                        u64 epoch, bool native_ready) {
    if (!native_ready || !IsNativeLaunchOwner(record, binding) || record.phase != NativeLaunchPhase::Bound ||
        epoch <= binding.epoch) return false;
    record.binding.epoch = epoch;
    return true;
}
inline bool ArmNativeLaunch(NativeLaunchRecord& record, const NativeLaunchBinding& binding,
                            const NativeLaunchFrameSource& source) {
    constexpr u64 invalid_flags = (1ULL << 17) | (1ULL << 19) | (1ULL << 20);
    if (!IsNativeLaunchOwner(record, binding) || record.phase != NativeLaunchPhase::Bound ||
        (source.frame & 0xFU) != 0 || !IsNativeCallUpperAddress(source.frame, source.linear_bits) ||
        source.frame > ~u64{0} - kNativeLaunchFrameBytes ||
        !IsNativeLaunchStackEntry(record.stack, binding.epoch, source.frame + kNativeLaunchFrameBytes) ||
        !IsNativeCallUpperAddress(source.thunk, source.linear_bits) ||
        !IsNativeCallUpperAddress(source.cpuid, source.linear_bits) || source.cpuid > ~u64{0} - 2 ||
        source.continuation != source.cpuid + 2 ||
        !IsNativeCallUpperAddress(source.continuation, source.linear_bits) ||
        source.baseline_exits >= kNativeLaunchMaxExitCount ||
        (source.flags & 2U) == 0 || (source.flags & invalid_flags) != 0) return false;
    record.source = source;
    record.observed_exit = 0;
    record.phase = NativeLaunchPhase::Armed;
    return true;
}
inline NativeLaunchObservation ObserveNativeLaunchExit(NativeLaunchRecord& record,
    const NativeLaunchBinding& binding, const NativeLaunchExitSource& exit) {
    if (!IsNativeLaunchOwner(record, binding) || record.phase != NativeLaunchPhase::Armed ||
        exit.reason != 10 || exit.rip != record.source.cpuid) return NativeLaunchObservation::Ignored;
    const auto& source = record.source;
    if (exit.root_frame != binding.root_frame || exit.rsp != source.frame || exit.rbp != source.frame + 0x80 ||
        exit.exit_count <= source.baseline_exits || exit.exit_count > kNativeLaunchMaxExitCount ||
        exit.root_sequence != source.root_sequence ||
        exit.instruction_length != 2 || exit.leaf != kNativeLaunchCpuidLeaf || exit.subleaf != 0) {
        record.phase = NativeLaunchPhase::Failed;
        return NativeLaunchObservation::Rejected;
    }
    record.observed_exit = exit.exit_count;
    record.phase = NativeLaunchPhase::ExitObserved;
    return NativeLaunchObservation::Observed;
}
inline bool SealNativeLaunchResume(NativeLaunchRecord& record, const NativeLaunchBinding& binding,
                                   u64 count, u64 continuation, bool safe) {
    if (!IsNativeLaunchOwner(record, binding) || record.phase != NativeLaunchPhase::ExitObserved) return false;
    if (!safe) { record.phase = NativeLaunchPhase::Failed; return false; }
    if (count != record.observed_exit || continuation != record.source.continuation) return false;
    record.phase = NativeLaunchPhase::ResumeReady;
    return true;
}
inline bool IsNativeLaunchGuestReturnReady(const NativeLaunchRecord& record,
    const NativeLaunchBinding& binding, bool returned, bool cet_live) {
    return returned && cet_live && IsNativeLaunchOwner(record, binding) &&
        record.phase == NativeLaunchPhase::ResumeReady && record.observed_exit > record.source.baseline_exits;
}
inline bool CompleteNativeLaunchGuestReturn(NativeLaunchRecord& record, const NativeLaunchBinding& binding,
                                            bool returned, bool guest_owner, bool cet_live) {
    if (!guest_owner || !IsNativeLaunchGuestReturnReady(record, binding, returned, cet_live)) return false;
    record.result = NativeLaunchResult::Guest;
    record.phase = NativeLaunchPhase::GuestReturned;
    return true;
}
inline bool RejectNativeLaunchFrame(NativeLaunchRecord& record, const NativeLaunchBinding& binding) {
    if (!IsNativeLaunchOwner(record, binding) || record.phase != NativeLaunchPhase::Bound) return false;
    record.phase = NativeLaunchPhase::Rejected;
    return true;
}
inline bool CompleteNativeLaunchNativeReturn(NativeLaunchRecord& record, const NativeLaunchBinding& binding, bool released) {
    if (!released || !IsNativeLaunchOwner(record, binding) ||
        (record.phase != NativeLaunchPhase::Bound && record.phase != NativeLaunchPhase::Armed &&
         record.phase != NativeLaunchPhase::Rejected)) return false;
    record.result = NativeLaunchResult::NativeFailure;
    record.phase = NativeLaunchPhase::NativeReturned;
    return true;
}
inline bool CompleteRecoveredNativeLaunchReturn(NativeLaunchRecord& record, const NativeLaunchBinding& binding,
                                               bool returned_and_released) {
    if (!returned_and_released || !IsNativeLaunchOwner(record, binding) ||
        record.phase != NativeLaunchPhase::Recovering) return false;
    record.result = NativeLaunchResult::NativeFailure;
    record.phase = NativeLaunchPhase::NativeReturned;
    return true;
}
inline bool CompleteJoinedNativeLaunch(NativeLaunchRecord& record, const NativeLaunchBinding& binding, bool joined) {
    if (!joined || !IsNativeLaunchOwner(record, binding) ||
        (record.phase != NativeLaunchPhase::NativeReturned && record.phase != NativeLaunchPhase::GuestReturned)) return false;
    const bool guest = record.phase == NativeLaunchPhase::GuestReturned && record.result == NativeLaunchResult::Guest;
    record.phase = NativeLaunchPhase::Joined;
    return guest;
}
inline bool CancelUnbroadcastNativeLaunch(NativeLaunchRecord& record, const NativeLaunchBinding& binding, bool released) {
    if (!released || !IsNativeLaunchOwner(record, binding) ||
        (record.phase != NativeLaunchPhase::Bound && record.phase != NativeLaunchPhase::Rejected)) return false;
    record.result = NativeLaunchResult::NativeFailure;
    record.phase = NativeLaunchPhase::Cancelled;
    return true;
}
inline void FailNativeLaunch(NativeLaunchRecord& record, const NativeLaunchBinding& binding) {
    if (!IsNativeLaunchOwner(record, binding) || record.phase == NativeLaunchPhase::Joined ||
        record.phase == NativeLaunchPhase::Cancelled || record.phase == NativeLaunchPhase::GuestReturned ||
        record.phase == NativeLaunchPhase::NativeReturned) return;
    record.phase = NativeLaunchPhase::Failed;
}
}  // namespace knhv
