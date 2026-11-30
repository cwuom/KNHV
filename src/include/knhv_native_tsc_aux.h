#pragma once

#include "knhv_native_msr_host_runtime.h"

namespace knhv {

enum class NativeTscAuxCommitStatus : u32 { Idle, Failed, Committed };
struct NativeTscAuxCommit {
    NativeMsrLiveIdentity capture{};
    u64 before = 0;
    u64 target = 0;
    u64 observed = 0;
    NativeTscAuxCommitStatus status = NativeTscAuxCommitStatus::Idle;
    bool write_attempted = false;
    bool written = false;
};

inline bool IsNativeTscAuxCommitVirgin(const NativeTscAuxCommit& state) {
    const auto& id = state.capture;
    return state.status == NativeTscAuxCommitStatus::Idle && state.before == 0 && state.target == 0 && state.observed == 0 &&
        !state.write_attempted && !state.written && id.capability_generation == 0 && id.epoch == 0 && id.sequence == 0 &&
        id.serial == 0 && id.vmcs == 0 && id.cpu == ~u32{0} && id.model_generation == 0 && id.origin == NativeMsrLiveOrigin::Normal01;
}

template <typename Ops>
bool CommitNativeHostTscAux(Ops& ops, const NativeMsrHostRuntime& runtime, const NativeMsrLiveIdentity& expected, NativeTscAuxCommit& state) {
    if (state.status != NativeTscAuxCommitStatus::Idle) return false;
    const bool virgin = IsNativeTscAuxCommitVirgin(state);
    state.status = NativeTscAuxCommitStatus::Failed;
    if (!virgin) return false;
    const auto source = expected;
    const u64 target = runtime.tsc_aux;
    const bool required = runtime.tsc_aux_required, known = runtime.tsc_aux_known, written = runtime.tsc_aux_written;
    state.capture = source;
    state.target = target;
    const auto ready = [&]() {
        return ops.Identity() && IsNativeMsrHostRuntimeSealed(runtime, source) && runtime.tsc_aux == target &&
            runtime.tsc_aux_required == required && runtime.tsc_aux_known == known && runtime.tsc_aux_written == written;
    };
    if (!ready()) return false;
    if (written) {
        if (!required || !known || target > 0xFFFFFFFFULL || !ops.ReadAux(state.before) || state.before > 0xFFFFFFFFULL || !ready()) return false;
        state.observed = state.before;
        if (state.before != target) {
            state.write_attempted = true;
            if (!ops.WriteAux(target)) return false;
            state.written = true;
            if (!ops.ReadAux(state.observed) || state.observed != target) return false;
        }
    }
    if (!ready()) return false;
    state.status = NativeTscAuxCommitStatus::Committed;
    return true;
}

}  // namespace knhv
