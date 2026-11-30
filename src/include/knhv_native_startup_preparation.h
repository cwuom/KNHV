#pragma once

#include "knhv_abi.h"

namespace knhv {

constexpr u32 kNativeStartupCpuidExitReason = 10;

struct NativeStartupPreparationBoundary {
    u32 reason = ~u32{0};
    long long exit_count = 0;
    bool starting = false, owner = false, launched = false;
};

inline bool IsNativeStartupPreparationBoundary(const NativeStartupPreparationBoundary& boundary) {
    // earlier normal exits may precede the CPUID preparation boundary
    return boundary.reason == kNativeStartupCpuidExitReason && boundary.exit_count > 0 &&
        boundary.starting && boundary.owner && boundary.launched;
}

struct NativeStartupEntryState {
    bool nmi_idle = false, fields_read = false;
    u64 entry_info = 0, interruptibility = 0, activity = 0, pending_debug = 0;
};

enum class NativeStartupProbeBoundary { Ready, Deferred, ReadFailed };

inline NativeStartupProbeBoundary ClassifyNativeStartupProbeBoundary(const NativeStartupEntryState& state) {
    if (!state.nmi_idle) return NativeStartupProbeBoundary::Deferred;
    if (!state.fields_read) return NativeStartupProbeBoundary::ReadFailed;
    if (state.entry_info != 0 || state.interruptibility != 0 || state.activity != 0 || state.pending_debug != 0)
        return NativeStartupProbeBoundary::Deferred;
    return NativeStartupProbeBoundary::Ready;
}

}  // namespace knhv
