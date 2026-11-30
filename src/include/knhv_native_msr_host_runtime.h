#pragma once

#include "knhv_native_msr_live.h"
#include "knhv_native_host12.h"

namespace knhv {

struct NativeMsrExitAssembly {
    NativeMsrLiveIdentity capture{};
    u64 kernel_gs = 0;
    u64 xss = 0;
    bool kernel_gs_known = false;
    bool xss_known = false;
    bool xss_required = false;
    bool entry_failure = false;
    bool ready = false;
    u64 tsc_aux = 0;
    bool tsc_aux_known = false;
    bool tsc_aux_required = false;
    u64 user_cet = 0;
    u64 pl3_ssp = 0;
    bool user_cet_known = false;
    bool pl3_ssp_known = false;
};

enum class NativeMsrHostStatus : u32 { Idle, Ready, Loading, Sealed, Failed };
struct NativeMsrHostRuntime {
    NativeMsrLiveIdentity capture{};
    u64 values[kNativeMsrLiveValues]{};
    u64 cr0 = 0;
    u32 known = 0;
    u32 written = 0;
    u32 failure_field = ~u32{0};
    NativeMsrHostStatus status = NativeMsrHostStatus::Idle;
    bool entry_failure = false;
    bool xss_required = false;
    u64 tsc_aux = 0;
    bool tsc_aux_known = false;
    bool tsc_aux_required = false;
    bool tsc_aux_written = false;
};
struct NativeMsrHostProfile {
    const NativeHost12Snapshot* host = nullptr;
    u64 xss_frame_mask = 0;
    bool xss_frame_known = false;
    bool cet_user_frame_known = false;
};

bool CaptureNativeMsrExitAssembly(const NativeMsrLiveInput& input, bool prefix_valid, NativeMsrExitAssembly& output);
bool IsNativeMsrHostSource(const NativeMsrExitAssembly& source, const NativeMsrLiveIdentity& expected, bool entry_failure);
bool SeedNativeMsrHostRuntime(const NativeVmcsImage& image, const NativeMsrExitAssembly& source,
    const NativeMsrLiveIdentity& expected, bool entry_failure, NativeMsrHostRuntime& runtime);
NativeMsrValueStatus WriteNativeMsrHostRuntime(NativeMsrHostRuntime& runtime, const NativeMsrLiveIdentity& expected,
    const NativeMsrHostProfile& profile, u32 msr, u64 value);
bool IsNativeMsrHostRuntimeSealed(const NativeMsrHostRuntime& runtime, const NativeMsrLiveIdentity& expected);
bool OverlayNativeMsrHostRuntime(const NativeMsrHostRuntime& runtime, const NativeMsrLiveIdentity& expected,
    NativeVmcsImage& image);

template <typename Context>
bool ApplyNativeMsrHostContext(const NativeMsrHostRuntime& runtime, const NativeMsrLiveIdentity& expected, Context& context) {
    if (!IsNativeMsrHostRuntimeSealed(runtime, expected)) return false;
    context.GuestKernelGsBase = runtime.values[8];
    if ((runtime.known & (1U << 9)) != 0) context.GuestXss = runtime.values[9];
    return true;
}

inline bool IsNativeMsrExitLoadRead(const NativeMsrListRange& range, const NativeMsrTransferState& state,
    u64 address, u32 length) {
    const auto& access = state.access;
    return state.status == NativeMsrTransferStatus::Running && access.in_flight &&
        access.kind == NativeMsrListKind::ExitLoad && access.step == NativeMsrTransferStep::ReadEntry &&
        access.index == state.completed_entries && access.index < range.count && (range.address & 15U) == 0 &&
        static_cast<u64>(range.count) * 16 <= ~u64{0} - range.address &&
        address == range.address + static_cast<u64>(access.index) * 16 && access.address == address &&
        length == 16 && access.requested == length;
}

template <typename Ops>
bool ExecuteNativeMsrHostLoad(Ops& ops, const NativeMsrTransferInput& input,
    NativeMsrHostRuntime& runtime, NativeMsrTransferState& state) {
    if (runtime.status != NativeMsrHostStatus::Ready || state.status != NativeMsrTransferStatus::Idle) return false;
    if (!ops.Identity()) {
        state.status = NativeMsrTransferStatus::BackendFailure;
        state.access.memory_status = NativeMemoryStatus::HostFailure;
        runtime.status = NativeMsrHostStatus::Failed;
        return false;
    }
    runtime.status = NativeMsrHostStatus::Loading;
    if (!ExecuteNativeMsrList(input, NativeMsrListKind::ExitLoad, state)) {
        runtime.status = NativeMsrHostStatus::Failed;
        return false;
    }
    if (!ops.Identity()) {
        state.status = NativeMsrTransferStatus::BackendFailure;
        state.access.memory_status = NativeMemoryStatus::HostFailure;
        runtime.status = NativeMsrHostStatus::Failed;
        return false;
    }
    if ((runtime.known & 0x1FFU) != 0x1FFU || (runtime.xss_required && (runtime.known & (1U << 9)) == 0)) {
        state.status = NativeMsrTransferStatus::Unsupported;
        runtime.status = NativeMsrHostStatus::Failed;
        return false;
    }
    runtime.status = NativeMsrHostStatus::Sealed;
    return true;
}

}  // namespace knhv
