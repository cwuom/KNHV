#pragma once

#include "knhv_native_msr_entry_binding.h"
#include "knhv_native_msr_host_runtime.h"
#include "knhv_native_vmexit.h"

namespace knhv {

enum class NativeMsrEntryFailureStatus : u32 { Idle, InvalidInput, InvalidSource, InvalidPrefix, UnprovenFailure, Success };
struct NativeEntryMsrFailureInput {
    NativeEntryMsrBindInput source{};
    const NativeEntryMsrBinding* binding = nullptr;
    const NativeVmexitCapture* exit = nullptr;
    const NativeVmcs02Plan* plan = nullptr;
    const NativeMsrExitAssembly* assembly = nullptr;
    NativeMsrLiveIdentity expected{};
    NativeMsrShadowPolicy policy{};
};
struct NativeEntryMsrFailure {
    NativeEntryMsrBindInput source{};
    const NativeEntryMsrBinding* binding = nullptr;
    const NativeVmcs02Plan* plan = nullptr;
    NativeMsrLiveIdentity capture{};
    NativeMsrShadowPolicy policy{};
    NativeVmcsImage baseline{};
    NativeVmcsImage guest_msrs{};
    u64 qualification = 0;
    u32 completed_entries = 0;
    u32 failure_msr = ~u32{0};
    NativeMsrEntryFailureStatus status = NativeMsrEntryFailureStatus::Idle;
    bool ready = false;
};
struct NativeEntryMsrFailureView {
    const NativeEntryMsrFailure* proof = nullptr;
    NativeMsrLiveIdentity expected{};
};

bool BuildNativeEntryMsrFailure(const NativeEntryMsrFailureInput& input, NativeEntryMsrFailure& output);
bool MatchNativeEntryMsrFailure(const NativeEntryMsrFailureView& view,
    const NativeVmexitCapture& capture, const NativeVmcs02Plan& plan);

}  // namespace knhv
