#pragma once

#include "knhv_native_vmcs02.h"

namespace knhv {

struct NativeVmexitSource {
    void* context = nullptr;
    bool (*read_field)(void*, u32, u64&) = nullptr;
    bool (*read_current)(void*, u64&) = nullptr;
    u64 vmcs02_frame = 0;
    u64 vmx_basic = 0;
    u32 exit_controls = 0;
    u32 entry_allowed_one = 0;
    u32 entry_controls = 0;
    u32 secondary_controls = 0;
};

enum class NativeVmexitStatus : u32 {
    Success, InvalidInput, CurrentVmcsMismatch, ReadFailed,
    UnsupportedReason, InvalidMetadata, UnsupportedState
};

struct NativeVmexitCapture {
    NativeVmcsImage guest{};
    NativeVmcsImage metadata{};
    NativeVmexitStatus status = NativeVmexitStatus::InvalidInput;
    u32 failure_field = ~u32{0};
    u32 raw_reason = 0;
    u32 fields_read = 0;
    u32 physical_entry_controls = 0;
    bool entry_failure = false;
    bool physical_entry_known = false;

    bool Succeeded() const { return status == NativeVmexitStatus::Success; }
};

// the owner supplies nonpaged storage and keeps the current VMCS on this CPU
NativeVmexitStatus CaptureNativeVmexit(const NativeVmexitSource& source,
                                      NativeVmexitCapture& capture);

struct NativeVmexitUpdateSource {
    void* context = nullptr;
    NativeVmcs12Read read12 = nullptr;
    const NativeVmcsImage* runtime02 = nullptr;
    u32 exit_controls = 0;
    u32 entry_allowed_one = 0;
    u64 vmx_misc = 0;
    bool vmx_misc_known = false;
};

// preparation does not modify the frozen VMCS12 or complete its entry ticket
NativeVmexitStatus BuildNativeVmexitUpdate12(const NativeVmexitCapture& capture,
    const NativeVmexitUpdateSource& source, NativeVmcsImage& update12);

}  // namespace knhv
