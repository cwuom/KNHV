#pragma once

#include "knhv_native_host12.h"
#include "knhv_native_vmexit.h"
#include "knhv_native_msr_entry_failure.h"
#include "knhv_native_exception_policy.h"

namespace knhv {

struct NativeReflectionObservation {
    u64 cr0 = 0;
    u64 cr3 = 0;
    u64 cr4 = 0;
    bool valid = false;
};

struct NativeReflectionInput {
    const NativeHost12Result* host = nullptr;
    const NativeVmexitCapture* capture = nullptr;
    const NativeVmcsImage* source01 = nullptr;
    const NativeVmcs02Plan* runtime02 = nullptr;
    const VmxCapabilitySample* capabilities = nullptr;
    NativeReflectionObservation observed{};
    u32 physical_bits = 0;
    NativeEntryMsrFailureView entry_msr_failure{};
};

enum class NativeReflectionStatus : u32 {
    Success, InvalidInput, ReadFailed, UnsupportedState, InvalidControls
};

enum class NativeReflectionOwner : u32 { L1, L0, BackendFailure };

NativeReflectionOwner ClassifyNativeReflectionExit(const NativeVmexitCapture& capture,
    const NativeVmcs02Plan& runtime02, const u8* bitmap12, u64 exception_bitmap12, u64 rcx);
NativeReflectionOwner ClassifyNativeReflectionExit(const NativeVmexitCapture& capture,
    const NativeVmcs02Plan& runtime02, const u8* bitmap12, u64 exception_bitmap12, u64 rcx,
    const NativeEntryMsrFailureView& entry_msr_failure);
NativeReflectionOwner ClassifyNativeReflectionExit(const NativeVmexitCapture& capture,
    const NativeVmcs02Plan& runtime02, const u8* bitmap12, const NativeExceptionPolicy& exceptions, u64 rcx,
    const NativeEntryMsrFailureView& entry_msr_failure = {});

struct NativeReflectionPlan {
    NativeVmcsImage image{};
    NativeReflectionStatus status = NativeReflectionStatus::InvalidInput;
    u32 failure_field = ~u32{0};

    bool Succeeded() const { return status == NativeReflectionStatus::Success; }
};

// only architecturally unchanged root bits may serve as pre-exit observations
NativeReflectionStatus BuildNativeReflectionPlan(const NativeReflectionInput& input,
                                                NativeReflectionPlan& plan);

}  // namespace knhv
