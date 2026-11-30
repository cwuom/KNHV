#pragma once

#include "knhv_vmx_capability.h"

namespace knhv {

constexpr u32 kNativeVmxMsrFirst = 0x480;
constexpr u32 kNativeVmxMsrLast = 0x493;
constexpr u32 kNativeVmxMsrCount = kNativeVmxMsrLast - kNativeVmxMsrFirst + 1;
constexpr u32 kNativeFeatureControlMsr = 0x3A;

enum class NativeVmxMsrCaptureStatus : u32 { InvalidInput, ReadFailed, Inconsistent, Success };

struct NativeVmxMsrBank {
    VmxCapabilitySample capabilities{};
    u64 values[kNativeVmxMsrCount]{};
    u32 present = 0;
    u32 failure_msr = ~u32{0};
    NativeVmxMsrCaptureStatus capture_status = NativeVmxMsrCaptureStatus::InvalidInput;
    bool data_ready = false;
};

struct NativeVmxMsrCaptureInput {
    const VmxCapabilitySample* capabilities = nullptr;
    void* context = nullptr;
    bool (*read_msr)(void*, u32, u64&) = nullptr;
    u64 vmx_misc = 0;
    u64 generation = 0;
    u32 logical_index = ~u32{0};
    bool misc_known = false;
};

enum class NativeVmxMsrDisposition : u32 { Value, GuestGp, NotManaged, BackendFailure };
struct NativeVmxMsrResult {
    NativeVmxMsrDisposition disposition = NativeVmxMsrDisposition::BackendFailure;
    u64 value = 0;
};

bool IsNativeVmxMsr(u32 msr);
bool IsNativeVmxMsrBankUsable(const NativeVmxMsrBank* bank, u64 generation, u32 logical_index);
NativeVmxMsrCaptureStatus CollectNativeVmxMsrBank(const NativeVmxMsrCaptureInput& input, NativeVmxMsrBank& bank);
NativeVmxMsrResult QueryNativeVmxMsr(const NativeVmxMsrBank* bank, u64 generation, u32 logical_index,
    u32 msr, bool writing, u32 cpl);

}  // namespace knhv
