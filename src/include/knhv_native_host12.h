#pragma once

#include "knhv_native_vmcs02.h"

namespace knhv {

struct NativeHost12Capabilities {
    u32 physical_bits = 0;
    u32 linear_bits = 0;
    u64 efer_allowed = 0;
    u64 perf_allowed = 0;
    bool cet_ss = false;
    bool cet_ibt = false;
    bool perf_known = false;
    bool bus_lock_detect = false;
};

struct NativeHost12Snapshot {
    NativeHost12Capabilities capabilities{};
    u64 generation = 0;
    u64 tme_activate = 0;
    u64 vmx_misc = 0;
    u64 xss_arch_mask = 0;
    u32 logical_index = ~u32{0};
    u32 raw_physical_bits = 0;
    bool ready = false;
    bool vmx_misc_known = false;
    bool xss_available = false;
    bool tsc_aux_available = false;
};

struct NativeHost12CaptureSource {
    void* context = nullptr;
    void (*cpuid)(void*, u32, u32, u32 (&)[4]) = nullptr;
    bool (*read_msr)(void*, u32, u64&) = nullptr;
};

bool CollectNativeHost12Capabilities(const NativeHost12CaptureSource& source,
    u64 generation, u32 logical_index, NativeHost12Snapshot& snapshot);

enum class NativeHost12Status : u32 {
    Valid, InvalidHost, Unsupported, SourceReadFailed, InvalidCapabilities
};

struct NativeHost12Result {
    NativeHost12Status status = NativeHost12Status::InvalidCapabilities;
    u32 failure_field = ~u32{0};
    NativeVmcsImage state{};
    u32 exit_controls = 0;
};

// controls are validated separately; this checks the 64-bit virtual host state
NativeHost12Status ValidateNativeHost12(const NativeVmcs02Input& input,
    const NativeHost12Capabilities& capabilities, u64 source_efer,
    NativeHost12Result& result);

NativeVmcs02Status ValidateNativeVmcs02HostProfile(const NativeVmcsImage& source01,
    const NativeVmcs02Input& input, const NativeHost12Capabilities& capabilities,
    NativeVmcs02Status plan_status, const NativeVmcs02Plan& plan, NativeHost12Result& result);

}  // namespace knhv
