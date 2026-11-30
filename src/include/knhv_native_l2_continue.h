#pragma once

#include "knhv_native_vmexit.h"
#include "knhv_native_vmx_msrs.h"
#include "knhv_native_nmi_injection.h"
#include "knhv_native_private_stop.h"

namespace knhv {

struct NativeContinueRegisters {
    u64 rax = 0;
    u64 rdx = 0;
    u64 rcx = 0;
    u64 xss = 0;
};

struct NativeContinueInput {
    const NativeVmexitCapture* capture = nullptr;
    const NativeVmcs02Plan* initial02 = nullptr;
    const NativeVmcsImage* runtime02 = nullptr;
    NativeContinueRegisters registers{};
    u64 exception_bitmap = 0;
    u64 xss_arch_mask = 0;
    u64 xss_frame_mask = 0;
    bool xss_available = false;
    const NativeVmxMsrBank* vmx_msrs = nullptr;
    u64 msr_generation = 0;
    u32 msr_cpu = ~u32{0};
    NativeNmiStepView nmi_step{};
    NativeNmiInjectionView nmi_injection{};
    NativePrivateStopView private_stop{};
};

enum class NativeContinueStatus : u32 { Success, InvalidInput, ReadFailed, UnsupportedState, BackendFailure };
enum class NativeContinueAction : u32 { Resume02, ReflectGp };

struct NativeContinuePlan {
    NativeVmcsImage writes{};
    NativeVmcsImage context{};
    NativeContinueRegisters registers{};
    NativeContinueStatus status = NativeContinueStatus::InvalidInput;
    NativeContinueAction action = NativeContinueAction::Resume02;
    u32 failure_field = ~u32{0};
    bool refresh_perf = false;
    NativePrivateStopStamp private_stop{};

    bool Succeeded() const { return status == NativeContinueStatus::Success; }
};

NativeContinueStatus BuildNativeContinuePlan(const NativeContinueInput& input, NativeContinuePlan& plan);
bool BuildNativeContinueGpExit(const NativeContinuePlan& plan, NativeVmexitCapture& capture);

}  // namespace knhv
