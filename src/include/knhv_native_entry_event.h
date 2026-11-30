#pragma once

#include "knhv_native_vmcs02.h"

namespace knhv {

struct NativeEntryEventPlan {
    u32 info = 0;
    u32 error_code = 0;
    u32 instruction_length = 0;
    u32 failure_field = ~u32{0};
    NativeVmcs02Status status = NativeVmcs02Status::InvalidInput;
};

NativeVmcs02Status ValidateNativeEntryEvent(const NativeVmcs02Input& input,
    u32 secondary, NativeEntryEventPlan& plan);

}  // namespace knhv
