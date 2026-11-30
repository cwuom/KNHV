#pragma once

#include "knhv_native_vmexit.h"

namespace knhv {
struct NativeExceptionPolicy {
    u32 bitmap = 0, pf_mask = 0, pf_match = 0;
};
enum class NativeExceptionOwner : u32 { L1, L0DoubleFault, Unrequested, Invalid };

inline NativeExceptionOwner ClassifyNativeExceptionExit(const NativeVmexitCapture& capture, const NativeExceptionPolicy& policy) {
    u64 raw = 0, info = 0, error = 0;
    if (!capture.Succeeded() || capture.entry_failure || (capture.raw_reason & 0x8000FFFFU) != 0 ||
        !capture.metadata.Get(kVmcsFieldExitReason, raw) || raw != capture.raw_reason ||
        !capture.metadata.Get(kVmcsFieldVmExitIntrInfo, info) || info > 0xFFFFFFFFULL ||
        (info & (1U << 31)) == 0 || (info & 0x7FFFE000U) != 0) return NativeExceptionOwner::Invalid;
    const u32 vector = static_cast<u32>(info & 0xFFU), type = static_cast<u32>((info >> 8) & 7U);
    if (vector > 31 || (type != 3 && type != 5 && type != 6) ||
        (type == 5 && vector != 1) || (type == 6 && vector != 3 && vector != 4)) return NativeExceptionOwner::Invalid;
    const bool code = (info & (1U << 11)) != 0;
    if (code && type != 3) return NativeExceptionOwner::Invalid;
    if (code && (!capture.metadata.Get(kVmcsFieldVmExitIntrErrorCode, error) || error > 0xFFFFFFFFULL))
        return NativeExceptionOwner::Invalid;
    bool intercepted = (policy.bitmap & (1U << vector)) != 0;
    if (vector == 14) {
        if (type != 3 || !code) return NativeExceptionOwner::Invalid;
        const bool match = (static_cast<u32>(error) & policy.pf_mask) == policy.pf_match;
        intercepted = intercepted == match;
    }
    if (intercepted) return NativeExceptionOwner::L1;
    return vector == 8 ? NativeExceptionOwner::L0DoubleFault : NativeExceptionOwner::Unrequested;
}
}  // namespace knhv
