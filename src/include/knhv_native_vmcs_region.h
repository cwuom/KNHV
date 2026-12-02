#pragma once

#include "knhv_native_guest_memory.h"

namespace knhv {

inline NativeGuestResult CompleteNativeVmcsRegionIo(const NativeMemoryResult& result, u32 length) {
    NativeGuestResult completed{};
    completed.backend = result.status;
    completed.transferred = result.transferred;
    if (result.status == NativeMemoryStatus::Success && result.transferred == length)
        completed.outcome = NativeGuestOutcome::Success;
    else if (result.status == NativeMemoryStatus::Reentrant)
        completed.outcome = NativeGuestOutcome::Retry;
    else if (result.status == NativeMemoryStatus::UnsupportedCache)
        completed.outcome = NativeGuestOutcome::Unsupported;
    return completed;
}

inline bool IsNativeVmcsRegionSpan(u64 address, u32 length) {
    return (address & (kNestedPageSize - 1)) == 8 && length != 0 &&
        length <= kNestedPageSize - 8 && address <= ~u64{0} - length;
}

inline NativeGuestResult ReadNativeVmcsRegion(const NativeGuestIo& io, VmxOpcode opcode,
    u64 address, void* destination, u32 length) {
    if (opcode != VmxOpcode::Vmptrld || destination == nullptr || io.read == nullptr ||
        !IsNativeVmcsRegionSpan(address, length)) return {};
    const NativePhysicalSpan span{address, length, 6};
    return CompleteNativeVmcsRegionIo(io.read(io.context, &span, 1, destination, length), length);
}

inline NativeGuestResult WriteNativeVmcsRegion(const NativeGuestIo& io, VmxOpcode opcode,
    u64 address, const void* source, u32 length) {
    if (opcode != VmxOpcode::Vmclear || source == nullptr || io.write == nullptr ||
        !IsNativeVmcsRegionSpan(address, length)) return {};
    const NativePhysicalSpan span{address, length, 6};
    return CompleteNativeVmcsRegionIo(io.write(io.context, &span, 1, source, length), length);
}

}  // namespace knhv
