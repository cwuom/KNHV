#pragma once

#include "knhv_guest_memory.h"
#include "knhv_native_memory.h"

namespace knhv {

enum class NativeGuestOutcome : u32 { Success, Fault, HostFailure, Unsupported, Retry };

struct NativeGuestResult {
    NativeGuestOutcome outcome = NativeGuestOutcome::HostFailure;
    GuestFault fault{};
    NativeMemoryStatus backend = NativeMemoryStatus::Success;
    u32 transferred = 0;
};

struct NativeGuestSnapshot {
    // native transfers update A/D independently of the legacy inspection policy
    GuestAddressSpace space{};
    u64 pat = 0;
    bool supports_cet = false;
};

struct NativeGuestIo {
    void* context;
    NativeMemoryStatus (*check)(void*, const NativePhysicalSpan*, u32, NativeMemoryAccess);
    NativeMemoryResult (*read)(void*, const NativePhysicalSpan*, u32, void*, u32);
    NativeMemoryResult (*write)(void*, const NativePhysicalSpan*, u32, const void*, u32);
    NativeMemoryResult (*compare_exchange)(void*, const NativePhysicalSpan&, u64, u64, u64*);
};

inline bool ShouldRetryNativeGuest(const NativeGuestResult& result) {
    return result.outcome == NativeGuestOutcome::Retry && result.backend == NativeMemoryStatus::Success;
}

NativeGuestResult ReadNativeGuestMemory(const NativeGuestSnapshot& snapshot, const NativeGuestIo& io,
    u64 linear, void* destination, u32 length, GuestOperandSegment segment);
NativeGuestResult WriteNativeGuestMemory(const NativeGuestSnapshot& snapshot, const NativeGuestIo& io,
    u64 linear, const void* source, u32 length, GuestOperandSegment segment);

template <typename Target>
bool DeliverNativeGuestFault(const NativeGuestResult& result, Target& target) {
    const auto& fault = result.fault;
    if (result.outcome != NativeGuestOutcome::Fault || !fault.has_error_code ||
        (fault.vector != 12 && fault.vector != 13 && fault.vector != 14) ||
        fault.updates_cr2 != (fault.vector == 14) || !target.Inject(fault)) return false;
    if (fault.updates_cr2) target.SetCr2(fault.linear);
    return true;
}

}  // namespace knhv
