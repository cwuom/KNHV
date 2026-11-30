#pragma once

#include "knhv_native_host12.h"
#include "knhv_native_msr_transfer.h"

namespace knhv {

constexpr u32 kNativeEntryMsrShadowCapacity = 4096;
constexpr u32 kNativeEntryMsrShadowBytes = kNativeEntryMsrShadowCapacity * sizeof(NativeMsrListEntry);

struct NativeMsrShadowIdentity {
    u64 capability_generation = 0;
    u64 epoch = 0;
    u64 sequence = 0;
    u64 region_gpa = 0;
    u32 cpu = ~u32{0};
    u32 model_generation = 0;
};
enum class NativeMsrShadowEntry : u32 { Safe, HardwareFailure, Unsupported, BackendFailure };
enum class NativeMsrShadowStatus : u32 { Idle, Copying, Prepared, InvalidInput, Unsupported, BackendFailure };
struct NativeMsrShadowPolicy {
    const NativeHost12Snapshot* host = nullptr;
    const NativeVmxMsrBank* bank = nullptr;
    u64 xss_frame_mask = 0;
    bool xss_frame_known = false;
    bool root_restore_known = false;
    bool cet_user_frame_known = false;
};
struct NativeEntryMsrShadowInput {
    const NativeMsrListsPlan* lists = nullptr;
    NativeMsrListMemoryIo memory{};
    NativeMsrShadowIdentity source{};
    NativeMsrShadowPolicy policy{};
    NativeMsrListEntry* destination = nullptr;
    u64 physical = 0;
    u32 capacity = 0;
    u32 physical_bits = 0;
    u64 vmx_basic = 0;
    u64 vmx_misc = 0;
    bool vmx_misc_known = false;
    void* owner = nullptr;
    bool (*identity)(void*) = nullptr;
};
struct NativeEntryMsrShadowState {
    NativeMsrShadowIdentity source{};
    NativeMsrListRange range{};
    NativeMsrListAccessRecord access{};
    u64 physical = 0;
    u32 copied_entries = 0;
    u64 content_digest = 0;
    u32 first_guaranteed_failure = 0;
    u32 failure_msr = ~u32{0};
    NativeMsrShadowStatus status = NativeMsrShadowStatus::Idle;
};

NativeMsrShadowEntry ClassifyNativeMsrShadowEntry(const NativeMsrShadowPolicy& policy,
    const NativeMsrShadowIdentity& source, const NativeMsrListEntry& entry);
bool PrepareNativeEntryMsrShadow(const NativeEntryMsrShadowInput& input, NativeEntryMsrShadowState& state);
bool IsNativeEntryMsrShadowRead(const NativeEntryMsrShadowState& state, u64 address, u32 length);
bool DescribeNativeEntryMsrShadow(const NativeEntryMsrShadowState& state, const NativeMsrListEntry* entries,
    u32 capacity, NativeMsrEntryArea& area);

}  // namespace knhv
