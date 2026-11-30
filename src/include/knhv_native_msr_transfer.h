#pragma once

#include "knhv_native_msr_lists.h"
#include "knhv_native_memory.h"
#include "knhv_native_vmx_msrs.h"
#include <cstddef>

namespace knhv {

struct NativeMsrListEntry { u32 index; u32 reserved; u64 value; };
static_assert(sizeof(NativeMsrListEntry) == 16 && offsetof(NativeMsrListEntry, value) == 8);

enum class NativeMsrTransferStatus : u32 {
    Idle, Running, Success, InvalidInput, EntryFailure, VirtualAbort, Unsupported, BackendFailure
};
enum class NativeMsrTransferStep : u32 { None, CheckRead, CheckWrite, ReadEntry, ReadMsr, WriteMsr, WriteValue, Complete };
enum class NativeMsrValueStatus : u32 { Success, GuestGp, Unsupported, BackendFailure };
struct NativeMsrValueResult {
    NativeMsrValueStatus status = NativeMsrValueStatus::BackendFailure;
    u64 value = 0;
};

struct NativeMsrListMemoryIo {
    void* context = nullptr;
    NativeMemoryStatus (*check)(void*, u64, u32, NativeMemoryAccess) = nullptr;
    NativeMemoryResult (*read)(void*, u64, void*, u32) = nullptr;
    NativeMemoryResult (*write)(void*, u64, const void*, u32) = nullptr;
};
struct NativeMsrValueIo {
    // callbacks prove CPL0, SMM and model-specific list semantics in their phase context
    void* context = nullptr;
    NativeMsrValueResult (*read)(void*, u32) = nullptr;
    NativeMsrValueStatus (*write)(void*, u32, u64) = nullptr;
};
struct NativeMsrTransferInput {
    const NativeMsrListsPlan* lists = nullptr;
    NativeMsrListMemoryIo memory{};
    NativeMsrValueIo msrs{};
    u32 physical_bits = 0;
    u64 vmx_basic = 0;
    u64 vmx_misc = 0;
    bool vmx_misc_known = false;
};
struct NativeMsrListAccessRecord {
    NativeMsrListKind kind = NativeMsrListKind::EntryLoad;
    NativeMsrTransferStep step = NativeMsrTransferStep::None;
    u32 index = 0;
    u64 address = 0;
    u32 requested = 0;
    u32 transferred = 0;
    NativeMemoryStatus memory_status = NativeMemoryStatus::Success;
    bool in_flight = false;
};
struct NativeMsrListPreflight {
    NativeMsrListAccessRecord access{};
    NativeMsrTransferStatus status = NativeMsrTransferStatus::Idle;
    u64 checked_bytes = 0;
    u32 checked_lists = 0;
    NativeMsrListsPlan lists{};
    u64 vmx_basic = 0;
    u64 vmx_misc = 0;
    u32 physical_bits = 0;
    bool vmx_misc_known = false;
};
struct NativeMsrTransferState {
    NativeMsrListAccessRecord access{};
    NativeMsrTransferStatus status = NativeMsrTransferStatus::Idle;
    NativeMsrValueStatus msr_status = NativeMsrValueStatus::BackendFailure;
    u32 completed_entries = 0;
    u32 committed_msrs = 0;
    u32 completed_stores = 0;
    u32 failure_msr = ~u32{0};
    u64 qualification = 0;
    u32 raw_exit_reason = 0;
    u32 abort_code = 0;
    bool msr_status_known = false;
    bool msr_index_known = false;
    bool effects_possible = false;
};

bool PreflightNativeMsrLists(const NativeMsrTransferInput& input, NativeMsrListPreflight& state);
bool AreNativeMsrListDescriptorsValid(const NativeMsrTransferInput& input);
bool AreNativeMsrPreflightDescriptorsValid(const NativeMsrTransferInput& input, const NativeMsrListPreflight& state);
NativeMemoryStatus SelectNativeMsrListMemoryType(u64 vmx_basic, u64 host_pat, u32& type);
NativeMsrValueResult QueryNativeVmxMsrTransfer(const NativeVmxMsrBank* bank, u64 generation,
    u32 cpu, u32 msr, bool writing);
// the caller authorizes the architectural phase; this never performs a physical WRMSR
bool ExecuteNativeMsrList(const NativeMsrTransferInput& input, NativeMsrListKind kind, NativeMsrTransferState& state);

}  // namespace knhv
