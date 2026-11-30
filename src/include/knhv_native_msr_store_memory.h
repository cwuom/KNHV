#pragma once

#include "knhv_native_msr_transfer.h"

namespace knhv {

template <typename Ops>
bool ExecuteNativeMsrStorePhase(Ops& ops, const NativeMsrTransferInput& input, NativeMsrTransferState& state) {
    if (state.status != NativeMsrTransferStatus::Idle) return false;
    if (!ops.Identity()) {
        state.status = NativeMsrTransferStatus::BackendFailure;
        state.access.memory_status = NativeMemoryStatus::HostFailure;
        return false;
    }
    if (!ExecuteNativeMsrList(input, NativeMsrListKind::ExitStore, state)) return false;
    if (ops.Identity()) return true;
    state.status = NativeMsrTransferStatus::BackendFailure;
    state.access.memory_status = NativeMemoryStatus::HostFailure;
    return false;
}

inline bool IsNativeMsrStoreAccess(const NativeMsrListRange& range, const NativeMsrTransferState& state,
    u64 address, u32 length, NativeMemoryAccess mode) {
    const auto& access = state.access;
    if (state.status != NativeMsrTransferStatus::Running || !access.in_flight ||
        access.kind != NativeMsrListKind::ExitStore || access.index != state.completed_entries ||
        access.index >= range.count || (range.address & 15U) != 0 ||
        static_cast<u64>(range.count) * 16 > ~u64{0} - range.address ||
        access.address != address || access.requested != length) return false;
    const u64 entry = range.address + static_cast<u64>(access.index) * 16;
    if (mode == NativeMemoryAccess::Read)
        return access.step == NativeMsrTransferStep::ReadEntry && address == entry && length == 16;
    return mode == NativeMemoryAccess::Write && access.step == NativeMsrTransferStep::WriteValue &&
        state.msr_index_known && state.msr_status_known && state.msr_status == NativeMsrValueStatus::Success &&
        address == entry + 8 && length == 8;
}

template <typename Ops>
NativeMemoryResult ReadNativeMsrListEntry(Ops& ops, u64 address, NativeMsrListEntry& output) {
    if ((address & 15U) != 0) return {NativeMemoryStatus::InvalidRange, 0};
    u32 type = 0;
    const auto prepared = ops.Prepare(address, 16, NativeMemoryAccess::Read, type);
    if (prepared != NativeMemoryStatus::Success) return {prepared, 0};
    NativeMsrListEntry local{};
    auto result = ops.Read(address, local, type);
    if (!ops.Identity() || (result.status == NativeMemoryStatus::Success && result.transferred != 16))
        result.status = NativeMemoryStatus::HostFailure;
    if (result.status == NativeMemoryStatus::Success) output = local;
    return result;
}

template <typename Ops>
NativeMemoryResult ReadNativeMsrStoreEntry(Ops& ops, u64 address, NativeMsrListEntry& output) {
    return ReadNativeMsrListEntry(ops, address, output);
}

template <typename Ops>
NativeMemoryResult WriteNativeMsrStoreValue(Ops& ops, u64 address, u64 value) {
    if ((address & 15U) != 8) return {NativeMemoryStatus::InvalidRange, 0};
    u32 type = 0;
    const auto prepared = ops.Prepare(address, 8, NativeMemoryAccess::Write, type);
    if (prepared != NativeMemoryStatus::Success) return {prepared, 0};
    auto result = ops.Write(address, value, type);
    // a completed physical write cannot be undone by a later identity failure
    if (!ops.Identity() || (result.status == NativeMemoryStatus::Success && result.transferred != 8))
        result.status = NativeMemoryStatus::HostFailure;
    return result;
}

}  // namespace knhv
