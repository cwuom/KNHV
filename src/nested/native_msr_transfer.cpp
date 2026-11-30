#include "knhv_native_msr_transfer.h"

namespace knhv {

NativeMemoryStatus SelectNativeMsrListMemoryType(u64 basic, u64 pat, u32& type) {
    const u32 raw = static_cast<u32>((basic >> 50) & 15U);
    u32 slot = 0;
    if ((raw != 0 && raw != 6) || !FindNativePatIndex(pat, raw, slot)) return NativeMemoryStatus::UnsupportedCache;
    type = raw;
    return NativeMemoryStatus::Success;
}
NativeMsrValueResult QueryNativeVmxMsrTransfer(const NativeVmxMsrBank* bank, u64 generation,
    u32 cpu, u32 msr, bool writing) {
    if (!IsNativeVmxMsrBankUsable(bank, generation, cpu)) return {};
    const auto result = QueryNativeVmxMsr(bank, generation, cpu, msr, writing, 0);
    switch (result.disposition) {
        case NativeVmxMsrDisposition::Value: return {NativeMsrValueStatus::Success, result.value};
        case NativeVmxMsrDisposition::GuestGp: return {NativeMsrValueStatus::GuestGp, 0};
        case NativeVmxMsrDisposition::NotManaged: return {NativeMsrValueStatus::Unsupported, 0};
        default: return {};
    }
}

namespace {

bool Valid(const NativeMsrTransferInput& input) {
    if (input.lists == nullptr || input.lists->status != NativeMsrListsStatus::Success ||
        input.physical_bits < 32 || input.physical_bits > 52) return false;
    const u32 max = input.vmx_misc_known ? 512U * (static_cast<u32>((input.vmx_misc >> 25) & 7U) + 1U) : 0;
    if (input.lists->max_entries != max) return false;
    const u32 bits = (input.vmx_basic & (1ULL << 48)) != 0 ? 32U : input.physical_bits;
    const u64 limit = 1ULL << bits;
    for (const auto& range : input.lists->ranges) {
        if (range.count == 0) continue;
        if (range.count > max || (range.address & 15U) != 0 || range.address >= limit ||
            static_cast<u64>(range.count) * 16 > limit - range.address) return false;
    }
    return true;
}

NativeMsrListsPlan Normalize(const NativeMsrListsPlan& input) {
    auto lists = input;
    lists.failure_field = ~u32{0};
    for (auto& range : lists.ranges) if (range.count == 0) range.address = 0;
    return lists;
}
bool SameLists(const NativeMsrListsPlan& left, const NativeMsrListsPlan& right) {
    if (left.status != right.status || left.max_entries != right.max_entries) return false;
    for (u32 kind = 0; kind < kNativeMsrListKinds; ++kind) {
        const auto& a = left.ranges[kind];
        const auto& b = right.ranges[kind];
        if (a.count != b.count || (a.count != 0 && a.address != b.address)) return false;
    }
    return true;
}
bool VirginPreflight(const NativeMsrListPreflight& state) {
    const auto& access = state.access;
    for (const auto& range : state.lists.ranges) if (range.address != 0 || range.count != 0) return false;
    return state.checked_bytes == 0 && state.checked_lists == 0 && state.vmx_basic == 0 && state.vmx_misc == 0 &&
        state.physical_bits == 0 && !state.vmx_misc_known && state.lists.status == NativeMsrListsStatus::InvalidInput &&
        state.lists.max_entries == 0 && state.lists.failure_field == ~u32{0} &&
        access.kind == NativeMsrListKind::EntryLoad && access.step == NativeMsrTransferStep::None && access.index == 0 &&
        access.address == 0 && access.requested == 0 && access.transferred == 0 &&
        access.memory_status == NativeMemoryStatus::Success && !access.in_flight;
}

void Access(NativeMsrListAccessRecord& record, NativeMsrListKind kind, NativeMsrTransferStep step,
    u32 index, u64 address, u32 length) {
    record = {kind, step, index, address, length, 0, NativeMemoryStatus::Success, true};
}

bool CheckChunk(const NativeMsrTransferInput& input, NativeMsrListPreflight& state,
    NativeMsrListKind kind, u32 index, u64 address, u32 length, NativeMemoryAccess access) {
    const auto step = access == NativeMemoryAccess::Read ? NativeMsrTransferStep::CheckRead : NativeMsrTransferStep::CheckWrite;
    Access(state.access, kind, step, index, address, length);
    state.access.memory_status = input.memory.check(input.memory.context, address, length, access);
    state.access.in_flight = false;
    if (state.access.memory_status == NativeMemoryStatus::Success) return true;
    state.status = NativeMsrTransferStatus::BackendFailure;
    return false;
}

struct Runner {
    const NativeMsrTransferInput& input;
    NativeMsrListKind kind;
    NativeMsrTransferState& state;

    bool ArchitecturalFailure() {
        if (kind == NativeMsrListKind::EntryLoad) {
            state.status = NativeMsrTransferStatus::EntryFailure;
            state.raw_exit_reason = 0x80000022U;
            state.qualification = static_cast<u64>(state.access.index) + 1;
        } else {
            state.status = NativeMsrTransferStatus::VirtualAbort;
            state.abort_code = kind == NativeMsrListKind::ExitStore ? 1U : 4U;
        }
        return false;
    }
    bool Memory(const NativeMemoryResult& result) {
        state.access.memory_status = result.status;
        state.access.transferred = result.transferred;
        state.access.in_flight = false;
        if (result.status == NativeMemoryStatus::Success && result.transferred == state.access.requested) return true;
        state.status = NativeMsrTransferStatus::BackendFailure;
        return false;
    }
    bool Msr(NativeMsrValueStatus status) {
        state.msr_status = status;
        state.msr_status_known = true;
        state.access.in_flight = false;
        if (status == NativeMsrValueStatus::Success) return true;
        if (status == NativeMsrValueStatus::GuestGp) return ArchitecturalFailure();
        state.status = status == NativeMsrValueStatus::Unsupported ?
            NativeMsrTransferStatus::Unsupported : NativeMsrTransferStatus::BackendFailure;
        return false;
    }
    bool Transfer(const NativeMsrListEntry& entry, u64 address) {
        state.effects_possible = true;
        Access(state.access, kind, kind == NativeMsrListKind::ExitStore ? NativeMsrTransferStep::ReadMsr :
            NativeMsrTransferStep::WriteMsr, state.completed_entries, address, 0);
        if (kind != NativeMsrListKind::ExitStore) {
            if (!Msr(input.msrs.write(input.msrs.context, entry.index, entry.value))) return false;
            ++state.committed_msrs;
            return true;
        }
        const auto result = input.msrs.read(input.msrs.context, entry.index);
        if (!Msr(result.status)) return false;
        Access(state.access, kind, NativeMsrTransferStep::WriteValue, state.completed_entries, address + 8, 8);
        if (!Memory(input.memory.write(input.memory.context, address + 8, &result.value, 8))) return false;
        ++state.completed_stores;
        return true;
    }
    bool Entry(u64 address) {
        state.failure_msr = ~u32{0};
        state.msr_index_known = false;
        state.msr_status_known = false;
        NativeMsrListEntry entry{};
        Access(state.access, kind, NativeMsrTransferStep::ReadEntry, state.completed_entries, address, sizeof(entry));
        if (!Memory(input.memory.read(input.memory.context, address, &entry, sizeof(entry)))) return false;
        state.failure_msr = entry.index;
        state.msr_index_known = true;
        if (entry.reserved != 0 || (entry.index >= 0x800U && entry.index <= 0x8FFU) ||
            (kind != NativeMsrListKind::ExitStore && (entry.index == 0xC0000100U || entry.index == 0xC0000101U)))
            return ArchitecturalFailure();
        if (!Transfer(entry, address)) return false;
        ++state.completed_entries;
        state.failure_msr = ~u32{0};
        state.msr_index_known = false;
        return true;
    }
};

}  // namespace

bool AreNativeMsrListDescriptorsValid(const NativeMsrTransferInput& input) { return Valid(input); }
bool AreNativeMsrPreflightDescriptorsValid(const NativeMsrTransferInput& input, const NativeMsrListPreflight& state) {
    if (!Valid(input) || state.status != NativeMsrTransferStatus::Success || state.access.step != NativeMsrTransferStep::Complete ||
        state.access.in_flight || state.access.transferred != 0 || state.access.memory_status != NativeMemoryStatus::Success ||
        state.vmx_basic != input.vmx_basic || state.vmx_misc != input.vmx_misc || state.physical_bits != input.physical_bits ||
        state.vmx_misc_known != input.vmx_misc_known || !SameLists(state.lists, *input.lists)) return false;
    u64 bytes = 0;
    u32 lists = 0;
    for (const auto& range : state.lists.ranges) {
        bytes += static_cast<u64>(range.count) * 16;
        if (range.count != 0) ++lists;
    }
    return bytes == state.checked_bytes && lists == state.checked_lists;
}

bool PreflightNativeMsrLists(const NativeMsrTransferInput& input, NativeMsrListPreflight& state) {
    if (state.status != NativeMsrTransferStatus::Idle) return false;
    if (!VirginPreflight(state) || !Valid(input)) { state.status = NativeMsrTransferStatus::InvalidInput; return false; }
    const auto original = Normalize(*input.lists);
    auto frozen = input;
    frozen.lists = &original;
    state.status = NativeMsrTransferStatus::Running;
    for (u32 kind = 0; kind < kNativeMsrListKinds; ++kind) {
        const auto& range = original.ranges[kind];
        if (range.count == 0) continue;
        if (input.memory.check == nullptr) { state.status = NativeMsrTransferStatus::InvalidInput; return false; }
        const u64 bytes = static_cast<u64>(range.count) * 16;
        for (u64 offset = 0; offset < bytes;) {
            const u64 address = range.address + offset;
            const u64 page_bytes = 0x1000U - (address & 0xFFFU);
            const u32 length = static_cast<u32>(bytes - offset < page_bytes ? bytes - offset : page_bytes);
            const auto table = static_cast<NativeMsrListKind>(kind);
            const u32 index = static_cast<u32>(offset / 16);
            if (!CheckChunk(frozen, state, table, index, address, length, NativeMemoryAccess::Read)) return false;
            if (table == NativeMsrListKind::ExitStore &&
                !CheckChunk(frozen, state, table, index, address, length, NativeMemoryAccess::Write)) return false;
            state.checked_bytes += length;
            offset += length;
        }
        ++state.checked_lists;
    }
    if (!Valid(input) || !SameLists(original, *input.lists) || frozen.physical_bits != input.physical_bits ||
        frozen.vmx_basic != input.vmx_basic || frozen.vmx_misc != input.vmx_misc || frozen.vmx_misc_known != input.vmx_misc_known) {
        state.status = NativeMsrTransferStatus::BackendFailure;
        state.access.memory_status = NativeMemoryStatus::HostFailure;
        return false;
    }
    state.lists = original;
    state.vmx_basic = frozen.vmx_basic;
    state.vmx_misc = frozen.vmx_misc;
    state.physical_bits = frozen.physical_bits;
    state.vmx_misc_known = frozen.vmx_misc_known;
    state.access.step = NativeMsrTransferStep::Complete;
    state.status = NativeMsrTransferStatus::Success;
    return true;
}

bool ExecuteNativeMsrList(const NativeMsrTransferInput& input, NativeMsrListKind kind, NativeMsrTransferState& state) {
    if (state.status != NativeMsrTransferStatus::Idle) return false;
    if (!Valid(input) || static_cast<u32>(kind) >= kNativeMsrListKinds ||
        state.completed_entries != 0 || state.committed_msrs != 0 || state.completed_stores != 0 || state.effects_possible) {
        state.status = NativeMsrTransferStatus::InvalidInput;
        return false;
    }
    const auto& range = input.lists->ranges[static_cast<u32>(kind)];
    if (range.count != 0 && (input.memory.read == nullptr ||
        (kind == NativeMsrListKind::ExitStore ? input.msrs.read == nullptr || input.memory.write == nullptr : input.msrs.write == nullptr))) {
        state.status = NativeMsrTransferStatus::InvalidInput;
        return false;
    }
    state.status = NativeMsrTransferStatus::Running;
    Runner runner{input, kind, state};
    while (state.completed_entries < range.count) {
        if (!runner.Entry(range.address + static_cast<u64>(state.completed_entries) * 16)) return false;
    }
    state.access.step = NativeMsrTransferStep::Complete;
    state.status = NativeMsrTransferStatus::Success;
    return true;
}

}  // namespace knhv
