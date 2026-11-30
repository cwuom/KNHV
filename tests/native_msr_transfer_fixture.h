#pragma once

#include "test_support.h"
#include "knhv_native_msr_transfer.h"
#include <array>
#include <cstring>
#include <map>
#include <vector>

namespace knhv_tests::msr_transfer {

using namespace knhv;
struct MemoryCall { u64 address; u32 length; NativeMemoryAccess access; };
struct MsrWrite { u32 index; u64 value; };

struct Fixture {
    std::array<u8, 0x5000> bytes{};
    std::vector<MemoryCall> checks;
    std::vector<MsrWrite> writes;
    std::map<u32, u64> values;
    NativeMsrListsPlan plan{};
    NativeMsrTransferInput input{};
    NativeMsrTransferState state{};
    NativeMsrListPreflight preflight{};
    u32 reads = 0, stores = 0, msr_reads = 0;
    u32 fail_check = ~u32{0}, fail_read = ~u32{0}, fail_store = ~u32{0};
    u32 short_read = ~u32{0}, short_store = ~u32{0};
    u32 fail_msr = ~u32{0};
    NativeMemoryStatus memory_failure = NativeMemoryStatus::HostPolicyDenied;
    NativeMsrValueStatus msr_failure = NativeMsrValueStatus::GuestGp;
    bool w1c = false;
    bool reenter_on_write = false;
    bool reentry_rejected = false;
    bool saw_in_flight = false;

    Fixture() {
        plan.status = NativeMsrListsStatus::Success;
        plan.max_entries = 512;
        input.lists = &plan;
        input.memory = {this, CheckMemory, ReadMemory, WriteMemory};
        input.msrs = {this, ReadMsr, WriteMsr};
        input.physical_bits = 48;
        input.vmx_basic = 6ULL << 50;
        input.vmx_misc_known = true;
    }
    void Table(NativeMsrListKind kind, u64 address, u32 count) {
        plan.ranges[static_cast<u32>(kind)] = {address, count};
    }
    void Entry(u64 address, u32 index, u64 value, u32 reserved = 0) {
        const NativeMsrListEntry entry{index, reserved, value};
        std::memcpy(bytes.data() + address, &entry, sizeof(entry));
    }
    NativeMsrListEntry Entry(u64 address) const {
        NativeMsrListEntry entry{};
        std::memcpy(&entry, bytes.data() + address, sizeof(entry));
        return entry;
    }
    bool Run(NativeMsrListKind kind) { return ExecuteNativeMsrList(input, kind, state); }
    static NativeMemoryStatus CheckMemory(void* context, u64 address, u32 length, NativeMemoryAccess access) {
        auto& f = *static_cast<Fixture*>(context);
        f.checks.push_back({address, length, access});
        return f.checks.size() == f.fail_check ? f.memory_failure : NativeMemoryStatus::Success;
    }
    static NativeMemoryResult ReadMemory(void* context, u64 address, void* output, u32 length) {
        auto& f = *static_cast<Fixture*>(context);
        if (++f.reads == f.fail_read) return {f.memory_failure, 0};
        if (address > f.bytes.size() || length > f.bytes.size() - address)
            return {NativeMemoryStatus::InvalidRange, 0};
        const u32 copied = f.reads == f.short_read ? length - 1 : length;
        std::memcpy(output, f.bytes.data() + address, copied);
        return {NativeMemoryStatus::Success, copied};
    }
    static NativeMemoryResult WriteMemory(void* context, u64 address, const void* value, u32 length) {
        auto& f = *static_cast<Fixture*>(context);
        if (++f.stores == f.fail_store) return {f.memory_failure, 0};
        if (address > f.bytes.size() || length > f.bytes.size() - address)
            return {NativeMemoryStatus::InvalidRange, 0};
        const u32 copied = f.stores == f.short_store ? length - 1 : length;
        std::memcpy(f.bytes.data() + address, value, copied);
        return {NativeMemoryStatus::Success, copied};
    }
    static NativeMsrValueResult ReadMsr(void* context, u32 index) {
        auto& f = *static_cast<Fixture*>(context);
        ++f.msr_reads;
        return index == f.fail_msr ? NativeMsrValueResult{f.msr_failure, 0} :
            NativeMsrValueResult{NativeMsrValueStatus::Success, f.values[index]};
    }
    static NativeMsrValueStatus WriteMsr(void* context, u32 index, u64 value) {
        auto& f = *static_cast<Fixture*>(context);
        if (f.reenter_on_write) {
            f.saw_in_flight = f.state.status == NativeMsrTransferStatus::Running &&
                f.state.access.in_flight && f.state.access.step == NativeMsrTransferStep::WriteMsr &&
                f.state.msr_index_known && f.state.effects_possible;
            f.reentry_rejected = !f.Run(NativeMsrListKind::EntryLoad);
        }
        if (index == f.fail_msr) return f.msr_failure;
        f.writes.push_back({index, value});
        if (f.w1c) f.values[index] &= ~value;
        else f.values[index] = value;
        return NativeMsrValueStatus::Success;
    }
};

}  // namespace knhv_tests::msr_transfer
