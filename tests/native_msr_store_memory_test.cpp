#include "test_support.h"
#include "knhv_native_msr_store_memory.h"
#include "knhv_native_msr_live.h"
#include <array>
#include <cstring>

namespace knhv_tests {
namespace {
using namespace knhv;

struct Fixture {
    std::array<u8, 64> bytes{};
    NativeMsrListsPlan lists{};
    NativeMsrTransferInput input{};
    NativeMsrTransferState state{};
    NativeMsrLiveIdentity source{19, 7, 11, 1, 0x2000, 3, 9, NativeMsrLiveOrigin::Normal02};
    NativeMsrLiveSnapshot live{};
    u32 prepares = 0, reads = 0, stores = 0;
    u32 lose_read = 0, lose_store = 0, short_read = 0, short_store = 0;
    bool authorized = true;
    bool lose_final = false;
    NativeMemoryStatus prepare_status = NativeMemoryStatus::Success;

    Fixture() {
        lists.status = NativeMsrListsStatus::Success;
        lists.max_entries = 512;
        lists.ranges[1] = {0x1000, 2};
        input.lists = &lists;
        input.physical_bits = 48;
        input.vmx_misc_known = true;
        input.memory = {this, nullptr, ReadCallback, WriteCallback};
        input.msrs = {this, ReadMsr, nullptr};
        live.identity = source;
        live.ready = true;
        live.status = NativeMsrLiveStatus::Success;
        live.known = 0x11F;
        live.values[0] = 0x1234;
        live.values[8] = 0xFFFF800000001000ULL;
        Set(0, 0xC0000100);
        Set(1, 0xC0000102);
    }
    void Set(u32 slot, u32 msr, u32 reserved = 0) {
        const NativeMsrListEntry entry{msr, reserved, 0xAAAAAAAAAAAAAAAAULL};
        std::memcpy(bytes.data() + slot * 16, &entry, sizeof(entry));
    }
    NativeMsrListEntry Get(u32 slot) const {
        NativeMsrListEntry entry{};
        std::memcpy(&entry, bytes.data() + slot * 16, sizeof(entry));
        return entry;
    }
    bool Identity() const { return authorized && !(lose_final && state.status == NativeMsrTransferStatus::Success); }
    NativeMemoryStatus Prepare(u64 address, u32 length, NativeMemoryAccess mode, u32& type) {
        ++prepares;
        if (!Identity() || !IsNativeMsrStoreAccess(lists.ranges[1], state, address, length, mode))
            return NativeMemoryStatus::HostFailure;
        type = 6;
        return prepare_status;
    }
    NativeMemoryResult Read(u64 address, NativeMsrListEntry& entry, u32) {
        const u32 length = ++reads == short_read ? 8U : 16U;
        std::memcpy(&entry, bytes.data() + address - 0x1000, length);
        if (reads == lose_read) authorized = false;
        return {NativeMemoryStatus::Success, length};
    }
    NativeMemoryResult Write(u64 address, u64 value, u32) {
        const u32 length = ++stores == short_store ? 4U : 8U;
        std::memcpy(bytes.data() + address - 0x1000, &value, length);
        if (stores == lose_store) authorized = false;
        return {NativeMemoryStatus::Success, length};
    }
    static NativeMemoryResult ReadCallback(void* opaque, u64 address, void* output, u32 length) {
        if (output == nullptr || length != sizeof(NativeMsrListEntry)) return {NativeMemoryStatus::InvalidRange, 0};
        return ReadNativeMsrStoreEntry(*static_cast<Fixture*>(opaque), address, *static_cast<NativeMsrListEntry*>(output));
    }
    static NativeMemoryResult WriteCallback(void* opaque, u64 address, const void* source, u32 length) {
        if (source == nullptr || length != sizeof(u64)) return {NativeMemoryStatus::InvalidRange, 0};
        return WriteNativeMsrStoreValue(*static_cast<Fixture*>(opaque), address, *static_cast<const u64*>(source));
    }
    static NativeMsrValueResult ReadMsr(void* opaque, u32 msr) {
        auto& f = *static_cast<Fixture*>(opaque);
        return f.Identity() ? ReadNativeMsrLive(f.live, f.source, msr) : NativeMsrValueResult{};
    }
    bool Run() { return ExecuteNativeMsrStorePhase(*this, input, state); }
};

void CheckTransfer(TestState& state) {
    Fixture f;
    Check(state, "exit store memory adapter writes observed values and preserves each index and reserved header",
        f.Run() && f.Get(0).index == 0xC0000100 && f.Get(0).reserved == 0 && f.Get(0).value == 0x1234 &&
            f.Get(1).index == 0xC0000102 && f.Get(1).value == 0xFFFF800000001000ULL &&
            f.reads == 2 && f.stores == 2 && f.state.completed_entries == 2);
    const auto reads = f.reads;
    Check(state, "the completed exit store journal cannot replay stores on the same exit",
        !f.Run() && f.reads == reads && f.stores == 2 && f.state.status == NativeMsrTransferStatus::Success);
    Fixture unknown;
    unknown.Set(1, 0xC0000103);
    Check(state, "an unknown exit MSR stops after the committed prefix without fabricating GP or abort",
        !unknown.Run() && unknown.state.status == NativeMsrTransferStatus::Unsupported && unknown.state.abort_code == 0 &&
            unknown.state.completed_entries == 1 && unknown.stores == 1 && unknown.Get(1).value == 0xAAAAAAAAAAAAAAAAULL);
    Fixture stale;
    ++stale.source.serial;
    Check(state, "a stale observed source fails before publishing any exit store value",
        !stale.Run() && stale.state.status == NativeMsrTransferStatus::BackendFailure && stale.stores == 0);
    Fixture invalid;
    invalid.Set(1, 0xC0000102, 1);
    Check(state, "a reserved exit store header retains abort one and the earlier successful value",
        !invalid.Run() && invalid.state.status == NativeMsrTransferStatus::VirtualAbort && invalid.state.abort_code == 1 &&
            invalid.state.completed_entries == 1 && invalid.stores == 1 && invalid.Get(0).value == 0x1234);
}

void CheckPhysicalFailure(TestState& state) {
    Fixture read;
    read.lose_read = 2;
    Check(state, "source loss after a real entry read retains its transfer count and the preceding store prefix",
        !read.Run() && read.state.status == NativeMsrTransferStatus::BackendFailure && read.state.completed_entries == 1 &&
            read.state.access.transferred == 16 && !read.state.msr_index_known && read.stores == 1);
    Fixture store;
    store.lose_store = 1;
    Check(state, "source loss after the physical write preserves changed bytes without claiming a completed store",
        !store.Run() && store.Get(0).value == 0x1234 && store.state.effects_possible &&
            store.state.access.transferred == 8 && store.state.completed_entries == 0 && store.state.completed_stores == 0);
    Fixture short_io;
    short_io.short_store = 1;
    Check(state, "a short value write preserves the physical prefix and reports backend failure",
        !short_io.Run() && short_io.state.access.transferred == 4 && short_io.state.completed_stores == 0 &&
            short_io.Get(0).value == 0xAAAAAAAA00001234ULL);
    Fixture denied;
    denied.prepare_status = NativeMemoryStatus::HostPolicyDenied;
    Check(state, "physical policy failure happens before a read or store and keeps its typed cause",
        !denied.Run() && denied.state.access.memory_status == NativeMemoryStatus::HostPolicyDenied &&
            denied.reads == 0 && denied.stores == 0 && !denied.state.effects_possible);
}

void CheckPhaseCompletion(TestState& state) {
    Fixture zero;
    zero.lists.ranges[1] = {~u64{0}, 0};
    zero.input.memory = {};
    zero.input.msrs = {};
    Check(state, "a zero exit store count needs neither a physical window nor memory or MSR callbacks",
        zero.Run() && zero.state.status == NativeMsrTransferStatus::Success && zero.prepares == 0 &&
            zero.reads == 0 && zero.stores == 0 && !zero.state.effects_possible);
    Fixture final;
    final.lose_final = true;
    Check(state, "identity loss after the complete store list must not leave the phase classified as success",
        !final.Run() && final.state.status == NativeMsrTransferStatus::BackendFailure &&
            final.state.access.memory_status == NativeMemoryStatus::HostFailure && final.state.access.transferred == 8 &&
            final.state.completed_entries == 2 && final.state.completed_stores == 2 && final.stores == 2);
    const auto reads = final.reads;
    Check(state, "final authority failure retains the complete written prefix and cannot restart the phase",
        !final.Run() && final.reads == reads && final.stores == 2 && final.Get(1).value == 0xFFFF800000001000ULL);
    Fixture unauthorized;
    unauthorized.authorized = false;
    Check(state, "a caller outside the authorized normal02 L1 phase cannot read tables or publish store values",
        !unauthorized.Run() && unauthorized.state.status == NativeMsrTransferStatus::BackendFailure &&
            unauthorized.prepares == 0 && unauthorized.reads == 0 && unauthorized.stores == 0);
}

void CheckReadPublication(TestState& state) {
    Fixture f;
    f.state.status = NativeMsrTransferStatus::Running;
    f.state.access = {NativeMsrListKind::ExitStore, NativeMsrTransferStep::ReadEntry, 0,
        0x1000, 16, 0, NativeMemoryStatus::Success, true};
    NativeMsrListEntry output{7, 9, 11};
    f.lose_read = 1;
    const auto result = ReadNativeMsrStoreEntry(f, 0x1000, output);
    Check(state, "a read cannot publish a header when final source identity fails",
        result.status == NativeMemoryStatus::HostFailure && result.transferred == 16 &&
            output.index == 7 && output.reserved == 9 && output.value == 11);
    Fixture partial;
    partial.state = f.state;
    partial.short_read = 1;
    const auto short_result = ReadNativeMsrStoreEntry(partial, 0x1000, output);
    Check(state, "short physical reads retain their byte count without publishing a partial MSR entry",
        short_result.status == NativeMemoryStatus::HostFailure && short_result.transferred == 8 && output.index == 7);
    const auto bad = ReadNativeMsrStoreEntry(partial, 0x1008, output);
    const auto bad_write = WriteNativeMsrStoreValue(partial, 0x1000, 5);
    Check(state, "misaligned entries and attempts to overwrite the header fail before privileged preparation",
        bad.status == NativeMemoryStatus::InvalidRange && bad_write.status == NativeMemoryStatus::InvalidRange && partial.prepares == 1);
}

void CheckJournal(TestState& state) {
    Fixture f;
    f.state.status = NativeMsrTransferStatus::Running;
    f.state.access = {NativeMsrListKind::ExitStore, NativeMsrTransferStep::ReadEntry, 0,
        0x1000, 16, 0, NativeMemoryStatus::Success, true};
    const auto matches = [&](u64 address, u32 length, NativeMemoryAccess mode) {
        return IsNativeMsrStoreAccess(f.lists.ranges[1], f.state, address, length, mode);
    };
    bool valid = matches(0x1000, 16, NativeMemoryAccess::Read);
    valid &= !matches(0x1010, 16, NativeMemoryAccess::Read) && !matches(0x1000, 8, NativeMemoryAccess::Read);
    f.state.access.kind = NativeMsrListKind::EntryLoad;
    valid &= !matches(0x1000, 16, NativeMemoryAccess::Read);
    f.state.access.kind = NativeMsrListKind::ExitStore;
    f.state.access.in_flight = false;
    valid &= !matches(0x1000, 16, NativeMemoryAccess::Read);
    f.state.access.in_flight = true;
    f.state.completed_entries = 2;
    f.state.access.index = 2;
    f.state.access.address = 0x1020;
    valid &= !matches(0x1020, 16, NativeMemoryAccess::Read);
    Check(state, "exit store physical access requires the active exact journal item within the frozen range", valid);
}

}  // namespace

void RunNativeMsrStoreMemoryContract(const fs::path& root, TestState& state) {
    CheckTransfer(state); CheckPhysicalFailure(state); CheckPhaseCompletion(state); CheckReadPublication(state); CheckJournal(state);
    const auto nested = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    Check(state, "actual L1 reflection runs only normal exit store before host restoration planning",
        ContainsInOrder(nested, {"bool ReflectOwnedExit", "!entry.exit_capture.entry_failure",
            "ExecuteNativeExitStore02(vcpu, context)", "BuildNativeReflectionPlan"}));
    Check(state, "only a successfully captured new physical exit can initialize its store journal",
        ContainsInOrder(nested, {"bool CapturePendingNativeNestedExit", "CaptureOwnedExit(*vcpu", "if (captured)",
            "entry.exit_store = {}", "entry.exit_store_source = {}", "DispatchOwnedExit"}));
    const auto binding = ReadText(root / "src/vmx/native_msr_exit_store.cpp", state);
    Check(state, "the real store backend seals normal pending02 ownership and both recorded and current live identities",
        ContainsInOrder(binding, {"bool Identity()", "ValidatePreparedNestedEntry(owner, entry.ticket)",
            "!entry.exit_capture.entry_failure", "NativeVmEntryPhase::Pending02", "HvVmPtrSt(&current)",
            "ReadNativeMsrLive(entry.live02, source", "ReadNativeMsrLive(entry.live02, CurrentSource(vcpu)",
            "NativeReflectionOwner::L1"}));
    Check(state, "physical store preparation proves context before selecting the VMX BASIC cache type",
        ContainsInOrder(binding, {"NativeMemoryStatus Prepare", "MemoryBarrier()", "IsNativeMsrStoreAccess",
            "CheckNativePhysicalContext", "SelectNativeMsrListMemoryType", "ReadNativePhysical", "WriteNativePhysical"}));
    Check(state, "the early02 store backend uses captured guest CR0 without borrowing the unsynchronized01 context",
        Contains(binding, "entry.exit_capture.guest.Get(kVmcsFieldGuestCr0, access.guest_cr0)") &&
            !Contains(binding, "context.GuestCr0") && !Contains(binding, "HvRootReadMsr") && !Contains(binding, "__readmsr"));
}

}  // namespace knhv_tests
