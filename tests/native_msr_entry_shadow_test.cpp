#include "test_support.h"
#include "native_msr_transfer_fixture.h"
#include "knhv_native_msr_entry_shadow.h"
#include <cstring>

namespace knhv_tests {
namespace {
using namespace knhv;

struct Fixture : msr_transfer::Fixture {
    std::array<NativeMsrListEntry, 4> output{};
    NativeHost12Snapshot host{};
    NativeVmxMsrBank bank = BuildTestNativeVmxMsrBank();
    NativeEntryMsrShadowInput shadow{};
    NativeEntryMsrShadowState prepared{};
    bool owned = true, lose_read = false, lose_final = false;

    Fixture() {
        host.ready = host.xss_available = true;
        host.generation = bank.capabilities.generation;
        host.logical_index = bank.capabilities.logical_index;
        host.capabilities.linear_bits = 48;
        host.capabilities.efer_allowed = 0xD01;
        host.xss_arch_mask = 0x900;
        shadow.lists = &plan;
        shadow.source = {host.generation, 7, 11, 0xA000, host.logical_index, 9};
        shadow.policy = {&host, &bank, 0x100, true, true};
        shadow.destination = output.data();
        shadow.physical = 0x8000;
        shadow.capacity = 4;
        shadow.physical_bits = 48;
        shadow.vmx_basic = bank.capabilities.vmx_basic;
        shadow.vmx_misc_known = true;
        shadow.memory = {this, nullptr, Read, nullptr};
        shadow.owner = this;
        shadow.identity = Identity;
        Table(NativeMsrListKind::EntryLoad, 0x1000, 2);
        Entry(0x1000, 0x174, 0xDEADBEEFABCD0000ULL);
        Entry(0x1010, 0x174, 0x12340010);
    }
    static bool Identity(void* opaque) {
        const auto& f = *static_cast<const Fixture*>(opaque);
        return f.owned && !(f.lose_final && f.prepared.copied_entries == f.plan.ranges[0].count);
    }
    static NativeMemoryResult Read(void* opaque, u64 address, void* output, u32 length) {
        auto& f = *static_cast<Fixture*>(opaque);
        if (!IsNativeEntryMsrShadowRead(f.prepared, address, length)) return {NativeMemoryStatus::HostFailure, 0};
        const auto result = ReadMemory(opaque, address, output, length);
        if (f.lose_read) f.owned = false;
        return result;
    }
    bool Run() { return PrepareNativeEntryMsrShadow(shadow, prepared); }
};

void CheckPreparation(TestState& state) {
    Fixture f;
    Check(state, "entry shadow preparation preserves raw values order and duplicate entries without executing MSRs",
        f.Run() && f.prepared.status == NativeMsrShadowStatus::Prepared && f.prepared.copied_entries == 2 &&
            f.output[0].value == 0xDEADBEEFABCD0000ULL && f.output[1].value == 0x12340010 &&
            f.output[0].index == 0x174 && f.output[1].index == 0x174 && f.writes.empty() && f.msr_reads == 0 && f.stores == 0);
    const auto reads = f.reads;
    f.Entry(0x1000, 0x277, 0);
    Check(state, "the prepared entry shadow is detached from later source writes and cannot be recopied implicitly",
        !f.Run() && f.reads == reads && f.output[0].index == 0x174);
    Fixture bad;
    bad.Entry(0x1000, 0x174, 0, 1);
    Check(state, "a static bad list entry is preserved for later hardware ordering instead of generating early reason34",
        bad.Run() && bad.prepared.first_guaranteed_failure == 1 && bad.output[0].reserved == 1 && bad.writes.empty());
    Fixture zero;
    zero.Table(NativeMsrListKind::EntryLoad, ~u64{0}, 0);
    zero.shadow.destination = nullptr;
    zero.shadow.physical = 0;
    zero.shadow.capacity = 0;
    zero.shadow.memory = {};
    Check(state, "zero count entry shadow ignores table addresses and needs no physical buffer or callbacks",
        zero.Run() && zero.prepared.copied_entries == 0 && zero.reads == 0);
}

void CheckPolicy(TestState& state) {
    Fixture f;
    const auto classify = [&](u32 msr, u64 value, u32 reserved = 0) {
        return ClassifyNativeMsrShadowEntry(f.shadow.policy, f.shadow.source, {msr, reserved, value});
    };
    Check(state, "entry shadow retains hardware guest checks before canonical PAT and readonly MSR list failures",
        classify(0xC0000102, 0x1000000000000ULL) == NativeMsrShadowEntry::HardwareFailure &&
            classify(0x277, 2) == NativeMsrShadowEntry::HardwareFailure &&
            classify(0x480, 0) == NativeMsrShadowEntry::HardwareFailure &&
            classify(0xC0000100, 0) == NativeMsrShadowEntry::HardwareFailure);
    Check(state, "unknown MSRs cannot reach an actual physical entry WRMSR through the shadow policy",
        classify(0x10, 0) == NativeMsrShadowEntry::Unsupported && classify(0x1D9, 1) == NativeMsrShadowEntry::Unsupported);
    Check(state, "XSS known architectural faults are distinct from values that could damage the fixed saved layout",
        classify(0xDA0, 2) == NativeMsrShadowEntry::HardwareFailure &&
            classify(0xDA0, 0x800) == NativeMsrShadowEntry::Unsupported && classify(0xDA0, 0x100) == NativeMsrShadowEntry::Safe);
    f.host.capabilities.bus_lock_detect = true;
    Check(state, "the shadow DEBUGCTL policy uses this CPU frozen BLD capability only",
        classify(0x1D9, 4) == NativeMsrShadowEntry::Safe && classify(0x1D9, 5) == NativeMsrShadowEntry::Unsupported);
    ++f.shadow.source.capability_generation;
    Check(state, "stale shadow capability provenance is rejected before classifying a bad list entry",
        classify(0x174, 0, 1) == NativeMsrShadowEntry::BackendFailure);
}

void CheckFailures(TestState& state) {
    Fixture unsupported;
    unsupported.Entry(0x1010, 0x10, 0);
    Check(state, "unsupported entry MSR preserves the copied prefix without marking the table hardware ready",
        !unsupported.Run() && unsupported.prepared.status == NativeMsrShadowStatus::Unsupported &&
            unsupported.prepared.copied_entries == 1 && unsupported.output[0].index == 0x174);
    Fixture partial;
    partial.short_read = 2;
    Check(state, "short physical entry list reads retain their byte count and never publish a partial shadow entry",
        !partial.Run() && partial.prepared.status == NativeMsrShadowStatus::BackendFailure &&
            partial.prepared.copied_entries == 1 && partial.prepared.access.transferred == 15 && partial.output[1].index == 0);
    Fixture lost;
    lost.lose_read = true;
    Check(state, "source ownership lost after a real entry read cannot publish the header to the shadow",
        !lost.Run() && lost.prepared.status == NativeMsrShadowStatus::BackendFailure &&
            lost.prepared.access.transferred == 16 && lost.prepared.copied_entries == 0 && lost.output[0].index == 0);
    Fixture final;
    final.lose_final = true;
    Check(state, "final ownership loss retains a complete copied table but denies the prepared state",
        !final.Run() && final.prepared.status == NativeMsrShadowStatus::BackendFailure && final.prepared.copied_entries == 2);
    Fixture overlap;
    overlap.shadow.physical = 0x1000;
    Check(state, "entry source and owned shadow physical overlap is rejected before reading the source",
        !overlap.Run() && overlap.prepared.status == NativeMsrShadowStatus::InvalidInput && overlap.reads == 0);
    Fixture capacity;
    capacity.shadow.capacity = 1;
    Check(state, "an undersized shadow buffer cannot be partially filled", !capacity.Run() && capacity.reads == 0);
    Fixture dirty;
    dirty.prepared.copied_entries = 1;
    Check(state, "an idle tag cannot turn a stale copied prefix into a new prepared entry shadow",
        !dirty.Run() && dirty.prepared.status == NativeMsrShadowStatus::InvalidInput && dirty.reads == 0);
}

void CheckBoundaries(TestState& state) {
    Fixture suffix;
    suffix.Entry(0x1000, 0x174, 0, 1);
    suffix.Entry(0x1010, 0xDEADBEEF, ~u64{0});
    Check(state, "unknown entries after a proven hardware failure remain unreachable and preserve the original table bytes",
        suffix.Run() && suffix.prepared.first_guaranteed_failure == 1 && suffix.prepared.copied_entries == 2 &&
            suffix.output[1].index == 0xDEADBEEF && suffix.output[1].value == ~u64{0});
    Fixture earlier;
    earlier.Entry(0x1000, 0xDEADBEEF, 0);
    earlier.Entry(0x1010, 0x174, 0, 1);
    Check(state, "an unknown entry before a proven failure cannot be scheduled for physical WRMSR",
        !earlier.Run() && earlier.prepared.status == NativeMsrShadowStatus::Unsupported && earlier.prepared.copied_entries == 0);
    Fixture high;
    high.bank.capabilities.vmx_basic |= 1ULL << 48;
    high.bank.values[0] = high.bank.capabilities.vmx_basic;
    high.shadow.vmx_basic = high.bank.capabilities.vmx_basic;
    high.shadow.physical = 1ULL << 32;
    Check(state, "VMX BASIC low4G shadow restriction applies to the owned hardware address",
        !high.Run() && high.reads == 0 && high.prepared.status == NativeMsrShadowStatus::InvalidInput);
    Fixture low;
    low.bank.capabilities.vmx_basic |= 1ULL << 48;
    low.bank.values[0] = low.bank.capabilities.vmx_basic;
    low.shadow.vmx_basic = low.bank.capabilities.vmx_basic;
    low.shadow.physical = 0xFFFFF000;
    Check(state, "a complete owned shadow below the low4G limit remains valid", low.Run() && low.prepared.copied_entries == 2);
    Fixture end;
    end.shadow.physical_bits = 32;
    end.shadow.physical = (1ULL << 32) - 16;
    Check(state, "the complete allocated shadow extent must fit the processor physical width", !end.Run() && end.reads == 0);
    Fixture restore;
    restore.shadow.policy.root_restore_known = false;
    Check(state, "missing root MSR restore proof prevents even an entry table read", !restore.Run() && restore.reads == 0);
    Fixture unlocked;
    unlocked.bank.capabilities.feature_control &= ~u64{1};
    Check(state, "a bank without actual physical FEATURE CONTROL lock proof cannot authorize entry shadow preparation",
        !unlocked.Run() && unlocked.reads == 0);
}

}  // namespace

void RunNativeMsrEntryShadowContract(const fs::path& root, TestState& state) {
    CheckPreparation(state); CheckPolicy(state); CheckFailures(state); CheckBoundaries(state);
    const auto actual = ReadText(root / "src/vmx/native_nested_entry.cpp", state);
    Check(state, "actual candidate preparation snapshots entry lists only after successful physical preflight",
        ContainsInOrder(actual, {"PreflightNativeMsrListCandidate(vcpu, candidate)", "PrepareNativeEntryMsrShadowCandidate(vcpu, candidate)"}));
    const auto resources = ReadText(root / "src/vmx/native_host_memory.cpp", state);
    Check(state, "owned entry shadow backing participates in root mapping and protected resource registration",
        Contains(resources, "entry_msr_shadow_buffer, knhv::kNativeEntryMsrShadowBytes"));
    const auto binding = ReadText(root / "src/vmx/native_msr_list_binding.cpp", state);
    Check(state, "actual entry shadow reads use the precise journal and staged physical read without executing guest MSRs",
        ContainsInOrder(binding, {"NativeMemoryStatus Prepare", "MemoryBarrier()", "IsNativeEntryMsrShadowRead",
            "CheckNativePhysicalContext", "SelectNativeMsrListMemoryType", "ReadNativePhysical", "ReadNativeMsrListEntry"}) &&
            ContainsInOrder(binding, {"PrepareNativeEntryMsrShadow(input, entry.entry_msr_shadow)", "MemoryBarrier()",
                "access.Identity()", "NativeMsrShadowStatus::BackendFailure"}) &&
            !Contains(binding, "__writemsr") && !Contains(binding, "HvVmWrite"));
    const auto lifetime = ReadText(root / "src/vmx/nested_vmx_bridge.cpp", state);
    Check(state, "entry shadow allocation is opt in and release remains behind the existing hardware quiescence guard",
        ContainsInOrder(lifetime, {"bool AllocateNativeNestedEntry", "if constexpr (KNHV_NATIVE_HOST_MEMORY)",
            "entry_msr_shadow_buffer", "AllocContiguous(knhv::kNativeEntryMsrShadowBytes"}) &&
            ContainsInOrder(lifetime, {"void ReleaseNativeNestedEntry", "CanReleaseNativeNestedEntry(vcpu)",
                "MmFreeContiguousMemory(vcpu.NativeEntry->entry_msr_shadow_buffer)"}));
}

}  // namespace knhv_tests
