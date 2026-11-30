#include "native_msr_transfer_fixture.h"

namespace knhv_tests {
namespace {
using namespace msr_transfer;

void CheckOrder(TestState& state) {
    Fixture load;
    load.Table(NativeMsrListKind::EntryLoad, 0xFF0, 2);
    load.Entry(0xFF0, 0x199, 1);
    load.Entry(0x1000, 0x199, 2);
    load.values[0x199] = 3;
    load.w1c = true;
    Check(state, "MSR entry loading preserves duplicate order and each virtual write side effect across page boundaries",
        load.Run(NativeMsrListKind::EntryLoad) && load.state.completed_entries == 2 && load.state.committed_msrs == 2 &&
            load.writes.size() == 2 && load.writes[0].value == 1 && load.writes[1].value == 2 && load.values[0x199] == 0);
    Fixture store;
    store.Table(NativeMsrListKind::ExitStore, 0x1000, 1);
    store.Table(NativeMsrListKind::ExitLoad, 0x1000, 1);
    store.Entry(0x1000, 0x10, 9);
    store.values[0x10] = 0xABCDEF;
    const bool stored = store.Run(NativeMsrListKind::ExitStore);
    const auto entry = store.Entry(0x1000);
    store.values[0x10] = 0;
    NativeMsrTransferState host_load{};
    Check(state, "exit store updates only the data field and an overlapping exit load reads the newly stored value",
        stored && entry.index == 0x10 && entry.reserved == 0 && entry.value == 0xABCDEF &&
            store.state.completed_stores == 1 && store.state.committed_msrs == 0 &&
            ExecuteNativeMsrList(store.input, NativeMsrListKind::ExitLoad, host_load) && store.writes[0].value == 0xABCDEF);
    const auto reads = load.reads;
    Check(state, "completed MSR stages cannot be replayed by calling the runner twice",
        !load.Run(NativeMsrListKind::EntryLoad) && load.reads == reads && load.state.completed_entries == 2);
    Fixture empty;
    empty.input.memory = {};
    empty.input.msrs = {};
    Check(state, "empty MSR stages complete without memory or MSR backends",
        empty.Run(NativeMsrListKind::EntryLoad) && empty.state.completed_entries == 0 && !empty.state.effects_possible);
}

void CheckArchitecturalFailures(TestState& state) {
    bool phase_errors = true;
    for (const auto kind : {NativeMsrListKind::EntryLoad, NativeMsrListKind::ExitStore, NativeMsrListKind::ExitLoad}) {
        Fixture f;
        f.Table(kind, 0x1000, 2);
        f.Entry(0x1000, 0x10, 1);
        f.Entry(0x1010, 0x11, 2, 1);
        const bool entry = kind == NativeMsrListKind::EntryLoad;
        phase_errors &= !f.Run(kind) && f.state.completed_entries == 1 && f.state.failure_msr == 0x11 &&
            f.state.status == (entry ? NativeMsrTransferStatus::EntryFailure : NativeMsrTransferStatus::VirtualAbort) &&
            f.state.qualification == (entry ? 2ULL : 0ULL) &&
            f.state.abort_code == (entry ? 0U : kind == NativeMsrListKind::ExitStore ? 1U : 4U);
    }
    Check(state, "reserved MSR entry bits preserve the prefix and select late34 abort1 or abort4 by phase", phase_errors);
    bool x2apic = true, bases = true;
    for (const auto kind : {NativeMsrListKind::EntryLoad, NativeMsrListKind::ExitStore, NativeMsrListKind::ExitLoad}) {
        for (const u32 index : {0x800U, 0x8FFU}) {
            Fixture f;
            f.Table(kind, 0x1000, 1); f.Entry(0x1000, index, 1);
            x2apic &= !f.Run(kind) && f.state.completed_entries == 0 && f.writes.empty() && f.msr_reads == 0 &&
                (f.state.status == NativeMsrTransferStatus::EntryFailure || f.state.status == NativeMsrTransferStatus::VirtualAbort);
        }
        for (const u32 index : {0xC0000100U, 0xC0000101U}) {
            Fixture f;
            f.Table(kind, 0x1000, 1); f.Entry(0x1000, index, 1);
            const bool result = f.Run(kind);
            bases &= kind == NativeMsrListKind::ExitStore ? result && f.msr_reads == 1 :
                !result && f.writes.empty() && f.state.completed_entries == 0;
        }
    }
    Check(state, "all MSR list phases reject the complete x2APIC index interval before any virtual MSR access", x2apic);
    Check(state, "FS and GS base indices are prohibited only for the two load stages", bases);
    bool gp = true;
    for (const auto kind : {NativeMsrListKind::EntryLoad, NativeMsrListKind::ExitStore, NativeMsrListKind::ExitLoad}) {
        Fixture f;
        f.Table(kind, 0x1000, 1); f.Entry(0x1000, 0x123, 1);
        f.fail_msr = 0x123;
        gp &= !f.Run(kind) && f.state.msr_status == NativeMsrValueStatus::GuestGp &&
            (f.state.status == NativeMsrTransferStatus::EntryFailure || f.state.status == NativeMsrTransferStatus::VirtualAbort);
    }
    Check(state, "proved virtual MSR GP outcomes use list failure semantics instead of injecting a normal GP", gp);
}

void CheckBackend(TestState& state) {
    bool memory = true;
    for (const auto failure : {NativeMemoryStatus::HostPolicyDenied, NativeMemoryStatus::UnsupportedCache,
                              NativeMemoryStatus::Reentrant, NativeMemoryStatus::HostFailure}) {
        Fixture f;
        f.Table(NativeMsrListKind::EntryLoad, 0x1000, 2);
        f.Entry(0x1000, 0x10, 1); f.Entry(0x1010, 0x11, 2);
        f.fail_read = 2; f.memory_failure = failure;
        memory &= !f.Run(NativeMsrListKind::EntryLoad) && f.state.status == NativeMsrTransferStatus::BackendFailure &&
            f.state.completed_entries == 1 && f.state.effects_possible && f.state.access.address == 0x1010 &&
            f.state.access.memory_status == failure && f.state.qualification == 0 && f.state.abort_code == 0;
        const auto reads = f.reads;
        memory &= !f.Run(NativeMsrListKind::EntryLoad) && f.reads == reads && f.writes.size() == 1;
    }
    Check(state, "memory failures after MSR side effects retain the exact backend and cannot retry the completed prefix", memory);
    bool short_io = true;
    for (const bool writing : {false, true}) {
        Fixture f;
        f.Table(NativeMsrListKind::ExitStore, 0x1000, 1); f.Entry(0x1000, 0x10, 1);
        if (writing) f.short_store = 1; else f.short_read = 1;
        short_io &= !f.Run(NativeMsrListKind::ExitStore) && f.state.status == NativeMsrTransferStatus::BackendFailure &&
            f.state.completed_entries == 0 && f.state.access.transferred == (writing ? 7U : 15U) &&
            f.state.effects_possible == writing;
    }
    Check(state, "short table reads or writes are backend failures and never count as complete MSR transfers", short_io);
    bool not_guest = true;
    for (const auto status : {NativeMsrValueStatus::Unsupported, NativeMsrValueStatus::BackendFailure}) {
        Fixture f;
        f.Table(NativeMsrListKind::EntryLoad, 0x1000, 1); f.Entry(0x1000, 0x10, 1);
        f.fail_msr = 0x10; f.msr_failure = status;
        not_guest &= !f.Run(NativeMsrListKind::EntryLoad) && f.state.qualification == 0 && f.state.abort_code == 0 &&
            f.state.status == (status == NativeMsrValueStatus::Unsupported ? NativeMsrTransferStatus::Unsupported : NativeMsrTransferStatus::BackendFailure);
    }
    Check(state, "unknown or broken virtual MSR models never fabricate late34 or virtual abort", not_guest);
}

void CheckVmxBank(TestState& state) {
    auto bank = BuildTestNativeVmxMsrBank();
    const auto gen = bank.capabilities.generation;
    const auto cpu = bank.capabilities.logical_index;
    const auto stored = QueryNativeVmxMsrTransfer(&bank, gen, cpu, 0x480, false);
    Check(state, "list MSR access reads the same sealed virtual VMX capability bank",
        stored.status == NativeMsrValueStatus::Success && stored.value == bank.capabilities.vmx_basic);
    Check(state, "list loading readonly VMX state supplies a proved guest GP rather than a physical WRMSR",
        QueryNativeVmxMsrTransfer(&bank, gen, cpu, 0x480, true).status == NativeMsrValueStatus::GuestGp &&
            QueryNativeVmxMsrTransfer(&bank, gen, cpu, 0x3A, true).status == NativeMsrValueStatus::GuestGp);
    Check(state, "list MSR dispatch distinguishes unmanaged indices from a lost bank identity",
        QueryNativeVmxMsrTransfer(&bank, gen, cpu, 0x123, false).status == NativeMsrValueStatus::Unsupported &&
            QueryNativeVmxMsrTransfer(&bank, gen + 1, cpu, 0x480, false).status == NativeMsrValueStatus::BackendFailure &&
            QueryNativeVmxMsrTransfer(&bank, gen + 1, cpu, 0x123, false).status == NativeMsrValueStatus::BackendFailure);
    Fixture readonly;
    readonly.Table(NativeMsrListKind::EntryLoad, 0x1000, 1); readonly.Entry(0x1000, 0x480, 0);
    readonly.input.msrs.context = &bank;
    readonly.input.msrs.write = [](void* context, u32 index, u64) {
        const auto& source = *static_cast<const NativeVmxMsrBank*>(context);
        return QueryNativeVmxMsrTransfer(&source, source.capabilities.generation,
            source.capabilities.logical_index, index, true).status;
    };
    Check(state, "ordered entry loading converts the real readonly bank proof to the first late34 entry",
        !readonly.Run(NativeMsrListKind::EntryLoad) && readonly.state.raw_exit_reason == 0x80000022U &&
            readonly.state.qualification == 1 && readonly.state.msr_index_known && readonly.state.completed_entries == 0);
    Fixture store;
    store.Table(NativeMsrListKind::ExitStore, 0x1000, 1); store.Entry(0x1000, 0x480, 0);
    store.input.msrs.context = &bank;
    store.input.msrs.read = [](void* context, u32 index) {
        const auto& source = *static_cast<const NativeVmxMsrBank*>(context);
        return QueryNativeVmxMsrTransfer(&source, source.capabilities.generation,
            source.capabilities.logical_index, index, false);
    };
    Check(state, "ordered exit storing publishes the real virtual capability value without exposing a physical root MSR",
        store.Run(NativeMsrListKind::ExitStore) && store.Entry(0x1000).value == bank.capabilities.vmx_basic);
}

void CheckEvidence(TestState& state) {
    Fixture maximum;
    maximum.Table(NativeMsrListKind::EntryLoad, 0x1000, 1);
    maximum.Entry(0x1000, 0xFFFFFFFFU, 1);
    Check(state, "the maximum raw MSR index remains distinguishable from a failed header read",
        !maximum.Run(NativeMsrListKind::EntryLoad) && maximum.state.msr_index_known &&
            maximum.state.failure_msr == 0xFFFFFFFFU && maximum.state.msr_status_known);
    Fixture short_header;
    short_header.Table(NativeMsrListKind::EntryLoad, 0x1000, 2);
    short_header.Entry(0x1000, 0x10, 1); short_header.Entry(0x1010, 0x11, 2);
    short_header.short_read = 2;
    Check(state, "a short next header cannot inherit the MSR identity or disposition of a completed prefix",
        !short_header.Run(NativeMsrListKind::EntryLoad) && short_header.state.completed_entries == 1 &&
            !short_header.state.msr_index_known && !short_header.state.msr_status_known && short_header.state.effects_possible);
    Fixture running;
    running.Table(NativeMsrListKind::EntryLoad, 0x1000, 1); running.Entry(0x1000, 0x10, 1);
    running.reenter_on_write = true;
    Check(state, "MSR callbacks observe in flight phase evidence and cannot recursively replay a running stage",
        running.Run(NativeMsrListKind::EntryLoad) && running.saw_in_flight && running.reentry_rejected && running.writes.size() == 1);
    Fixture unknown;
    unknown.Table(NativeMsrListKind::EntryLoad, 0x1000, 1); unknown.Entry(0x1000, 0x10, 1);
    unknown.fail_msr = 0x10; unknown.msr_failure = static_cast<NativeMsrValueStatus>(99);
    Check(state, "unknown virtual MSR outcome codes preserve backend failure instead of becoming guest failures",
        !unknown.Run(NativeMsrListKind::EntryLoad) && unknown.state.status == NativeMsrTransferStatus::BackendFailure &&
            unknown.state.raw_exit_reason == 0 && unknown.state.abort_code == 0);
}

}  // namespace

void RunNativeMsrTransferContract(TestState& state) {
    CheckOrder(state); CheckArchitecturalFailures(state); CheckBackend(state); CheckVmxBank(state);
    CheckEvidence(state);
}

}  // namespace knhv_tests
