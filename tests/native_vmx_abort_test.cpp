#include "test_support.h"
#include "nested_test_fixture.h"
#include "native_msr_transfer_fixture.h"
#include "knhv_native_vmx_abort.h"
#include "../src/nested/nested_internal.h"
#include <cstring>

namespace knhv_tests {
extern "C" knhv::u64 HvTestNativeAbortControl(const knhv::NativeVmEntryControl*, knhv::u64);
extern "C" knhv::u64 HvTestNativeVmEntry(const knhv::NativeVmEntryControl*, knhv::u64, const knhv::u64*, knhv::u64*);
namespace {
using namespace knhv;
constexpr u64 kOwner = 0xFFFF800000009000ULL;

struct Fixture {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    NativeVmEntryControl control{};
    NativeVmxMsrBank bank = BuildTestNativeVmxMsrBank();
    msr_transfer::Fixture data;
    NativeVmexitCapture capture{};
    NativeMsrExitAssembly assembly{};
    NativeVmxAbortInput input{};
    NativeVmxAbortState abort{};
    bool ready = false;

    explicit Fixture(NativeMsrListKind kind = NativeMsrListKind::ExitStore, bool entry_failure = false,
                     bool gp = false, bool first = false) {
        const bool store = kind == NativeMsrListKind::ExitStore;
        ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 7, 3);
        ready &= model.WriteField(kVmcsFieldVmexitMsrStoreAddress, store ? 0x1000 : 0).status == HvStatus::Success &&
            model.WriteField(kVmcsFieldExitMsrStoreCount, store ? 2 : 0).status == HvStatus::Success &&
            model.WriteField(kVmcsFieldVmexitMsrLoadAddress, store ? 0 : 0x1000).status == HvStatus::Success &&
            model.WriteField(kVmcsFieldExitMsrLoadCount, store ? 0 : 2).status == HvStatus::Success;
        nested_internal::NativeOperandContext operands{};
        operands.validate_entry = [](void*, const NestedVcpu&, const NestedVmcs12&) { return nested_internal::NativeEntryDecision::Ready; };
        operands.read_entry_interruptibility = [](void*, u64& value) { value = 0; return true; };
        const auto launch = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
        ready &= nested_internal::DispatchNestedPreparedWithOperands(owner, &launch, ticket, &operands).action == NestedAction::EnterL2;
        data.Table(kind, 0x1000, 2);
        data.input.vmx_basic = bank.capabilities.vmx_basic;
        data.Entry(0x1000, 0x174, 0xABCD0010, first ? 1U : 0U);
        data.Entry(0x1010, gp ? 0x175U : 0x174U, 0, gp ? 0U : 1U);
        if (gp) data.fail_msr = 0x175;
        data.values[0x174] = 0xABCD0010;
        ready &= !data.Run(kind) && data.state.status == NativeMsrTransferStatus::VirtualAbort;
        capture.status = NativeVmexitStatus::Success;
        capture.entry_failure = entry_failure;
        capture.raw_reason = entry_failure ? 0x80000021U : 10;
        capture.metadata.Put(kVmcsFieldExitReason, capture.raw_reason);
        if (!entry_failure) capture.guest.Put(kVmcsFieldGuestCr0, 0x80000021);
        assembly.capture = {bank.capabilities.generation, owner.epoch, ticket.sequence, 9, 0x9000,
            owner.logical_index, owner.generation, NativeMsrLiveOrigin::Normal02};
        assembly.entry_failure = entry_failure;
        assembly.ready = true;
        assembly.kernel_gs_known = true;
        ready &= InitializeNativeVmEntryControl(control, kOwner, 0x5000) &&
            ArmNativeVmEntryControl(control, 0x9000, 0x9000, ticket.sequence, !entry_failure);
        input.owner = &owner;
        input.ticket = &ticket;
        input.capture = &capture;
        input.transfer = &data.state;
        input.assembly = &assembly;
        input.bank = &bank;
        input.control = &control;
        input.descriptors = data.input;
        input.expected = assembly.capture;
        input.root_owner = kOwner;
        input.vmcs01 = 0x5000;
        input.vmcs02 = 0x9000;
    }
};

struct Ops {
    Fixture& f;
    std::array<u32, 4> words{0x12345678, 0, 0xAABBCCDD, 0x99EE9988};
    u64 current = 0x9000;
    u32 writes = 0, reads = 0, currents = 0;
    bool authorized = true, lose_after_write = false, lose_after_read = false;
    bool short_write = false, short_read = false, corrupt_read = false, fail_final = false;
    NativeMemoryStatus prepare_status = NativeMemoryStatus::Success;

    bool Identity() const { return authorized && ValidateNativeVmxAbort(f.input, f.abort); }
    bool ReadCurrent(u64& value) { value = current; return !(fail_final && ++currents == 2); }
    NativeMemoryStatus Prepare(u64 address, u32 length, NativeMemoryAccess mode, u32& type) const {
        if (!Identity() || !IsNativeVmxAbortAccess(f.abort, address, length, mode)) return NativeMemoryStatus::HostFailure;
        type = 6;
        return prepare_status;
    }
    NativeMemoryResult Write(u64, u32 value, u32) {
        ++writes;
        const u32 length = short_write ? 2U : 4U;
        std::memcpy(&words[1], &value, length);
        if (lose_after_write) authorized = false;
        return {NativeMemoryStatus::Success, length};
    }
    NativeMemoryResult Read(u64, u32& value, u32) {
        ++reads;
        value = words[1] ^ (corrupt_read ? 1U : 0U);
        if (lose_after_read) authorized = false;
        return {NativeMemoryStatus::Success, short_read ? 2U : 4U};
    }
    bool Run() { return f.ready && CommitNativeVmxAbort(*this, f.input, f.abort); }
};

void CheckTerminal(TestState& state) {
    for (const auto kind : {NativeMsrListKind::ExitStore, NativeMsrListKind::ExitLoad}) {
        Fixture f(kind);
        Ops ops{f};
        const u32 code = kind == NativeMsrListKind::ExitStore ? 1U : 4U;
        const auto generation = f.model.cpu.generation;
        Check(state, "architectural exit MSR failure publishes only its exact abort indicator and freezes the completed prefix",
            ops.Run() && f.abort.status == NativeVmxAbortStatus::Shutdown && f.abort.code == code &&
                ops.words[0] == 0x12345678 && ops.words[1] == code && ops.words[2] == 0xAABBCCDD &&
                ops.writes == 1 && ops.reads == 1 && f.abort.failure.completed_entries == 1 &&
                f.abort.confirmed && f.owner.quarantined && f.owner.pending &&
                f.model.cpu.generation == generation && f.model.cpu.vmcs[0].state == Vmcs12State::Clear);
        Check(state, "virtual abort cannot complete as a normal or failed entry and cannot replay its physical indicator",
            f.abort.status == NativeVmxAbortStatus::Shutdown && IsNativeVmxAbortParkReady(f.input, f.abort) &&
                !CompleteNestedEntry(f.owner, f.ticket, NestedEntryCompletion::NormalExit, 10) &&
                !CompleteNestedEntry(f.owner, f.ticket, NestedEntryCompletion::FailedEntry, 0x80000021U) &&
                !ops.Run() && ops.writes == 1 && !CanReleaseNativeVmxAbort(f.abort) && !IsNestedEntryQuiescent(f.owner));
        Check(state, "terminal native control cannot restore arm or resume an architectural abort",
            !RestoreNativeVmEntryControl(f.control, 0x5000, f.ticket.sequence) &&
                !ResumeNativeVmEntryControl(f.control, 0x9000, f.ticket.sequence, true) &&
                !ArmNativeVmEntryControl(f.control, 0x9000, 0x9000, f.ticket.sequence + 1, true));
    }
    Fixture failed(NativeMsrListKind::ExitLoad, true);
    Ops load{failed};
    Check(state, "late VM-entry failure can abort during HOST MSR loading without executing exit store",
        load.Run() && failed.abort.code == 4 && failed.capture.guest.count == 0 && failed.data.stores == 0);
    Fixture illegal(NativeMsrListKind::ExitStore, true);
    Ops store{illegal};
    Check(state, "bit31 never authorizes a guest-MSR-store abort", !store.Run() && store.writes == 0);
}

void CheckSource(TestState& state) {
    bool denied = true;
    for (u32 fault = 0; fault < 22; ++fault) {
        Fixture f;
        Ops ops{f};
        switch (fault) {
            case 0: f.data.state.status = NativeMsrTransferStatus::Unsupported; break;
            case 1: f.data.state.status = NativeMsrTransferStatus::BackendFailure; break;
            case 2: f.data.state.abort_code = 4; break;
            case 3: f.data.state.access.kind = NativeMsrListKind::EntryLoad; break;
            case 4: f.data.state.access.in_flight = true; break;
            case 5: ++f.input.expected.serial; break;
            case 6: ++f.input.expected.sequence; break;
            case 7: ++f.input.expected.cpu; break;
            case 8: ++f.input.expected.capability_generation; break;
            case 9: f.assembly.ready = false; break;
            case 10: f.capture.metadata.Put(kVmcsFieldExitReason, 0); break;
            case 11: f.input.owner = nullptr; break;
            case 12: f.input.root_owner += 8; break;
            case 13: f.bank.capabilities.feature_control |= 2; break;
            case 14: f.data.state.completed_entries = 2; break;
            case 15: f.data.state.completed_stores = 0; break;
            case 16: f.data.state.access.address += 16; break;
            case 17: f.data.plan.ranges[1].count = 3; break;
            case 18:
                f.bank.capabilities.vmx_basic |= 1ULL << 49;
                f.bank.values[0] |= 1ULL << 49;
                f.data.input.vmx_basic |= 1ULL << 49;
                f.input.descriptors.vmx_basic |= 1ULL << 49;
                break;
            case 19: ++f.input.expected.epoch; break;
            case 20: ++f.input.expected.model_generation; break;
            default: f.input.transfer = nullptr; break;
        }
        denied &= f.ready && !ops.Run() && ops.writes == 0 && f.abort.status != NativeVmxAbortStatus::Shutdown;
    }
    Check(state, "abort publication rejects unsupported backend stale phase CPU ticket table and SMX-unknown sources", denied);
    Fixture changed;
    Ops ops{changed};
    const bool sealed = ops.Run();
    ++changed.input.expected.serial;
    Check(state, "a terminal journal cannot be consumed with a different current capture", sealed && !IsNativeVmxAbortParkReady(changed.input, changed.abort));
}

void CheckIo(TestState& state) {
    bool stopped = true;
    for (u32 fault = 0; fault < 9; ++fault) {
        Fixture f;
        Ops ops{f};
        if (fault == 0) ops.authorized = false;
        if (fault == 1) ops.current = 0x5000;
        if (fault == 2) ops.prepare_status = NativeMemoryStatus::HostPolicyDenied;
        if (fault == 3) ops.short_write = true;
        if (fault == 4) ops.lose_after_write = true;
        if (fault == 5) ops.short_read = true;
        if (fault == 6) ops.lose_after_read = true;
        if (fault == 7) ops.corrupt_read = true;
        if (fault == 8) ops.fail_final = true;
        stopped &= f.ready && !ops.Run() && f.abort.status == NativeVmxAbortStatus::Failed &&
            !IsNativeVmxAbortParkReady(f.input, f.abort);
        if (fault == 4) stopped &= f.abort.written && f.abort.write_result.transferred == 4 && ops.words[1] == 1;
        if (fault == 8) stopped &= f.abort.confirmed && ops.words[1] == 1;
        const auto writes = ops.writes;
        stopped &= !ops.Run() && ops.writes == writes;
    }
    Check(state, "indicator IO failure preserves real writes and confirmation evidence without authorizing park or replay", stopped);
    NativeVmxAbortState empty{};
    Check(state, "only a virgin abort journal is releasable", CanReleaseNativeVmxAbort(empty));
    empty.write_attempted = true;
    Check(state, "an idle journal with old write evidence is not a quiescent resource", !CanReleaseNativeVmxAbort(empty));
}

void CheckSealing(TestState& state) {
    bool dirty = true;
    for (u32 fault = 0; fault < 5; ++fault) {
        Fixture f;
        if (fault == 0) f.abort.failure.completed_entries = 1;
        if (fault == 1) f.abort.failure.access.in_flight = true;
        if (fault == 2) f.abort.failure.effects_possible = true;
        if (fault == 3) f.abort.lists.ranges[1].count = 1;
        if (fault == 4) f.abort.source.capture = &f.capture;
        dirty &= f.ready && !CanReleaseNativeVmxAbort(f.abort) && !PrepareNativeVmxAbort(f.input, f.abort);
        if (fault == 0) dirty &= f.abort.failure.completed_entries == 1;
        if (fault == 1) dirty &= f.abort.failure.access.in_flight;
        if (fault == 2) dirty &= f.abort.failure.effects_possible;
    }
    Check(state, "dirty idle abort journals cannot erase prior prefix list or source evidence by preparing or releasing", dirty);
    Fixture forged;
    const bool prepared = forged.ready && PrepareNativeVmxAbort(forged.input, forged.abort);
    forged.abort.step = NativeVmxAbortStep::FinalCurrent;
    forged.abort.write_attempted = true;
    forged.abort.written = true;
    forged.abort.confirmed = true;
    forged.abort.observed_indicator = 1;
    Check(state, "abort sealing requires successful full IO records in addition to boolean confirmation flags",
        prepared && !SealNativeVmxAbort(forged.input, forged.abort) && !forged.owner.quarantined);
    Fixture changed;
    const bool bound = changed.ready && PrepareNativeVmxAbort(changed.input, changed.abort);
    changed.capture.raw_reason = 32;
    changed.capture.metadata.Put(kVmcsFieldExitReason, 32);
    Check(state, "a sealed abort input cannot be relabelled to another exit reason on the same serial",
        bound && !ValidateNativeVmxAbort(changed.input, changed.abort));
    Fixture corrupted;
    Ops io{corrupted};
    const bool committed = io.Run();
    corrupted.abort.read_result.transferred = 0;
    Check(state, "terminal park readiness rechecks the sealed IO records", committed && !IsNativeVmxAbortParkReady(corrupted.input, corrupted.abort));
}

void CheckAssembly(TestState& state) {
    Fixture f;
    Ops io{f};
    const bool committed = io.Run();
    std::array<u64, 15> input{}, output{};
    Check(state, "the shared production terminal macro selects park while the normal entry macro rejects the same control",
        committed && HvTestNativeAbortControl(&f.control, 0x9000) == 1 &&
            HvTestNativeVmEntry(&f.control, 0x9000, input.data(), output.data()) == 2);
    bool refused = true;
    for (u32 fault = 0; fault < 10; ++fault) {
        auto control = f.control;
        if (fault == 0) ++control.signature;
        if (fault == 1) ++control.version;
        if (fault == 2) ++control.size;
        if (fault == 3) control.phase = NativeVmEntryPhase::Pending02;
        if (fault == 4) control.action = NativeVmEntryAction::Resume02;
        if (fault == 5) control.owner = 0;
        if (fault == 6) ++control.owner;
        if (fault == 7) control.expected_vmcs = 0x5000;
        if (fault == 8) control.original_vmcs = 0x9000;
        if (fault == 9) control.sequence = 0;
        refused &= HvTestNativeAbortControl(&control, 0x9000) == 0;
    }
    Check(state, "terminal assembly routing refuses stale malformed or ordinary entry controls", committed && refused);
    bool frames = true;
    for (u32 fault = 0; fault < 6; ++fault) {
        auto control = f.control;
        u64 current = 0x9000;
        if (fault == 0) current = 0;
        if (fault == 1) current = 0x9001;
        if (fault == 2) current = 1ULL << 52;
        if (fault == 3) control.original_vmcs = 0;
        if (fault == 4) control.original_vmcs = 0x5001;
        if (fault == 5) control.original_vmcs = 1ULL << 52;
        control.expected_vmcs = current;
        frames &= HvTestNativeAbortControl(&control, current) == 0 &&
            !IsNativeVmEntryControlValid(control, kOwner, current);
    }
    Check(state, "terminal assembly checks full current and original frame bounds even when expected matches", committed && frames);
}

void CheckJournalVariants(TestState& state) {
    for (const auto kind : {NativeMsrListKind::ExitStore, NativeMsrListKind::ExitLoad}) {
        Fixture gp(kind, false, true);
        Ops operation{gp};
        Check(state, "an architectural MSR GP preserves its successful prefix and becomes the stage-specific abort",
            operation.Run() && gp.abort.failure.completed_entries == 1 && gp.abort.failure.msr_status_known &&
                gp.abort.failure.msr_status == NativeMsrValueStatus::GuestGp);
        Fixture first(kind, false, false, true);
        Ops empty_prefix{first};
        Check(state, "a first-item header failure can abort without claiming any MSR side effect",
            empty_prefix.Run() && first.abort.failure.completed_entries == 0 && !first.abort.failure.effects_possible);
    }
}

}  // namespace

void RunNativeVmxAbortContract(const fs::path& root, TestState& state) {
    CheckTerminal(state);
    CheckSource(state);
    CheckIo(state);
    CheckSealing(state);
    CheckAssembly(state);
    CheckJournalVariants(state);
    const auto assembly = ReadText(root / "src/asm/vmx_entry.asm", state);
    Check(state, "production terminal routing runs on host state before any guest XSTATE or KGS restoration",
        ContainsInOrder(assembly, {"call VmExitHandler", "call PrepareNativeVmxAbortPark", "NATIVE_DISPATCH_ABORT_PARK",
            "vmxGuestStateCommit:", "NATIVE_RESTORE_XSTATE rsp"}));
    const auto park_start = assembly.find("vmxNestedAbortPark:");
    const auto park_end = assembly.find("vmxAbort:", park_start);
    const auto park = park_start != std::string::npos && park_end > park_start ? assembly.substr(park_start, park_end - park_start) : std::string{};
    Check(state, "the dedicated abort loop never clears VMX ownership or returns to a guest continuation",
        ContainsInOrder(park, {"cli", "hlt", "jmp vmxNestedAbortParkLoop"}) &&
            !Contains(park, "vmxoff") && !Contains(park, "vmclear") && !Contains(park, "call") && !Contains(park, "iret"));
    const auto actual = ReadText(root / "src/vmx/native_vmx_abort.cpp", state);
    Check(state, "actual abort park publishes lifecycle ownership before exposing the assembly control",
        ContainsInOrder(actual, {"PrepareVmxAbortPark", "Owned(vcpu, input, true)", "HvVmPtrSt", "LaunchStageParked",
            "VcpuParked", "return input.control"}));
    const auto store = ReadText(root / "src/vmx/native_msr_exit_store.cpp", state);
    const auto load = ReadText(root / "src/vmx/native_msr_exit_load.cpp", state);
    Check(state, "store and load architectural aborts stop their ordinary success paths before HOST execution or overlay",
        ContainsInOrder(store, {"ExecuteNativeMsrStorePhase", "NativeMsrTransferStatus::VirtualAbort", "CommitNativeVmxAbort02", "return false"}) &&
            ContainsInOrder(load, {"ExecuteNativeMsrHostLoad", "NativeMsrTransferStatus::VirtualAbort", "CommitNativeVmxAbort02", "return false", "OverlayNativeMsrHostRuntime"}));
    const auto memory = ReadText(root / "src/vmx/native_physical_window.cpp", state);
    Check(state, "actual physical indicator access uses aligned 32-bit volatile transactions",
        Contains(memory, "*reinterpret_cast<volatile u32*>(target) = value") &&
            Contains(memory, "*reinterpret_cast<volatile const u32*>(source)"));
    const auto teardown = ReadText(root / "src/vmx/vmx_teardown_state.cpp", state);
    const auto marker = teardown.find("bool MarkCurrentVcpuTearingDown");
    Check(state, "native IRET authorization checks nested resource ownership before consuming its teardown token",
        marker != std::string::npos && ContainsInOrder(teardown.substr(marker),
            {"CanReleaseNativeNestedEntry(*vcpu)", "InterlockedCompareExchange(&vcpu->TeardownRequest, 0, 1)"}));
}

}  // namespace knhv_tests
