#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_native_l2_continue_commit.h"
#include "knhv_native_reflection_commit.h"

#include <map>

namespace knhv_tests {
namespace {

using namespace knhv;

struct CommitFixture {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    NativeVmEntryControl control{};
    NativeVmexitCapture capture{};
    NativeContinuePlan plan{};
    NativeVmcsImage runtime{};
    NativeContinueCommitState state{};
    bool physical = false;
    NativeContinueCommitInput input{&owner, &ticket, &capture, &plan, &runtime, &control, &physical, 0x10000, 0x2000};
    bool ready = false;

    CommitFixture() {
        ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 5, 3);
        const auto launch = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
        ready &= DispatchNestedInstructionPrepared(owner, &launch, ticket).action == NestedAction::EnterL2;
        ready &= InitializeNativeVmEntryControl(control, 0x10000, 0x1000) &&
            ArmNativeVmEntryControl(control, 0x2000, 0x2000, ticket.sequence, false);
        ready &= ObserveNativeVmEntryExit(physical, 31);
        capture.status = NativeVmexitStatus::Success;
        capture.raw_reason = 31;
        capture.guest.Put(kVmcsFieldGuestRip, 0x1000);
        plan.status = NativeContinueStatus::Success;
        plan.context.Put(kVmcsFieldGuestRip, 0x1002);
        plan.writes.Put(kVmcsFieldGuestRip, 0x1002);
        plan.writes.Put(kVmcsFieldVmentryIntrInfo, 0);
        plan.registers = {1, 2, 0xDA0, 0x900};
        runtime.Put(kVmcsFieldEntryControls, 1U << 9);
        runtime.Put(kVmcsFieldExitControls, 0);
    }
    u64 Value(u32 field) const { u64 value = ~u64{0}; ReadNestedVmcsField(&model.cpu, field, &value); return value; }
};

struct Ops {
    CommitFixture& fixture;
    std::map<u32, u64> hardware;
    u64 current = 0x2000, perf = 0x700000003ULL;
    u32 calls = 0, currents = 0, writes = 0, reads = 0;
    u32 fail_current = 0, fail_write = 0, fail_read = 0;
    bool fail_msr = false, fail_context = false, corrupt = false;
    bool frozen_during_calls = true, resumed = false;
    bool check_freeze = true;

    bool ReadCurrent(u64& value) {
        ++calls;
        ++currents;
        if (check_freeze) frozen_during_calls &= ValidatePreparedNestedEntry(fixture.owner, fixture.ticket);
        value = current;
        return currents != fail_current;
    }
    bool WriteField(u32 field, u64 value) {
        ++calls;
        if (++writes == fail_write) return false;
        hardware[field] = value;
        return true;
    }
    bool ReadField(u32 field, u64& value) {
        ++calls;
        if (++reads == fail_read) return false;
        value = field == kVmcsFieldExitControls ? 0 : hardware[field] ^ (corrupt ? 1U : 0U);
        return true;
    }
    bool ReadMsr(u32 field, u64& value) { ++calls; value = perf; return !fail_msr && field == 0x38F; }
    bool CommitContext(const NativeContinuePlan& value) {
        ++calls;
        resumed = value.registers.rax == 1 && value.registers.xss == 0x900 && !fail_context;
        return resumed;
    }
    bool CommitContext(const NativeVmcsImage&) { return !fail_context; }
    bool Restore01() { current = 0x1000; fixture.physical = false; return true; }
    bool RestoreControl(u64 frame, u64 sequence) { return RestoreNativeVmEntryControl(fixture.control, frame, sequence); }
};

struct BankOps : Ops {
    NativeVmxMsrBank bank = BuildTestNativeVmxMsrBank();
    bool lose_bank = false;
    bool ReadCurrent(u64& value) {
        if (lose_bank && currents == 1) bank.data_ready = false;
        return IsNativeVmxMsrBankUsable(&bank, 19, 3) && Ops::ReadCurrent(value);
    }
};

void CheckBankBoundary(TestState& state) {
    CommitFixture fixture;
    BankOps ops{{fixture}};
    ops.lose_bank = true;
    Check(state, "native a bank lost after physical continuation writes cannot publish VMRESUME02",
        fixture.ready && !CommitNativeContinue(ops, fixture.input, fixture.state) &&
        fixture.owner.quarantined && fixture.owner.pending && !fixture.state.finished &&
        fixture.control.action == NativeVmEntryAction::Launch02 && fixture.ticket.sequence == fixture.control.sequence);
}

void CheckLoops(TestState& state) {
    CommitFixture fixture;
    Ops ops{fixture};
    const u32 generation = fixture.model.cpu.generation;
    const u64 dirty = fixture.model.cpu.vmcs[0].dirty_groups;
    const u64 sequence = fixture.ticket.sequence;
    const bool first = fixture.ready && CommitNativeContinue(ops, fixture.input, fixture.state);
    fixture.plan.writes.Put(kVmcsFieldGuestRip, 0x1004);
    fixture.plan.context.Put(kVmcsFieldGuestRip, 0x1004);
    const bool second = first && CommitNativeContinue(ops, fixture.input, fixture.state);
    u64 rip = 0;
    fixture.runtime.Get(kVmcsFieldGuestRip, rip);
    Check(state, "native repeated L0-only continuations preserve frozen12 ticket generation and defer virtual exit",
        second && ops.frozen_during_calls && fixture.state.finished && !fixture.owner.quarantined &&
        ValidatePreparedNestedEntry(fixture.owner, fixture.ticket) && fixture.Value(kVmcsFieldGuestRip) == 0x1000 &&
        fixture.model.cpu.vmcs[0].dirty_groups == dirty && fixture.model.cpu.generation == generation &&
        fixture.model.cpu.vmcs[0].state == Vmcs12State::Clear && fixture.ticket.sequence == sequence &&
        fixture.control.action == NativeVmEntryAction::Resume02 && rip == 0x1004 && fixture.physical);
    Check(state, "native a later internal entry failure cannot undo already executed L2 state",
        second && !ObserveNativeVmEntryExit(fixture.physical, 0x80000021) && fixture.owner.pending && fixture.physical);
    fixture.capture.raw_reason = 10;
    fixture.capture.metadata.Put(kVmcsFieldExitReason, 10);
    NativeVmcsImage update{};
    update.Put(kVmcsFieldExitReason, 10);
    update.Put(kVmcsFieldGuestRip, 0x1004);
    NativeReflectionPlan reflection{};
    reflection.status = NativeReflectionStatus::Success;
    reflection.image.Put(kVmcsFieldGuestRip, 0x7000);
    NativeReflectionCommitState reflected{};
    const NativeReflectionCommitInput input{&fixture.owner, &fixture.ticket, &fixture.capture, &update,
        &reflection, 0x1000, 0x2000};
    ops.check_freeze = false;
    Check(state, "native two internal exits then one L1 exit consume exactly one original launch ticket",
        second && CommitNativeReflection(ops, input, reflected) && !fixture.owner.pending &&
        fixture.model.cpu.vmcs[0].state == Vmcs12State::Launched && fixture.Value(kVmcsFieldGuestRip) == 0x1004 &&
        fixture.model.cpu.generation == generation + 1 && fixture.control.phase == NativeVmEntryPhase::Root01 &&
        fixture.control.sequence == sequence && !fixture.physical);
}

void CheckPerf(TestState& state) {
    CommitFixture fixture;
    Ops ops{fixture};
    fixture.plan.refresh_perf = true;
    const bool first = fixture.ready && CommitNativeContinue(ops, fixture.input, fixture.state);
    ops.perf = 0x700000002ULL;
    const bool second = first && CommitNativeContinue(ops, fixture.input, fixture.state);
    u64 runtime = 0;
    fixture.runtime.Get(kVmcsFieldGuestPerfGlobalCtrl, runtime);
    Check(state, "native02 PERF entry load follows a new live L2 value across repeated internal exits",
        second && ops.hardware[kVmcsFieldGuestPerfGlobalCtrl] == ops.perf && runtime == ops.perf &&
        fixture.state.written == fixture.state.verified && fixture.state.written == 3);
}

void CheckFailures(TestState& state) {
    bool all_failed = true;
    for (u32 boundary = 0; boundary < 12; ++boundary) {
        CommitFixture fixture;
        Ops ops{fixture};
        fixture.plan.refresh_perf = true;
        if (boundary < 2) ops.fail_current = boundary + 1;
        if (boundary == 2) ops.fail_msr = true;
        if (boundary >= 3 && boundary <= 5) ops.fail_write = boundary - 2;
        if (boundary >= 6 && boundary <= 8) ops.fail_read = boundary - 5;
        if (boundary == 9) ops.fail_context = true;
        if (boundary == 10) ops.corrupt = true;
        if (boundary == 11) ops.fail_read = 4;
        all_failed &= fixture.ready && !CommitNativeContinue(ops, fixture.input, fixture.state) &&
            fixture.owner.pending && fixture.owner.quarantined && !fixture.state.finished &&
            fixture.control.action == NativeVmEntryAction::Launch02 &&
            fixture.Value(kVmcsFieldGuestRip) == 0x1000 && !IsNestedEntryQuiescent(fixture.owner);
    }
    Check(state, "native internal restore current PERF write readback and context failures freeze the original transaction", all_failed);
    CommitFixture changed;
    Ops changed_ops{changed};
    changed.model.cpu.vmcs[0].fields[0] ^= 1;
    Check(state, "native changed frozen12 cannot authorize even an internal VMRESUME02",
        !CommitNativeContinue(changed_ops, changed.input, changed.state) && changed_ops.calls == 0 && changed.owner.quarantined);
    CommitFixture host;
    Ops host_ops{host};
    host.plan.writes.Put(kVmcsFieldHostRip, 0x8000);
    Check(state, "native internal continuation cannot modify the L0 HOST area",
        !CommitNativeContinue(host_ops, host.input, host.state) && host_ops.calls == 0);
}

}  // namespace

void RunNativeL2ContinueCommitContract(const fs::path& root, TestState& state) {
    CheckLoops(state);
    CheckPerf(state);
    CheckFailures(state);
    CheckBankBoundary(state);
    const auto backend = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    const auto stage = ReadText(root / "src/vmx/native_nested_entry.cpp", state);
    Check(state, "native L0-only exits use the actual continuation transaction and preserve the original entry image",
        Contains(backend, "BuildNativeContinuePlan(input, entry.continuation)") &&
        Contains(backend, "CommitNativeContinue(ops, transaction, entry.continuation_commit)") &&
        Contains(stage, "entry.runtime02 = entry.plan02.image;"));
    Check(state, "native running-entry proof is checked before failed-entry reflection and final updates use runtime masks",
        Contains(backend, "ObserveNativeVmEntryExit(entry.physical_launched, entry.exit_capture.raw_reason)") &&
        Contains(backend, "&entry.runtime02, entry.plan02.virtual_exit") &&
        Contains(backend, "BuildNativeContinueGpExit(entry.continuation, entry.exit_capture)"));
}

}  // namespace knhv_tests
