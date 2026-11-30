#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_native_reflection_commit.h"
#include "knhv_native_reflection_context.h"
#include "knhv_native_perf_control.h"

#include <array>
#include <map>
#include <vector>

namespace knhv_tests {
namespace {

using namespace knhv;

struct CommitFixture {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    NativeVmexitCapture capture{};
    NativeVmcsImage update{};
    NativeReflectionPlan reflection{};
    NativeReflectionCommitState state{};
    NativeReflectionCommitInput input{&owner, &ticket, &capture, &update, &reflection, 0x1000, 0x2000};
    u32 generation = 0;
    bool ready = false;

    explicit CommitFixture(bool failed = false) {
        ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 0x1234, 3);
        const auto launch = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
        ready &= DispatchNestedInstructionPrepared(owner, &launch, ticket).action == NestedAction::EnterL2;
        generation = model.cpu.generation;
        capture.status = NativeVmexitStatus::Success;
        capture.entry_failure = failed;
        capture.raw_reason = failed ? 0x80000021U : 10U;
        capture.metadata.Put(kVmcsFieldExitReason, capture.raw_reason);
        update.Put(kVmcsFieldExitReason, capture.raw_reason);
        if (!failed) update.Put(kVmcsFieldGuestRip, 0x9876);
        reflection.status = NativeReflectionStatus::Success;
        reflection.image.Put(kVmcsFieldGuestRip, 0x7000);
        reflection.image.Put(kVmcsFieldEntryControls, 0xC204);
        reflection.image.Put(kVmcsFieldCr4ReadShadow, 0x2000);
    }
    u64 Value(u32 field) const { u64 value = ~u64{0}; ReadNestedVmcsField(&model.cpu, field, &value); return value; }
};

struct CommitOps {
    CommitFixture& fixture;
    std::map<u32, u64> physical;
    std::vector<char> calls;
    u64 current = 0x2000;
    u32 reads = 0, writes = 0, verifies = 0;
    u32 fail_current = 0, fail_write = 0, fail_readback = 0;
    bool fail_restore = false, fail_context = false, fail_control = false, corrupt_readback = false;
    bool correct_order = true, context_ready = false, resumed01 = false;

    bool ReadCurrent(u64& frame) {
        calls.push_back('p');
        ++reads;
        if (reads == 1) correct_order &= ValidatePreparedNestedEntry(fixture.owner, fixture.ticket);
        frame = current;
        return reads != fail_current;
    }
    bool Restore01() {
        calls.push_back('r');
        correct_order &= !fixture.owner.pending && fixture.state.model_committed &&
            fixture.Value(kVmcsFieldExitReason) == fixture.capture.raw_reason &&
            fixture.Value(kVmcsFieldGuestRip) == (fixture.capture.entry_failure ? 0x1000U : 0x9876U);
        if (fail_restore) return false;
        current = 0x1000;
        return true;
    }
    bool WriteField(u32 field, u64 value) {
        calls.push_back('w');
        correct_order &= current == 0x1000 && fixture.state.model_committed;
        if (++writes == fail_write) return false;
        physical[field] = value;
        return true;
    }
    bool ReadField(u32 field, u64& value) {
        calls.push_back('v');
        if (++verifies == fail_readback) return false;
        value = physical[field] ^ (corrupt_readback ? 1U : 0U);
        return true;
    }
    bool CommitContext(const NativeVmcsImage&) {
        calls.push_back('x');
        correct_order &= fixture.state.written == fixture.state.verified &&
            fixture.state.verified == fixture.reflection.image.count;
        context_ready = !fail_context;
        return context_ready;
    }
    bool RestoreControl(u64 frame, u64 sequence) {
        calls.push_back('c');
        correct_order &= context_ready && frame == 0x1000 && sequence == fixture.ticket.sequence &&
            fixture.model.cpu.l2_running == 0 && fixture.model.cpu.generation ==
                fixture.generation + (fixture.capture.entry_failure ? 0U : 1U);
        resumed01 = !fail_control;
        return resumed01;
    }
};

void CheckTransaction(TestState& state) {
    for (const bool failed : {false, true}) {
        CommitFixture fixture(failed);
        fixture.input.capture_serial = 19;
        CommitOps ops{fixture};
        const bool done = fixture.ready && CommitNativeReflection(ops, fixture.input, fixture.state);
        Check(state, "native reflection consumes the frozen ticket before writing12 and selecting01",
            done && ops.correct_order && ops.resumed01 && fixture.state.finished && fixture.state.model_committed && fixture.state.source_serial == 19 &&
            fixture.state.step == NativeReflectionCommitStep::None && !fixture.owner.pending &&
            !fixture.owner.quarantined && fixture.model.cpu.l2_running == 0 &&
            fixture.model.cpu.vmcs[0].state == (failed ? Vmcs12State::Clear : Vmcs12State::Launched) &&
            fixture.Value(kVmcsFieldExitReason) == fixture.capture.raw_reason &&
            ops.physical[kVmcsFieldGuestRip] == 0x7000 && fixture.model.cpu.vmcs[0].dirty_groups != 0);
    }
    bool quarantined = true;
    for (u32 boundary = 0; boundary < 13; ++boundary) {
        CommitFixture fixture;
        CommitOps ops{fixture};
        if (boundary < 3) ops.fail_current = boundary + 1;
        if (boundary == 3) ops.fail_restore = true;
        if (boundary >= 4 && boundary <= 6) ops.fail_write = boundary - 3;
        if (boundary >= 7 && boundary <= 9) ops.fail_readback = boundary - 6;
        if (boundary == 10) ops.corrupt_readback = true;
        if (boundary == 11) ops.fail_context = true;
        if (boundary == 12) ops.fail_control = true;
        quarantined &= fixture.ready && !CommitNativeReflection(ops, fixture.input, fixture.state) &&
            fixture.owner.quarantined && !fixture.state.finished && !IsNestedEntryQuiescent(fixture.owner);
    }
    Check(state, "native failed current restore write readback context or control cannot authorize a guest", quarantined);
    CommitFixture changed;
    CommitOps changed_ops{changed};
    changed.model.cpu.vmcs[0].fields[0] ^= 1;
    Check(state, "native reflection refuses a changed frozen VMCS before any physical operation",
        changed.ready && !CommitNativeReflection(changed_ops, changed.input, changed.state) &&
        changed_ops.calls.empty() && changed.owner.pending && changed.owner.quarantined);
    CommitFixture host_write;
    CommitOps host_ops{host_write};
    host_write.reflection.image.Put(kVmcsFieldHostRip, 0x1234);
    Check(state, "native reflection never writes L1 HOST state into the physical L0 HOST area",
        host_write.ready && !CommitNativeReflection(host_ops, host_write.input, host_write.state) &&
        host_ops.calls.empty() && host_write.owner.pending);
    CommitFixture replay;
    CommitOps replay_ops{replay};
    const bool first = replay.ready && CommitNativeReflection(replay_ops, replay.input, replay.state);
    replay_ops.calls.clear();
    const u32 generation = replay.model.cpu.generation;
    Check(state, "native consumed reflection ticket cannot replay physical writes or advance generation again",
        first && !CommitNativeReflection(replay_ops, replay.input, replay.state) &&
        replay_ops.calls.empty() && replay.model.cpu.generation == generation && replay.owner.quarantined && replay.state.source_serial == 0);
    CommitFixture exhausted;
    CommitOps exhausted_ops{exhausted};
    exhausted.model.cpu.generation = exhausted.owner.generation = ~u32{0};
    const bool frozen = ValidatePreparedNestedEntry(exhausted.owner, exhausted.ticket);
    Check(state, "native generation exhaustion refuses reflection before consuming an otherwise valid frozen ticket",
        exhausted.ready && frozen && !CommitNativeReflection(exhausted_ops, exhausted.input, exhausted.state) &&
        exhausted_ops.calls.empty() && exhausted.owner.pending && exhausted.owner.quarantined);
}

struct TestContext {
    u64 gprs[15]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    std::array<u64, 512> fxarea{0xAA, 0xBB};
    u64 GuestKernelGsBase = 0x1234, GuestXcr0 = 7, GuestXss = 0x100;
    u64 GuestRip = 0, GuestRsp = 0, Rflags = 0, GuestCs = 0, GuestSs = 0;
    u64 GuestCr0 = 0, GuestCr3 = 0, GuestCr4 = 0, GuestFsBase = 0, GuestGsBase = 0;
    u64 GuestEfer = 0, GuestPat = 0, GuestSysenterCs = 0, GuestSysenterEsp = 0, GuestSysenterEip = 0;
    u64 GuestSCet = 0, GuestSsp = 0, GuestInterruptSspTable = 0, GuestDr7 = 0, GuestDebugctl = 0;
};

void CheckContext(TestState& state) {
    TestContext context;
    NativeVmcsImage image{};
    for (const auto field : {kVmcsFieldGuestRip, kVmcsFieldGuestRsp, kVmcsFieldGuestRflags,
         kVmcsFieldGuestCsSelector, kVmcsFieldGuestSsSelector, kVmcsFieldGuestCr0, kVmcsFieldGuestCr3,
         kVmcsFieldGuestCr4, kVmcsFieldGuestFsBase, kVmcsFieldGuestGsBase, kVmcsFieldGuestEfer,
         kVmcsFieldGuestPat, kVmcsFieldGuestSysenterCs, kVmcsFieldGuestSysenterEsp, kVmcsFieldGuestSysenterEip,
         kVmcsFieldGuestDr7, kVmcsFieldGuestDebugctl, kVmcsFieldGuestSCet, kVmcsFieldGuestSsp,
         kVmcsFieldGuestInterruptSspTable}) image.Put(field, field);
    Check(state, "native context reflection changes only VMCS host-load state and preserves live GPR XSTATE KGS masks",
        ApplyNativeReflectionContext(image, context) && context.GuestRip == kVmcsFieldGuestRip &&
        context.GuestCr3 == kVmcsFieldGuestCr3 && context.GuestSsp == kVmcsFieldGuestSsp &&
        context.gprs[0] == 1 && context.gprs[12] == 13 && context.gprs[14] == 15 &&
        context.fxarea[0] == 0xAA && context.fxarea[1] == 0xBB && context.GuestKernelGsBase == 0x1234 &&
        context.GuestXcr0 == 7 && context.GuestXss == 0x100);
    for (const u64 selector : {1ULL, 3ULL, 7ULL, 0x207ULL}) {
        context.GuestXcr0 = selector;
        context.fxarea.fill(0xA5A5000000000000ULL | selector);
        const auto live_image = context.fxarea;
        auto stale_l1 = context;
        stale_l1.GuestXcr0 = 7;
        stale_l1.fxarea.fill(0xDEAD000000000009ULL);
        Check(state, "nested reflection retains the full current XSTATE image and selector independently of a stale L1 snapshot",
            ApplyNativeReflectionContext(image, context) && context.GuestXcr0 == selector &&
                context.fxarea == live_image && context.fxarea != stale_l1.fxarea);
    }
    image.count = 0;
    const u64 previous = context.GuestRip;
    const auto previous_image = context.fxarea;
    const auto previous_selector = context.GuestXcr0;
    Check(state, "native missing context fields cannot partially overwrite the captured continuation",
        !ApplyNativeReflectionContext(image, context) && context.GuestRip == previous &&
            context.fxarea == previous_image && context.GuestXcr0 == previous_selector);
}

struct PerfOps {
    u64 current = 0x1000, exit = 0, msr = 0x700000003ULL, written = 0;
    u32 calls = 0;
    bool fail_read = false, fail_write = false;
    bool ReadCurrent(u64& value) { ++calls; value = current; return true; }
    bool ReadField(u32 field, u64& value) { ++calls; value = exit; return field == kVmcsFieldExitControls; }
    bool ReadMsr(u32 field, u64& value) { ++calls; value = msr; return !fail_read && field == 0x38F; }
    bool WriteField(u32 field, u64 value) { ++calls; written = value; return !fail_write && field == kVmcsFieldGuestPerfGlobalCtrl; }
};

void CheckPerf(TestState& state) {
    PerfOps active;
    Check(state, "native01 PERF entry load refreshes the live L1 value before another exit can reload stale state",
        RefreshNativePerfControl(active, true, 0x1000) && active.written == active.msr && active.calls == 4);
    active.msr = 0x700000002ULL;
    Check(state, "native next01 exit preserves a new PERF value written by the unmodified L1",
        RefreshNativePerfControl(active, true, 0x1000) && active.written == 0x700000002ULL && active.calls == 8);
    PerfOps inactive;
    Check(state, "native inactive PERF preservation adds no VMX or MSR operations",
        RefreshNativePerfControl(inactive, false, 0x1000) && inactive.calls == 0);
    PerfOps overwritten;
    overwritten.exit = 1U << 12;
    Check(state, "native overwritten PERF state requires a tracked bank rather than reading the root value",
        !RefreshNativePerfControl(overwritten, true, 0x1000) && overwritten.calls == 2 && overwritten.written == 0);
    PerfOps failed;
    failed.fail_read = true;
    Check(state, "native failed live PERF read cannot write a guessed guest control value",
        !RefreshNativePerfControl(failed, true, 0x1000) && failed.written == 0);
    PerfOps wrong;
    wrong.current = 0x2000;
    Check(state, "native PERF refresh cannot modify another current VMCS",
        !RefreshNativePerfControl(wrong, true, 0x1000) && wrong.calls == 1 && wrong.written == 0);
}

}  // namespace

void RunNativeReflectionCommitContract(const fs::path& root, TestState& state) {
    CheckTransaction(state);
    CheckContext(state);
    CheckPerf(state);
    const auto backend = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    const auto owner = ReadText(root / "src/vmx/nested_vmx_internal.h", state);
    Check(state, "native exit connects its prepared host image to the shared physical reflection transaction",
        ContainsInOrder(backend, {"BuildNativeReflectionPlan(input, entry.reflection)",
            "CommitNativeReflection(ops, transaction, entry.reflection_commit)", "context->HaltVm = 0"}) &&
        Contains(owner, "knhv::NativeReflectionPlan reflection{};") &&
        Contains(owner, "knhv::NativeReflectionCommitState reflection_commit{};"));
    Check(state, "native reflection preserves an assembly-prefix failure and restores guarded01 entry control",
        Contains(backend, "context->HaltVm != 0 || context->AbortVm != 0") &&
        Contains(backend, "RestoreNativeVmEntryControl(*control, current, sequence)") &&
        Contains(backend, "ApplyNativeReflectionContext(image, context)"));
}

}  // namespace knhv_tests
