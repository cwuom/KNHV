#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_native_l2_continue_commit.h"
#include "knhv_native_nested_release.h"
#include "knhv_native_restore.h"
#include <map>

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kKernel = 0xFFFF800000000000ULL;
struct Fixture {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    NativeVmEntryControl control{};
    NativeHandoffState handoff{};
    NativeHandoffBinding stop{0x10000, 0x4000, 0x1000, 0, 0, 3};
    NativeVmexitCapture capture{};
    NativeVmcs02Plan initial{};
    NativeVmcsImage runtime{};
    NativeContinuePlan plan{};
    NativeContinueCommitState committed{};
    u64 serial = 1;
    bool physical = false, live = true, ready = false, preflight = false;
    NativePrivateStopView source{};
    Fixture() {
        NativeNestedReleaseInput release{}; release.model = &model.cpu;
        preflight = ClassifyNativeNestedRelease(release) == NativeNestedReleaseDisposition::Released;
        ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 5, 3);
        const auto launch = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
        ready = ready && DispatchNestedInstructionPrepared(owner, &launch, ticket).action == NestedAction::EnterL2 &&
            InitializeNativeVmEntryControl(control, stop.owner, stop.vmcs01) &&
            ArmNativeVmEntryControl(control, 0x2000, 0x2000, ticket.sequence, false) &&
            ObserveNativeVmEntryExit(physical, 18) && BeginNativeHandoff(handoff, stop);
        capture.status = NativeVmexitStatus::Success; capture.raw_reason = 18;
        capture.physical_entry_known = true; capture.physical_entry_controls = 1U << 9;
        for (const auto field : {kVmcsFieldVmExitIntrInfo, kVmcsFieldVmExitIdtVectoringInfo}) capture.metadata.Put(field, 0);
        capture.metadata.Put(kVmcsFieldExitReason, 18); capture.metadata.Put(kVmcsFieldVmExitInstructionLength, 3);
        capture.guest.Put(kVmcsFieldGuestRip, kKernel + 0x10000);
        capture.guest.Put(kVmcsFieldGuestRsp, kKernel + 0x2FF8);
        capture.guest.Put(kVmcsFieldGuestCsSelector, 0x10); capture.guest.Put(kVmcsFieldGuestCsArBytes, 0xA09B);
        capture.guest.Put(kVmcsFieldGuestEfer, 0xD01); capture.guest.Put(kVmcsFieldGuestRflags, 0x10203);
        capture.guest.Put(kVmcsFieldGuestInterruptibilityInfo, 0xA); capture.guest.Put(kVmcsFieldGuestPendingDebugExceptions, 1);
        capture.guest.Put(kVmcsFieldGuestActivityState, 0); capture.guest.Put(kVmcsFieldGuestCr0, 0x80010031);
        capture.guest.Put(kVmcsFieldGuestDebugctl, 0);
        runtime = capture.guest;
        runtime.Put(kVmcsFieldEntryControls, 1U << 9); runtime.Put(kVmcsFieldExitControls, 0);
        source.handoff = &handoff; source.capture = &capture; source.coordinator = &owner; source.ticket = &ticket;
        source.control = &control; source.live_serial = &serial; source.context = this;
        source.validate = [](const NativePrivateStopView& view) { return static_cast<Fixture*>(view.context)->live; };
        source.stop = stop; source.vmcs02 = 0x2000; source.epoch = ticket.epoch; source.sequence = ticket.sequence; source.serial = serial;
        source.instruction = kKernel + 0x10000; source.continuation = source.instruction + 3;
        source.rcx = kNativePrivateStopMagic; source.rdx = kNativePrivateStopCommand; source.linear_bits = 48; source.claimed = true;
    }
    NativeContinueInput Input() {
        NativeContinueInput input{&capture, &initial, &runtime, {0x1234, source.rdx, source.rcx, 0x900}};
        input.private_stop = source;
        return input;
    }
    bool Build() { return BuildNativeContinuePlan(Input(), plan) == NativeContinueStatus::Success; }
    NativeContinueCommitInput Transaction() {
        NativeContinueCommitInput input{&owner, &ticket, &capture, &plan, &runtime, &control, &physical, stop.owner, source.vmcs02};
        input.private_stop = source;
        return input;
    }
};
struct Ops {
    Fixture& f;
    std::map<u32, u64> hardware;
    NativeContinueRegisters registers{};
    NativeVmcsImage context{};
    u64 current = 0x2000;
    u32 calls = 0, fail_at = 0, revoke_at = 0;
    bool context_committed = false, corrupt = false;
    bool Touch() { ++calls; if (calls == revoke_at) f.live = false; return calls != fail_at; }
    bool ReadCurrent(u64& value) { value = current; return Touch(); }
    bool WriteField(u32 field, u64 value) { if (!Touch()) return false; hardware[field] = value; return true; }
    bool ReadField(u32 field, u64& value) { if (!Touch()) return false; value = hardware[field] ^ (corrupt ? 1U : 0U); return true; }
    bool ReadMsr(u32 msr, u64& value) { value = 0x700000003; return Touch() && msr == 0x38F; }
    bool CommitContext(const NativeContinuePlan& plan) {
        if (!Touch()) return false;
        registers = plan.registers; context = plan.context; context_committed = true;
        return true;
    }
};
bool RetainsPendingEntry(const Fixture& f, u32 generation) {
    return f.owner.pending && f.physical && f.model.cpu.generation == generation &&
        f.model.cpu.l2_running == 0 && f.model.cpu.vmcs[0].state == Vmcs12State::Clear &&
        f.ticket.sequence == f.control.sequence && f.control.phase == NativeVmEntryPhase::Pending02 &&
        f.handoff.phase == NativeHandoffPhase::Armed && f.handoff.completed_attempt == 0 &&
        f.handoff.vmxoff_flags == 0 && f.handoff.sequence == 0;
}
void CheckInitialRegression(TestState& test) {
    Fixture f;
    Check(test, "a released preflight can be followed by a prepared L2 with a fresh local stop attempt",
        f.ready && f.preflight && IsNativePrivateStopSource(f.source, f.capture) &&
        ClassifyNativePrivateStop(f.source, f.capture) == NativePrivateStopDisposition::Authorized);
    Check(test, "the authorized L2 private VMCALL retires once and preserves arithmetic flags and NMI blocking",
        f.Build() && f.plan.action == NativeContinueAction::Resume02 && f.plan.private_stop.attempt == f.stop.attempt);
    Fixture forged;
    forged.plan.status = NativeContinueStatus::Success;
    forged.plan.context = forged.capture.guest;
    forged.plan.writes.Put(kVmcsFieldGuestRip, forged.source.continuation);
    auto input = forged.Transaction(); input.private_stop = {};
    Ops ops{forged};
    Check(test, "a bare successful continuation plan cannot authorize reason18 without this capture stamp",
        forged.ready && !CommitNativeContinue(ops, input, forged.committed) && forged.owner.quarantined && ops.calls == 0);
}
void CheckRawReason(TestState& test) {
    Fixture f;
    f.capture.raw_reason = 0x41020012;
    f.capture.metadata.Put(kVmcsFieldExitReason, f.capture.raw_reason);
    Check(test, "normal raw reason high bits do not return an owned private VMCALL to L1",
        f.ready && ClassifyNativePrivateStop(f.source, f.capture) == NativePrivateStopDisposition::Authorized &&
        f.Build() && f.capture.raw_reason == 0x41020012);
}
void CheckCommittedStop(TestState& test) {
    Fixture f;
    Ops ops{f};
    const u32 generation = f.model.cpu.generation;
    const u64 dirty = f.model.cpu.vmcs[0].dirty_groups;
    const bool committed = f.ready && f.Build() && CommitNativeContinue(ops, f.Transaction(), f.committed);
    u64 rip = 0, flags = 0, blocking = 0, pending = 0, captured_rip = 0;
    f.runtime.Get(kVmcsFieldGuestRip, rip); f.runtime.Get(kVmcsFieldGuestRflags, flags);
    f.runtime.Get(kVmcsFieldGuestInterruptibilityInfo, blocking);
    f.runtime.Get(kVmcsFieldGuestPendingDebugExceptions, pending);
    f.capture.guest.Get(kVmcsFieldGuestRip, captured_rip);
    Check(test, "an owned L2 stop continues at the next instruction without completing its launch or tearing down VMX",
        committed && f.committed.finished && f.committed.written == f.plan.writes.count &&
        f.committed.verified == f.committed.written && !f.owner.quarantined &&
        ValidatePreparedNestedEntry(f.owner, f.ticket) && RetainsPendingEntry(f, generation) &&
        f.model.cpu.vmcs[0].dirty_groups == dirty && f.control.action == NativeVmEntryAction::Resume02 &&
        rip == kKernel + 0x10003 && captured_rip == kKernel + 0x10000 && flags == 0x203 && blocking == 8 && pending == 1 &&
        ops.hardware[kVmcsFieldGuestRip] == kKernel + 0x10003 && ops.context_committed &&
        ops.registers.rax == 0x1234 && ops.registers.rcx == kNativePrivateStopMagic &&
        ops.registers.rdx == kNativePrivateStopCommand && ops.registers.xss == 0x900);
    Fixture raw;
    raw.capture.raw_reason = 0x41020012;
    raw.capture.metadata.Put(kVmcsFieldExitReason, 0x41020012);
    Ops raw_ops{raw};
    Check(test, "an owned stop with normal raw reason high bits can publish VMRESUME02 and retain exact exit metadata",
        raw.ready && raw.Build() && CommitNativeContinue(raw_ops, raw.Transaction(), raw.committed) &&
        raw.committed.finished && raw.capture.raw_reason == 0x41020012 &&
        raw.control.action == NativeVmEntryAction::Resume02 && ValidatePreparedNestedEntry(raw.owner, raw.ticket));
}
struct SourceMutation {
    const char* name;
    void (*apply)(Fixture&);
};
void CheckInvalidSources(TestState& test) {
    const SourceMutation mutations[] = {
        {"a missing handoff", [](Fixture& f) { f.source.handoff = nullptr; }},
        {"a different capture", [](Fixture& f) { f.source.capture = nullptr; }},
        {"a missing live capture serial", [](Fixture& f) { f.source.live_serial = nullptr; }},
        {"a missing entry owner", [](Fixture& f) { f.source.coordinator = nullptr; }},
        {"a missing entry ticket", [](Fixture& f) { f.source.ticket = nullptr; }},
        {"a missing entry control", [](Fixture& f) { f.source.control = nullptr; }},
        {"a missing live validator", [](Fixture& f) { f.source.validate = nullptr; }},
        {"a stale capture serial", [](Fixture& f) { ++f.serial; }},
        {"a different entry epoch", [](Fixture& f) { ++f.source.epoch; }},
        {"a different entry sequence", [](Fixture& f) { ++f.source.sequence; }},
        {"a different stop attempt", [](Fixture& f) { ++f.source.stop.attempt; }},
        {"a different stop CPU", [](Fixture& f) { ++f.source.stop.cpu; }},
        {"a different owner cookie", [](Fixture& f) { f.source.stop.owner += 8; }},
        {"a different host frame", [](Fixture& f) { f.source.stop.frame += 64; }},
        {"VMCS01 as the active VMCS02", [](Fixture& f) { f.source.vmcs02 = f.stop.vmcs01; }},
        {"an already bound stop", [](Fixture& f) { f.handoff.phase = NativeHandoffPhase::Bound; }},
        {"an existing VMXOFF receipt", [](Fixture& f) { f.handoff.completed_attempt = f.stop.attempt; }},
        {"a wrong RCX command magic", [](Fixture& f) { f.source.rcx ^= 1; }},
        {"a wrong RDX command", [](Fixture& f) { f.source.rdx ^= 1; }},
        {"a nonzero R8 argument", [](Fixture& f) { f.source.r8 = 1; }},
        {"a nonzero R9 argument", [](Fixture& f) { f.source.r9 = 1; }},
        {"an explicit entry failure", [](Fixture& f) { f.capture.entry_failure = true; }},
        {"a raw entry failure bit", [](Fixture& f) { f.capture.raw_reason = 0x80000012; f.capture.metadata.Put(kVmcsFieldExitReason, 0x80000012); }},
        {"mismatched full exit metadata", [](Fixture& f) { f.capture.raw_reason = 0x41020012; }},
        {"an unknown physical entry mode", [](Fixture& f) { f.capture.physical_entry_known = false; }},
        {"a non-IA32e physical entry", [](Fixture& f) { f.capture.physical_entry_controls = 0; }},
        {"missing exit metadata", [](Fixture& f) { f.capture.metadata.count = 0; }},
        {"a non-VMCALL instruction length", [](Fixture& f) { f.capture.metadata.Put(kVmcsFieldVmExitInstructionLength, 1); }},
        {"a pending vectoring event", [](Fixture& f) { f.capture.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0x80000202); }},
        {"a pending interruption", [](Fixture& f) { f.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000202); }},
        {"a user-mode CS", [](Fixture& f) { f.capture.guest.Put(kVmcsFieldGuestCsSelector, 0x13); }},
        {"a non-long-mode CS", [](Fixture& f) { f.capture.guest.Put(kVmcsFieldGuestCsArBytes, 0xC09B); }},
        {"a non-long-mode EFER", [](Fixture& f) { f.capture.guest.Put(kVmcsFieldGuestEfer, 0x901); }},
        {"a halted guest", [](Fixture& f) { f.capture.guest.Put(kVmcsFieldGuestActivityState, 1); }},
        {"a user-mode continuation", [](Fixture& f) { f.source.continuation = 0x10003; }},
        {"an invalid stack layout", [](Fixture& f) { f.capture.guest.Put(kVmcsFieldGuestRsp, 0x1000); }},
        {"a revoked live owner", [](Fixture& f) { f.live = false; }},
    };
    for (const auto& mutation : mutations) {
        Fixture f;
        mutation.apply(f);
        Check(test, std::string("an owned private VMCALL rejects ") + mutation.name,
            f.ready && ClassifyNativePrivateStop(f.source, f.capture) == NativePrivateStopDisposition::Invalid &&
            !f.Build() && !f.owner.quarantined && f.owner.pending);
    }
    Fixture ordinary;
    ordinary.capture.guest.Put(kVmcsFieldGuestRip, kKernel + 0x20000);
    Check(test, "a normal L1-owned VMCALL is not consumed even when its registers match the private command",
        ordinary.ready && ClassifyNativePrivateStop(ordinary.source, ordinary.capture) == NativePrivateStopDisposition::NotPrivate &&
        !ordinary.Build() && ordinary.owner.pending && !ordinary.owner.quarantined);
    Fixture unclaimed;
    unclaimed.source.claimed = false;
    Check(test, "an unclaimed VMCALL at the private address remains outside the private continuation path",
        unclaimed.ready && ClassifyNativePrivateStop(unclaimed.source, unclaimed.capture) == NativePrivateStopDisposition::NotPrivate &&
        !unclaimed.Build());
}
void CheckStalePlans(TestState& test) {
    const SourceMutation mutations[] = {
        {"a forged plan stamp", [](Fixture& f) { ++f.plan.private_stop.attempt; }},
        {"a forged plan RCX", [](Fixture& f) { f.plan.registers.rcx ^= 1; }},
        {"a forged plan RDX", [](Fixture& f) { f.plan.registers.rdx ^= 1; }},
        {"a newer capture serial", [](Fixture& f) { ++f.serial; }},
        {"a newer stop attempt", [](Fixture& f) { ++f.handoff.attempt; }},
        {"a revoked owner", [](Fixture& f) { f.live = false; }},
        {"a substituted entry CPU", [](Fixture& f) { ++f.source.stop.cpu; }},
        {"a missing capture proof", [](Fixture& f) { f.source.capture = nullptr; }},
    };
    for (const auto& mutation : mutations) {
        Fixture f;
        const bool built = f.ready && f.Build();
        const u32 generation = f.model.cpu.generation;
        mutation.apply(f);
        Ops ops{f};
        Check(test, std::string("an already built stop continuation rejects ") + mutation.name,
            built && !CommitNativeContinue(ops, f.Transaction(), f.committed) && ops.calls == 0 &&
            f.owner.quarantined && !f.committed.finished && RetainsPendingEntry(f, generation) &&
            f.control.action == NativeVmEntryAction::Launch02);
    }
}
void CheckCallbackBoundaries(TestState& test) {
    Fixture reference;
    reference.runtime.Put(kVmcsFieldEntryControls, (1U << 9) | (1U << 13));
    Ops reference_ops{reference};
    const bool ready = reference.ready && reference.Build() && reference.plan.refresh_perf &&
        CommitNativeContinue(reference_ops, reference.Transaction(), reference.committed);
    bool failures = ready, revocations = ready;
    for (u32 boundary = 1; boundary <= reference_ops.calls; ++boundary) {
        for (const bool revoke : {false, true}) {
            Fixture f;
            f.runtime.Put(kVmcsFieldEntryControls, (1U << 9) | (1U << 13));
            const bool built = f.ready && f.Build();
            const u32 generation = f.model.cpu.generation;
            Ops ops{f};
            if (revoke) ops.revoke_at = boundary;
            else ops.fail_at = boundary;
            const bool rejected = built && !CommitNativeContinue(ops, f.Transaction(), f.committed) &&
                ops.calls == boundary && f.owner.quarantined && !f.committed.finished &&
                RetainsPendingEntry(f, generation) && f.control.action == NativeVmEntryAction::Launch02;
            if (revoke) revocations = revocations && rejected;
            else failures = failures && rejected;
        }
    }
    Check(test, "a failed current-VMCS PERF write readback or context callback cannot finish the private stop", failures);
    Check(test, "revoking the private stop at any hardware callback prevents publishing VMRESUME02", revocations);
    Fixture corrupt;
    const bool built = corrupt.ready && corrupt.Build();
    Ops corrupt_ops{corrupt}; corrupt_ops.corrupt = true;
    Check(test, "corrupt physical VMCS02 readback quarantines the private continuation without completing the entry",
        built && !CommitNativeContinue(corrupt_ops, corrupt.Transaction(), corrupt.committed) &&
        corrupt.owner.quarantined && corrupt.owner.pending && !corrupt.committed.finished &&
        corrupt.control.action == NativeVmEntryAction::Launch02);
    Fixture wrong;
    const bool wrong_built = wrong.ready && wrong.Build();
    Ops wrong_ops{wrong}; wrong_ops.current = wrong.stop.vmcs01;
    Check(test, "a switched current VMCS blocks all private continuation writes",
        wrong_built && !CommitNativeContinue(wrong_ops, wrong.Transaction(), wrong.committed) &&
        wrong_ops.calls == 1 && wrong_ops.hardware.empty() && wrong.owner.quarantined && wrong.owner.pending);
}
}  // namespace
void RunNativePrivateStopContract(const fs::path&, TestState& test) {
    CheckInitialRegression(test); CheckRawReason(test); CheckCommittedStop(test);
    CheckInvalidSources(test); CheckStalePlans(test); CheckCallbackBoundaries(test);
}
}  // namespace knhv_tests
