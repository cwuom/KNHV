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
    u32 calls = 0, fail_at = 0, revoke_at = 0;
    bool resumed = false;
    bool Touch() { ++calls; if (calls == revoke_at) f.live = false; return calls != fail_at; }
    bool ReadCurrent(u64& current) { current = f.source.vmcs02; return Touch(); }
    bool WriteField(u32 field, u64 value) { if (!Touch()) return false; hardware[field] = value; return true; }
    bool ReadField(u32 field, u64& value) { if (!Touch()) return false; value = hardware[field]; return true; }
    bool ReadMsr(u32 msr, u64& value) { value = 0x700000003; return Touch() && msr == 0x38F; }
    bool CommitContext(const NativeContinuePlan&) { resumed = Touch(); return resumed; }
};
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
}  // namespace
void RunNativePrivateStopContract(const fs::path&, TestState& test) { CheckInitialRegression(test); CheckRawReason(test); }
}  // namespace knhv_tests
