#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_nested_entry.h"
#include "knhv_native_vmx_completion.h"
#include "../src/nested/nested_internal.h"

namespace knhv_tests {
namespace {

using namespace knhv;
using Decision = nested_internal::NativeEntryDecision;

struct ValidationFixture {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    nested_internal::NativeOperandContext operands{};
    Decision decision = Decision::Ready;
    u32 calls = 0;
    u32 blocking_reads = 0;
    u64 blocking = 0;
    bool read_failed = false;
    bool identity = false;
    bool ready = false;

    ValidationFixture() {
        ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 7, 3);
        operands.context = this;
        operands.validate_entry = Validate;
        operands.read_entry_interruptibility = ReadBlocking;
    }

    static bool ReadBlocking(void* context, u64& value) {
        auto& fixture = *static_cast<ValidationFixture*>(context);
        ++fixture.blocking_reads;
        value = fixture.blocking;
        return !fixture.read_failed;
    }

    static Decision Validate(void* context, const NestedVcpu& cpu, const NestedVmcs12& vmcs) {
        auto& fixture = *static_cast<ValidationFixture*>(context);
        ++fixture.calls;
        fixture.identity = &cpu == &fixture.model.cpu && &vmcs == nested_internal::CurrentVmcs(&cpu);
        return fixture.decision;
    }

    NestedResult Prepare(VmxOpcode opcode = VmxOpcode::Vmlaunch) {
        const auto instruction = NestedFixture::Instruction(opcode);
        return nested_internal::DispatchNestedPreparedWithOperands(owner, &instruction, ticket, &operands);
    }
};

void CheckReady(TestState& state) {
    ValidationFixture fixture;
    fixture.model.WriteField(kVmcsFieldGuestRflags, 0);
    auto* vmcs = nested_internal::CurrentVmcs(&fixture.model.cpu);
    nested_internal::SetVmcsReadOnly(vmcs, kVmcsFieldExitReason, 0x1234);
    const auto result = fixture.Prepare();
    u64 reason = 0;
    ReadNestedVmcsField(&fixture.model.cpu, kVmcsFieldExitReason, &reason);
    Check(state, "native entry validation defers guest-state checks to hardware without inventing a failed exit",
          fixture.ready && result.action == NestedAction::EnterL2 && fixture.owner.pending &&
              fixture.calls == 1 && fixture.identity && reason == 0x1234 &&
              fixture.model.cpu.vmcs[0].state == Vmcs12State::Clear && fixture.model.cpu.l2_running == 0 &&
              CompleteNestedEntry(fixture.owner, fixture.ticket, NestedEntryCompletion::Cancelled));
    ValidationFixture priority;
    priority.model.cpu.vmcs[0].state = Vmcs12State::Launched;
    const auto rejected = priority.Prepare();
    Check(state, "virtual launch-state errors precede native host and control validation",
          rejected.status == HvStatus::VmfailValid && rejected.instruction_error == 4 && priority.calls == 0 &&
              !priority.owner.pending);
    ValidationFixture management;
    NestedAdmissionDecision admission{};
    const auto& current = management.model.cpu.admission;
    const bool bound = BuildManagementNestedAdmission(current.generation, current.effective_features,
        current.effective_ept_vpid_caps, &admission) && BindNestedAdmission(&management.model.cpu, &admission);
    const auto blocked = management.Prepare();
    Check(state, "management-only admission cannot reach native validation or hardware preparation",
          bound && blocked.action == NestedAction::VirtualUnsupported && management.calls == 0 &&
              !management.owner.pending && !management.owner.quarantined);
}

void CheckFailures(TestState& state) {
    bool architectural = true;
    for (const auto decision : {Decision::InvalidControl, Decision::InvalidHost}) {
        ValidationFixture fixture;
        fixture.decision = decision;
        const auto result = fixture.Prepare();
        const u32 error = decision == Decision::InvalidControl ? 7U : 8U;
        architectural &= fixture.ready && fixture.calls == 1 && fixture.identity && !fixture.owner.pending &&
            result.status == HvStatus::VmfailValid && result.instruction_error == error &&
            result.rflags == kRflagsZero && fixture.model.cpu.instruction_error == error &&
            fixture.model.cpu.vmcs[0].state == Vmcs12State::Clear;
    }
    Check(state, "native control and host failures report their own architectural VM-instruction errors", architectural);
    ValidationFixture unsupported;
    unsupported.decision = Decision::Unsupported;
    const auto absent = unsupported.Prepare();
    Check(state, "native unsupported state cannot look like a successful virtual entry",
          absent.action == NestedAction::VirtualUnsupported && absent.status == HvStatus::NestedUnavailable &&
              absent.rflags == kRflagsCarry && !unsupported.owner.pending && unsupported.calls == 1 &&
              unsupported.model.cpu.instruction_error == 0);
    ValidationFixture failure;
    failure.decision = Decision::Failure;
    const auto failed = failure.Prepare();
    Check(state, "native validation backend failure cannot become a fabricated guest VMfail",
          failed.action == NestedAction::QuarantineSession && failed.status == HvStatus::RecoveryRequired &&
              !failure.owner.pending && failure.calls == 1 && failure.model.cpu.instruction_error == 0);
    const bool retained = failure.owner.quarantined && !IsNestedEntryQuiescent(failure.owner) &&
        !BindNestedEntryCoordinator(failure.owner, failure.model.cpu, 8, 3);
    const auto retried = failure.Prepare();
    Check(state, "native validation failure quarantines its owner without creating a pending entry",
          retained && retried.action == NestedAction::QuarantineSession && failure.calls == 1 &&
              !failure.owner.pending && failure.model.cpu.reserved == 0);
}

void CheckMsrListDelegation(TestState& state) {
    bool diagnosed = true;
    for (const auto field : {kVmcsFieldVmentryMsrLoadCount, kVmcsFieldExitMsrStoreCount,
                             kVmcsFieldExitMsrLoadCount}) {
        ValidationFixture fixture;
        fixture.model.WriteField(field, 1);
        fixture.decision = Decision::InvalidControl;
        const auto result = fixture.Prepare();
        diagnosed &= fixture.ready && fixture.calls == 1 && result.status == HvStatus::VmfailValid &&
            result.instruction_error == 7 && !fixture.owner.pending && !fixture.owner.quarantined;
    }
    Check(state, "native nonzero MSR list controls reach the dedicated validator before unsupported execution policy", diagnosed);
    ValidationFixture backend;
    backend.model.WriteField(kVmcsFieldVmentryMsrLoadCount, 1);
    backend.decision = Decision::Failure;
    const auto failed = backend.Prepare();
    Check(state, "native list validation failures retain backend quarantine rather than looking like unsupported guest controls",
        failed.action == NestedAction::QuarantineSession && backend.calls == 1 &&
            backend.owner.quarantined && !backend.owner.pending && backend.model.cpu.instruction_error == 0);
    ValidationFixture ready;
    ready.model.WriteField(kVmcsFieldVmentryMsrLoadCount, 1);
    const auto prepared = ready.Prepare();
    Check(state, "a native provider explicitly certifies MSR transfer readiness before prepared entry can be issued",
        prepared.action == NestedAction::EnterL2 && ready.calls == 1 && ready.owner.pending &&
            ready.model.cpu.l2_running == 0 && ready.model.cpu.vmcs[0].state == Vmcs12State::Clear &&
            CompleteNestedEntry(ready.owner, ready.ticket, NestedEntryCompletion::Cancelled));
}

void CheckMovSs(TestState& state) {
    bool priority = true;
    for (const auto opcode : {VmxOpcode::Vmlaunch, VmxOpcode::Vmresume}) {
        for (const auto launch : {Vmcs12State::Clear, Vmcs12State::Launched}) {
            ValidationFixture fixture;
            fixture.model.cpu.vmcs[0].state = launch;
            fixture.blocking = 2;
            fixture.decision = Decision::InvalidHost;
            const u32 generation = fixture.model.cpu.generation;
            const auto result = fixture.Prepare(opcode);
            priority &= fixture.ready && result.status == HvStatus::VmfailValid &&
                result.instruction_error == 26 && result.rflags == kRflagsZero && fixture.calls == 0 &&
                fixture.blocking_reads == 1 && !fixture.owner.pending && !fixture.owner.quarantined &&
                fixture.model.cpu.vmcs[0].state == launch && fixture.model.cpu.generation == generation;
        }
    }
    Check(state, "native L1 MOVSS failure precedes virtual launch state and candidate validation", priority);
    ValidationFixture missing;
    missing.blocking = 2;
    const bool cleared = missing.model.Point(VmxOpcode::Vmclear, NestedFixture::kVmcsAOperand).status == HvStatus::Success;
    const auto absent = missing.Prepare();
    Check(state, "native missing current12 precedes MOVSS and never reads L1 blocking",
        cleared && absent.status == HvStatus::VmfailInvalid && absent.instruction_error == 0 &&
        missing.blocking_reads == 0 && missing.calls == 0 && !missing.owner.pending);
    bool other_blocking = true;
    for (const u64 blocking : {0ULL, 1ULL, 8ULL}) {
        ValidationFixture fixture;
        fixture.blocking = blocking;
        fixture.model.WriteField(kVmcsFieldGuestInterruptibilityInfo, 2);
        const auto result = fixture.Prepare();
        other_blocking &= fixture.ready && result.action == NestedAction::EnterL2 && fixture.calls == 1 &&
            fixture.blocking_reads == 1 && CompleteNestedEntry(fixture.owner, fixture.ticket, NestedEntryCompletion::Cancelled);
    }
    Check(state, "native entry uses L1 blocking rather than L2 state and does not confuse STI or NMI with MOVSS", other_blocking);
    bool isolated = true;
    for (const bool callback_absent : {false, true}) {
        ValidationFixture fixture;
        fixture.read_failed = true;
        fixture.model.cpu.instruction_error = 0x1234;
        if (callback_absent) fixture.operands.read_entry_interruptibility = nullptr;
        const auto result = fixture.Prepare();
        isolated &= result.action == NestedAction::QuarantineSession && result.status == HvStatus::RecoveryRequired &&
            fixture.owner.quarantined && !fixture.owner.pending && fixture.calls == 0 &&
            result.rflags == 0 && fixture.model.cpu.instruction_error == 0x1234;
    }
    Check(state, "native missing or failed L1 blocking proof cannot fabricate a guest VMfail", isolated);
    ValidationFixture management;
    NestedAdmissionDecision admission{};
    const auto& granted = management.model.cpu.admission;
    const bool bound = BuildManagementNestedAdmission(granted.generation, granted.effective_features,
        granted.effective_ept_vpid_caps, &admission) && BindNestedAdmission(&management.model.cpu, &admission);
    management.blocking = 2;
    Check(state, "native MOVSS failure remains architectural even while execution admission is closed",
        bound && management.Prepare().instruction_error == 26 && management.calls == 0);
    ValidationFixture sequence;
    sequence.blocking = 2;
    const auto first = sequence.Prepare();
    NativeVmxCompletionInput completion{};
    completion.rip = 0x1000;
    completion.rflags = 0x10002;
    completion.blocking = sequence.blocking;
    completion.efer = 0x500;
    completion.cs_access = 0xA09B;
    completion.status_flags = first.rflags;
    completion.instruction_length = 3;
    NativeVmxCompletionPlan retired{};
    const bool completed = BuildNativeVmxCompletion(completion, retired);
    sequence.blocking = retired.blocking;
    const auto second = sequence.Prepare();
    Check(state, "native MOVSS VMLAUNCH VMLAUNCH retries after one fully completed virtual failure",
        first.instruction_error == 26 && completed && retired.rip == 0x1003 &&
        second.action == NestedAction::EnterL2 && sequence.calls == 1 &&
        CompleteNestedEntry(sequence.owner, sequence.ticket, NestedEntryCompletion::Cancelled));
}

}  // namespace

void RunNativeEntryValidationContract(TestState& state) {
    CheckReady(state);
    CheckFailures(state);
    CheckMsrListDelegation(state);
    CheckMovSs(state);
}

}  // namespace knhv_tests
