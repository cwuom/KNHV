#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_nested_entry.h"

namespace knhv_tests {
namespace {

using namespace knhv;

struct EntryFixture {
    NestedFixture model;
    NestedEntryCoordinator owner;
    NestedEntryTicket ticket;
    bool ready;

    EntryFixture() : ready(model.Start() && model.EntryState()) {
        ready &= BindNestedEntryCoordinator(owner, model.cpu, 0xABCD, 3);
    }

    NestedResult Prepare(VmxOpcode opcode = VmxOpcode::Vmlaunch) {
        const auto instruction = NestedFixture::Instruction(opcode);
        return DispatchNestedInstructionPrepared(owner, &instruction, ticket);
    }

    Vmcs12State State() const { return model.cpu.vmcs[0].state; }
};

void CheckCommit(TestState& state) {
    EntryFixture fixture;
    const auto prepared = fixture.Prepare();
    Check(state, "native preparation leaves virtual launch state clear until hardware entry succeeds",
          fixture.ready && prepared.action == NestedAction::EnterL2 && fixture.owner.pending &&
              fixture.State() == Vmcs12State::Clear && fixture.model.cpu.l2_running == 0);
    Check(state, "physical entry preparation validates the complete frozen owner before touching hardware",
          ValidatePreparedNestedEntry(fixture.owner, fixture.ticket));
    Check(state, "a normal physical exit commits the prepared virtual launch once",
          CompleteNestedEntry(fixture.owner, fixture.ticket, NestedEntryCompletion::NormalExit, 10) &&
              fixture.State() == Vmcs12State::Launched && fixture.model.cpu.l2_running == 1 &&
              !fixture.owner.pending && !CompleteNestedEntry(fixture.owner, fixture.ticket,
                                                           NestedEntryCompletion::NormalExit, 10));
    Check(state, "a consumed entry ticket cannot authorize another physical VMCS programming operation",
          !ValidatePreparedNestedEntry(fixture.owner, fixture.ticket));
}

void CheckFailures(TestState& state) {
    bool retried = true;
    for (const auto completion : {NestedEntryCompletion::Cancelled, NestedEntryCompletion::Vmfail,
                                  NestedEntryCompletion::FailedEntry}) {
        EntryFixture fixture;
        const bool prepared = fixture.ready && fixture.Prepare().action == NestedAction::EnterL2;
        const u32 reason = completion == NestedEntryCompletion::FailedEntry ? 0x80000021U : 0;
        retried &= prepared && CompleteNestedEntry(fixture.owner, fixture.ticket, completion, reason) &&
            fixture.State() == Vmcs12State::Clear && fixture.model.cpu.l2_running == 0 &&
            fixture.Prepare().action == NestedAction::EnterL2 &&
            CompleteNestedEntry(fixture.owner, fixture.ticket, NestedEntryCompletion::Cancelled);
    }
    Check(state, "cancel, VMfail and failed VM-entry permit retrying a virtual VMLAUNCH", retried);
    EntryFixture resumed;
    const bool launched = resumed.ready && resumed.Prepare().action == NestedAction::EnterL2 &&
        CompleteNestedEntry(resumed.owner, resumed.ticket, NestedEntryCompletion::NormalExit, 10) &&
        resumed.model.Exit();
    const auto resume = resumed.Prepare(VmxOpcode::Vmresume);
    Check(state, "failed physical VMRESUME preserves the existing virtual launched state",
          launched && resume.action == NestedAction::EnterL2 &&
              CompleteNestedEntry(resumed.owner, resumed.ticket, NestedEntryCompletion::FailedEntry,
                                    0x80000022U) && resumed.State() == Vmcs12State::Launched &&
              resumed.model.cpu.l2_running == 0);
}

void CheckOwnership(TestState& state) {
    EntryFixture fixture;
    const bool prepared = fixture.ready && fixture.Prepare().action == NestedAction::EnterL2;
    const auto switchVmcs = NestedFixture::Instruction(VmxOpcode::Vmxoff);
    NestedEntryTicket overlap;
    const auto rejected = DispatchNestedInstructionPrepared(fixture.owner, &switchVmcs, overlap);
    Check(state, "pending native entry excludes other VMX operations without consuming its permit",
          prepared && rejected.status == HvStatus::Busy && fixture.owner.pending &&
              fixture.model.cpu.vmxon_active != 0 &&
              CompleteNestedEntry(fixture.owner, fixture.ticket, NestedEntryCompletion::Cancelled));
    Check(state, "an idle native entry owner is reclaimable", IsNestedEntryQuiescent(fixture.owner));
    EntryFixture foreign;
    const bool other = foreign.ready && foreign.Prepare().action == NestedAction::EnterL2;
    Check(state, "a foreign owner cannot complete another CPU's entry",
          other && !ValidatePreparedNestedEntry(foreign.owner, fixture.ticket) &&
              !CompleteNestedEntry(foreign.owner, fixture.ticket,
                                          NestedEntryCompletion::NormalExit, 10) &&
              foreign.State() == Vmcs12State::Clear && foreign.model.cpu.l2_running == 0);
}

void CheckFrozenState(TestState& state) {
    EntryFixture changed;
    const bool prepared = changed.ready && changed.Prepare().action == NestedAction::EnterL2;
    changed.model.cpu.vmcs[0].revision = 2;
    Check(state, "a corrupted VMCS12 identity cannot commit a frozen native entry",
          prepared && !ValidatePreparedNestedEntry(changed.owner, changed.ticket) &&
              !CompleteNestedEntry(changed.owner, changed.ticket,
                                             NestedEntryCompletion::NormalExit, 10) &&
              changed.owner.quarantined && !IsNestedEntryQuiescent(changed.owner) &&
              changed.model.cpu.vmcs[0].revision == 2 &&
              changed.State() == Vmcs12State::Clear);
    EntryFixture failed;
    const bool pending = failed.ready && failed.Prepare().action == NestedAction::EnterL2;
    Check(state, "failed-entry exit data cannot be accepted as proof of a normal entry",
          pending && !CompleteNestedEntry(failed.owner, failed.ticket,
                                            NestedEntryCompletion::NormalExit, 0x80000021U) &&
              failed.State() == Vmcs12State::Clear && failed.model.cpu.l2_running == 0);
    EntryFixture exhausted;
    exhausted.owner.sequence = ~u64{0};
    const auto result = exhausted.Prepare();
    Check(state, "native entry sequence exhaustion never reuses a permit",
          exhausted.ready && result.action == NestedAction::QuarantineSession &&
              exhausted.owner.quarantined && exhausted.State() == Vmcs12State::Clear);
}

void CheckPreparedExclusion(TestState& state) {
    EntryFixture fixture;
    const bool prepared = fixture.ready && fixture.Prepare().action == NestedAction::EnterL2;
    const auto switched = fixture.model.Point(VmxOpcode::Vmptrld, NestedFixture::kVmcsBOperand);
    const bool write = WriteNestedVmcsField(&fixture.model.cpu, kVmcsFieldGuestRip, 0x9000);
    u64 rip = 0;
    const bool readable = ReadNestedVmcsField(&fixture.model.cpu, kVmcsFieldGuestRip, &rip);
    Check(state, "prepared native entry blocks legacy dispatch and direct field writes on its vCPU",
          prepared && switched.status == HvStatus::Busy && !write &&
              fixture.model.cpu.current_vmcs_gpa == NestedFixture::kVmcsA &&
              readable && rip == 0x1000 &&
              CompleteNestedEntry(fixture.owner, fixture.ticket, NestedEntryCompletion::Cancelled));
    EntryFixture reused;
    const bool first = reused.ready && reused.Prepare().action == NestedAction::EnterL2 &&
        CompleteNestedEntry(reused.owner, reused.ticket, NestedEntryCompletion::Cancelled);
    const auto instruction = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
    NestedEntryTicket next;
    const auto second = DispatchNestedInstructionPrepared(reused.owner, &instruction, next);
    Check(state, "an old consumed ticket cannot finish a later entry on the same VMCS",
          first && second.action == NestedAction::EnterL2 &&
              !CompleteNestedEntry(reused.owner, reused.ticket, NestedEntryCompletion::NormalExit, 10) &&
              reused.owner.pending && CompleteNestedEntry(reused.owner, next, NestedEntryCompletion::Cancelled));
}

void CheckReinitialization(TestState& state) {
    EntryFixture fixture;
    const bool prepared = fixture.ready && fixture.Prepare().action == NestedAction::EnterL2;
    const bool refused_live = !BindNestedEntryCoordinator(fixture.owner, fixture.model.cpu, 0xABCE, 3);
    const bool cancelled = CompleteNestedEntry(fixture.owner, fixture.ticket, NestedEntryCompletion::Cancelled);
    const auto capabilities = fixture.model.cpu.capabilities;
    const auto memory = fixture.model.cpu.memory;
    const auto admission = fixture.model.cpu.admission;
    InitializeNestedVcpu(&fixture.model.cpu, &capabilities, &memory);
    fixture.model.cpu.vmxe_enabled = 1;
    const bool initialized = BindNestedAdmission(&fixture.model.cpu, &admission) &&
        fixture.model.Start() && fixture.model.EntryState();
    const bool rebound = BindNestedEntryCoordinator(fixture.owner, fixture.model.cpu, 0xABCE, 3);
    const u64 retained_sequence = fixture.owner.sequence;
    NestedEntryTicket next;
    const auto instruction = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
    const auto result = DispatchNestedInstructionPrepared(fixture.owner, &instruction, next);
    Check(state, "only a quiescent owner with a new epoch can rebind after model reinitialization",
          prepared && refused_live && cancelled && initialized && rebound && retained_sequence == 1 &&
              result.action == NestedAction::EnterL2 && next.epoch == 0xABCE && next.sequence == 2 &&
              !CompleteNestedEntry(fixture.owner, fixture.ticket, NestedEntryCompletion::NormalExit, 10) &&
              CompleteNestedEntry(fixture.owner, next, NestedEntryCompletion::Cancelled));
}

}  // namespace

void RunNestedEntryContract(TestState& state) {
    CheckCommit(state);
    CheckFailures(state);
    CheckOwnership(state);
    CheckFrozenState(state);
    CheckPreparedExclusion(state);
    CheckReinitialization(state);
}

}  // namespace knhv_tests
