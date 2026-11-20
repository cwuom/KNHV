#include "test_support.h"

#include "knhv_ept_cpu_ack.h"
#include "knhv_nested_execution.h"

#include <cstring>

namespace knhv_tests {
namespace {

knhv::Vmcs12Model MakeVmcs12(const knhv::NestedCapabilities& capabilities) {
    knhv::Vmcs12Model model = {};
    model.size = sizeof(model);
    model.version = knhv::kVmcs02ModelVersion;
    model.revision = capabilities.vmx_revision;
    model.state = static_cast<std::uint32_t>(knhv::Vmcs12State::Active);
    model.primary_controls = knhv::kVmcs02PrimaryActivateSecondary;
    model.secondary_controls = knhv::kNestedSecondaryEnableEpt |
                               knhv::kNestedSecondaryEnableVpid;
    model.guest_cr3 = 0x2000;
    model.guest_rip = 0x100000;
    model.guest_rsp = 0x200000;
    model.guest_rflags = 2;
    model.ept_pointer = 0x5000 | 6ULL | (3ULL << 3);
    model.vpid = 1;
    return model;
}

knhv::Vmcs02Policy MakePolicy() {
    knhv::Vmcs02Policy policy = {};
    policy.size = sizeof(policy);
    policy.version = knhv::kVmcs02ModelVersion;
    policy.required_primary_controls = knhv::kVmcs02PrimaryActivateSecondary;
    policy.required_exit_controls = 1U;
    policy.required_secondary_controls = knhv::kNestedSecondaryEnableEpt;
    policy.host_cr3 = 0x7000;
    policy.host_rip = 0x300000;
    policy.host_rsp = 0x400000;
    policy.ept_pointer = 0x9000 | 6ULL | (3ULL << 3);
    policy.io_bitmap_a = 0xA000;
    policy.io_bitmap_b = 0xB000;
    policy.msr_bitmap = 0xC000;
    policy.generation = 3;
    return policy;
}

knhv::Vmcs02EptBinding MakeEptBinding(
    const knhv::Vmcs12Model& vmcs12, const knhv::Vmcs02Policy& policy) {
    knhv::Vmcs02EptBinding binding = {};
    binding.size = sizeof(binding);
    binding.version = knhv::kVmcs02EptBindingContractVersion;
    binding.generation = policy.generation;
    binding.l1_ept_pointer = vmcs12.ept_pointer;
    binding.composed_ept_pointer = policy.ept_pointer;
    binding.flags = knhv::kVmcs02EptBindingRequireMemoryTypeMatch;
    return binding;
}

knhv::VpidLease MakeLease(const knhv::Vmcs02Policy& policy) {
    knhv::VpidLease lease = {};
    lease.size = sizeof(lease);
    lease.version = knhv::kVpidContractVersion;
    lease.vpid = 7;
    lease.kind = static_cast<std::uint32_t>(knhv::VpidKind::L2);
    lease.state = static_cast<std::uint32_t>(knhv::VpidLeaseState::Active);
    lease.owner_id = 0x55;
    lease.generation = policy.generation;
    lease.allocation_sequence = 7;
    return lease;
}

void MakeExecutionInputs(
    knhv::NestedCapabilities& capabilities, knhv::Vmcs12Model& vmcs12,
    knhv::Vmcs02Policy& policy, knhv::Vmcs02EptBinding& ept_binding,
    knhv::Vmcs02Image& image, knhv::VpidLease& lease,
    knhv::Vmcs02VpidBinding& vpid_binding, knhv::NestedTimeState& time_state,
    knhv::InterruptState& interrupt_state) {
    knhv::InitializeNestedCapabilities(&capabilities);
    vmcs12 = MakeVmcs12(capabilities);
    policy = MakePolicy();
    ept_binding = MakeEptBinding(vmcs12, policy);
    knhv::BuildVmcs02ModelWithEpt(&vmcs12, &capabilities, &policy,
                                  &ept_binding, &image);
    lease = MakeLease(policy);
    knhv::BindVmcs02Vpid(&vmcs12, &lease, &capabilities, &vpid_binding);
    knhv::InitializeNestedTimeState(policy.generation, &time_state);
    interrupt_state = {};
    interrupt_state.size = sizeof(interrupt_state);
    interrupt_state.version = knhv::kInterruptContractVersion;
    interrupt_state.generation = policy.generation;
    interrupt_state.next_sequence = 1;
}

void CheckLifecycle(TestState& state) {
    knhv::NestedCapabilities capabilities = {};
    knhv::Vmcs12Model vmcs12 = {};
    knhv::Vmcs02Policy policy = {};
    knhv::Vmcs02EptBinding ept_binding = {};
    knhv::Vmcs02Image image = {};
    knhv::VpidLease lease = {};
    knhv::Vmcs02VpidBinding vpid_binding = {};
    knhv::NestedTimeState time_state = {};
    knhv::InterruptState interrupt_state = {};
    MakeExecutionInputs(capabilities, vmcs12, policy, ept_binding, image, lease,
                        vpid_binding, time_state, interrupt_state);

    knhv::NestedExecutionContext context = {};
    Check(state, "nested execution preparation binds all generations",
          knhv::PrepareNestedExecution(
              &vmcs12, &capabilities, &policy, &image, &ept_binding, &lease,
              &vpid_binding, &time_state, &interrupt_state, 0x12, 0x34,
              &context) == knhv::NestedExecutionStatus::Success &&
              knhv::IsNestedExecutionContextValid(&context) &&
              context.state == static_cast<std::uint32_t>(
                                   knhv::NestedExecutionState::Prepared) &&
              context.ept_generation == policy.generation &&
              context.vpid_generation == policy.generation);
    Check(state, "nested execution enters only from prepared state",
          knhv::BeginNestedExecution(&context, policy.generation) ==
              knhv::NestedExecutionStatus::Success &&
              context.state == static_cast<std::uint32_t>(
                                   knhv::NestedExecutionState::Running));
    Check(state, "nested execution records a bounded exit packet",
          knhv::RecordNestedExecutionExit(&context, policy.generation, 48, 9,
                                           0xAA) ==
              knhv::NestedExecutionStatus::Success &&
              context.state == static_cast<std::uint32_t>(
                                   knhv::NestedExecutionState::ExitPending) &&
              context.pending_exit_reason == 48 &&
              context.pending_exit_sequence == 9);
    Check(state, "nested execution resumes after consuming an exit",
          knhv::ResumeNestedExecution(&context, policy.generation) ==
              knhv::NestedExecutionStatus::Success &&
              context.state == static_cast<std::uint32_t>(
                                   knhv::NestedExecutionState::Running) &&
              context.pending_exit_sequence == 0);
    Check(state, "nested execution quarantines a live context",
          knhv::QuarantineNestedExecution(&context, policy.generation) ==
              knhv::NestedExecutionStatus::Success &&
              context.state == static_cast<std::uint32_t>(
                                   knhv::NestedExecutionState::Quarantined));
    Check(state, "quarantined execution cannot be resumed",
          knhv::ResumeNestedExecution(&context, policy.generation) ==
              knhv::NestedExecutionStatus::QuarantineRequired);
}

void CheckFailures(TestState& state) {
    knhv::NestedCapabilities capabilities = {};
    knhv::Vmcs12Model vmcs12 = {};
    knhv::Vmcs02Policy policy = {};
    knhv::Vmcs02EptBinding ept_binding = {};
    knhv::Vmcs02Image image = {};
    knhv::VpidLease lease = {};
    knhv::Vmcs02VpidBinding vpid_binding = {};
    knhv::NestedTimeState time_state = {};
    knhv::InterruptState interrupt_state = {};
    MakeExecutionInputs(capabilities, vmcs12, policy, ept_binding, image, lease,
                        vpid_binding, time_state, interrupt_state);
    knhv::NestedExecutionContext context = {};
    time_state.generation++;
    Check(state, "nested execution rejects stale time state",
          knhv::PrepareNestedExecution(
              &vmcs12, &capabilities, &policy, &image, &ept_binding, &lease,
              &vpid_binding, &time_state, &interrupt_state, 0x12, 0x34,
              &context) == knhv::NestedExecutionStatus::InvalidParameter &&
              context.state == static_cast<std::uint32_t>(
                                   knhv::NestedExecutionState::Empty));

    MakeExecutionInputs(capabilities, vmcs12, policy, ept_binding, image, lease,
                        vpid_binding, time_state, interrupt_state);
    Check(state, "nested execution rejects stale lifecycle generations",
          knhv::PrepareNestedExecution(
              &vmcs12, &capabilities, &policy, &image, &ept_binding, &lease,
              &vpid_binding, &time_state, &interrupt_state, 0x12, 0x34,
              &context) == knhv::NestedExecutionStatus::Success &&
              knhv::BeginNestedExecution(&context, policy.generation + 1) ==
                  knhv::NestedExecutionStatus::GenerationMismatch);
    Check(state, "nested execution rejects duplicate exit sequences",
          knhv::BeginNestedExecution(&context, policy.generation) ==
              knhv::NestedExecutionStatus::Success &&
              knhv::RecordNestedExecutionExit(&context, policy.generation, 48,
                                               0, 0) ==
                  knhv::NestedExecutionStatus::InvalidParameter);
}

struct ExecutionEptFixture;

struct ExecutionFixture {
    knhv::NestedCapabilities capabilities = {};
    knhv::Vmcs12Model vmcs12 = {};
    knhv::Vmcs02Policy policy = {};
    knhv::Vmcs02EptBinding ept_binding = {};
    knhv::Vmcs02Image image = {};
    knhv::VpidLease lease = {};
    knhv::Vmcs02VpidBinding vpid_binding = {};
    knhv::NestedTimeState time_state = {};
    knhv::InterruptState interrupt_state = {};

    ExecutionFixture() {
        MakeExecutionInputs(capabilities, vmcs12, policy, ept_binding, image,
                            lease, vpid_binding, time_state, interrupt_state);
    }

    knhv::NestedExecutionStatus Prepare(knhv::NestedExecutionContext& context, bool with_vpid = true) {
        if (!with_vpid) {
            vmcs12.secondary_controls &= ~knhv::kNestedSecondaryEnableVpid;
            vmcs12.vpid = 0;
            if (knhv::BuildVmcs02ModelWithEpt(&vmcs12, &capabilities, &policy,
                                              &ept_binding, &image) != knhv::Vmcs02BuildStatus::Success) {
                return knhv::NestedExecutionStatus::InvalidParameter;
            }
        }
        return knhv::PrepareNestedExecution(
            &vmcs12, &capabilities, &policy, &image, &ept_binding, with_vpid ? &lease : nullptr,
            with_vpid ? &vpid_binding : nullptr, &time_state, &interrupt_state, 0x12, 0x34,
            &context);
    }

    knhv::NestedVpidExecutionInputs VpidInputs() const {
        return {vmcs12, capabilities, policy, image, &ept_binding, vpid_binding,
                time_state, interrupt_state, 0x12, 0x34, 7, 2};
    }

    bool PrepareVpid(knhv::NestedExecutionTracker& tracker, knhv::VpidResidency& residency,
                      ExecutionEptFixture& root);
};

struct ExecutionEptFixture {
    knhv::EptGeneration current;
    knhv::EptExecutionBinding binding;
    knhv::EptInvalidationUpdate update;
    knhv::EptGenerationRundown rundown;

    explicit ExecutionEptFixture(const ExecutionFixture& fixture)
        : current{sizeof(current), knhv::kEptContractVersion, fixture.policy.generation,
                  fixture.policy.generation - 1U,
                  static_cast<knhv::u32>(knhv::EptGenerationState::Active), 1, 1, 0},
          binding{fixture.lease.owner_id, 1, current.generation,
                  fixture.ept_binding.composed_ept_pointer} {}

    bool Track() {
        return update.TrackExecutableGeneration(current, rundown, binding);
    }
};

bool ExecutionFixture::PrepareVpid(knhv::NestedExecutionTracker& tracker,
                                   knhv::VpidResidency& residency, ExecutionEptFixture& root) {
    return residency.Bind(lease) && root.Track() &&
        tracker.PrepareVpid(VpidInputs(), lease, residency, root.rundown, root.binding) ==
            knhv::NestedExecutionStatus::Success;
}

bool HasOnlyContextHeader(const knhv::NestedExecutionContext& context) {
    knhv::NestedExecutionContext expected = {};
    expected.size = sizeof(expected);
    expected.version = knhv::kNestedExecutionContractVersion;
    return std::memcmp(&context, &expected, sizeof(expected)) == 0;
}

void CheckGuestSnapshotMismatch(TestState& state) {
    ExecutionFixture fixture;
    knhv::NestedExecutionContext context = {};
    const bool prepared = fixture.Prepare(context) ==
                          knhv::NestedExecutionStatus::Success;
    fixture.vmcs12.guest_rip = 0x101000;
    Check(state, "nested execution rejects a changed guest RIP at the same generation",
          prepared &&
              fixture.Prepare(context) ==
                  knhv::NestedExecutionStatus::InvalidParameter &&
              HasOnlyContextHeader(context));
}

void CheckControlSnapshotMismatch(TestState& state) {
    ExecutionFixture fixture;
    knhv::NestedExecutionContext context = {};
    const bool prepared = fixture.Prepare(context) ==
                          knhv::NestedExecutionStatus::Success;
    fixture.vmcs12.exception_bitmap = 1U << 14;
    Check(state, "nested execution rejects a changed exception bitmap at the same generation",
          prepared &&
              fixture.Prepare(context) ==
                  knhv::NestedExecutionStatus::InvalidParameter &&
              HasOnlyContextHeader(context));
}

void CheckLateBindingFailureAndRecovery(TestState& state) {
    ExecutionFixture fixture;
    knhv::NestedExecutionContext context = {};
    const bool prepared = fixture.Prepare(context) ==
                          knhv::NestedExecutionStatus::Success;
    fixture.vpid_binding.generation = fixture.policy.generation + 1;
    Check(state, "nested execution late VPID failure clears prior and staged bindings",
          prepared &&
              fixture.Prepare(context) ==
                  knhv::NestedExecutionStatus::InvalidParameter &&
              HasOnlyContextHeader(context) &&
              (context.flags & knhv::kNestedExecutionFlagEptBound) == 0 &&
              context.ept_generation == 0);
    Check(state, "nested execution cannot start after a failed preparation",
          knhv::BeginNestedExecution(&context, fixture.policy.generation) !=
              knhv::NestedExecutionStatus::Success);

    fixture.vpid_binding.generation = fixture.policy.generation;
    Check(state, "nested execution reuses a failed context after restoring its binding",
          fixture.Prepare(context) == knhv::NestedExecutionStatus::Success &&
              context.state == static_cast<knhv::u32>(
                                   knhv::NestedExecutionState::Prepared) &&
              context.ept_generation == fixture.policy.generation &&
              context.vpid_generation == fixture.policy.generation &&
              knhv::BeginNestedExecution(&context,
                                          fixture.policy.generation) ==
                  knhv::NestedExecutionStatus::Success &&
              context.state == static_cast<knhv::u32>(
                                   knhv::NestedExecutionState::Running) &&
              knhv::IsNestedExecutionContextValid(&context));
}

knhv::NestedExitPacketV2 MakeExecutionExit(const knhv::NestedExecutionContext& context,
                                           knhv::ExitReason reason) {
    knhv::NestedExitPacketV2 packet = {};
    packet.size = sizeof(packet);
    packet.version = knhv::kNestedExitPacketVersion;
    packet.l0_generation = 7U;
    packet.l1_generation = context.generation;
    packet.vcpu_id = 2U;
    packet.vmcs12_id = context.vmcs12_id;
    packet.vmcs02_id = context.vmcs02_id;
    packet.basic_reason = static_cast<knhv::u32>(reason);
    packet.guest_rip = 0x1000;
    packet.guest_rflags = 2U;
    return packet;
}

knhv::ExitPolicy MakeExecutionExitPolicy(knhv::u64 generation) {
    knhv::ExitPolicy policy = {};
    policy.size = sizeof(policy);
    policy.version = knhv::kExitContractVersion;
    policy.level = 1U;
    policy.flags = knhv::kExitPolicyReflectEpt;
    policy.allowed_classes = knhv::kExitClassMemory | knhv::kExitClassGuestState;
    policy.max_instruction_length = knhv::kExitMaxInstructionLength;
    policy.generation = generation;
    return policy;
}

void CheckTrackedExitSequence(TestState& state) {
    using knhv::NestedExecutionStatus;
    ExecutionFixture fixture;
    knhv::NestedExecutionContext prepared = {};
    knhv::NestedExecutionTracker execution;
    Check(state, "tracked exits start from a prepared software lifetime",
          fixture.Prepare(prepared, false) == NestedExecutionStatus::Success &&
              execution.Initialize(prepared, 7, 2, 52, 48) &&
              execution.Begin() == NestedExecutionStatus::Success);
    const auto packet = MakeExecutionExit(prepared, knhv::ExitReason::ExternalInterrupt);
    const auto policy = MakeExecutionExitPolicy(prepared.generation);
    auto foreign = packet;
    foreign.l0_generation++;
    Check(state, "tracked exits reject a foreign physical generation",
          execution.Record(foreign, policy, 9) == NestedExecutionStatus::GenerationMismatch &&
              execution.Context().pending_exit_sequence == 0);
    foreign = packet;
    foreign.vcpu_id++;
    Check(state, "tracked exits reject a foreign vCPU",
          execution.Record(foreign, policy, 9) == NestedExecutionStatus::GenerationMismatch &&
              execution.Context().pending_exit_sequence == 0);
    foreign = packet;
    foreign.vmcs02_id++;
    Check(state, "tracked exits reject another VMCS02 at the same generation",
          execution.Record(foreign, policy, 9) == NestedExecutionStatus::GenerationMismatch &&
              execution.Context().pending_exit_sequence == 0);
    Check(state, "tracked exits admit a valid packet after identity failures",
          execution.Record(packet, policy, 9) == NestedExecutionStatus::Success &&
              execution.Context().pending_exit_sequence == 9);
    const auto* decision = execution.PendingDecision();
    Check(state, "locally handled exits expose their resume decision",
          decision != nullptr &&
              decision->action == static_cast<knhv::u32>(knhv::ExitAction::ResumeGuest) &&
              execution.CompleteReflection(9) == NestedExecutionStatus::StateConflict &&
              execution.Context().pending_exit_sequence == 9);
    Check(state, "tracked resume requires the pending exit sequence",
          execution.Resume(8) == NestedExecutionStatus::StateConflict &&
              execution.Context().pending_exit_sequence == 9 &&
              execution.Resume(9) == NestedExecutionStatus::Success);
    Check(state, "tracked exits reject replay and disorder after consumption",
          execution.Record(packet, policy, 9) == NestedExecutionStatus::StateConflict &&
              execution.Record(packet, policy, 8) == NestedExecutionStatus::StateConflict &&
              !execution.Initialize(prepared, 7, 2, 52, 48) &&
              execution.Context().pending_exit_sequence == 0);
    Check(state, "tracked exits consume a fresh sequence only once",
          execution.Record(packet, policy, 10) == NestedExecutionStatus::Success &&
              execution.Resume(9) == NestedExecutionStatus::StateConflict &&
              execution.Resume(10) == NestedExecutionStatus::Success &&
              execution.Resume(10) == NestedExecutionStatus::StateConflict);
    Check(state, "tracked exit sequence exhaustion cannot wrap",
          execution.Record(packet, policy, ~0ULL) == NestedExecutionStatus::Success &&
              execution.Resume(~0ULL) == NestedExecutionStatus::Success &&
              execution.Record(packet, policy, 1) == NestedExecutionStatus::StateConflict);
}

void CheckExecutionDuringEptDrain(TestState& state) {
    using namespace knhv;
    ExecutionFixture fixture;
    ExecutionEptFixture root(fixture);
    NestedExecutionTracker tracker;
    VpidResidency residency;
    VpidCpuReference reference;
    EptGenerationReference ept_reference;
    const bool ready = fixture.PrepareVpid(tracker, residency, root) &&
        root.rundown.BeginReplacementDrain();
    Check(state, "prepared execution cannot enter while its EPT root is draining",
          ready && tracker.BeginOnCpu(0, reference, ept_reference) ==
                       NestedExecutionStatus::StateConflict &&
              tracker.Context().state == static_cast<u32>(NestedExecutionState::Prepared));
    u64 targets = ~0ULL;
    Check(state, "an EPT entry refusal leaves VPID CPU residency untouched",
          ready && residency.BeginDrain(fixture.lease) &&
              residency.GetRetirementTargets(fixture.lease, targets) && targets == 0);
}

void CheckRetiredVpidCannotStartPreparedExecution(TestState& state) {
    using namespace knhv;
    ExecutionFixture fixture;
    ExecutionEptFixture root(fixture);
    NestedExecutionTracker tracker;
    NestedExecutionTracker detached;
    VpidResidency residency;
    VpidCpuReference reference;
    EptGenerationReference ept_reference;
    auto another = fixture.lease;
    ++another.owner_id;
    VpidResidency unrelated;
    Check(state, "VPID execution preparation rejects a different owner of the same number",
          unrelated.Bind(another) &&
              tracker.PrepareVpid(fixture.VpidInputs(), another, unrelated,
                                  root.rundown, root.binding) ==
                  NestedExecutionStatus::InvalidParameter);
    const bool ready = fixture.PrepareVpid(tracker, residency, root);
    Check(state, "a copied prepared VPID context cannot be initialized without its original binding",
          ready && !detached.Initialize(tracker.Context(), 7, 2, 52, 48));
    const bool retired = ready &&
        BeginVpidRetire(&fixture.lease, fixture.lease.generation);
    Check(state, "prepared execution cannot enter after the VPID lease starts retirement",
          retired && tracker.Begin() == NestedExecutionStatus::StateConflict &&
              tracker.BeginOnCpu(0, reference, ept_reference) ==
                  NestedExecutionStatus::StateConflict &&
              tracker.Context().state == static_cast<u32>(NestedExecutionState::Prepared));
}

void CheckVpidExecutionReferences(TestState& state) {
    using namespace knhv;
    ExecutionFixture fixture;
    ExecutionEptFixture root(fixture);
    NestedExecutionTracker tracker;
    VpidResidency residency;
    VpidCpuReference first;
    VpidCpuReference second;
    EptGenerationReference first_ept;
    EptGenerationReference second_ept;
    const bool ready = fixture.PrepareVpid(tracker, residency, root);
    const auto prepared = tracker.Context();
    Check(state, "a VPID-bound execution requires an owning CPU and reference at entry",
          ready && tracker.Begin() == NestedExecutionStatus::StateConflict &&
              tracker.BeginOnCpu(2, first) == NestedExecutionStatus::StateConflict &&
              tracker.BeginOnCpu(2, first, first_ept) == NestedExecutionStatus::Success);

    const auto policy = MakeExecutionExitPolicy(prepared.generation);
    const auto exit = MakeExecutionExit(prepared, ExitReason::ExternalInterrupt);
    auto foreign = exit;
    ++foreign.vcpu_id;
    Check(state, "wrong CPU and foreign exits retain the current VPID use",
          tracker.Record(exit, policy, 9) == NestedExecutionStatus::StateConflict &&
              tracker.RecordOnCpu(exit, policy, 9, 4, first) == NestedExecutionStatus::StateConflict &&
              tracker.RecordOnCpu(foreign, policy, 9, 2, first) == NestedExecutionStatus::GenerationMismatch &&
              tracker.RecordOnCpu(exit, policy, 9, 2, first) == NestedExecutionStatus::Success);
    Check(state, "VPID-bound resume requires a fresh use and preserves a rejected pending exit",
          tracker.Resume(9) == NestedExecutionStatus::StateConflict &&
              tracker.ResumeOnCpu(9, 4, first, second_ept) == NestedExecutionStatus::StateConflict &&
              tracker.Context().pending_exit_sequence == 9 &&
              tracker.ResumeOnCpu(9, 4, second, second_ept) == NestedExecutionStatus::StateConflict);
    EptGenerationReference renewed_ept;
    Check(state, "a failed VPID acquisition returns EPT use and requires a fresh reference",
          tracker.ResumeOnCpu(9, 4, second, renewed_ept) == NestedExecutionStatus::Success);
    Check(state, "an old reference cannot release a new CPU use even with a higher exit sequence",
          tracker.RecordOnCpu(exit, policy, 10, 4, first) == NestedExecutionStatus::StateConflict &&
              tracker.Context().state == static_cast<u32>(NestedExecutionState::Running));

    auto denied = MakeExecutionExit(prepared, ExitReason::EptViolation);
    denied.flags = kNestedExitPacketFlagHostOwned;
    u64 targets = 0;
    const u32 ept_cpus[] = {2, 4};
    const EptInvalidationIdentity retirement{fixture.lease.owner_id, root.binding.binding_epoch,
        1, 1, EptInvalidationScope::EptContext};
    Check(state, "quarantined exit cannot clear current VPID use without CPU quiescence",
          residency.BeginDrain(fixture.lease) &&
              tracker.RecordOnCpu(denied, policy, 10, 4, second) == NestedExecutionStatus::QuarantineRequired &&
              !residency.GetRetirementTargets(fixture.lease, targets) &&
              root.rundown.BeginDrain() &&
              !root.update.BeginRetirement(root.current, retirement, ept_cpus, 2) &&
              tracker.ConfirmVpidQuiescent(4, first) == NestedExecutionStatus::StateConflict &&
              tracker.ConfirmVpidQuiescent(4, second) == NestedExecutionStatus::Success &&
              residency.GetRetirementTargets(fixture.lease, targets) && targets == 0x14 &&
              root.update.BeginRetirement(root.current, retirement, ept_cpus, 2));
}

void CheckVpidResumeDuringDrain(TestState& state) {
    using namespace knhv;
    ExecutionFixture fixture;
    ExecutionEptFixture root(fixture);
    NestedExecutionTracker tracker;
    VpidResidency residency;
    VpidCpuReference first;
    VpidCpuReference renewed;
    EptGenerationReference first_ept;
    EptGenerationReference renewed_ept;
    const bool ready = fixture.PrepareVpid(tracker, residency, root) &&
        tracker.BeginOnCpu(2, first, first_ept) == NestedExecutionStatus::Success;
    const auto prepared = tracker.Context();
    const auto policy = MakeExecutionExitPolicy(prepared.generation);
    const auto exit = MakeExecutionExit(prepared, ExitReason::ExternalInterrupt);
    Check(state, "a VPID drain prevents resuming a pending exit without consuming it",
          ready && tracker.RecordOnCpu(exit, policy, 9, 2, first) == NestedExecutionStatus::Success &&
              residency.BeginDrain(fixture.lease) &&
              tracker.ResumeOnCpu(9, 4, renewed, renewed_ept) == NestedExecutionStatus::StateConflict &&
              tracker.Context().pending_exit_sequence == 9 && tracker.PendingPacket() != nullptr);
    const u32 ept_cpus[] = {2};
    const EptInvalidationIdentity retirement{fixture.lease.owner_id, root.binding.binding_epoch,
        1, 1, EptInvalidationScope::EptContext};
    Check(state, "a VPID resume refusal does not leave an EPT execution reference pinned",
          ready && root.rundown.BeginDrain() &&
              root.update.BeginRetirement(root.current, retirement, ept_cpus, 1));
}

void CheckVpidEptPreparationBoundary(TestState& state) {
    using namespace knhv;
    ExecutionFixture fixture;
    ExecutionEptFixture root(fixture);
    NestedExecutionTracker tracker;
    VpidResidency residency;
    const bool ready = residency.Bind(fixture.lease) && root.Track();
    Check(state, "EPT-bound VPID preparation rejects the legacy entry without a root",
          ready && tracker.PrepareVpid(fixture.VpidInputs(), fixture.lease, residency) ==
                       NestedExecutionStatus::InvalidParameter && tracker.Context().generation == 0);
    auto wrong = root.binding;
    ++wrong.binding_epoch;
    Check(state, "joint preparation rejects an unrelated EPT root lifetime",
          ready && tracker.PrepareVpid(fixture.VpidInputs(), fixture.lease, residency,
                                      root.rundown, wrong) == NestedExecutionStatus::InvalidParameter &&
              tracker.Context().generation == 0);
    fixture.vmcs12.secondary_controls &= ~kNestedSecondaryEnableEpt;
    fixture.vmcs12.ept_pointer = 0;
    const bool image_ready = BuildVmcs02Model(&fixture.vmcs12, &fixture.capabilities,
        &fixture.policy, &fixture.image) == Vmcs02BuildStatus::Success;
    auto inputs = fixture.VpidInputs();
    inputs.ept_binding = nullptr;
    VpidCpuReference reference;
    EptGenerationReference unnecessary;
    Check(state, "a guest without EPT retains the VPID-only lifecycle",
          ready && image_ready && tracker.PrepareVpid(inputs, fixture.lease, residency) ==
              NestedExecutionStatus::Success &&
              (tracker.Context().flags & kNestedExecutionFlagEptBound) == 0 &&
              tracker.BeginOnCpu(2, reference, unnecessary) == NestedExecutionStatus::StateConflict &&
              tracker.BeginOnCpu(2, reference) == NestedExecutionStatus::Success &&
              tracker.ConfirmVpidQuiescent(2, reference) == NestedExecutionStatus::Success);
}

void CheckTrackedEventPacket(TestState& state) {
    using knhv::NestedExecutionStatus;
    ExecutionFixture fixture;
    knhv::NestedExecutionContext prepared = {};
    knhv::NestedExecutionTracker execution;
    Check(state, "running execution has no pending packet before an exit",
          fixture.Prepare(prepared, false) == NestedExecutionStatus::Success &&
              execution.Initialize(prepared, 7, 2, 52, 48) &&
              execution.Begin() == NestedExecutionStatus::Success &&
              execution.PendingPacket() == nullptr);
    auto packet = MakeExecutionExit(prepared, knhv::ExitReason::ExceptionOrNmi);
    const auto policy = MakeExecutionExitPolicy(prepared.generation);
    packet.flags = knhv::kNestedExitPacketFlagHasInterruption |
                   knhv::kNestedExitPacketFlagHasIdtVectoring;
    packet.interruption_info = (1U << 31U) | (3U << 8U) | 14U;
    packet.interruption_error_code = 5;
    packet.idt_vectoring_info = (1U << 31U) | (1U << 11U) | (3U << 8U) | 13U;
    Check(state, "rejected events leave no pending packet and sequence reusable",
          execution.Record(packet, policy, 10) == NestedExecutionStatus::InvalidParameter &&
              execution.PendingPacket() == nullptr);
    packet.interruption_info |= 1U << 11U;
    packet.size += 8;
    Check(state, "tracked execution records an exit with both event fields",
          execution.Record(packet, policy, 10) == NestedExecutionStatus::Success);
    const auto recorded = packet;
    packet.interruption_error_code = 1;
    Check(state, "a pending event rejects both replacement and the wrong resume",
          execution.Record(packet, policy, 11) == NestedExecutionStatus::StateConflict &&
              execution.Resume(9) == NestedExecutionStatus::StateConflict);
    const auto* pending = execution.PendingPacket();
    Check(state, "pending packet owns the known V2 fields until consumption",
          pending != nullptr && pending->size == sizeof(*pending) &&
              pending->flags == recorded.flags &&
              pending->interruption_info == recorded.interruption_info &&
              pending->interruption_error_code == recorded.interruption_error_code &&
              pending->idt_vectoring_info == recorded.idt_vectoring_info &&
              pending->idt_vectoring_error_code == recorded.idt_vectoring_error_code);
    Check(state, "consuming the matching sequence clears pending metadata",
          execution.Resume(10) == NestedExecutionStatus::Success &&
              execution.PendingPacket() == nullptr &&
              execution.PendingDecision() == nullptr);
    const auto next = MakeExecutionExit(prepared, knhv::ExitReason::EptViolation);
    const auto status = execution.Record(next, policy, 11);
    pending = execution.PendingPacket();
    Check(state, "the next exit starts with its own event fields",
          status == NestedExecutionStatus::Success && pending != nullptr &&
              pending->flags == 0 && pending->interruption_info == 0 &&
              pending->idt_vectoring_info == 0);
}

void CheckTrackedReflection(TestState& state) {
    using knhv::NestedExecutionStatus;
    using knhv::NestedExecutionState;
    ExecutionFixture fixture;
    knhv::NestedExecutionContext prepared = {};
    knhv::NestedExecutionTracker execution;
    const bool running = fixture.Prepare(prepared, false) == NestedExecutionStatus::Success &&
        execution.Initialize(prepared, 7, 2, 52, 48) &&
        execution.Begin() == NestedExecutionStatus::Success;
    auto packet = MakeExecutionExit(prepared, knhv::ExitReason::EptViolation);
    packet.qualification = 1U;
    const auto policy = MakeExecutionExitPolicy(prepared.generation);
    const auto recorded = execution.Record(packet, policy, 6);
    const auto* decision = execution.PendingDecision();
    Check(state, "EPT exit retains the policy decision for reflection",
          running && recorded == NestedExecutionStatus::Success &&
              decision != nullptr && decision->reason == packet.basic_reason &&
              decision->generation == prepared.generation &&
              decision->action == static_cast<knhv::u32>(knhv::ExitAction::ReflectToL1));
    Check(state, "direct resume cannot consume an exit destined for L1",
          execution.Resume(6) == NestedExecutionStatus::StateConflict &&
              execution.Context().pending_exit_sequence == 6 &&
              execution.PendingPacket() != nullptr);
    Check(state, "an incorrect reflection sequence retains both snapshots",
          execution.CompleteReflection(5) == NestedExecutionStatus::StateConflict &&
              execution.PendingPacket() != nullptr &&
              execution.PendingPacket()->qualification == packet.qualification &&
              execution.PendingDecision() != nullptr);
    Check(state, "reflection completion ends the prepared lifetime",
          execution.CompleteReflection(6) == NestedExecutionStatus::Success &&
              execution.Context().state == static_cast<knhv::u32>(NestedExecutionState::ReflectedToL1) &&
              knhv::IsNestedExecutionContextValid(&execution.Context()) &&
              execution.PendingPacket() == nullptr && execution.PendingDecision() == nullptr);
    Check(state, "a reflected lifetime rejects replay and entry with its old bindings",
          execution.CompleteReflection(6) == NestedExecutionStatus::StateConflict &&
              execution.Resume(6) == NestedExecutionStatus::StateConflict &&
              execution.Begin() == NestedExecutionStatus::StateConflict &&
              execution.Record(packet, policy, 7) == NestedExecutionStatus::StateConflict &&
              !execution.Initialize(prepared, 7, 2, 52, 48));
    auto stale = execution.Context();
    stale.pending_exit_sequence = 6;
    Check(state, "a reflected context rejects a stale pending sequence",
          execution.Context().state == static_cast<knhv::u32>(NestedExecutionState::ReflectedToL1) &&
              !knhv::IsNestedExecutionContextValid(&stale));
}

void CheckTrackedFailedEntry(TestState& state) {
    using knhv::ExitReason;
    using knhv::NestedExecutionStatus;
    ExecutionFixture fixture;
    knhv::NestedExecutionContext prepared = {};
    const bool prepared_ok = fixture.Prepare(prepared, false) == NestedExecutionStatus::Success;
    const auto policy = MakeExecutionExitPolicy(prepared.generation);

    for (const auto reason : {ExitReason::InvalidGuestState, ExitReason::MsrLoading,
                              ExitReason::MachineCheck}) {
        knhv::NestedExecutionTracker execution;
        const bool began = prepared_ok && execution.Initialize(prepared, 7, 2, 52, 48) &&
                           execution.Begin() == NestedExecutionStatus::Success;
        auto packet = MakeExecutionExit(prepared, reason);
        packet.qualification = 4;
        Check(state, "tracked exits reject a failed-entry reason without its flag",
              began && execution.Record(packet, policy, 11) ==
                           NestedExecutionStatus::InvalidParameter &&
                  execution.EntryFailure().sequence == 0);
        packet.flags = knhv::kNestedExitPacketFlagEntryFailure;
        Check(state, "tracked exits preserve failed-entry evidence before quarantine",
              began && execution.Record(packet, policy, 11) ==
                           NestedExecutionStatus::QuarantineRequired &&
                  execution.EntryFailure().raw_reason ==
                      (static_cast<knhv::u32>(reason) | (1U << 31)) &&
                  execution.EntryFailure().sequence == 11 &&
                  execution.EntryFailure().qualification == 4 &&
                  execution.Context().pending_exit_sequence == 0 &&
                  execution.PendingPacket() == nullptr &&
                  execution.Resume(11) == NestedExecutionStatus::QuarantineRequired &&
                  execution.Begin() == NestedExecutionStatus::QuarantineRequired);
    }

    knhv::NestedExecutionTracker isolated;
    const bool began = prepared_ok && isolated.Initialize(prepared, 7, 2, 52, 48) &&
                       isolated.Begin() == NestedExecutionStatus::Success;
    auto denied = MakeExecutionExit(prepared, ExitReason::EptViolation);
    denied.flags = knhv::kNestedExitPacketFlagHostOwned;
    Check(state, "tracked host-owned EPT exit leaves no resumable record",
          began && isolated.Record(denied, policy, 12) ==
                       NestedExecutionStatus::QuarantineRequired &&
              isolated.Context().pending_exit_sequence == 0 &&
              isolated.PendingPacket() == nullptr &&
              isolated.PendingDecision() == nullptr &&
              isolated.EntryFailure().sequence == 0 &&
              isolated.Resume(12) == NestedExecutionStatus::QuarantineRequired &&
              isolated.CompleteReflection(12) == NestedExecutionStatus::QuarantineRequired);
}

}  // namespace

void RunNestedExecutionContract(TestState& state) {
    CheckLifecycle(state);
    CheckFailures(state);
    CheckGuestSnapshotMismatch(state);
    CheckControlSnapshotMismatch(state);
    CheckLateBindingFailureAndRecovery(state);
    CheckTrackedExitSequence(state);
    CheckRetiredVpidCannotStartPreparedExecution(state);
    CheckExecutionDuringEptDrain(state);
    CheckVpidExecutionReferences(state);
    CheckVpidResumeDuringDrain(state);
    CheckVpidEptPreparationBoundary(state);
    CheckTrackedEventPacket(state);
    CheckTrackedReflection(state);
    CheckTrackedFailedEntry(state);
}

}  // namespace knhv_tests
