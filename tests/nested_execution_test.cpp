#include "test_support.h"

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

    knhv::NestedExecutionStatus Prepare(knhv::NestedExecutionContext& context) {
        return knhv::PrepareNestedExecution(
            &vmcs12, &capabilities, &policy, &image, &ept_binding, &lease,
            &vpid_binding, &time_state, &interrupt_state, 0x12, 0x34,
            &context);
    }
};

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

}  // namespace

void RunNestedExecutionContract(TestState& state) {
    CheckLifecycle(state);
    CheckFailures(state);
    CheckGuestSnapshotMismatch(state);
    CheckControlSnapshotMismatch(state);
    CheckLateBindingFailureAndRecovery(state);
}

}  // namespace knhv_tests
