#include "test_support.h"
#include "nested_test_fixture.h"

#include "knhv_nested_execution.h"
#include "knhv_synthetic_exit.h"
#include "knhv_vmx_arch.h"

namespace knhv_tests {
namespace {

using knhv::NestedExecutionStatus;
using knhv::u64;

constexpr u64 kOwnerEpoch = 17;
constexpr u64 kL0Generation = 7;
constexpr u64 kVmcs02Id = 0x100;
constexpr u64 kSequence = 19;

bool PrepareEntry(NestedFixture& fixture, u64 owner_epoch) {
    knhv::NestedAdmissionDecision admission = {};
    return knhv::BuildSyntheticNestedAdmission(owner_epoch, &admission) &&
           knhv::BindNestedAdmission(&fixture.cpu, &admission) && fixture.Start() &&
           fixture.EntryState();
}

bool Launch(NestedFixture& fixture, u64 owner_epoch) {
    return PrepareEntry(fixture, owner_epoch) &&
           fixture.Run(knhv::VmxOpcode::Vmlaunch).action == knhv::NestedAction::EnterL2;
}

bool Prepare(const NestedFixture& fixture, knhv::NestedExecutionContext& context) {
    const auto& cpu = fixture.cpu;
    knhv::Vmcs12Model vmcs = {};
    if (!knhv::ReadVmcs12Model(&cpu, &cpu.vmcs[0], &vmcs)) return false;

    knhv::Vmcs02Policy policy = {};
    policy.size = sizeof(policy);
    policy.version = knhv::kVmcs02ModelVersion;
    policy.generation = cpu.generation;
    policy.host_cr3 = 0x9000;
    policy.host_rsp = 0x300000;
    policy.host_rip = 0x400000;
    policy.ept_pointer = 0xA01E;
    knhv::Vmcs02EptBinding ept = {};
    ept.size = sizeof(ept);
    ept.version = knhv::kVmcs02EptBindingContractVersion;
    ept.generation = policy.generation;
    ept.l1_ept_pointer = vmcs.ept_pointer;
    ept.composed_ept_pointer = policy.ept_pointer;
    ept.flags = knhv::kVmcs02EptBindingRequireMemoryTypeMatch;
    knhv::Vmcs02Image image = {};
    if (knhv::BuildVmcs02ModelWithEpt(&vmcs, &cpu.capabilities, &policy, &ept, &image) !=
        knhv::Vmcs02BuildStatus::Success) return false;

    knhv::NestedTimeState time = {};
    knhv::InitializeNestedTimeState(policy.generation, &time);
    knhv::InterruptState interrupt = {};
    interrupt.size = sizeof(interrupt);
    interrupt.version = knhv::kInterruptContractVersion;
    interrupt.generation = policy.generation;
    interrupt.next_sequence = 1;
    return knhv::PrepareNestedExecution(&vmcs, &cpu.capabilities, &policy, &image,
        &ept, nullptr, nullptr, &time, &interrupt, cpu.current_vmcs_gpa, kVmcs02Id,
        &context) == NestedExecutionStatus::Success;
}

knhv::ExitPolicy ReflectionPolicy(const knhv::NestedExecutionContext& context) {
    knhv::ExitPolicy policy = {};
    policy.size = sizeof(policy);
    policy.version = knhv::kExitContractVersion;
    policy.level = 1;
    policy.flags = knhv::kExitPolicyReflectEpt | knhv::kExitPolicyReflectVmx;
    policy.allowed_classes = knhv::kExitClassMemory | knhv::kExitClassNestedVmx;
    policy.max_instruction_length = knhv::kExitMaxInstructionLength;
    policy.generation = context.generation;
    return policy;
}

knhv::NestedExitPacketV2 MakePacket(const knhv::NestedExecutionContext& context,
                                    knhv::ExitReason reason) {
    knhv::NestedExitPacketV2 packet = {};
    packet.size = sizeof(packet);
    packet.version = knhv::kNestedExitPacketVersion;
    packet.l0_generation = kL0Generation;
    packet.l1_generation = context.generation;
    packet.vcpu_id = kOwnerEpoch;
    packet.vmcs12_id = context.vmcs12_id;
    packet.vmcs02_id = context.vmcs02_id;
    packet.basic_reason = static_cast<knhv::u32>(reason);
    packet.guest_rip = 0x1000;
    packet.guest_rsp = 0x2000;
    packet.guest_rflags = 2;
    return packet;
}

bool Readback(NestedFixture& fixture, knhv::u32 field, u64 expected) {
    const auto result = fixture.ReadField(field);
    return result.status == knhv::HvStatus::Success && result.value == expected;
}

void CheckBoundEptReflection(TestState& state) {
    NestedFixture fixture;
    NestedFixture other;
    knhv::NestedExecutionContext prepared = {};
    const bool ready = Launch(fixture, kOwnerEpoch) && Prepare(fixture, prepared) &&
                       Launch(other, kOwnerEpoch);
    Check(state, "synthetic reflection prepares a running owned VMCS12", ready);
    knhv::NestedExecutionTracker tracker;
    auto foreign = prepared;
    foreign.vmcs12_id = NestedFixture::kVmcsB;
    Check(state, "wrong VMCS12 identity leaves software binding reusable",
          ready && !tracker.InitializeForSyntheticReflection(foreign, kL0Generation, fixture.cpu) &&
              tracker.InitializeForSyntheticReflection(prepared, kL0Generation, fixture.cpu) &&
              tracker.Begin() == NestedExecutionStatus::Success);

    auto packet = MakePacket(prepared, knhv::ExitReason::EptViolation);
    const auto policy = ReflectionPolicy(prepared);
    packet.qualification = 0x181;
    packet.flags = knhv::kNestedExitPacketFlagHasGuestPhysical;
    Check(state, "EPT reflection rejects missing linear-address metadata before recording",
          tracker.Record(packet, policy, kSequence) == NestedExecutionStatus::InvalidParameter &&
              tracker.PendingPacket() == nullptr);
    packet.flags = knhv::kNestedExitPacketFlagHasGuestLinear;
    Check(state, "EPT reflection rejects a missing GPA even when address zero is possible",
          tracker.Record(packet, policy, kSequence) == NestedExecutionStatus::InvalidParameter &&
              tracker.PendingPacket() == nullptr);
    packet.flags |= knhv::kNestedExitPacketFlagHasGuestPhysical |
                    knhv::kNestedExitPacketFlagHasIdtVectoring;
    packet.guest_linear = 0x4000;
    packet.idt_vectoring_info = (1U << 31U) | (1U << 11U) | (3U << 8U) | 13U;
    packet.idt_vectoring_error_code = 2U;
    Check(state, "bound EPT exit records a present zero GPA",
          tracker.Record(packet, policy, kSequence) == NestedExecutionStatus::Success);
    Check(state, "bound reflection rejects bypass and a different sequence",
          tracker.CompleteReflection(kSequence) == NestedExecutionStatus::StateConflict &&
              tracker.CommitSyntheticReflection(fixture.cpu, kSequence + 1) ==
                  NestedExecutionStatus::StateConflict &&
              tracker.PendingPacket() != nullptr && fixture.cpu.l2_running != 0);
    Check(state, "bound reflection rejects a different target even with equal numeric identities",
          tracker.CommitSyntheticReflection(other.cpu, kSequence) ==
              NestedExecutionStatus::GenerationMismatch &&
              tracker.PendingPacket() != nullptr && other.cpu.l2_running != 0 &&
              Readback(other, knhv::kVmcsFieldExitReason, 0));

    Check(state, "matching reflection writes VMCS12 and retires both pending snapshots",
          tracker.CommitSyntheticReflection(fixture.cpu, kSequence) == NestedExecutionStatus::Success &&
              fixture.cpu.l2_running == 0 && fixture.cpu.generation == prepared.generation + 1 &&
              tracker.PendingPacket() == nullptr && tracker.PendingDecision() == nullptr &&
              tracker.Context().state == static_cast<knhv::u32>(knhv::NestedExecutionState::ReflectedToL1));
    Check(state, "VMREAD returns the committed EPT and original-event fields",
          Readback(fixture, knhv::kVmcsFieldExitReason, packet.basic_reason) &&
              Readback(fixture, knhv::kVmcsFieldExitQualification, packet.qualification) &&
              Readback(fixture, knhv::kVmcsFieldGuestLinearAddress, packet.guest_linear) &&
              Readback(fixture, knhv::kVmcsFieldGuestPhysicalAddress, 0) &&
              Readback(fixture, knhv::kVmcsFieldVmExitIdtVectoringInfo, packet.idt_vectoring_info) &&
              Readback(fixture, knhv::kVmcsFieldVmExitIdtVectoringErrorCode, packet.idt_vectoring_error_code));
    Check(state, "a second entry cannot replay the previous completed reflection",
          fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2 &&
              tracker.CommitSyntheticReflection(fixture.cpu, kSequence) == NestedExecutionStatus::StateConflict &&
              fixture.Exit() && Readback(fixture, knhv::kVmcsFieldVmExitIdtVectoringInfo, 0) &&
              Readback(fixture, knhv::kVmcsFieldVmExitIdtVectoringErrorCode, 0));
}

void CheckReusedSyntheticTarget(TestState& state) {
    NestedFixture fixture;
    knhv::NestedExecutionContext prepared = {};
    knhv::NestedExecutionTracker tracker;
    const bool ready = Launch(fixture, kOwnerEpoch) && Prepare(fixture, prepared) &&
        tracker.InitializeForSyntheticReflection(prepared, kL0Generation, fixture.cpu) &&
        tracker.Begin() == NestedExecutionStatus::Success;
    const auto packet = MakePacket(prepared, knhv::ExitReason::Vmcall);
    const bool pending = tracker.Record(packet, ReflectionPolicy(prepared), kSequence) ==
        NestedExecutionStatus::Success;
    const auto memory = fixture.cpu.memory;
    knhv::InitializeNestedVcpu(&fixture.cpu, nullptr, &memory);
    fixture.cpu.vmxe_enabled = 1;
    const bool relaunched = Launch(fixture, kOwnerEpoch + 1);
    Check(state, "a new owner at the same vCPU and VMCS12 addresses cannot receive an old exit",
          ready && pending && relaunched && fixture.cpu.generation == prepared.generation &&
              fixture.cpu.current_vmcs_gpa == prepared.vmcs12_id &&
              tracker.CommitSyntheticReflection(fixture.cpu, kSequence) ==
                  NestedExecutionStatus::GenerationMismatch &&
              tracker.PendingPacket() != nullptr && fixture.cpu.l2_running != 0 &&
              Readback(fixture, knhv::kVmcsFieldExitReason, 0));
}

void CheckReflectedInstructionInformation(TestState& state) {
    NestedFixture fixture;
    knhv::NestedExecutionContext prepared = {};
    knhv::NestedExecutionTracker tracker;
    const bool running = Launch(fixture, kOwnerEpoch) && Prepare(fixture, prepared) &&
        tracker.InitializeForSyntheticReflection(prepared, kL0Generation, fixture.cpu) &&
        tracker.Begin() == NestedExecutionStatus::Success;
    auto packet = MakePacket(prepared, knhv::ExitReason::Vmwrite);
    packet.instruction_length = 3U;
    packet.vmx_instruction_info = (1U << 10U) | (2U << 3U) | (3U << 28U);
    packet.flags = knhv::kNestedExitPacketFlagHasGuestExecutionState;
    packet.guest_rip = 0x1230;
    const auto policy = ReflectionPolicy(prepared);
    auto invalid_flags = packet;
    invalid_flags.guest_rflags |= 1ULL << 63U;
    Check(state, "invalid snapshot flags leave the tracker sequence reusable",
          running && tracker.Record(invalid_flags, policy, kSequence) ==
              NestedExecutionStatus::InvalidParameter && tracker.PendingPacket() == nullptr);
    auto foreign_address = packet;
    foreign_address.flags = knhv::kNestedExitPacketFlagHasGuestPhysical;
    foreign_address.guest_physical = 0x5000;
    Check(state, "a VMX-instruction exit cannot publish an undefined GPA",
          running && tracker.Record(foreign_address, policy, kSequence) ==
              NestedExecutionStatus::InvalidParameter && tracker.PendingPacket() == nullptr);
    foreign_address.flags = knhv::kNestedExitPacketFlagHasGuestLinear;
    foreign_address.guest_physical = 0;
    foreign_address.guest_linear = 0x7000;
    Check(state, "a VMX-instruction exit cannot publish an undefined GLA",
          tracker.Record(foreign_address, policy, kSequence) ==
              NestedExecutionStatus::InvalidParameter && tracker.PendingPacket() == nullptr);
    Check(state, "VMREAD returns the committed VMX instruction information and length",
          running && tracker.Record(packet, policy, kSequence) ==
                         NestedExecutionStatus::Success &&
              tracker.CommitSyntheticReflection(fixture.cpu, kSequence) ==
                  NestedExecutionStatus::Success &&
              Readback(fixture, knhv::kVmcsFieldVmExitInstructionInfo, packet.vmx_instruction_info) &&
              Readback(fixture, knhv::kVmcsFieldVmExitInstructionLength, packet.instruction_length));
    Check(state, "reflection preserves the VM-exit RIP without advancing by instruction length",
          Readback(fixture, knhv::kVmcsFieldGuestRip, packet.guest_rip));
}

void CheckReflectedStringIoAddress(TestState& state) {
    NestedFixture fixture;
    knhv::NestedExecutionContext prepared = {};
    knhv::NestedExecutionTracker tracker;
    const bool running = Launch(fixture, kOwnerEpoch) && Prepare(fixture, prepared) &&
        tracker.InitializeForSyntheticReflection(prepared, kL0Generation, fixture.cpu) &&
        tracker.Begin() == NestedExecutionStatus::Success;
    auto packet = MakePacket(prepared, knhv::ExitReason::IoInstruction);
    auto policy = ReflectionPolicy(prepared);
    policy.allowed_classes |= knhv::kExitClassIo;
    packet.flags = knhv::kNestedExitPacketFlagHasGuestLinear;
    packet.guest_linear = 0x7000;
    Check(state, "a scalar port I/O exit cannot publish a GLA",
          running && tracker.Record(packet, policy, kSequence) ==
              NestedExecutionStatus::InvalidParameter && tracker.PendingPacket() == nullptr);
    packet.qualification = 1U << 4U;
    Check(state, "a string port I/O exit can reflect its valid GLA",
          tracker.Record(packet, policy, kSequence) == NestedExecutionStatus::Success &&
              tracker.CommitSyntheticReflection(fixture.cpu, kSequence) ==
                  NestedExecutionStatus::Success &&
              Readback(fixture, knhv::kVmcsFieldGuestLinearAddress, packet.guest_linear) &&
              Readback(fixture, knhv::kVmcsFieldGuestPhysicalAddress, 0));
}

knhv::HvSyntheticExitV2In DeviceRequest(knhv::SyntheticExitOperation operation) {
    knhv::HvSyntheticExitV2In request = {};
    request.size = sizeof(request);
    request.version = knhv::kAbiV2Version;
    request.request_id = 41;
    request.session.client_id = kOwnerEpoch;
    request.session.generation = 1;
    request.operation = operation;
    return request;
}

knhv::HvSyntheticExitV2In DeviceEptRequest(u64 generation, u64 sequence) {
    auto request = DeviceRequest(knhv::SyntheticExitOperation::Reflect);
    request.sequence = sequence;
    auto& packet = request.packet;
    packet.size = sizeof(packet);
    packet.version = knhv::kNestedExitPacketVersion;
    packet.l1_generation = generation;
    packet.basic_reason = static_cast<knhv::u32>(knhv::ExitReason::EptViolation);
    packet.flags = knhv::kNestedExitPacketFlagHasGuestPhysical;
    packet.qualification = 1;
    packet.guest_physical = 0x5000;
    packet.guest_rflags = 2;
    return request;
}

void CheckDeviceExitLifecycle(TestState& state) {
    using knhv::SyntheticExitOperation;
    NestedFixture fixture;
    knhv::HvSyntheticExitV2Out response = {};
    knhv::InterruptState interrupt = {};
    u64 last_sequence = 0;
    const auto query = DeviceRequest(SyntheticExitOperation::Query);
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, query, response);
    Check(state, "device query requires a running owned VMCS12",
          response.status != NestedExecutionStatus::Success && response.generation == 0);
    const bool started = Launch(fixture, kOwnerEpoch);
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, query, response);
    const auto first_generation = response.generation;
    Check(state, "device query returns a running generation and session watermark",
          started && response.status == NestedExecutionStatus::Success &&
              response.version == knhv::kAbiV2Version && response.size == sizeof(response) &&
              response.request_id == query.request_id && response.session.client_id == kOwnerEpoch &&
              first_generation == fixture.cpu.generation && response.last_sequence == 0);
    auto request = DeviceEptRequest(first_generation, 2);
    request.packet.vmcs02_id = 7;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, request, response);
    Check(state, "device rejects caller supplied internal identity without consuming a sequence",
          response.status == NestedExecutionStatus::InvalidParameter && last_sequence == 0 &&
              fixture.cpu.l2_running != 0);
    request.packet.vmcs02_id = 0;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, request, response);
    Check(state, "device commit records the sequence and updates software VMCS12",
          response.status == NestedExecutionStatus::Success && last_sequence == 2 &&
              response.last_sequence == 2 && fixture.cpu.l2_running == 0 &&
              Readback(fixture, knhv::kVmcsFieldGuestPhysicalAddress, 0x5000));
    Check(state, "old V2 requests preserve the guest state when the snapshot flag is absent",
          Readback(fixture, knhv::kVmcsFieldGuestRip, 0x1000) &&
              Readback(fixture, knhv::kVmcsFieldGuestRsp, 0x2000) &&
              Readback(fixture, knhv::kVmcsFieldGuestRflags, 2));

    const bool resumed = fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2;
    request.sequence = 3;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, request, response);
    Check(state, "device rejects a stale generation after a subsequent entry",
          resumed && response.status == NestedExecutionStatus::GenerationMismatch &&
              last_sequence == 2 && fixture.cpu.l2_running != 0);
    request.packet.l1_generation = fixture.cpu.generation;
    request.sequence = 2;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, request, response);
    Check(state, "device rejects replay of a committed sequence across entries",
          response.status == NestedExecutionStatus::StateConflict && last_sequence == 2 &&
              fixture.cpu.l2_running != 0);
    request.sequence = 3;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, request, response);
    Check(state, "device accepts a corrected request after noncommitting rejections",
          response.status == NestedExecutionStatus::Success && last_sequence == 3 &&
              fixture.cpu.l2_running == 0);
}

void CheckDeviceExitIsolation(TestState& state) {
    NestedFixture fixture;
    const bool ready = Launch(fixture, kOwnerEpoch);
    Check(state, "synthetic readiness distinguishes a running model from an unavailable one",
          ready && knhv::SyntheticSessionAdmissionStatus(&fixture.cpu) == knhv::HvStatus::Success &&
              knhv::SyntheticSessionAdmissionStatus(nullptr) == knhv::HvStatus::NestedUnavailable);
    auto request = DeviceEptRequest(fixture.cpu.generation, 1);
    knhv::HvSyntheticExitV2Out response = {};
    knhv::InterruptState interrupt = {};
    u64 last_sequence = 0;
    request.packet.basic_reason = static_cast<knhv::u32>(knhv::ExitReason::EptMisconfiguration);
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, request, response);
    Check(state, "device quarantine remains effective after the temporary tracker is destroyed",
          ready && response.status == NestedExecutionStatus::QuarantineRequired &&
              !knhv::IsNestedAdmissionActive(&fixture.cpu) &&
              knhv::SyntheticSessionAdmissionStatus(&fixture.cpu) == knhv::HvStatus::Quarantined &&
              last_sequence == 0);
    request.packet.basic_reason = static_cast<knhv::u32>(knhv::ExitReason::EptViolation);
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, request, response);
    Check(state, "a quarantined device session cannot complete a later reflection",
          response.status != NestedExecutionStatus::Success && last_sequence == 0 &&
              fixture.cpu.l2_running != 0);
}

void CheckDeviceCurrentSlotAndSequenceExhaustion(TestState& state) {
    NestedFixture fixture;
    const bool started = Launch(fixture, kOwnerEpoch) && fixture.Exit() &&
        fixture.Point(knhv::VmxOpcode::Vmptrld, NestedFixture::kVmcsBOperand).status ==
            knhv::HvStatus::Success && fixture.EntryState() &&
        fixture.Run(knhv::VmxOpcode::Vmlaunch).action == knhv::NestedAction::EnterL2;
    auto request = DeviceEptRequest(fixture.cpu.generation, ~0ULL);
    knhv::HvSyntheticExitV2Out response = {};
    knhv::InterruptState interrupt = {};
    u64 last_sequence = ~0ULL - 1;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, request, response);
    Check(state, "device reflection prepares the selected slot and accepts the maximum sequence once",
          started && response.status == NestedExecutionStatus::Success && last_sequence == ~0ULL &&
              fixture.cpu.current_vmcs_gpa == NestedFixture::kVmcsB &&
              Readback(fixture, knhv::kVmcsFieldGuestPhysicalAddress, request.packet.guest_physical));
    const bool resumed = fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2;
    request.sequence = 1;
    request.packet.l1_generation = fixture.cpu.generation;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, request, response);
    Check(state, "device sequence exhaustion does not wrap on the next entry",
          resumed && response.status == NestedExecutionStatus::StateConflict &&
              last_sequence == ~0ULL && fixture.cpu.l2_running != 0);
}

void CheckDeviceRejectsUnboundVpid(TestState& state) {
    NestedFixture fixture;
    const bool started = Launch(fixture, kOwnerEpoch) && fixture.Exit() &&
        fixture.WriteField(knhv::kVmcsFieldVpid, 1).status == knhv::HvStatus::Success &&
        fixture.WriteField(knhv::kVmcsFieldSecondaryControls,
            knhv::kNestedSecondaryEnableEpt | knhv::kNestedSecondaryEnableVpid).status ==
            knhv::HvStatus::Success &&
        fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2;
    const auto request = DeviceEptRequest(fixture.cpu.generation, 2);
    knhv::HvSyntheticExitV2Out response = {};
    knhv::InterruptState interrupt = {};
    u64 last_sequence = 0;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence, interrupt, request, response);
    Check(state, "device rejects VPID without a lease and preserves the current running state",
          started && response.status == NestedExecutionStatus::InvalidParameter &&
              last_sequence == 0 && fixture.cpu.l2_running != 0 &&
              fixture.cpu.generation == request.packet.l1_generation &&
              Readback(fixture, knhv::kVmcsFieldVpid, 1));
}

void CheckDeviceRejectsUnboundExitIds(TestState& state) {
    for (const bool uses_vpid : {false, true}) {
        NestedFixture fixture;
        const bool started = Launch(fixture, kOwnerEpoch);
        const auto generation = fixture.cpu.generation;
        const auto request = DeviceEptRequest(generation, 1);
        auto unbound = request;
        if (uses_vpid) {
            unbound.packet.flags |= knhv::kNestedExitPacketFlagHasVpidId;
            unbound.packet.vpid_id = 7;
        } else {
            unbound.packet.flags |= knhv::kNestedExitPacketFlagHasEptpId;
        }
        knhv::HvSyntheticExitV2Out response = {};
        knhv::InterruptState interrupt = {};
        u64 last_sequence = 0;
        knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                     interrupt, unbound, response);
        Check(state, uses_vpid ? "device rejects VPID metadata without a lease"
                               : "device rejects an EPTP index without an EPTP list",
              started && response.status == NestedExecutionStatus::InvalidParameter &&
                  last_sequence == 0 && fixture.cpu.generation == generation &&
                  fixture.cpu.l2_running != 0 &&
                  knhv::SyntheticSessionAdmissionStatus(&fixture.cpu) == knhv::HvStatus::Success &&
                  Readback(fixture, knhv::kVmcsFieldGuestPhysicalAddress, 0));

        knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                     interrupt, request, response);
        Check(state, "corrected exit metadata can reuse the original sequence",
              response.status == NestedExecutionStatus::Success && last_sequence == 1 &&
                  Readback(fixture, knhv::kVmcsFieldGuestPhysicalAddress, request.packet.guest_physical));
    }
}

void CheckDeviceGuestExecutionState(TestState& state) {
    NestedFixture fixture;
    const bool started = Launch(fixture, kOwnerEpoch);
    const auto generation = fixture.cpu.generation;
    auto request = DeviceEptRequest(generation, 1);
    request.packet.flags |= knhv::kNestedExitPacketFlagHasGuestExecutionState;
    request.packet.guest_rip = 0x1200;
    request.packet.guest_rsp = 0;
    request.packet.guest_rflags = 0x20AU;
    knhv::InterruptState interrupt = {};
    knhv::HvSyntheticExitV2Out response = {};
    u64 last_sequence = 0;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, request, response);
    Check(state, "an invalid guest execution snapshot leaves VMCS12 and the device watermark intact",
          started && response.status == NestedExecutionStatus::InvalidParameter &&
              fixture.cpu.generation == generation && fixture.cpu.l2_running != 0 &&
              last_sequence == 0 && Readback(fixture, knhv::kVmcsFieldGuestRip, 0x1000) &&
              Readback(fixture, knhv::kVmcsFieldGuestRsp, 0x2000) &&
              Readback(fixture, knhv::kVmcsFieldGuestRflags, 2));
    request.packet.guest_rflags = 0x202U;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, request, response);
    Check(state, "the corrected request writes all guest fields including an explicit zero RSP",
          response.status == NestedExecutionStatus::Success && last_sequence == 1 &&
              fixture.cpu.generation == generation + 1 && fixture.cpu.l2_running == 0 &&
              Readback(fixture, knhv::kVmcsFieldGuestRip, request.packet.guest_rip) &&
              Readback(fixture, knhv::kVmcsFieldGuestRsp, request.packet.guest_rsp) &&
              Readback(fixture, knhv::kVmcsFieldGuestRflags, request.packet.guest_rflags));

    knhv::Vmcs12Model next_guest = {};
    Check(state, "the next modeled VMRESUME uses the saved VMCS12 guest fields",
          knhv::ReadVmcs12Model(&fixture.cpu, &fixture.cpu.vmcs[0], &next_guest) &&
              next_guest.guest_rip == request.packet.guest_rip &&
              next_guest.guest_rsp == request.packet.guest_rsp &&
              next_guest.guest_rflags == request.packet.guest_rflags &&
              fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2 &&
              fixture.Exit() && Readback(fixture, knhv::kVmcsFieldGuestRsp, 0));
}

void CheckPartialGuestEventState(TestState& state) {
    NestedFixture fixture;
    const bool started = PrepareEntry(fixture, kOwnerEpoch) &&
        fixture.WriteField(knhv::kVmcsFieldGuestRflags, 0x202).status == knhv::HvStatus::Success &&
        fixture.WriteField(knhv::kVmcsFieldGuestInterruptibilityInfo, knhv::kVmcsGuestBlockBySti)
            .status == knhv::HvStatus::Success &&
        fixture.Run(knhv::VmxOpcode::Vmlaunch).action == knhv::NestedAction::EnterL2;
    const auto generation = fixture.cpu.generation;
    auto request = DeviceEptRequest(generation, 1);
    request.packet.flags |= knhv::kNestedExitPacketFlagHasGuestExecutionState;
    request.packet.guest_rip = 0x1200;
    request.packet.guest_rsp = 0x2100;
    request.packet.guest_rflags = 2;
    knhv::HvSyntheticExitV2Out response = {};
    knhv::InterruptState interrupt = {};
    u64 last_sequence = 0;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, request, response);
    Check(state, "an IF update inconsistent with retained STI blocking leaves the exit uncommitted",
          started && response.status == NestedExecutionStatus::InvalidParameter &&
              last_sequence == 0 && fixture.cpu.generation == generation &&
              fixture.cpu.l2_running != 0 && Readback(fixture, knhv::kVmcsFieldGuestRip, 0x1000) &&
              Readback(fixture, knhv::kVmcsFieldGuestRsp, 0x2000) &&
              Readback(fixture, knhv::kVmcsFieldGuestRflags, 0x202) &&
              Readback(fixture, knhv::kVmcsFieldGuestInterruptibilityInfo, knhv::kVmcsGuestBlockBySti));

    request.packet.flags |= knhv::kNestedExitPacketFlagHasGuestEventState;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, request, response);
    Check(state, "explicitly clearing STI blocking lets the same sequence commit and resume",
          response.status == NestedExecutionStatus::Success && last_sequence == 1 &&
              Readback(fixture, knhv::kVmcsFieldGuestRip, request.packet.guest_rip) &&
              Readback(fixture, knhv::kVmcsFieldGuestRflags, 2) &&
              Readback(fixture, knhv::kVmcsFieldGuestInterruptibilityInfo, 0) &&
              fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2);
}

void CheckLegacyExitConsumesEntryEvent(TestState& state) {
    NestedFixture fixture;
    constexpr u64 valid = 1ULL << 31U;
    constexpr u64 software_exception = 0x603;
    constexpr u64 stored_error_code = 0x1234;
    const bool entered = fixture.Start() && fixture.EntryState() &&
        fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, valid | software_exception)
            .status == knhv::HvStatus::Success &&
        fixture.WriteField(knhv::kVmcsFieldVmentryInstructionLength, 1).status ==
            knhv::HvStatus::Success &&
        fixture.WriteField(knhv::kVmcsFieldVmentryExceptionErrorCode, stored_error_code)
            .status == knhv::HvStatus::Success &&
        fixture.Run(knhv::VmxOpcode::Vmlaunch).action == knhv::NestedAction::EnterL2;
    Check(state, "a legacy exit clears only the valid bit of the programmed entry event",
          entered && fixture.Exit() &&
              Readback(fixture, knhv::kVmcsFieldVmentryIntrInfo, software_exception) &&
              Readback(fixture, knhv::kVmcsFieldVmentryExceptionErrorCode, stored_error_code) &&
              Readback(fixture, knhv::kVmcsFieldVmentryInstructionLength, 1));
}

void CheckDeviceExitConsumesEntryEvent(TestState& state) {
    NestedFixture fixture;
    constexpr u64 valid = 1ULL << 31U;
    constexpr u64 interrupt_vector = 0x40;
    const bool entered = PrepareEntry(fixture, kOwnerEpoch) &&
        fixture.WriteField(knhv::kVmcsFieldGuestRflags, 0x202).status == knhv::HvStatus::Success &&
        fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, valid | interrupt_vector).status ==
            knhv::HvStatus::Success &&
        fixture.Run(knhv::VmxOpcode::Vmlaunch).action == knhv::NestedAction::EnterL2;
    auto request = DeviceEptRequest(fixture.cpu.generation, 1);
    request.packet.flags |= knhv::kNestedExitPacketFlagHasGuestExecutionState;
    request.packet.guest_rip = 0x1000;
    request.packet.guest_rsp = 0x2000;
    auto invalid = request;
    invalid.packet.guest_rflags = 0;
    knhv::InterruptState interrupt = {};
    knhv::HvSyntheticExitV2Out response = {};
    u64 last_sequence = 0;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, invalid, response);
    Check(state, "a rejected exit preserves the armed injection and sequence",
          entered && response.status == NestedExecutionStatus::InvalidParameter &&
              last_sequence == 0 && fixture.cpu.l2_running != 0 &&
              Readback(fixture, knhv::kVmcsFieldVmentryIntrInfo, valid | interrupt_vector));

    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, request, response);
    Check(state, "a committed exit consumes the injection in the v2 session",
          response.status == NestedExecutionStatus::Success && last_sequence == 1 &&
              Readback(fixture, knhv::kVmcsFieldVmentryIntrInfo, interrupt_vector));
    Check(state, "VMRESUME with IF clear does not reuse a previous external interrupt",
          Readback(fixture, knhv::kVmcsFieldGuestRflags, 2) &&
              fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2);
}

knhv::HvSyntheticExitV2In DeviceEventRequest(u64 generation, u64 sequence) {
    auto request = DeviceEptRequest(generation, sequence);
    auto& packet = request.packet;
    packet.flags |= knhv::kNestedExitPacketFlagHasGuestExecutionState |
                    knhv::kNestedExitPacketFlagHasGuestEventState;
    packet.guest_rip = 0x1000;
    packet.guest_rsp = 0x2000;
    packet.guest_rflags = 0x202;
    packet.interruptibility = (1U << 1U) | (1U << 3U);
    packet.pending_debug = (1U << 12U) | 1U;
    return request;
}

void CheckDeviceRejectsMalformedGuestEvents(TestState& state) {
    NestedFixture fixture;
    Check(state, "guest event validation runs on an active synthetic VMCS12",
          Launch(fixture, kOwnerEpoch));
    const auto generation = fixture.cpu.generation;
    const auto valid = DeviceEventRequest(generation, 1);
    auto bad = valid;
    bad.packet.flags &= ~knhv::kNestedExitPacketFlagHasGuestExecutionState;
    bad.packet.pending_debug = 0;
    knhv::InterruptState interrupt = {};
    knhv::HvSyntheticExitV2Out response = {};
    u64 last_sequence = 0;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, bad, response);
    Check(state, "explicit guest event state requires the accompanying RFLAGS snapshot",
          response.status == NestedExecutionStatus::InvalidParameter && last_sequence == 0);

    struct EventShape {
        knhv::u32 blocking;
        knhv::u32 debug;
        u64 rflags;
    };
    const EventShape invalid[] = {
        {3U, 0, 0x202},
        {1U, 0, 2},
        {1U << 2U, 0, 2},
        {1U << 4U, 0, 2},
        {0, 1U << 16U, 2},
        {0, 1U << 13U, 2},
    };
    for (const auto& shape : invalid) {
        bad = valid;
        bad.packet.interruptibility = shape.blocking;
        bad.packet.pending_debug = shape.debug;
        bad.packet.guest_rflags = shape.rflags;
        knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                     interrupt, bad, response);
        Check(state, "invalid VMCS event state leaves the generation, sequence and fields intact",
              response.status == NestedExecutionStatus::InvalidParameter && last_sequence == 0 &&
                  fixture.cpu.generation == generation && fixture.cpu.l2_running != 0 &&
                  Readback(fixture, knhv::kVmcsFieldGuestInterruptibilityInfo, 0) &&
                  Readback(fixture, knhv::kVmcsFieldGuestPendingDebugExceptions, 0));
    }
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, valid, response);
    Check(state, "a corrected guest event snapshot reuses the original sequence",
          response.status == NestedExecutionStatus::Success && last_sequence == 1);
}

void CheckDeviceGuestEventsSurviveResume(TestState& state) {
    NestedFixture fixture;
    const bool started = Launch(fixture, kOwnerEpoch);
    auto request = DeviceEventRequest(fixture.cpu.generation, 1);
    const u64 blocking = request.packet.interruptibility;
    const u64 debug = request.packet.pending_debug;
    knhv::InterruptState interrupt = {};
    knhv::HvSyntheticExitV2Out response = {};
    u64 last_sequence = 0;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, request, response);
    Check(state, "VMREAD exposes VMCS NMI blocking and pending debug after reflection",
          started && response.status == NestedExecutionStatus::Success &&
              Readback(fixture, knhv::kVmcsFieldGuestInterruptibilityInfo, blocking) &&
              Readback(fixture, knhv::kVmcsFieldGuestPendingDebugExceptions, debug));

    fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, 0x80000040U);
    Check(state, "VMRESUME rejects external interrupt injection while MOV SS blocks delivery",
          fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::ReflectVmexit &&
              fixture.cpu.l2_running == 0 &&
              Readback(fixture, knhv::kVmcsFieldGuestInterruptibilityInfo, blocking));
    fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, 0);
    const bool resumed = fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2;
    const auto legacy = DeviceEptRequest(fixture.cpu.generation, 2);
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, legacy, response);
    Check(state, "an older packet preserves the saved guest event fields",
          resumed && response.status == NestedExecutionStatus::Success &&
              Readback(fixture, knhv::kVmcsFieldGuestInterruptibilityInfo, blocking) &&
              Readback(fixture, knhv::kVmcsFieldGuestPendingDebugExceptions, debug));

    const bool ran_again = fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2;
    request = DeviceEventRequest(fixture.cpu.generation, 3);
    request.packet.interruptibility = 0;
    request.packet.pending_debug = 0;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, request, response);
    Check(state, "explicit zero event values clear previously saved guest state",
          ran_again && response.status == NestedExecutionStatus::Success && last_sequence == 3 &&
              Readback(fixture, knhv::kVmcsFieldGuestInterruptibilityInfo, 0) &&
              Readback(fixture, knhv::kVmcsFieldGuestPendingDebugExceptions, 0));
}

void CheckExitSnapshotCanRequireEntryRepair(TestState& state) {
    NestedFixture fixture;
    const bool started = Launch(fixture, kOwnerEpoch);
    auto request = DeviceEventRequest(fixture.cpu.generation, 1);
    request.packet.guest_rflags = 0x302;
    request.packet.pending_debug = 0;
    knhv::InterruptState interrupt = {};
    knhv::HvSyntheticExitV2Out response = {};
    u64 last_sequence = 0;
    knhv::DispatchSyntheticExitV2(fixture.cpu, kL0Generation, last_sequence,
                                 interrupt, request, response);
    Check(state, "an exit can save TF with MOV SS blocking and no pending debug exception",
          started && response.status == NestedExecutionStatus::Success && last_sequence == 1 &&
              Readback(fixture, knhv::kVmcsFieldGuestRflags, 0x302) &&
              Readback(fixture, knhv::kVmcsFieldGuestPendingDebugExceptions, 0));
    Check(state, "VMRESUME requires a single-step exception when TF is set and BTF is clear",
          fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::ReflectVmexit &&
              fixture.cpu.l2_running == 0);
    fixture.WriteField(knhv::kVmcsFieldGuestPendingDebugExceptions, 1U << 14U);
    Check(state, "VMRESUME accepts the corrected pending debug exception",
          fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2);
}

void CheckInactiveGuestEventDelivery(TestState& state) {
    NestedFixture fixture;
    const bool stopped = Launch(fixture, kOwnerEpoch) && fixture.Exit();
    fixture.WriteField(knhv::kVmcsFieldGuestActivityState, 3);
    fixture.WriteField(knhv::kVmcsFieldGuestRflags, 0x202);
    fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, 0x80000040U);
    Check(state, "VMRESUME rejects external interrupt injection while waiting for SIPI",
          stopped && fixture.Run(knhv::VmxOpcode::Vmresume).action ==
              knhv::NestedAction::ReflectVmexit);
    fixture.WriteField(knhv::kVmcsFieldGuestActivityState, 2);
    Check(state, "VMRESUME rejects external interrupt injection during shutdown",
          fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::ReflectVmexit);
    fixture.WriteField(knhv::kVmcsFieldGuestActivityState, 1);
    fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, 0x80000306U);
    Check(state, "VMRESUME rejects #UD injection while halted",
          fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::ReflectVmexit);
    fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, 0x80000040U);
    Check(state, "VMRESUME allows external interrupt injection while halted with IF set",
          fixture.Run(knhv::VmxOpcode::Vmresume).action == knhv::NestedAction::EnterL2);
}

void CheckMalformedEntryEventEncoding(TestState& state) {
    for (const auto info : {0x80000100U, 0x80000203U, 0x80000320U, 0x80001040U}) {
        NestedFixture fixture;
        const bool ready = fixture.Start() && fixture.EntryState();
        fixture.WriteField(knhv::kVmcsFieldGuestRflags, 0x202);
        fixture.WriteField(knhv::kVmcsFieldVmentryIntrInfo, info);
        const auto result = fixture.Run(knhv::VmxOpcode::Vmlaunch);
        Check(state, "invalid entry event encoding reports VMfailValid with control error 7",
              ready && result.status == knhv::HvStatus::VmfailValid &&
                  result.instruction_error == 7 && fixture.cpu.l2_running == 0);
    }
}

}  // namespace

void RunSyntheticReflectionContract(TestState& state) {
    CheckBoundEptReflection(state);
    CheckReusedSyntheticTarget(state);
    CheckReflectedInstructionInformation(state);
    CheckReflectedStringIoAddress(state);
    CheckDeviceExitLifecycle(state);
    CheckDeviceExitIsolation(state);
    CheckDeviceCurrentSlotAndSequenceExhaustion(state);
    CheckDeviceRejectsUnboundVpid(state);
    CheckDeviceRejectsUnboundExitIds(state);
    CheckDeviceGuestExecutionState(state);
    CheckPartialGuestEventState(state);
    CheckLegacyExitConsumesEntryEvent(state);
    CheckDeviceExitConsumesEntryEvent(state);
    CheckDeviceRejectsMalformedGuestEvents(state);
    CheckDeviceGuestEventsSurviveResume(state);
    CheckExitSnapshotCanRequireEntryRepair(state);
    CheckInactiveGuestEventDelivery(state);
    CheckMalformedEntryEventEncoding(state);
}

}  // namespace knhv_tests
