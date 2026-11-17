#include "test_support.h"

#include "knhv_nested.h"
#include "knhv_provider.h"
#include "knhv_boot_contract.h"

#include <array>
#include <cstdint>
#include <cstring>

namespace knhv_tests {
namespace {

struct TestMemory {
    bool remap = false;
    bool reject_vmxon_middle = false;
    std::array<std::uint8_t, 64U * 1024U> bytes{};
};

constexpr std::uint64_t kVmxonOperandLinear = 0x100U;
constexpr std::uint64_t kVmcsOperandLinear = 0x108U;
constexpr std::uint64_t kVmxonRegionGpa = 0x2000U;
constexpr std::uint64_t kVmcsRegionGpa = 0x3000U;
constexpr std::uint32_t kVmxRevision = 1U;

void WriteU64(TestMemory& memory, std::uint64_t offset,
              std::uint64_t value) {
    std::memcpy(memory.bytes.data() + offset, &value, sizeof(value));
}

void InitializeVmxOperands(TestMemory& memory,
                           std::uint64_t vmxon_region,
                           std::uint64_t vmcs_region) {
    WriteU64(memory, kVmxonOperandLinear, vmxon_region);
    WriteU64(memory, kVmcsOperandLinear, vmcs_region);
    std::memcpy(memory.bytes.data() + vmxon_region, &kVmxRevision,
                sizeof(kVmxRevision));
    std::memcpy(memory.bytes.data() + vmcs_region, &kVmxRevision,
                sizeof(kVmxRevision));
}

std::uint64_t MapLinear(const TestMemory& memory, std::uint64_t linear) {
    if (!memory.remap) return linear;
    const std::uint64_t page = linear / 0x1000U;
    const std::uint64_t offset = linear & 0xFFFU;
    const std::uint64_t physical_page = page == 0 ? 8U :
                                        page == 1 ? 9U : page;
    return physical_page * 0x1000U + offset;
}

bool Translate(void* context, std::uint64_t linear,
               std::uint64_t* physical, std::uint32_t access) {
    auto* memory = static_cast<TestMemory*>(context);
    if (memory == nullptr || physical == nullptr || access == 0 ||
        linear >= memory->bytes.size()) {
        return false;
    }
    *physical = MapLinear(*memory, linear);
    return *physical < memory->bytes.size();
}

bool Read(void* context, std::uint64_t physical, void* destination,
          std::uint32_t length) {
    auto* memory = static_cast<TestMemory*>(context);
    if (memory == nullptr || destination == nullptr || length == 0 ||
        physical >= memory->bytes.size() ||
        length > memory->bytes.size() - static_cast<std::size_t>(physical)) {
        return false;
    }
    if (memory->reject_vmxon_middle &&
        physical >= kVmxonRegionGpa + 0x100U &&
        physical < kVmxonRegionGpa + 0x140U) {
        return false;
    }
    std::memcpy(destination, memory->bytes.data() + physical, length);
    return true;
}

bool Write(void* context, std::uint64_t physical, const void* source,
           std::uint32_t length) {
    auto* memory = static_cast<TestMemory*>(context);
    if (memory == nullptr || source == nullptr || length == 0 ||
        physical >= memory->bytes.size() ||
        length > memory->bytes.size() - static_cast<std::size_t>(physical)) {
        return false;
    }
    std::memcpy(memory->bytes.data() + physical, source, length);
    return true;
}

knhv::VmxInstruction Instruction(knhv::VmxOpcode opcode) {
    knhv::VmxInstruction instruction = {};
    instruction.version = knhv::kNestedModelVersion;
    instruction.size = sizeof(instruction);
    instruction.opcode = opcode;
    instruction.instruction_length = 3;
    return instruction;
}

void SetEntryState(knhv::NestedVcpu& vcpu) {
    const std::uint32_t primary = 1U << 31;
    const std::uint32_t secondary = knhv::kNestedSecondaryEnableEpt;
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldPinControls, 0);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldPrimaryControls,
                               primary);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldSecondaryControls,
                               secondary);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldExitControls, 0);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldEntryControls, 0);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestCr0, 0);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestCr3, 0);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestCr4, 0);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldHostCr0, 0);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldHostCr3, 0);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldHostCr4, 0);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestRip, 0x1000);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestRsp, 0x2000);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldHostRip, 0x3000);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldHostRsp, 0x4000);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestRflags, 2);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldEptPointer,
                               0x5000 | 6ULL | (3ULL << 3));
}

bool EnableSyntheticAdmission(knhv::NestedVcpu& vcpu) {
    knhv::NestedAdmissionDecision decision = {};
    return knhv::BuildSyntheticNestedAdmission(1U, &decision) &&
           knhv::BindNestedAdmission(&vcpu, &decision) &&
           knhv::IsNestedAdmissionActive(&vcpu);
}

bool EnableManagementAdmission(knhv::NestedVcpu& vcpu) {
    knhv::NestedAdmissionDecision decision = {};
    return knhv::BuildManagementNestedAdmission(
               1U, knhv::kNestedRuntimeRequiredFeatures,
               knhv::kNestedRuntimeRequiredEptVpidCaps, &decision) &&
           knhv::BindNestedAdmission(&vcpu, &decision) &&
           knhv::IsNestedAdmissionActive(&vcpu);
}

void CheckProviderSelection(TestState& state) {
    knhv::HvCapabilitySnapshot snapshot = {};
    snapshot.version = knhv::kAbiVersion;
    snapshot.size = sizeof(snapshot);
    snapshot.feature_bits = knhv::kCapVmx | knhv::kCapEpt |
                            knhv::kCapVpid | knhv::kCapNestedVmx |
                            knhv::kCapWhpPartition | knhv::kCapBootL0;
    snapshot.status_flags = knhv::kFlagKnhvBootL0Active |
                            knhv::kFlagNestedVmx |
                            knhv::kFlagWhpPartition |
                            knhv::kFlagNativeVmxReady |
                            knhv::kFlagBootHandoffVerified;
    snapshot.max_physical_address_bits = 48;
    knhv::HvProviderRequest request = {};
    request.version = knhv::kAbiVersion;
    request.size = sizeof(request);
    request.mode = knhv::HvMode::CooperativeL1;
    request.identity_verified = 1;
    knhv::HvProviderKind selected = knhv::HvProviderKind::None;
    Check(state, "cooperative provider requires the KNHV L0 contract",
          knhv::SelectProvider(&request, &snapshot, &selected) ==
              knhv::HvStatus::Success &&
              selected == knhv::HvProviderKind::CooperativeL1);

    snapshot.status_flags &= ~knhv::kFlagKnhvBootL0Active;
    Check(state, "cooperative provider is unavailable without BootL0",
          knhv::SelectProvider(&request, &snapshot, &selected) ==
              knhv::HvStatus::NestedUnavailable);

    request.mode = knhv::HvMode::KnownLegacyCompat;
    request.legacy_manifest_match = 0;
    Check(state, "unknown legacy clients degrade to load-only",
          knhv::SelectProvider(&request, &snapshot, &selected) ==
              knhv::HvStatus::LoadOnly &&
              selected == knhv::HvProviderKind::LoadOnly);

    knhv::HvCapabilitySnapshot malformed = snapshot;
    malformed.feature_bits |= 1ULL << 63;
    Check(state, "provider selection rejects unknown capability bits",
          knhv::SelectProvider(&request, &malformed, &selected) ==
              knhv::HvStatus::InvalidParameter);
}

void CheckBootContract(TestState& state) {
    knhv::BootL0Contract contract = {};
    knhv::InitializeBootL0Contract(&contract);
    knhv::BootContext context = {};
    context.version = knhv::kAbiVersion;
    context.size = sizeof(context);
    context.logical_processors = 2;
    context.manifest_valid = 1;
    context.physical_vmx_ready = 1;
    context.windows_handoff_ready = 1;
    Check(state, "BootL0 contract starts with one physical owner",
          knhv::StartBootL0(&contract, &context) == knhv::HvStatus::Success &&
              contract.owner.owner_count == 1 &&
              contract.owner.active_processors == 2);
    Check(state, "BootL0 contract publishes a ready Windows handoff",
          knhv::HandoffWindows(&contract, &context) == knhv::HvStatus::Success &&
              contract.state == knhv::BootL0State::Ready);
    Check(state, "BootL0 contract rejects a competing owner",
          knhv::StartBootL0(&contract, &context) == knhv::HvStatus::Busy);
    Check(state, "BootL0 recovery invalidates the owner token",
          knhv::RecoverBootL0(&contract, knhv::HvStatus::RecoveryRequired) ==
              knhv::HvStatus::RecoveryRequired &&
              contract.owner.owner_count == 0);
    context.external_owner = 1;
    Check(state, "BootL0 contract records an external owner conflict",
          knhv::StartBootL0(&contract, &context) ==
              knhv::HvStatus::HardwareOwnerConflict &&
              contract.state == knhv::BootL0State::Recovery);
}

void CheckInstructionOperandShapes(TestState& state) {
    knhv::VmxInstruction instruction = Instruction(knhv::VmxOpcode::Vmptrst);
    instruction.flags = knhv::kInstructionOperandIsRegister;
    Check(state, "VMPTRST rejects a register destination form",
          !knhv::IsVmxInstructionShapeValid(&instruction));

    instruction = Instruction(knhv::VmxOpcode::Vmxon);
    instruction.flags = knhv::kDescriptorIsInline;
    Check(state, "VMXON rejects an inline descriptor form",
          !knhv::IsVmxInstructionShapeValid(&instruction));

    instruction = Instruction(knhv::VmxOpcode::Vmread);
    instruction.flags = knhv::kInstructionOperandIsRegister;
    instruction.destination = 1;
    Check(state, "VMREAD register form does not carry a memory destination",
          !knhv::IsVmxInstructionShapeValid(&instruction));

    instruction = Instruction(knhv::VmxOpcode::Vmwrite);
    instruction.flags = knhv::kInstructionOperandIsRegister |
                        knhv::kInstructionSourceIsMemory;
    Check(state, "VMWRITE rejects simultaneous register and memory sources",
          !knhv::IsVmxInstructionShapeValid(&instruction));

    instruction = Instruction(knhv::VmxOpcode::Invept);
    instruction.flags = knhv::kInstructionOperandIsRegister;
    Check(state, "INVEPT rejects a register descriptor form",
          !knhv::IsVmxInstructionShapeValid(&instruction));

    instruction = Instruction(knhv::VmxOpcode::Vmfunc);
    instruction.source = 1;
    Check(state, "VMFUNC rejects an auxiliary operand",
          !knhv::IsVmxInstructionShapeValid(&instruction));

    instruction = Instruction(knhv::VmxOpcode::Vmcall);
    instruction.source = 0x42;
    Check(state, "VMCALL preserves its modeled register payload",
          knhv::IsVmxInstructionShapeValid(&instruction));

    TestMemory memory;
    InitializeVmxOperands(memory, kVmxonRegionGpa, kVmcsRegionGpa);
    const std::uint64_t source_value = 0x12345678;
    WriteU64(memory, 0x600, source_value);
    knhv::NestedMemory callbacks = {};
    callbacks.context = &memory;
    callbacks.translate = Translate;
    callbacks.read = Read;
    callbacks.write = Write;
    knhv::NestedCapabilities capabilities = {};
    knhv::InitializeNestedCapabilities(&capabilities);
    knhv::NestedVcpu vcpu = {};
    knhv::InitializeNestedVcpu(&vcpu, &capabilities, &callbacks);
    const bool admitted = EnableSyntheticAdmission(vcpu);
    vcpu.vmxe_enabled = 1;
    auto vmxon = Instruction(knhv::VmxOpcode::Vmxon);
    vmxon.linear_operand = kVmxonOperandLinear;
    auto vmptrld = Instruction(knhv::VmxOpcode::Vmptrld);
    vmptrld.linear_operand = kVmcsOperandLinear;
    auto vmwrite = Instruction(knhv::VmxOpcode::Vmwrite);
    vmwrite.flags = knhv::kInstructionSourceIsMemory;
    vmwrite.encoding = knhv::kVmcsFieldGuestRip;
    vmwrite.linear_operand = 0x600;
    const knhv::NestedResult vmxon_result =
        knhv::DispatchNestedInstruction(&vcpu, &vmxon);
    const knhv::NestedResult vmptrld_result =
        knhv::DispatchNestedInstruction(&vcpu, &vmptrld);
    const knhv::NestedResult vmwrite_result =
        knhv::DispatchNestedInstruction(&vcpu, &vmwrite);
    std::uint64_t stored = 0;
    Check(state, "VMWRITE reads a validated memory source operand",
          admitted && vmxon_result.status == knhv::HvStatus::Success &&
              vmptrld_result.status == knhv::HvStatus::Success &&
              vmwrite_result.status == knhv::HvStatus::Success &&
              knhv::ReadNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestRip,
                                         &stored) &&
              stored == source_value);

    knhv::NestedVcpu management_vcpu = {};
    knhv::InitializeNestedVcpu(&management_vcpu, &capabilities, &callbacks);
    management_vcpu.vmxe_enabled = 1;
    const bool management_admitted = EnableManagementAdmission(management_vcpu);
    const knhv::NestedResult management_vmxon =
        knhv::DispatchNestedInstruction(&management_vcpu, &vmxon);
    const knhv::NestedResult management_vmptrld =
        knhv::DispatchNestedInstruction(&management_vcpu, &vmptrld);
    auto management_launch_instruction =
        Instruction(knhv::VmxOpcode::Vmlaunch);
    const knhv::NestedResult management_launch =
        knhv::DispatchNestedInstruction(
            &management_vcpu, &management_launch_instruction);
    Check(state, "management admission blocks VMLAUNCH before VMCS02",
          management_admitted &&
              management_vmxon.status == knhv::HvStatus::Success &&
              management_vmptrld.status == knhv::HvStatus::Success &&
              management_launch.status == knhv::HvStatus::NestedUnavailable &&
              management_launch.action ==
                  knhv::NestedAction::VirtualUnsupported &&
              (management_launch.rflags & knhv::kRflagsCarry) != 0 &&
              management_vcpu.l2_running == 0);
}

void CheckExpandedVmcsFieldCoverage(TestState& state) {
    TestMemory memory;
    InitializeVmxOperands(memory, kVmxonRegionGpa, kVmcsRegionGpa);
    knhv::NestedMemory callbacks = {};
    callbacks.context = &memory;
    callbacks.translate = Translate;
    callbacks.read = Read;
    callbacks.write = Write;
    knhv::NestedCapabilities capabilities = {};
    knhv::InitializeNestedCapabilities(&capabilities);
    knhv::NestedVcpu vcpu = {};
    knhv::InitializeNestedVcpu(&vcpu, &capabilities, &callbacks);
    const bool admitted = EnableSyntheticAdmission(vcpu);
    vcpu.vmxe_enabled = 1;

    auto vmxon = Instruction(knhv::VmxOpcode::Vmxon);
    vmxon.linear_operand = kVmxonOperandLinear;
    auto vmptrld = Instruction(knhv::VmxOpcode::Vmptrld);
    vmptrld.linear_operand = kVmcsOperandLinear;
    const auto vmxon_result =
        knhv::DispatchNestedInstruction(&vcpu, &vmxon);
    const auto vmptrld_result =
        knhv::DispatchNestedInstruction(&vcpu, &vmptrld);

    const bool selectors =
        knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestCsSelector,
                                   0x10) &&
        knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldHostCsSelector,
                                   0x08);
    const bool controls =
        knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldVmentryIntrInfo,
                                   0x80000000U) &&
        knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldTscOffset,
                                   0x123456789ULL);
    const bool segment_state =
        knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestFsBase,
                                   0x100000ULL) &&
        knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldHostGsBase,
                                   0x200000ULL);
    std::uint64_t stored = 0;
    const bool readback =
        knhv::ReadNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestFsBase,
                                  &stored) &&
        stored == 0x100000ULL;
    const bool readonly_rejected =
        !knhv::WriteNestedVmcsField(&vcpu,
                                    knhv::kVmcsFieldGuestLinearAddress, 1);
    const bool selector_width_rejected =
        !knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldGuestCsSelector,
                                    0x10000ULL);
    Check(state, "VMCS12 covers selector, MSR, segment, and control fields",
          admitted && vmxon_result.status == knhv::HvStatus::Success &&
              vmptrld_result.status == knhv::HvStatus::Success && selectors &&
              controls && segment_state && readback);
    Check(state, "VMCS12 preserves read-only and width validation",
          readonly_rejected && selector_width_rejected);
}

}  // namespace

void RunNestedModelContract(const fs::path& root, TestState& state) {
    (void)root;
    CheckProviderSelection(state);
    CheckBootContract(state);
    CheckInstructionOperandShapes(state);
    CheckExpandedVmcsFieldCoverage(state);

    TestMemory memory;
    InitializeVmxOperands(memory, kVmxonRegionGpa, kVmcsRegionGpa);
    knhv::NestedMemory callbacks = {};
    callbacks.context = &memory;
    callbacks.translate = Translate;
    callbacks.read = Read;
    callbacks.write = Write;
    knhv::NestedCapabilities capabilities = {};
    knhv::InitializeNestedCapabilities(&capabilities);
    knhv::NestedVcpu vcpu = {};
    knhv::InitializeNestedVcpu(&vcpu, &capabilities, &callbacks);
    Check(state, "nested execution requires an explicit admission",
          !knhv::IsNestedAdmissionActive(&vcpu));
    Check(state, "the synthetic model binds an explicit lab admission",
          EnableSyntheticAdmission(vcpu));
    vcpu.vmxe_enabled = 1;

    knhv::NestedAdmissionDecision blocked_admission = {};
    blocked_admission.size = sizeof(blocked_admission);
    blocked_admission.version = knhv::kNestedLayerContractVersion;
    blocked_admission.state = static_cast<std::uint32_t>(
        knhv::NestedAdmissionState::Blocked);
    blocked_admission.reason = static_cast<std::uint32_t>(
        knhv::NestedAdmissionReason::EngineNotIntegrated);
    blocked_admission.child_layer = 1;
    blocked_admission.generation = 1;
    const bool blocked_bound =
        knhv::BindNestedAdmission(&vcpu, &blocked_admission);
    knhv::VmxInstruction blocked_instruction =
        Instruction(knhv::VmxOpcode::Vmxon);
    blocked_instruction.linear_operand = kVmxonOperandLinear;
    const knhv::NestedResult blocked_result =
        knhv::DispatchNestedInstruction(&vcpu, &blocked_instruction);
    Check(state, "blocked admission prevents nested instruction execution",
          blocked_bound &&
              blocked_result.status == knhv::HvStatus::NestedUnavailable &&
              blocked_result.action == knhv::NestedAction::VirtualUnsupported);
    Check(state, "the lab admission can be rebound after a block",
          EnableSyntheticAdmission(vcpu));

    std::uint32_t invalid_revision = 0x80000001U;
    std::memcpy(memory.bytes.data() + kVmxonRegionGpa, &invalid_revision,
                sizeof(invalid_revision));
    knhv::VmxInstruction invalid_instruction =
        Instruction(knhv::VmxOpcode::Vmxon);
    invalid_instruction.linear_operand = kVmxonOperandLinear;
    knhv::NestedResult result =
        knhv::DispatchNestedInstruction(&vcpu, &invalid_instruction);
    Check(state, "nested VMXON rejects a revision with bit 31 set",
          result.status == knhv::HvStatus::VmfailInvalid &&
              (result.rflags & knhv::kRflagsCarry) != 0 &&
              (result.rflags & knhv::kRflagsZero) == 0 &&
              result.instruction_error == 0);
    InitializeVmxOperands(memory, kVmxonRegionGpa, kVmcsRegionGpa);

    knhv::VmxInstruction instruction = Instruction(knhv::VmxOpcode::Vmxon);
    instruction.linear_operand = kVmxonOperandLinear;
    result =
        knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "nested VMXON accepts a translated aligned region",
          result.status == knhv::HvStatus::Success &&
              vcpu.vmxon_active != 0 &&
              vcpu.vmxon_gpa == kVmxonRegionGpa);

    TestMemory partial_memory;
    partial_memory.reject_vmxon_middle = true;
    InitializeVmxOperands(partial_memory, kVmxonRegionGpa, kVmcsRegionGpa);
    knhv::NestedMemory partial_callbacks = {};
    partial_callbacks.context = &partial_memory;
    partial_callbacks.translate = Translate;
    partial_callbacks.read = Read;
    partial_callbacks.write = Write;
    knhv::NestedVcpu partial_vcpu = {};
    knhv::InitializeNestedVcpu(&partial_vcpu, &capabilities,
                               &partial_callbacks);
    const bool partial_admitted = EnableSyntheticAdmission(partial_vcpu);
    partial_vcpu.vmxe_enabled = 1;
    knhv::VmxInstruction partial_instruction =
        Instruction(knhv::VmxOpcode::Vmxon);
    partial_instruction.linear_operand = kVmxonOperandLinear;
    const knhv::NestedResult partial_result =
        knhv::DispatchNestedInstruction(&partial_vcpu, &partial_instruction);
    Check(state, "nested VMXON rejects a partially unreadable region",
          partial_admitted &&
              partial_result.status == knhv::HvStatus::VmfailInvalid &&
              partial_vcpu.vmxon_active == 0);

    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "nested VMXON without current VMCS reports VMfailInvalid",
          result.status == knhv::HvStatus::VmfailInvalid &&
              (result.rflags & knhv::kRflagsZero) == 0 &&
              (result.rflags & knhv::kRflagsCarry) != 0);

    instruction = Instruction(knhv::VmxOpcode::Vmptrld);
    instruction.linear_operand = kVmcsOperandLinear;
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMPTRLD establishes a software VMCS12 current pointer",
          result.status == knhv::HvStatus::Success &&
              vcpu.current_vmcs_gpa == kVmcsRegionGpa);
    SetEntryState(vcpu);

    instruction = Instruction(knhv::VmxOpcode::Vmwrite);
    instruction.encoding = knhv::kVmcsFieldPrimaryControls;
    instruction.source = 1U << 29;
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    std::uint64_t raw_primary = 0;
    Check(state, "VMWRITE stores invalid controls for entry-time validation",
          result.status == knhv::HvStatus::Success &&
              knhv::ReadNestedVmcsField(&vcpu,
                                         knhv::kVmcsFieldPrimaryControls,
                                         &raw_primary) &&
              (raw_primary & (1U << 29)) != 0);

    instruction = Instruction(knhv::VmxOpcode::Vmlaunch);
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMLAUNCH reports invalid controls after VMWRITE",
          result.status == knhv::HvStatus::VmfailValid &&
              result.instruction_error == 7 && vcpu.l2_running == 0);

    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldPrimaryControls,
                               1U << 31);

    instruction = Instruction(knhv::VmxOpcode::Vmwrite);
    instruction.encoding = 0x7FFFU;
    instruction.source = 1;
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMWRITE reports an unsupported VMCS component",
          result.status == knhv::HvStatus::VmfailValid &&
              result.instruction_error == 12);

    instruction.encoding = knhv::kVmcsFieldExitReason;
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMWRITE reports a read-only VMCS component",
          result.status == knhv::HvStatus::VmfailValid &&
              result.instruction_error == 13);

    instruction = Instruction(knhv::VmxOpcode::Vmlaunch);
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMLAUNCH enters the modeled L2 state",
          result.status == knhv::HvStatus::Success &&
              result.action == knhv::NestedAction::EnterL2 &&
              vcpu.l2_running != 0);

    instruction = Instruction(knhv::VmxOpcode::Vmclear);
    instruction.linear_operand = kVmcsOperandLinear;
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMCLEAR is rejected while L2 is running",
          result.status == knhv::HvStatus::Busy &&
              vcpu.current_vmcs_gpa == kVmcsRegionGpa);

    knhv::NestedExitRecord exit_record = {};
    exit_record.version = knhv::kNestedModelVersion;
    exit_record.size = sizeof(exit_record);
    exit_record.reason = 10;
    exit_record.instruction_length = 2;
    exit_record.qualification = 0x1234;
    result = knhv::ReflectNestedExit(&vcpu, &exit_record);
    std::uint64_t exit_reason = 0;
    Check(state, "L2 exits are reflected into VMCS12",
          result.status == knhv::HvStatus::Success &&
              knhv::ReadNestedVmcsField(&vcpu, knhv::kVmcsFieldExitReason,
                                        &exit_reason) &&
              exit_reason == 10 && vcpu.l2_running == 0);

    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldEptPointer, 0x5000);
    instruction = Instruction(knhv::VmxOpcode::Vmresume);
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMRESUME rejects an invalid EPTP encoding",
          result.status == knhv::HvStatus::VmfailValid &&
              result.instruction_error == 7 && vcpu.l2_running == 0);
    knhv::WriteNestedVmcsField(&vcpu, knhv::kVmcsFieldEptPointer,
                               0x5000 | 6ULL | (3ULL << 3));

    instruction = Instruction(knhv::VmxOpcode::Invept);
    instruction.flags = knhv::kDescriptorIsInline;
    instruction.descriptor_type = knhv::kNestedInveptSingleContext;
    instruction.descriptor = 0x5000;
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "INVEPT rejects an invalid single-context EPTP",
          result.status == knhv::HvStatus::VmfailValid &&
              result.instruction_error == 28);

    instruction.descriptor = 0x5000 | 6ULL | (3ULL << 3);
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "INVEPT accepts a fully encoded single-context EPTP",
          result.status == knhv::HvStatus::Success);

    instruction = Instruction(knhv::VmxOpcode::Vmresume);
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMRESUME re-enters a launched VMCS12",
          result.status == knhv::HvStatus::Success && vcpu.l2_running != 0);

    exit_record.reason = 12;
    result = knhv::ReflectNestedExit(&vcpu, &exit_record);
    Check(state, "a second exit returns control to L1",
          result.status == knhv::HvStatus::Success && vcpu.l2_running == 0);

    instruction = Instruction(knhv::VmxOpcode::Vmlaunch);
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMLAUNCH rejects an already launched VMCS with VMfailValid",
          result.status == knhv::HvStatus::VmfailValid &&
              result.instruction_error == 4 &&
              (result.rflags & knhv::kRflagsZero) != 0 &&
              (result.rflags & knhv::kRflagsCarry) == 0);

    instruction = Instruction(knhv::VmxOpcode::Vmread);
    instruction.flags = knhv::kInstructionOperandIsRegister;
    instruction.encoding = knhv::kVmcsFieldGuestRip;
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMREAD returns the requested field value",
          result.status == knhv::HvStatus::Success && result.value == 0x1000);

    instruction = Instruction(knhv::VmxOpcode::Vmptrst);
    instruction.destination = 0x0001000000000000ULL;
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMPTRST rejects a noncanonical destination",
          result.status == knhv::HvStatus::VmfailInvalid &&
              (result.rflags & knhv::kRflagsCarry) != 0);

    instruction = Instruction(knhv::VmxOpcode::Vmclear);
    instruction.linear_operand = kVmcsOperandLinear;
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMCLEAR removes the current VMCS12",
          result.status == knhv::HvStatus::Success &&
              vcpu.current_vmcs_gpa == ~0ULL);

    instruction = Instruction(knhv::VmxOpcode::Vmresume);
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMRESUME without a current VMCS reports VMfailInvalid",
          result.status == knhv::HvStatus::VmfailInvalid &&
              result.instruction_error == 0 &&
              (result.rflags & knhv::kRflagsCarry) != 0);

    instruction = Instruction(static_cast<knhv::VmxOpcode>(99));
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "unknown VMX encodings inject a virtual undefined instruction",
          result.status == knhv::HvStatus::VirtualUnsupported &&
              result.action == knhv::NestedAction::InjectUndefinedInstruction);

    instruction = Instruction(knhv::VmxOpcode::Vmxoff);
    result = knhv::DispatchNestedInstruction(&vcpu, &instruction);
    Check(state, "VMXOFF returns to the L1 execution context",
          result.status == knhv::HvStatus::Success &&
              vcpu.vmxon_active == 0);

    TestMemory remapped_memory;
    remapped_memory.remap = true;
    const std::uint64_t vmxon_physical = 0x8000;
    const std::uint64_t vmcs_physical = 0x9000;
    WriteU64(remapped_memory, 0x8100, vmxon_physical);
    WriteU64(remapped_memory, 0x8108, vmcs_physical);
    std::memcpy(remapped_memory.bytes.data() + vmxon_physical, &kVmxRevision,
                sizeof(kVmxRevision));
    std::memcpy(remapped_memory.bytes.data() + vmcs_physical, &kVmxRevision,
                sizeof(kVmxRevision));
    knhv::NestedMemory remapped_callbacks = {};
    remapped_callbacks.context = &remapped_memory;
    remapped_callbacks.translate = Translate;
    remapped_callbacks.read = Read;
    remapped_callbacks.write = Write;
    knhv::NestedVcpu remapped_vcpu = {};
    knhv::InitializeNestedVcpu(&remapped_vcpu, &capabilities,
                               &remapped_callbacks);
    const bool remapped_admitted = EnableSyntheticAdmission(remapped_vcpu);
    remapped_vcpu.vmxe_enabled = 1;
    instruction = Instruction(knhv::VmxOpcode::Vmxon);
    instruction.linear_operand = kVmxonOperandLinear;
    result = knhv::DispatchNestedInstruction(&remapped_vcpu, &instruction);
    instruction = Instruction(knhv::VmxOpcode::Vmptrld);
    instruction.linear_operand = kVmcsOperandLinear;
    result = knhv::DispatchNestedInstruction(&remapped_vcpu, &instruction);
    instruction = Instruction(knhv::VmxOpcode::Vmptrst);
    instruction.destination = 0x0FFC;
    result = knhv::DispatchNestedInstruction(&remapped_vcpu, &instruction);
    std::uint64_t stored_pointer = 0;
    std::memcpy(&stored_pointer, remapped_memory.bytes.data() + 0x8FFC,
                sizeof(std::uint32_t));
    std::memcpy(reinterpret_cast<std::uint8_t*>(&stored_pointer) + 4,
                remapped_memory.bytes.data() + 0x9000, sizeof(std::uint32_t));
    Check(state, "linear page crossings preserve translated GPA semantics",
          remapped_admitted && result.status == knhv::HvStatus::Success &&
              stored_pointer == vmcs_physical);

    TestMemory second_memory;
    InitializeVmxOperands(second_memory, kVmxonRegionGpa, kVmcsRegionGpa);
    knhv::NestedMemory second_callbacks = {};
    second_callbacks.context = &second_memory;
    second_callbacks.translate = Translate;
    second_callbacks.read = Read;
    second_callbacks.write = Write;
    knhv::NestedVcpu second_vcpu = {};
    knhv::InitializeNestedVcpu(&second_vcpu, &capabilities,
                               &second_callbacks);
    const bool second_admitted = EnableSyntheticAdmission(second_vcpu);
    second_vcpu.vmxe_enabled = 1;
    instruction = Instruction(knhv::VmxOpcode::Vmxon);
    instruction.linear_operand = kVmxonOperandLinear;
    result = knhv::DispatchNestedInstruction(&second_vcpu, &instruction);
    Check(state, "independent vCPU state does not leak across clients",
          second_admitted && result.status == knhv::HvStatus::Success &&
              second_vcpu.vmxon_active != 0 && vcpu.vmxon_active == 0);

    TestMemory limited_memory;
    InitializeVmxOperands(limited_memory, kVmxonRegionGpa, kVmcsRegionGpa);
    knhv::NestedMemory limited_callbacks = {};
    limited_callbacks.context = &limited_memory;
    limited_callbacks.translate = Translate;
    limited_callbacks.read = Read;
    limited_callbacks.write = Write;
    knhv::NestedVcpu limited_vcpu = {};
    knhv::InitializeNestedVcpu(&limited_vcpu, &capabilities,
                               &limited_callbacks);
    knhv::NestedAdmissionDecision limited_admission = {};
    limited_admission.size = sizeof(limited_admission);
    limited_admission.version = knhv::kNestedLayerContractVersion;
    limited_admission.state = static_cast<std::uint32_t>(
        knhv::NestedAdmissionState::Admitted);
    limited_admission.reason = static_cast<std::uint32_t>(
        knhv::NestedAdmissionReason::None);
    limited_admission.child_layer = 1;
    limited_admission.generation = 1;
    limited_admission.effective_features = knhv::kVmxFeatureVmx;
    const bool limited_bound =
        knhv::BindNestedAdmission(&limited_vcpu, &limited_admission);
    limited_vcpu.vmxe_enabled = 1;
    auto limited_vmxon = Instruction(knhv::VmxOpcode::Vmxon);
    limited_vmxon.linear_operand = kVmxonOperandLinear;
    const knhv::NestedResult limited_vmxon_result =
        knhv::DispatchNestedInstruction(&limited_vcpu, &limited_vmxon);
    auto limited_invept = Instruction(knhv::VmxOpcode::Invept);
    limited_invept.flags = knhv::kDescriptorIsInline;
    limited_invept.descriptor_type = 2;
    const knhv::NestedResult limited_invept_result =
        knhv::DispatchNestedInstruction(&limited_vcpu, &limited_invept);
    Check(state, "admission masks EPT invalidation independently",
          limited_bound &&
              limited_vmxon_result.status == knhv::HvStatus::Success &&
              limited_invept_result.status ==
                  knhv::HvStatus::VirtualUnsupported);

    auto limited_vmptrld = Instruction(knhv::VmxOpcode::Vmptrld);
    limited_vmptrld.linear_operand = kVmcsOperandLinear;
    const knhv::NestedResult limited_vmptrld_result =
        knhv::DispatchNestedInstruction(&limited_vcpu, &limited_vmptrld);
    SetEntryState(limited_vcpu);
    const auto limited_launch = Instruction(knhv::VmxOpcode::Vmlaunch);
    const knhv::NestedResult limited_launch_result =
        knhv::DispatchNestedInstruction(&limited_vcpu, &limited_launch);
    Check(state, "admission blocks an ungranted EPT VM entry",
          limited_vmptrld_result.status == knhv::HvStatus::Success &&
              limited_launch_result.status == knhv::HvStatus::VmfailValid &&
              limited_vcpu.l2_running == 0);

    TestMemory invalidation_memory;
    InitializeVmxOperands(invalidation_memory, kVmxonRegionGpa,
                           kVmcsRegionGpa);
    knhv::NestedMemory invalidation_callbacks = {};
    invalidation_callbacks.context = &invalidation_memory;
    invalidation_callbacks.translate = Translate;
    invalidation_callbacks.read = Read;
    invalidation_callbacks.write = Write;
    knhv::NestedVcpu invalidation_vcpu = {};
    knhv::InitializeNestedVcpu(&invalidation_vcpu, &capabilities,
                               &invalidation_callbacks);
    knhv::NestedAdmissionDecision invalidation_admission = {};
    invalidation_admission.size = sizeof(invalidation_admission);
    invalidation_admission.version = knhv::kNestedLayerContractVersion;
    invalidation_admission.state = static_cast<std::uint32_t>(
        knhv::NestedAdmissionState::Admitted);
    invalidation_admission.reason = static_cast<std::uint32_t>(
        knhv::NestedAdmissionReason::None);
    invalidation_admission.child_layer = 1;
    invalidation_admission.generation = 1;
    invalidation_admission.effective_features =
        knhv::kVmxFeatureVmx | knhv::kVmxFeatureVpid |
        knhv::kVmxFeatureInvvpid;
    invalidation_admission.effective_ept_vpid_caps =
        knhv::kVmxEptVpidCapInvvpid |
        knhv::kVmxEptVpidCapInvvpidIndividualAddress |
        knhv::kVmxEptVpidCapInvvpidSingleContext |
        knhv::kVmxEptVpidCapInvvpidAllContext |
        knhv::kVmxEptVpidCapInvvpidRetainGlobals;
    const bool invalidation_bound =
        knhv::BindNestedAdmission(&invalidation_vcpu,
                                  &invalidation_admission);
    invalidation_vcpu.vmxe_enabled = 1;
    auto invalidation_vmxon = Instruction(knhv::VmxOpcode::Vmxon);
    invalidation_vmxon.linear_operand = kVmxonOperandLinear;
    const knhv::NestedResult invalidation_vmxon_result =
        knhv::DispatchNestedInstruction(&invalidation_vcpu,
                                        &invalidation_vmxon);
    auto invalidation_vmptrld = Instruction(knhv::VmxOpcode::Vmptrld);
    invalidation_vmptrld.linear_operand = kVmcsOperandLinear;
    const knhv::NestedResult invalidation_vmptrld_result =
        knhv::DispatchNestedInstruction(&invalidation_vcpu,
                                        &invalidation_vmptrld);
    Check(state, "INVVPID setup establishes a current VMCS",
          invalidation_bound &&
              invalidation_vmxon_result.status == knhv::HvStatus::Success &&
              invalidation_vmptrld_result.status == knhv::HvStatus::Success);

    auto all_context_invvpid = Instruction(knhv::VmxOpcode::Invvpid);
    all_context_invvpid.flags = knhv::kDescriptorIsInline;
    all_context_invvpid.descriptor_type =
        knhv::kNestedInvvpidAllContexts;
    all_context_invvpid.descriptor = 0x0005;
    all_context_invvpid.destination = 0x0001000000000000ULL;
    const knhv::NestedResult all_context_result =
        knhv::DispatchNestedInstruction(&invalidation_vcpu,
                                        &all_context_invvpid);
    Check(state, "all-context INVVPID ignores VPID and linear address",
          all_context_result.status == knhv::HvStatus::Success);

    auto single_context_invvpid = Instruction(knhv::VmxOpcode::Invvpid);
    single_context_invvpid.flags = knhv::kDescriptorIsInline;
    single_context_invvpid.descriptor_type =
        knhv::kNestedInvvpidSingleContext;
    single_context_invvpid.descriptor = 0x0005;
    single_context_invvpid.destination = 0x0001000000000000ULL;
    const knhv::NestedResult single_context_result =
        knhv::DispatchNestedInstruction(&invalidation_vcpu,
                                        &single_context_invvpid);
    Check(state, "single-context INVVPID ignores its linear address",
          single_context_result.status == knhv::HvStatus::Success);

    auto individual_invvpid = Instruction(knhv::VmxOpcode::Invvpid);
    individual_invvpid.flags = knhv::kDescriptorIsInline;
    individual_invvpid.descriptor_type =
        knhv::kNestedInvvpidIndividualAddress;
    individual_invvpid.descriptor = 0x0005;
    individual_invvpid.destination = 0x0001000000000000ULL;
    const knhv::NestedResult individual_result =
        knhv::DispatchNestedInstruction(&invalidation_vcpu,
                                        &individual_invvpid);
    Check(state, "individual-address INVVPID requires a canonical address",
          individual_result.status == knhv::HvStatus::VmfailValid &&
              individual_result.instruction_error == 28);

    individual_invvpid.destination = 0;
    individual_invvpid.descriptor = (1ULL << 16) | 5ULL;
    const knhv::NestedResult reserved_vpid_result =
        knhv::DispatchNestedInstruction(&invalidation_vcpu,
                                        &individual_invvpid);
    Check(state, "INVVPID rejects nonzero reserved VPID bits",
          reserved_vpid_result.status == knhv::HvStatus::VmfailValid &&
              reserved_vpid_result.instruction_error == 28);

    knhv::NestedAdmissionDecision all_only_admission =
        invalidation_admission;
    all_only_admission.effective_ept_vpid_caps =
        knhv::kVmxEptVpidCapInvvpid |
        knhv::kVmxEptVpidCapInvvpidAllContext;
    knhv::NestedVcpu all_only_vcpu = {};
    knhv::InitializeNestedVcpu(&all_only_vcpu, &capabilities,
                               &invalidation_callbacks);
    const bool all_only_bound =
        knhv::BindNestedAdmission(&all_only_vcpu, &all_only_admission);
    all_only_vcpu.vmxe_enabled = 1;
    const knhv::NestedResult all_only_vmxon_result =
        knhv::DispatchNestedInstruction(&all_only_vcpu,
                                        &invalidation_vmxon);
    const knhv::NestedResult all_only_vmptrld_result =
        knhv::DispatchNestedInstruction(&all_only_vcpu,
                                        &invalidation_vmptrld);
    individual_invvpid.descriptor = 5;
    const knhv::NestedResult unsupported_type_result =
        knhv::DispatchNestedInstruction(&all_only_vcpu,
                                        &individual_invvpid);
    Check(state, "INVVPID type admission is enforced independently",
          all_only_bound &&
              all_only_vmxon_result.status == knhv::HvStatus::Success &&
              all_only_vmptrld_result.status == knhv::HvStatus::Success &&
              unsupported_type_result.status == knhv::HvStatus::VmfailValid &&
              unsupported_type_result.instruction_error == 28);

    TestMemory exhausted_memory;
    InitializeVmxOperands(exhausted_memory, kVmxonRegionGpa,
                           kVmcsRegionGpa);
    knhv::NestedMemory exhausted_callbacks = {};
    exhausted_callbacks.context = &exhausted_memory;
    exhausted_callbacks.translate = Translate;
    exhausted_callbacks.read = Read;
    exhausted_callbacks.write = Write;
    knhv::NestedVcpu exhausted_vcpu = {};
    knhv::InitializeNestedVcpu(&exhausted_vcpu, &capabilities,
                               &exhausted_callbacks);
    Check(state, "generation exhaustion quarantines nested VMXON",
          EnableSyntheticAdmission(exhausted_vcpu));
    exhausted_vcpu.vmxe_enabled = 1;
    exhausted_vcpu.generation = ~static_cast<std::uint32_t>(0);
    auto exhausted_vmxon = Instruction(knhv::VmxOpcode::Vmxon);
    exhausted_vmxon.linear_operand = kVmxonOperandLinear;
    const knhv::NestedResult exhausted_vmxon_result =
        knhv::DispatchNestedInstruction(&exhausted_vcpu, &exhausted_vmxon);
    Check(state, "VMXON does not wrap its lifecycle generation",
          exhausted_vmxon_result.status == knhv::HvStatus::RecoveryRequired &&
              exhausted_vmxon_result.action ==
                  knhv::NestedAction::QuarantineSession &&
              exhausted_vcpu.vmxon_active == 0 &&
              !knhv::IsNestedAdmissionActive(&exhausted_vcpu));
}

}  // namespace knhv_tests
