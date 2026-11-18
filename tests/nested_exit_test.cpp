#include "test_support.h"

#include "knhv_nested_exit.h"

namespace knhv_tests {
namespace {

knhv::ExitRecord MakeRecord(knhv::ExitReason reason, std::uint64_t generation) {
    knhv::ExitRecord record = {};
    record.size = sizeof(record);
    record.version = knhv::kExitContractVersion;
    record.reason = static_cast<std::uint32_t>(reason);
    record.instruction_length = 3;
    record.guest_rip = 0x1000;
    record.generation = generation;
    return record;
}

knhv::ExitPolicy MakeVmxPolicy(std::uint64_t generation) {
    knhv::ExitPolicy policy = {};
    policy.size = sizeof(policy);
    policy.version = knhv::kExitContractVersion;
    policy.level = 1;
    policy.flags = knhv::kExitPolicyReflectVmx;
    policy.allowed_classes = knhv::kExitClassNestedVmx;
    policy.max_instruction_length = 15;
    policy.generation = generation;
    return policy;
}

knhv::ExitPolicy MakeEptPolicy(std::uint64_t generation) {
    knhv::ExitPolicy policy = MakeVmxPolicy(generation);
    policy.flags = knhv::kExitPolicyReflectEpt;
    policy.allowed_classes = knhv::kExitClassMemory;
    return policy;
}

void CheckBuildAndEvaluate(TestState& state) {
    const knhv::ExitRecord record =
        MakeRecord(knhv::ExitReason::Vmxon, 11);
    knhv::NestedExitPacketV2 packet = {};
    Check(state, "nested exit packet copies bounded VM-exit metadata",
          knhv::InitializeNestedExitPacketV2(&record, 7, 1, 0x12, 0x34, 0,
                                             &packet) &&
              knhv::IsNestedExitPacketV2Valid(&packet, 52, 48) &&
              packet.l0_generation == 7 && packet.l1_generation == 11 &&
              packet.basic_reason ==
                  static_cast<std::uint32_t>(knhv::ExitReason::Vmxon));

    const knhv::ExitPolicy policy = MakeVmxPolicy(11);
    knhv::ExitDecision decision = {};
    Check(state, "nested exit packet reuses the L1 reflection policy",
          knhv::EvaluateNestedExitPacketV2(
              &packet, &policy, 52, 48, 7, 11, 1, 0x12, 0x34, &decision) ==
              knhv::NestedExitPacketStatus::Success &&
              decision.action ==
                  static_cast<std::uint32_t>(knhv::ExitAction::ReflectToL1));
    Check(state, "nested exit packet rejects a stale L1 generation",
          knhv::EvaluateNestedExitPacketV2(
              &packet, &policy, 52, 48, 7, 12, 1, 0x12, 0x34, &decision) ==
              knhv::NestedExitPacketStatus::GenerationMismatch &&
              decision.action == static_cast<std::uint32_t>(
                                     knhv::ExitAction::QuarantineVcpu));
}

void CheckAddressAndPolicyFailures(TestState& state) {
    knhv::ExitRecord record =
        MakeRecord(knhv::ExitReason::EptViolation, 11);
    record.guest_linear = 0x4000;
    record.guest_physical = 0x5000;
    record.flags = knhv::kExitRecordHostOwned;
    knhv::NestedExitPacketV2 packet = {};
    Check(state, "nested exit packet preserves EPT address presence",
          knhv::InitializeNestedExitPacketV2(&record, 7, 1, 0x12, 0x34, 0,
                                             &packet) &&
              (packet.flags & knhv::kNestedExitPacketFlagHasGuestLinear) != 0 &&
              (packet.flags & knhv::kNestedExitPacketFlagHasGuestPhysical) != 0);
    const knhv::ExitPolicy policy = MakeEptPolicy(11);
    knhv::ExitDecision decision = {};
    Check(state, "host-owned EPT exits are quarantined before reflection",
          knhv::EvaluateNestedExitPacketV2(
              &packet, &policy, 52, 48, 7, 11, 1, 0x12, 0x34, &decision) ==
              knhv::NestedExitPacketStatus::QuarantineRequired &&
              decision.action == static_cast<std::uint32_t>(
                                     knhv::ExitAction::QuarantineVcpu));

    packet.reserved_tail[0] = 1;
    Check(state, "nested exit packet rejects nonzero reserved data",
          !knhv::IsNestedExitPacketV2Valid(&packet, 52, 48) &&
              knhv::EvaluateNestedExitPacketV2(
                  &packet, &policy, 52, 48, 7, 11, 1, 0x12, 0x34,
                  &decision) ==
                  knhv::NestedExitPacketStatus::InvalidParameter);
}

void CheckOptionalFields(TestState& state) {
    const auto record = MakeRecord(knhv::ExitReason::ExceptionOrNmi, 4);
    knhv::NestedExitPacketV2 packet = {};
    Check(state, "nested exit packet accepts an empty optional event slot",
          knhv::InitializeNestedExitPacketV2(
              &record, 3, 2, 0x21, 0x22,
              knhv::kNestedExitPacketFlagHasInterruption, &packet) &&
              (packet.flags & knhv::kNestedExitPacketFlagHasInterruption) != 0);
    packet.interruption_error_code = 5;
    Check(state, "nested exit packet rejects an error code in an empty slot",
          !knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
    packet.interruption_error_code = 0;
    packet.flags |= 1U << 31U;
    Check(state, "nested exit packet rejects an unknown packet flag",
          !knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
}

void CheckEventEncoding(TestState& state) {
    constexpr knhv::u32 valid = 1U << 31U;
    constexpr knhv::u32 error_code_valid = 1U << 11U;
    constexpr knhv::u32 nmi_unblocking = 1U << 12U;
    constexpr knhv::u32 page_fault = valid | (3U << 8U) | 14U;
    constexpr knhv::u32 nmi = valid | (2U << 8U) | 2U;
    constexpr knhv::u32 software_interrupt = valid | (4U << 8U) | 0x80U;
    const auto record = MakeRecord(knhv::ExitReason::ExceptionOrNmi, 4);
    knhv::NestedExitPacketV2 packet = {};
    const auto flags = knhv::kNestedExitPacketFlagHasInterruption |
                       knhv::kNestedExitPacketFlagHasIdtVectoring;
    Check(state, "event encoding tests initialize an exit packet",
          knhv::InitializeNestedExitPacketV2(
              &record, 3, 2, 0x21, 0x22, flags, &packet));

    packet.interruption_info = page_fault | error_code_valid | nmi_unblocking;
    packet.interruption_error_code = 5;
    Check(state, "VM-exit page fault carries an error code and NMI unblocking",
          knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
    packet.interruption_info = page_fault;
    Check(state, "VM-exit error code requires its validity bit",
          !knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
    packet.interruption_error_code = 0;
    struct InvalidEvent {
        const char* name;
        knhv::u32 info;
    };
    const InvalidEvent invalid_events[] = {
        {"VM-exit rejects interruption reserved bits", page_fault | (1U << 14U)},
        {"VM-exit rejects nonzero invalid interruption info", (3U << 8U) | 14U},
        {"VM-exit rejects an error code on an NMI", nmi | error_code_valid},
        {"VM-exit rejects an incorrect NMI vector", nmi ^ 1U},
        {"VM-exit rejects unused interruption type 1", valid | (1U << 8U)},
        {"VM-exit rejects unused interruption type 7", valid | (7U << 8U)},
        {"VM-exit rejects the IDT software interrupt type", software_interrupt},
    };
    for (const auto& event : invalid_events) {
        packet.interruption_info = event.info;
        Check(state, event.name,
              !knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
    }

    packet.interruption_info = 0;
    packet.idt_vectoring_info = software_interrupt;
    Check(state, "IDT vectoring can describe software interrupts",
          knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
    packet.idt_vectoring_info = page_fault | error_code_valid;
    Check(state, "IDT vectoring accepts an explicitly valid zero error code",
          knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
    packet.idt_vectoring_info |= nmi_unblocking;
    Check(state, "normalized IDT vectoring clears the undefined bit 12",
          !knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
}

void CheckErrorCodeVectors(TestState& state) {
    constexpr knhv::u32 exception_with_error = (1U << 31U) | (1U << 11U) | (3U << 8U);
    const auto record = MakeRecord(knhv::ExitReason::ExceptionOrNmi, 4);
    knhv::NestedExitPacketV2 packet = {};
    const auto flags = knhv::kNestedExitPacketFlagHasInterruption |
                       knhv::kNestedExitPacketFlagHasIdtVectoring;
    Check(state, "error code vector tests initialize an exit packet",
          knhv::InitializeNestedExitPacketV2(
              &record, 3, 2, 0x21, 0x22, flags, &packet));
    packet.interruption_info = exception_with_error | 6U;
    Check(state, "VM-exit invalid opcode does not have an error code",
          !knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
    packet.interruption_info = exception_with_error | 21U;
    packet.interruption_error_code = 1U;
    Check(state, "VM-exit control-protection exception can carry an error code",
          knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
    packet.idt_vectoring_info = exception_with_error | 6U;
    packet.idt_vectoring_error_code = 2U;
    Check(state, "IDT vectoring can report a VM-entry injected error code",
          knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
}

void CheckGuestExecutionStateFlag(TestState& state) {
    const auto record = MakeRecord(knhv::ExitReason::EptViolation, 4);
    knhv::NestedExitPacketV2 packet = {};
    Check(state, "partial exit records cannot advertise a complete V2 guest snapshot",
          !knhv::InitializeNestedExitPacketV2(&record, 3, 2, 0x21, 0x22,
              knhv::kNestedExitPacketFlagHasGuestExecutionState, &packet));
}

}  // namespace

void RunNestedExitPacketContract(TestState& state) {
    CheckBuildAndEvaluate(state);
    CheckAddressAndPolicyFailures(state);
    CheckOptionalFields(state);
    CheckEventEncoding(state);
    CheckErrorCodeVectors(state);
    CheckGuestExecutionStateFlag(state);
}

}  // namespace knhv_tests
