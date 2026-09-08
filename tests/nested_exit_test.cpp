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
    knhv::ExitRecord record = MakeRecord(knhv::ExitReason::ExceptionOrNmi, 4);
    knhv::NestedExitPacketV2 packet = {};
    Check(state, "nested exit packet accepts a valid interruption record",
          knhv::InitializeNestedExitPacketV2(
              &record, 3, 2, 0x21, 0x22,
              knhv::kNestedExitPacketFlagHasInterruption, &packet) &&
              (packet.flags & knhv::kNestedExitPacketFlagHasInterruption) != 0);
    packet.interruption_info = (1U << 31U) | (3U << 8U) | 14U;
    Check(state, "nested exit packet validates interruption reserved bits",
          knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
    packet.interruption_info |= 1U << 11U;
    Check(state, "nested exit packet rejects interruption reserved bits",
          !knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
    packet.flags |= 1U << 31U;
    Check(state, "nested exit packet rejects an unknown packet flag",
          !knhv::IsNestedExitPacketV2Valid(&packet, 52, 48));
}

}  // namespace

void RunNestedExitPacketContract(TestState& state) {
    CheckBuildAndEvaluate(state);
    CheckAddressAndPolicyFailures(state);
    CheckOptionalFields(state);
}

}  // namespace knhv_tests
