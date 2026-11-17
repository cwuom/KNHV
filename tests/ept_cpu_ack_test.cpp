#include "test_support.h"

#include "knhv_ept_cpu_ack.h"

#include <array>
#include <cstring>

namespace knhv_tests {
namespace {

knhv::EptGeneration MakePending() {
    knhv::EptGeneration pending = {};
    pending.size = sizeof(pending);
    pending.version = knhv::kEptContractVersion;
    pending.generation = 8;
    pending.parent_generation = 7;
    pending.state = static_cast<knhv::u32>(knhv::EptGenerationState::Pending);
    pending.required_cpu_acks = 3;
    return pending;
}

bool SameSet(const knhv::EptCpuAckSet& left,
             const knhv::EptCpuAckSet& right) {
    return std::memcmp(&left, &right, sizeof(left)) == 0;
}

void CheckUniqueCoverage(TestState& state) {
    const knhv::u32 cpus[] = {0, 65, 4095};
    knhv::EptCpuAckSet acks = {};
    Check(state, "EPT CPU ACK captures a sparse generation-bound target set",
          knhv::InitializeEptCpuAckSet(8, cpus, 3, &acks) &&
              knhv::IsEptCpuAckSetValid(&acks) &&
              acks.generation == 8 && acks.target_count == 3 &&
              acks.acknowledged_count == 0);
    Check(state, "EPT CPU ACK accepts the highest CPU index first",
          knhv::AcknowledgeEptCpu(&acks, 8, 4095) &&
              acks.acknowledged_count == 1);
    const auto before_duplicate = acks;
    Check(state, "EPT CPU ACK rejects duplicate receipts without mutation",
          !knhv::AcknowledgeEptCpu(&acks, 8, 4095) &&
              SameSet(acks, before_duplicate));
    Check(state, "EPT CPU ACK rejects stale generations without mutation",
          !knhv::AcknowledgeEptCpu(&acks, 7, 65) &&
              SameSet(acks, before_duplicate));
    Check(state, "EPT CPU ACK rejects unselected CPUs without mutation",
          !knhv::AcknowledgeEptCpu(&acks, 8, 64) &&
              SameSet(acks, before_duplicate));
    Check(state, "EPT CPU ACK rejects out-of-range CPU indices",
          !knhv::AcknowledgeEptCpu(&acks, 8, 4096) &&
              !knhv::AcknowledgeEptCpu(&acks, 8, ~0U) &&
              SameSet(acks, before_duplicate));
    Check(state, "EPT CPU ACK remains incomplete when one target is missing",
          knhv::AcknowledgeEptCpu(&acks, 8, 65) &&
              !knhv::IsEptCpuAckSetComplete(&acks, 8));
    Check(state, "EPT CPU ACK completes after every distinct target replies",
          knhv::AcknowledgeEptCpu(&acks, 8, 0) &&
              knhv::IsEptCpuAckSetComplete(&acks, 8) &&
              !knhv::IsEptCpuAckSetComplete(&acks, 9) &&
              acks.acknowledged_count == 3);
}

void CheckInitialization(TestState& state) {
    const knhv::u32 cpus[] = {0, 65, 4095};
    knhv::EptCpuAckSet acks = {};
    knhv::InitializeEptCpuAckSet(8, cpus, 3, &acks);
    const auto before = acks;
    const knhv::u32 duplicates[] = {2, 2};
    const knhv::u32 out_of_range[] = {2, 4096};
    const knhv::u32 huge_index[] = {~0U};
    Check(state, "EPT CPU ACK rejects duplicate targets atomically",
          !knhv::InitializeEptCpuAckSet(9, duplicates, 2, &acks) &&
              SameSet(acks, before));
    Check(state, "EPT CPU ACK rejects invalid target indices atomically",
          !knhv::InitializeEptCpuAckSet(9, out_of_range, 2, &acks) &&
              !knhv::InitializeEptCpuAckSet(9, huge_index, 1, &acks) &&
              SameSet(acks, before));
    Check(state, "EPT CPU ACK rejects zero generation and empty targets",
          !knhv::InitializeEptCpuAckSet(0, cpus, 3, &acks) &&
              !knhv::InitializeEptCpuAckSet(9, cpus, 0, &acks) &&
              SameSet(acks, before));
    Check(state, "EPT CPU ACK rejects overflowing target counts before reads",
          !knhv::InitializeEptCpuAckSet(9, cpus, 4097, &acks) &&
              !knhv::InitializeEptCpuAckSet(9, cpus, ~0U, &acks) &&
              SameSet(acks, before));
    Check(state, "EPT CPU ACK rejects null pointers",
          !knhv::InitializeEptCpuAckSet(9, nullptr, 3, &acks) &&
              !knhv::InitializeEptCpuAckSet(9, cpus, 3, nullptr) &&
              !knhv::IsEptCpuAckSetValid(nullptr) &&
              !knhv::AcknowledgeEptCpu(nullptr, 8, 0) &&
              !knhv::IsEptCpuAckSetComplete(nullptr, 8) &&
              SameSet(acks, before));
}

void CheckPublication(TestState& state) {
    const knhv::u32 cpus[] = {0, 65, 4095};
    knhv::EptCpuAckSet acks = {};
    knhv::InitializeEptCpuAckSet(8, cpus, 3, &acks);
    auto pending = MakePending();
    pending.observed_cpu_acks = 3;
    auto before = pending;
    Check(state, "EPT publication rejects count-only coverage without receipts",
          !knhv::PublishEptGenerationWithCpuAcks(&pending, &acks) &&
              std::memcmp(&pending, &before, sizeof(pending)) == 0);
    knhv::AcknowledgeEptCpu(&acks, 8, 0);
    knhv::AcknowledgeEptCpu(&acks, 8, 65);
    Check(state, "EPT publication rejects missing CPUs despite full counters",
          !knhv::PublishEptGenerationWithCpuAcks(&pending, &acks) &&
              std::memcmp(&pending, &before, sizeof(pending)) == 0);
    knhv::AcknowledgeEptCpu(&acks, 8, 4095);
    pending.generation = 9;
    before = pending;
    Check(state, "EPT publication rejects receipts from another generation",
          !knhv::PublishEptGenerationWithCpuAcks(&pending, &acks) &&
              std::memcmp(&pending, &before, sizeof(pending)) == 0);
    pending = MakePending();
    pending.required_cpu_acks = 2;
    before = pending;
    Check(state, "EPT publication rejects a different required CPU set size",
          !knhv::PublishEptGenerationWithCpuAcks(&pending, &acks) &&
              std::memcmp(&pending, &before, sizeof(pending)) == 0);
    pending = MakePending();
    pending.parent_generation = ~0ULL;
    before = pending;
    Check(state, "EPT publication rejects wrapped parent generations",
          !knhv::PublishEptGenerationWithCpuAcks(&pending, &acks) &&
              std::memcmp(&pending, &before, sizeof(pending)) == 0);
    pending = MakePending();
    Check(state, "EPT publication consumes complete CPU receipts",
          knhv::PublishEptGenerationWithCpuAcks(&pending, &acks) &&
              pending.state ==
                  static_cast<knhv::u32>(knhv::EptGenerationState::Active) &&
              pending.observed_cpu_acks == 3 && pending.generation == 8);
    before = pending;
    Check(state, "EPT publication cannot republish an active generation",
          !knhv::PublishEptGenerationWithCpuAcks(&pending, &acks) &&
              std::memcmp(&pending, &before, sizeof(pending)) == 0);
    Check(state, "EPT publication rejects null input without side effects",
          !knhv::PublishEptGenerationWithCpuAcks(nullptr, &acks) &&
              !knhv::PublishEptGenerationWithCpuAcks(&pending, nullptr));
}

void CheckCorruptCoverage(TestState& state) {
    const knhv::u32 cpus[] = {0, 65, 4095};
    knhv::EptCpuAckSet acks = {};
    knhv::InitializeEptCpuAckSet(8, cpus, 3, &acks);
    acks.acknowledged_count = 3;
    Check(state, "EPT CPU ACK rejects forged counts without target receipts",
          !knhv::IsEptCpuAckSetValid(&acks) &&
              !knhv::IsEptCpuAckSetComplete(&acks, 8));
    knhv::InitializeEptCpuAckSet(8, cpus, 3, &acks);
    acks.acknowledged[0] = 2;
    acks.acknowledged_count = 1;
    const auto before = acks;
    auto pending = MakePending();
    Check(state, "EPT CPU ACK rejects receipts outside the captured target set",
          !knhv::IsEptCpuAckSetValid(&acks) &&
              !knhv::AcknowledgeEptCpu(&acks, 8, 65) &&
              !knhv::PublishEptGenerationWithCpuAcks(&pending, &acks) &&
              SameSet(acks, before));
    knhv::InitializeEptCpuAckSet(8, cpus, 3, &acks);
    acks.target_count = 2;
    Check(state, "EPT CPU ACK rejects an inconsistent target count",
          !knhv::IsEptCpuAckSetValid(&acks));
}

void CheckPublicationContract(TestState& state) {
    const knhv::u32 cpus[] = {0, 65, 4095};
    knhv::EptCpuAckSet acks = {};
    knhv::InitializeEptCpuAckSet(8, cpus, 3, &acks);
    for (const auto cpu : cpus) knhv::AcknowledgeEptCpu(&acks, 8, cpu);
    const auto reject = [&](std::string_view name,
                            knhv::EptGeneration pending) {
        const auto before = pending;
        Check(state, name,
              !knhv::PublishEptGenerationWithCpuAcks(&pending, &acks) &&
                  std::memcmp(&pending, &before, sizeof(pending)) == 0);
    };
    auto pending = MakePending();
    pending.version = 2;
    reject("EPT publication rejects unknown contract versions", pending);
    pending = MakePending();
    pending.size = sizeof(pending) - 1U;
    reject("EPT publication rejects truncated contracts", pending);
    pending.size = 4097;
    reject("EPT publication rejects oversized contracts", pending);
    pending = MakePending();
    pending.reserved = 1;
    reject("EPT publication rejects reserved data", pending);
    pending = MakePending();
    pending.parent_generation = 0;
    reject("EPT publication rejects absent parent generations", pending);
    pending.parent_generation = 6;
    reject("EPT publication rejects skipped generations", pending);
    pending = MakePending();
    pending.observed_cpu_acks = ~0U;
    reject("EPT publication rejects overflowing legacy counters", pending);
    pending = MakePending();
    pending.state =
        static_cast<knhv::u32>(knhv::EptGenerationState::Retired);
    reject("EPT publication rejects already retired generations", pending);
    pending.state =
        static_cast<knhv::u32>(knhv::EptGenerationState::Quarantined);
    reject("EPT publication rejects quarantined generations", pending);
}

void CheckFullCapacity(TestState& state) {
    std::array<knhv::u32, 4096> cpus = {};
    for (knhv::u32 index = 0; index < cpus.size(); ++index) {
        cpus[index] = index;
    }
    knhv::EptCpuAckSet acks = {};
    bool accepted = knhv::InitializeEptCpuAckSet(
        ~0ULL, cpus.data(), static_cast<knhv::u32>(cpus.size()), &acks);
    for (knhv::u32 index = 4096; index != 0; --index) {
        accepted = knhv::AcknowledgeEptCpu(&acks, ~0ULL, index - 1) &&
                   accepted;
    }
    Check(state, "EPT CPU ACK covers all 4096 logical indices without overflow",
          accepted && acks.acknowledged_count == 4096 &&
              knhv::IsEptCpuAckSetComplete(&acks, ~0ULL));
}

}  // namespace

void RunEptCpuAckContract(TestState& state) {
    CheckUniqueCoverage(state);
    CheckInitialization(state);
    CheckPublication(state);
    CheckCorruptCoverage(state);
    CheckPublicationContract(state);
    CheckFullCapacity(state);
}

}  // namespace knhv_tests
