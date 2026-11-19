#include "test_support.h"

#include "knhv_ept_cpu_ack.h"

#include <cstring>
#include <vector>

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

knhv::EptGeneration MakeActive() {
    auto current = MakePending();
    current.generation = 7;
    current.parent_generation = 6;
    current.state = static_cast<knhv::u32>(knhv::EptGenerationState::Active);
    current.observed_cpu_acks = current.required_cpu_acks;
    return current;
}

void CheckBoundPublication(TestState& state) {
    using knhv::EptInvalidationIdentity;
    using knhv::EptInvalidationReceipt;
    using knhv::EptInvalidationScope;
    auto current = MakeActive();
    const auto before = current;
    const EptInvalidationIdentity identity{11, 12, 13, 14,
                                           EptInvalidationScope::EptAndVpidContext};
    knhv::u32 cpus[] = {0, 65, 4095};
    knhv::EptInvalidationUpdate update;
    auto unknown_scope = identity;
    unknown_scope.scope = static_cast<EptInvalidationScope>(0);
    Check(state, "bound EPT publication rejects missing targets and unsupported scopes",
          !update.Begin(current, identity, cpus, 0) &&
              !update.Begin(current, unknown_scope, cpus, 3) &&
              !update.Publish(identity, nullptr));
    Check(state, "bound EPT publication captures identities and CPU enrollment",
          update.Begin(current, identity, cpus, 3));

    const EptInvalidationReceipt receipt{identity, 8, 65, true};
    auto changed = receipt;
    changed.identity.owner_id++;
    Check(state, "bound EPT ACK refuses a different owner", !update.Acknowledge(changed));
    changed = receipt;
    changed.identity.binding_epoch++;
    Check(state, "bound EPT ACK refuses a recycled binding", !update.Acknowledge(changed));
    changed = receipt;
    changed.identity.operation_id++;
    Check(state, "bound EPT ACK refuses a different operation", !update.Acknowledge(changed));
    changed = receipt;
    changed.identity.topology_epoch++;
    Check(state, "bound EPT ACK refuses a different topology epoch",
          !update.Acknowledge(changed));
    changed = receipt;
    changed.identity.scope = EptInvalidationScope::EptContext;
    Check(state, "bound EPT ACK refuses narrower invalidation", !update.Acknowledge(changed));
    changed = receipt;
    changed.generation--;
    Check(state, "bound EPT ACK refuses a different generation", !update.Acknowledge(changed));
    changed = receipt;
    changed.succeeded = false;
    Check(state, "bound EPT ACK refuses a failed operation", !update.Acknowledge(changed));

    cpus[1] = 66;
    changed = receipt;
    changed.logical_cpu_index = cpus[1];
    Check(state, "bound EPT ACK refuses an equal-size replacement CPU set",
          !update.Begin(current, identity, cpus, 3) && !update.Acknowledge(changed));
    Check(state, "bound EPT publication leaves the active generation intact while pending",
          !update.Publish(identity, &current) &&
              std::memcmp(&current, &before, sizeof(current)) == 0);
    Check(state, "bound EPT ACK accepts a successful retry exactly once",
          update.Acknowledge(receipt) && !update.Acknowledge(receipt) &&
              update.Acknowledge({identity, 8, 0, true}) &&
              update.Acknowledge({identity, 8, 4095, true}));

    auto bad_parent = current;
    bad_parent.generation++;
    Check(state, "bound EPT publication rejects a changed active generation",
          !update.Publish(identity, &bad_parent) && bad_parent.generation == 8);
    auto wrong_topology = identity;
    wrong_topology.topology_epoch++;
    Check(state, "bound EPT publication requires the original topology identity",
          !update.Publish(wrong_topology, &current) &&
              std::memcmp(&current, &before, sizeof(current)) == 0);
    auto same_generation = current;
    Check(state, "bound EPT publication rejects another active object of the same generation",
          !update.Publish(identity, &same_generation) &&
              std::memcmp(&same_generation, &before, sizeof(same_generation)) == 0 &&
              std::memcmp(&current, &before, sizeof(current)) == 0);
    Check(state, "bound EPT publication only commits after all matching CPUs reply",
          update.Publish(identity, &current) && current.generation == 8 &&
              current.parent_generation == 7 && current.observed_cpu_acks == 3 &&
              current.state == static_cast<knhv::u32>(knhv::EptGenerationState::Active));
    Check(state, "bound EPT publication consumes its pending stage once",
          !update.Publish(identity, &current) && !update.Acknowledge(receipt));
}

void CheckBoundPublicationReuse(TestState& state) {
    using knhv::EptInvalidationIdentity;
    using knhv::EptInvalidationScope;
    auto current = MakeActive();
    const EptInvalidationIdentity first{21, 22, 23, 24, EptInvalidationScope::EptContext};
    knhv::EptInvalidationUpdate update;
    const knhv::u32 first_cpu = 2;
    const knhv::u32 next_cpu = 3;
    Check(state, "bound EPT publication can commit a sparse first generation",
          update.Begin(current, first, &first_cpu, 1) &&
              update.Acknowledge({first, 8, first_cpu, true}) &&
              update.Publish(first, &current));
    auto next = first;
    next.operation_id++;
    next.topology_epoch++;
    auto old = MakeActive();
    auto foreign = next;
    foreign.binding_epoch++;
    auto old_topology = next;
    old_topology.topology_epoch = first.topology_epoch - 1;
    auto other_current = current;
    Check(state, "bound EPT publication refuses rebinding and replay",
          !update.Begin(current, first, &next_cpu, 1) &&
              !update.Begin(old, next, &next_cpu, 1) &&
              !update.Begin(current, foreign, &next_cpu, 1) &&
              !update.Begin(current, old_topology, &next_cpu, 1) &&
              !update.Begin(other_current, next, &next_cpu, 1));
    Check(state, "bound EPT publication freezes a new topology for the next update",
          update.Begin(current, next, &next_cpu, 1) &&
              !update.Acknowledge({first, 9, next_cpu, true}) &&
              !update.Acknowledge({next, 9, first_cpu, true}) &&
              update.Acknowledge({next, 9, next_cpu, true}) &&
              update.Publish(next, &current) && current.generation == 9);
}

void CheckRundownPublicationGate(TestState& state) {
    using knhv::EptInvalidationIdentity;
    using knhv::EptInvalidationScope;
    auto current = MakeActive();
    const EptInvalidationIdentity identity{
        31, 32, 33, 34, EptInvalidationScope::EptContext};
    const knhv::u32 targets[] = {0, 65};
    const knhv::u32 duplicates[] = {0, 0};
    knhv::EptInvalidationUpdate update;
    knhv::EptGenerationRundown rundown;
    knhv::EptGenerationRundown duplicate_rundown;
    knhv::EptGenerationReference reader;
    knhv::u64 retired = ~0ULL;

    Check(state, "EPT permits one rundown per active generation",
          update.TrackGeneration(current, rundown, 31, 32) &&
              !update.TrackGeneration(current, duplicate_rundown, 31, 32) &&
              !duplicate_rundown.Acquire(reader));
    knhv::EptGenerationReference released;
    const bool originally_held =
        rundown.Acquire(released) && rundown.Release(released);
    const bool reissued = rundown.Acquire(released);
    if (reissued) (void)rundown.Release(released);
    Check(state, "EPT never reissues a released reference to a later reader",
          originally_held && !reissued && !rundown.Release(released));
    auto foreign = identity;
    foreign.binding_epoch++;
    Check(state, "failed EPT begin leaves the correct rundown open",
          !update.Begin(current, foreign, targets, 2) &&
              !update.Begin(current, identity, duplicates, 2) &&
              rundown.Acquire(reader) && !rundown.Acquire(reader));
    Check(state, "EPT freezes new references while allowing old references to drain",
          update.Begin(current, identity, targets, 2) &&
              rundown.Release(reader) && !rundown.Acquire(reader) &&
              !rundown.Release(reader));
    Check(state, "zero old EPT references cannot replace an invalidation receipt",
          update.Acknowledge({identity, 8, 65, true}) &&
              !update.Acknowledge({identity, 8, 0, false}) &&
              !update.Publish(identity, &current) &&
              !rundown.TryRetire(&retired) && retired == ~0ULL &&
              current.generation == 7);
    Check(state, "EPT retirement becomes available after the final CPU receipt",
          update.Acknowledge({identity, 8, 0, true}) &&
              update.Publish(identity, &current) && current.generation == 8 &&
              !rundown.TryRetire(nullptr) && rundown.TryRetire(&retired) &&
              retired == 7 && !rundown.TryRetire(&retired));
}

void CheckRundownAcrossUpdates(TestState& state) {
    using knhv::EptInvalidationIdentity;
    using knhv::EptInvalidationScope;
    auto current = MakeActive();
    const EptInvalidationIdentity first{
        41, 42, 43, 44, EptInvalidationScope::EptAndVpidContext};
    auto next = first;
    next.operation_id++;
    const knhv::u32 target = 65;
    knhv::EptInvalidationUpdate update;
    knhv::EptGenerationRundown old_rundown;
    knhv::EptGenerationRundown new_rundown;
    knhv::EptGenerationReference old_reader;
    knhv::EptGenerationReference new_reader;
    knhv::u64 retired = ~0ULL;
    Check(state, "EPT publishes with an old reference without authorizing reclamation",
          update.TrackGeneration(current, old_rundown, 41, 42) &&
              old_rundown.Acquire(old_reader) &&
              update.Begin(current, first, &target, 1) &&
              update.Acknowledge({first, 8, target, true}) &&
              update.Publish(first, &current) && current.generation == 8 &&
              !old_rundown.TryRetire(&retired) && retired == ~0ULL);
    Check(state, "EPT starts the next tracked generation while the old one drains",
          !update.Begin(current, next, &target, 1) &&
              !update.TrackGeneration(current, old_rundown, 41, 42) &&
              update.TrackGeneration(current, new_rundown, 41, 42) &&
              new_rundown.Acquire(new_reader) &&
              update.Begin(current, next, &target, 1));
    Check(state, "EPT releases only references issued by the exact rundown",
          !old_rundown.Release(new_reader) && !new_rundown.Release(old_reader) &&
              !old_rundown.TryRetire(&retired) && retired == ~0ULL &&
              old_rundown.Release(old_reader) && !old_rundown.Release(old_reader) &&
              old_rundown.TryRetire(&retired) && retired == 7);
    Check(state, "EPT old retirement does not drain the next generation",
          update.Acknowledge({next, 9, target, true}) &&
              update.Publish(next, &current) && current.generation == 9 &&
              !new_rundown.TryRetire(&retired) && retired == 7 &&
              new_rundown.Release(new_reader) &&
              new_rundown.TryRetire(&retired) && retired == 8);
}

void CheckBoundRetirement(TestState& state) {
    using knhv::EptInvalidationIdentity;
    using knhv::EptInvalidationScope;
    auto first_current = MakeActive();
    auto second_current = MakeActive();
    const EptInvalidationIdentity first{61, 62, 63, 64,
                                        EptInvalidationScope::EptContext};
    auto second = first;
    ++second.binding_epoch;
    const knhv::u32 target = 65;
    const knhv::u64 old_generation = first_current.generation;
    const knhv::u64 pending_generation = old_generation + 1;
    knhv::EptInvalidationUpdate first_update;
    knhv::EptInvalidationUpdate second_update;
    knhv::EptGenerationRundown first_rundown;
    knhv::EptGenerationRundown second_rundown;
    knhv::EptGenerationReference held;

    Check(state, "bound EPT retirement requires publication and drained references",
          first_update.TrackGeneration(first_current, first_rundown,
                                       first.owner_id, first.binding_epoch) &&
              first_rundown.Acquire(held) &&
              first_update.Begin(first_current, first, &target, 1) &&
              first_update.Acknowledge({first, pending_generation, target, true}) &&
              !first_rundown.TryRetireFor(first.owner_id, first.binding_epoch,
                                          old_generation) &&
              first_update.Publish(first, &first_current) &&
              !first_rundown.TryRetireFor(first.owner_id, first.binding_epoch,
                                          old_generation) &&
              first_rundown.Release(held));
    Check(state, "bound EPT retirement distinguishes bindings with equal generations",
          second_update.TrackGeneration(second_current, second_rundown,
                                        second.owner_id, second.binding_epoch) &&
              second_update.Begin(second_current, second, &target, 1) &&
              second_update.Acknowledge({second, pending_generation, target, true}) &&
              second_update.Publish(second, &second_current) &&
              !first_rundown.TryRetireFor(second.owner_id, second.binding_epoch,
                                          old_generation) &&
              !second_rundown.TryRetireFor(first.owner_id, first.binding_epoch,
                                           old_generation));
    Check(state, "bound EPT retirement rejects a foreign owner or generation",
          !first_rundown.TryRetireFor(0, first.binding_epoch, old_generation) &&
              !first_rundown.TryRetireFor(first.owner_id + 1, first.binding_epoch,
                                          old_generation) &&
              !first_rundown.TryRetireFor(first.owner_id, first.binding_epoch,
                                          pending_generation));
    Check(state, "each EPT binding grants retirement once for its exact old generation",
          first_rundown.TryRetireFor(first.owner_id, first.binding_epoch,
                                     old_generation) &&
              second_rundown.TryRetireFor(second.owner_id, second.binding_epoch,
                                          old_generation) &&
              !first_rundown.TryRetireFor(first.owner_id, first.binding_epoch,
                                          old_generation));
}

void CheckCancelledPublication(TestState& state) {
    using knhv::EptInvalidationIdentity;
    using knhv::EptInvalidationScope;
    auto current = MakeActive();
    const auto before = current;
    const EptInvalidationIdentity first{
        51, 52, 53, 54, EptInvalidationScope::EptContext};
    auto next = first;
    next.operation_id++;
    const knhv::u32 targets[] = {0, 65};
    knhv::EptInvalidationUpdate update;
    knhv::EptGenerationRundown rundown;
    knhv::EptGenerationReference held;
    knhv::EptGenerationReference resumed;
    knhv::u64 retired = ~0ULL;

    Check(state, "EPT cancellation requires a pending update",
          !update.Cancel(first, &current));
    Check(state, "EPT freezes the old generation while invalidation is pending",
          update.TrackGeneration(current, rundown, 51, 52) &&
              rundown.Acquire(held) && update.Begin(current, first, targets, 2) &&
              update.Acknowledge({first, 8, 0, true}) && !rundown.Acquire(resumed));

    auto foreign = first;
    foreign.binding_epoch++;
    auto other = current;
    current.generation++;
    const bool rejects_changed_generation = !update.Cancel(first, &current);
    current = before;
    Check(state, "EPT cancellation refuses stale or unrelated identity",
          rejects_changed_generation && !update.Cancel(foreign, &current) &&
              !update.Cancel(first, &other) && !update.Cancel(first, nullptr) &&
              !rundown.Acquire(resumed));
    Check(state, "EPT cancellation reopens the original generation without retirement",
          update.Cancel(first, &current) && !update.Cancel(first, &current) &&
              !update.Publish(first, &current) &&
              !update.Acknowledge({first, 8, 65, true}) &&
              std::memcmp(&current, &before, sizeof(current)) == 0 &&
              rundown.Acquire(resumed) && !rundown.TryRetire(&retired) &&
              retired == ~0ULL);

    auto old_topology = next;
    old_topology.topology_epoch--;
    auto new_owner = next;
    new_owner.owner_id++;
    Check(state, "EPT retry still requires a fresh operation in the same binding",
          !update.Begin(current, first, targets, 2) &&
              !update.Begin(other, next, targets, 2) &&
              !update.Begin(current, new_owner, targets, 2) &&
              !update.Begin(current, old_topology, targets, 2) &&
              update.Begin(current, next, targets, 2));
    Check(state, "EPT cancellation discards both former and late CPU receipts",
          !update.Acknowledge({first, 8, 0, true}) &&
              update.Acknowledge({next, 8, 65, true}) &&
              !update.Publish(next, &current) &&
              update.Acknowledge({next, 8, 0, true}) &&
              update.Publish(next, &current) && current.generation == 8);
    Check(state, "EPT retirement still waits for both pre-cancel and resumed readers",
          !update.Cancel(next, &current) && !rundown.TryRetire(&retired) &&
              rundown.Release(held) && !rundown.TryRetire(&retired) &&
              rundown.Release(resumed) && rundown.TryRetire(&retired) && retired == 7);
}

void CheckCancelledUntrackedPublication(TestState& state) {
    auto current = MakeActive();
    const auto before = current;
    const knhv::EptInvalidationIdentity first{
        61, 62, 63, 64, knhv::EptInvalidationScope::EptContext};
    auto next = first;
    next.operation_id++;
    knhv::EptInvalidationUpdate update;
    const knhv::u32 cpu = 7;
    Check(state, "EPT cancels an untracked update even after its last ACK",
          update.Begin(current, first, &cpu, 1) &&
              update.Acknowledge({first, 8, cpu, true}) &&
              update.Cancel(first, &current) &&
              std::memcmp(&current, &before, sizeof(current)) == 0 &&
              !update.Begin(current, first, &cpu, 1) &&
              update.Begin(current, next, &cpu, 1) &&
              !update.Publish(next, &current));
}

void CheckFinalGenerationRetirement(TestState& state) {
    using knhv::EptGenerationState;
    using knhv::EptInvalidationIdentity;
    const EptInvalidationIdentity identity{
        71, 72, 73, 74, knhv::EptInvalidationScope::EptAndVpidContext};
    constexpr knhv::u32 targets[] = {0, 65};
    auto current = MakeActive();
    current.generation = ~0ULL;
    current.parent_generation = current.generation - 1U;
    const auto active = current;
    knhv::EptInvalidationUpdate update;
    knhv::EptGenerationRundown rundown;
    knhv::EptGenerationReference reader;
    Check(state, "final EPT retirement requires a tracked generation with drained readers",
          !update.BeginRetirement(current, identity, targets, 2U) &&
              update.TrackGeneration(current, rundown, identity.owner_id, identity.binding_epoch) &&
              rundown.Acquire(reader) && !update.Begin(current, identity, targets, 2U) &&
              !update.BeginRetirement(current, identity, targets, 2U) && rundown.Release(reader));

    knhv::u64 retired = 0;
    knhv::EptGenerationReference late;
    Check(state, "EPT retirement freezes admission without needing a successor generation",
          update.BeginRetirement(current, identity, targets, 2U) && !rundown.Acquire(late) &&
              !update.Publish(identity, &current) && !rundown.TryRetire(&retired) &&
              std::memcmp(&current, &active, sizeof(current)) == 0);

    auto foreign = identity;
    foreign.operation_id--;
    Check(state, "final EPT retirement requires every matching successful CPU receipt",
          !update.Acknowledge({foreign, current.generation, 0U, true}) &&
              !update.Acknowledge({identity, current.generation, 0U, false}) &&
              !update.Acknowledge({identity, current.generation - 1U, 0U, true}) &&
              update.Acknowledge({identity, current.generation, 65U, true}) &&
              !update.CompleteRetirement(identity, &current) && !rundown.TryRetire(&retired) &&
              std::memcmp(&current, &active, sizeof(current)) == 0);
    Check(state, "the final EPT generation can be reclaimed once after retirement",
          update.Acknowledge({identity, current.generation, 0U, true}) &&
              update.CompleteRetirement(identity, &current) &&
              current.state == static_cast<knhv::u32>(EptGenerationState::Retired) &&
              current.generation == active.generation && current.observed_cpu_acks == 2U &&
              !update.CompleteRetirement(identity, &current) && !rundown.Acquire(late) &&
              !rundown.TryRetireFor(identity.owner_id, identity.binding_epoch + 1U, current.generation) &&
              rundown.TryRetire(&retired) && retired == current.generation && !rundown.TryRetire(&retired));
    current = active;
    knhv::EptGenerationRundown recycled;
    Check(state, "a completed EPT retirement cannot be reopened by recycling its record",
          !update.TrackGeneration(current, recycled, identity.owner_id, identity.binding_epoch));
}

void CheckCancelledGenerationRetirement(TestState& state) {
    auto current = MakeActive();
    const auto active = current;
    const knhv::EptInvalidationIdentity first{
        81, 82, 83, 84, knhv::EptInvalidationScope::EptContext};
    auto next = first;
    ++next.operation_id;
    const knhv::u32 cpu = 7U;
    const knhv::u32 duplicates[] = {cpu, cpu};
    knhv::EptInvalidationUpdate update;
    knhv::EptGenerationRundown rundown;
    knhv::EptGenerationReference reader;
    Check(state, "invalid targets and cancelled EPT retirement leave the generation open",
          update.TrackGeneration(current, rundown, first.owner_id, first.binding_epoch) &&
              !update.BeginRetirement(current, first, duplicates, 2U) &&
              update.BeginRetirement(current, first, &cpu, 1U) &&
              update.Acknowledge({first, current.generation, cpu, true}) &&
              update.Cancel(first, &current) && std::memcmp(&current, &active, sizeof(current)) == 0 &&
              rundown.Acquire(reader) && rundown.Release(reader));

    auto incorrect_scope = next;
    incorrect_scope.scope = knhv::EptInvalidationScope::EptAndVpidContext;
    Check(state, "an EPT retirement retry requires new receipts for its exact scope",
          !update.BeginRetirement(current, first, &cpu, 1U) &&
              update.BeginRetirement(current, next, &cpu, 1U) &&
              !update.Acknowledge({first, current.generation, cpu, true}) &&
              !update.Acknowledge({incorrect_scope, current.generation, cpu, true}) &&
              !update.CompleteRetirement(next, &current) &&
              update.Acknowledge({next, current.generation, cpu, true}) &&
              update.CompleteRetirement(next, &current));
}

void CheckLastOperationReservedForRetirement(TestState& state) {
    auto current = MakeActive();
    const knhv::EptInvalidationIdentity last{
        11, 12, ~0ULL, 14, knhv::EptInvalidationScope::EptContext};
    auto previous = last;
    --previous.operation_id;
    constexpr knhv::u32 cpu = 2;
    knhv::EptInvalidationUpdate update;
    Check(state, "an EPT replacement cannot consume the last operation ID",
          !update.Begin(current, last, &cpu, 1) &&
              update.Begin(current, previous, &cpu, 1) &&
              update.Acknowledge({previous, 8, cpu, true}) &&
              update.Publish(previous, &current));
    knhv::EptGenerationRundown rundown;
    Check(state, "the last operation ID can retire an active EPT after replacement",
          update.TrackGeneration(current, rundown, last.owner_id, last.binding_epoch) &&
              update.BeginRetirement(current, last, &cpu, 1) &&
              !update.Acknowledge({previous, current.generation, cpu, true}) &&
              update.Acknowledge({last, current.generation, cpu, true}) &&
              update.CompleteRetirement(last, &current) &&
              rundown.TryRetireFor(last.owner_id, last.binding_epoch, 8));
}

void CheckLastOperationCannotReopen(TestState& state) {
    auto current = MakeActive();
    const knhv::EptInvalidationIdentity last{
        11, 12, ~0ULL, 14, knhv::EptInvalidationScope::EptContext};
    constexpr knhv::u32 cpus[] = {2, 4};
    knhv::EptInvalidationUpdate update;
    knhv::EptGenerationRundown rundown;
    knhv::EptGenerationReference late;
    Check(state, "the final EPT operation cannot reopen an active binding with no unused IDs",
          update.TrackGeneration(current, rundown, last.owner_id, last.binding_epoch) &&
              update.BeginRetirement(current, last, cpus, 2) &&
              update.Acknowledge({last, current.generation, cpus[0], true}) &&
              !update.Cancel(last, &current) && !rundown.Acquire(late) &&
              !update.CompleteRetirement(last, &current) &&
              update.Acknowledge({last, current.generation, cpus[1], true}) &&
              update.CompleteRetirement(last, &current));
}

void CheckRetirementDrain(TestState& state) {
    auto current = MakeActive();
    const knhv::EptInvalidationIdentity first{
        21, 22, 23, 24, knhv::EptInvalidationScope::EptContext};
    auto next = first;
    ++next.operation_id;
    constexpr knhv::u32 cpu = 3;
    knhv::EptInvalidationUpdate update;
    knhv::EptGenerationRundown rundown;
    knhv::EptGenerationReference held;
    knhv::EptGenerationReference late;
    Check(state, "terminal EPT drain blocks new readers while old references finish",
          !rundown.BeginDrain() &&
              update.TrackGeneration(current, rundown, first.owner_id, first.binding_epoch) &&
              rundown.Acquire(held) && rundown.BeginDrain() && !rundown.BeginDrain() &&
              !rundown.Acquire(late) && !update.Begin(current, first, &cpu, 1) &&
              !update.BeginRetirement(current, first, &cpu, 1) &&
              !update.Acknowledge({first, current.generation, cpu, true}) &&
              rundown.Release(held));
    Check(state, "cancelling a terminal EPT attempt keeps admission closed after the drain",
          update.BeginRetirement(current, first, &cpu, 1) &&
              update.Acknowledge({first, current.generation, cpu, true}) &&
              update.Cancel(first, &current) && !rundown.Acquire(late) &&
              !update.Begin(current, next, &cpu, 1) &&
              !rundown.TryRetireFor(first.owner_id, first.binding_epoch, current.generation));
    Check(state, "a drained EPT requires fresh receipts after cancellation before reclamation",
          update.BeginRetirement(current, next, &cpu, 1) &&
              !update.Acknowledge({first, current.generation, cpu, true}) &&
              !update.CompleteRetirement(next, &current) &&
              update.Acknowledge({next, current.generation, cpu, true}) &&
              update.CompleteRetirement(next, &current) &&
              rundown.TryRetireFor(next.owner_id, next.binding_epoch, current.generation) &&
              !rundown.BeginDrain());
}

void CheckFullCapacity(TestState& state) {
    constexpr knhv::u32 expected_capacity = 4096;
    std::vector<knhv::u32> cpus(expected_capacity);
    for (knhv::u32 index = 0; index < expected_capacity; ++index) {
        cpus[index] = index;
    }
    knhv::EptCpuAckSet acks = {};
    bool accepted = knhv::InitializeEptCpuAckSet(
        ~0ULL, cpus.data(), expected_capacity, &acks);
    for (knhv::u32 index = expected_capacity; index != 0; --index) {
        accepted = knhv::AcknowledgeEptCpu(&acks, ~0ULL, index - 1) &&
                   accepted;
    }
    Check(state, "EPT CPU ACK covers all 4096 logical indices without overflow",
          accepted && acks.acknowledged_count == expected_capacity &&
              knhv::IsEptCpuAckSetComplete(&acks, ~0ULL));
}

void CheckExecutionDrainBeforeReplacement(TestState& state) {
    using namespace knhv;
    auto current = MakeActive();
    const EptInvalidationIdentity operation{21, 22, 23, 24, EptInvalidationScope::EptContext};
    auto next = operation;
    ++next.operation_id;
    constexpr u32 cpu = 3;
    const EptExecutionBinding binding{operation.owner_id, operation.binding_epoch,
                                      current.generation, 0x801E};
    auto wrong_root = binding;
    wrong_root.ept_pointer = 0x901E;
    auto wrong_epoch = binding;
    ++wrong_epoch.binding_epoch;
    auto invalid = binding;
    invalid.ept_pointer = 0x1E;
    EptInvalidationUpdate update;
    EptGenerationRundown rundown;
    EptGenerationReference running;
    EptGenerationReference snapshot;
    EptGenerationReference late;
    const EptInvalidationReceipt first{operation, current.generation + 1U, cpu, true};
    Check(state, "execution references require the registered EPTP and binding epoch",
          !update.TrackExecutableGeneration(current, rundown, invalid) &&
              update.TrackExecutableGeneration(current, rundown, binding) &&
              !rundown.AcquireForExecution(wrong_root, running) &&
              !rundown.AcquireForExecution(wrong_epoch, running) &&
              rundown.AcquireForExecution(binding, running));
    Check(state, "EPT replacement cannot begin invalidation while a CPU execution holds the root",
          rundown.Acquire(snapshot) && !update.Begin(current, operation, &cpu, 1) &&
              rundown.BeginReplacementDrain() && !rundown.AcquireForExecution(binding, late) &&
              !rundown.Acquire(late) && !update.Begin(current, operation, &cpu, 1) &&
              !update.Acknowledge(first, binding.ept_pointer) && rundown.Release(running));
    Check(state, "execution invalidation receipts identify the old executable EPTP",
          update.Begin(current, operation, &cpu, 1) &&
              !update.Acknowledge(first) && !update.Acknowledge(first, wrong_root.ept_pointer) &&
              update.Acknowledge(first, binding.ept_pointer));
    Check(state, "cancelling a replacement after an explicit execution drain leaves admission closed",
          update.Cancel(operation, &current) && !rundown.MatchesExecutionBinding(binding) &&
              !rundown.Acquire(late) && update.Begin(current, next, &cpu, 1) &&
              !update.Acknowledge(first, binding.ept_pointer));
    const EptInvalidationReceipt retry{next, current.generation + 1U, cpu, true};
    u64 retired = 0;
    Check(state, "ordinary readers can finish after publishing an executable replacement",
          update.Acknowledge(retry, binding.ept_pointer) && update.Publish(next, &current) &&
              !rundown.TryRetire(&retired) &&
              rundown.Release(snapshot) && rundown.TryRetire(&retired) && retired == binding.generation);

    EptGenerationRundown successor;
    auto next_binding = wrong_root;
    next_binding.generation = current.generation;
    Check(state, "an executable binding requires an EPTP for its successor generation",
          !update.TrackGeneration(current, successor, next_binding.owner_id, next_binding.binding_epoch) &&
              update.TrackExecutableGeneration(current, successor, next_binding));
    ++next.operation_id;
    const EptInvalidationReceipt terminal{next, current.generation, cpu, true};
    Check(state, "a replacement drain can proceed directly to terminal invalidation",
          successor.BeginReplacementDrain() && update.BeginRetirement(current, next, &cpu, 1) &&
              !update.Acknowledge(terminal, binding.ept_pointer) &&
              update.Acknowledge(terminal, next_binding.ept_pointer) &&
              update.CompleteRetirement(next, &current) && successor.TryRetire(&retired));
}

}  // namespace

void RunEptCpuAckContract(TestState& state) {
    CheckUniqueCoverage(state);
    CheckInitialization(state);
    CheckPublication(state);
    CheckCorruptCoverage(state);
    CheckPublicationContract(state);
    CheckBoundPublication(state);
    CheckBoundPublicationReuse(state);
    CheckRundownPublicationGate(state);
    CheckRundownAcrossUpdates(state);
    CheckBoundRetirement(state);
    CheckCancelledPublication(state);
    CheckCancelledUntrackedPublication(state);
    CheckFinalGenerationRetirement(state);
    CheckCancelledGenerationRetirement(state);
    CheckLastOperationReservedForRetirement(state);
    CheckLastOperationCannotReopen(state);
    CheckRetirementDrain(state);
    CheckFullCapacity(state);
    CheckExecutionDrainBeforeReplacement(state);
}

}  // namespace knhv_tests
