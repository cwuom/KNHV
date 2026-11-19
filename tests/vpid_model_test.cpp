#include "test_support.h"

#include <array>
#include <cstring>

#include "knhv_vpid.h"

namespace knhv_tests {
namespace {

knhv::VpidRequest MakeRequest(std::uint64_t owner = 42,
                              std::uint64_t generation = 7,
                              std::uint32_t max_vpid = 4) {
    knhv::VpidRequest request = {};
    request.size = sizeof(request);
    request.version = knhv::kVpidContractVersion;
    request.owner_id = owner;
    request.generation = generation;
    request.kind = static_cast<std::uint32_t>(knhv::VpidKind::L2);
    request.max_vpid = max_vpid;
    return request;
}

knhv::VpidLease MakeFreeLease() {
    knhv::VpidLease lease = {};
    lease.size = sizeof(lease);
    lease.version = knhv::kVpidContractVersion;
    lease.state = static_cast<std::uint32_t>(knhv::VpidLeaseState::Free);
    return lease;
}

knhv::VpidLease MakeLease(std::uint32_t vpid,
                          knhv::VpidLeaseState state =
                              knhv::VpidLeaseState::Active) {
    knhv::VpidLease lease = {};
    lease.size = sizeof(lease);
    lease.version = knhv::kVpidContractVersion;
    lease.vpid = vpid;
    lease.kind = static_cast<std::uint32_t>(knhv::VpidKind::L2);
    lease.state = static_cast<std::uint32_t>(state);
    lease.owner_id = 42;
    lease.generation = 7;
    lease.allocation_sequence = vpid;
    return lease;
}

knhv::ShootdownRequest MakeShootdown(knhv::ShootdownType type,
                                      std::uint32_t vpid,
                                      std::uint32_t flags,
                                      std::uint64_t target_mask = 0x7,
                                      std::uint64_t deadline = 100) {
    knhv::ShootdownRequest request = {};
    request.size = sizeof(request);
    request.version = knhv::kVpidContractVersion;
    request.type = static_cast<std::uint32_t>(type);
    request.flags = flags;
    request.request_id = 101;
    request.generation = 7;
    request.source_cpu = 0;
    request.vpid = vpid;
    request.target_cpu_mask = target_mask;
    request.deadline_tsc = deadline;
    return request;
}

void CheckAllocation(TestState& state) {
    const knhv::VpidRequest request = MakeRequest();
    Check(state, "VPID allocation request validates",
          knhv::IsVpidRequestValid(&request));

    std::array<knhv::VpidLease, 3> existing = {
        MakeFreeLease(), MakeFreeLease(), MakeFreeLease()};
    knhv::VpidLease first = {};
    Check(state, "VPID allocator returns the first bounded identifier",
          knhv::AllocateVpid(&request, existing.data(), 3, &first) ==
              knhv::VpidStatus::Success &&
              first.vpid == knhv::kVpidMinimum &&
              first.state ==
                  static_cast<std::uint32_t>(knhv::VpidLeaseState::Active));
    existing[0] = first;
    knhv::VpidLease second = {};
    Check(state, "VPID allocator keeps active identifiers unique",
          knhv::AllocateVpid(&request, existing.data(), 3, &second) ==
              knhv::VpidStatus::Success && second.vpid == first.vpid + 1U);
    Check(state, "allocated VPID carries the owner generation",
          second.owner_id == request.owner_id &&
              second.generation == request.generation &&
              knhv::IsVpidLeaseValid(&second));

    std::array<knhv::VpidLease, 1> occupied = {MakeLease(1)};
    const knhv::VpidRequest one = MakeRequest(42, 7, 1);
    knhv::VpidLease output = {};
    Check(state, "VPID allocator reports exhaustion instead of reusing a lease",
          knhv::AllocateVpid(&one, occupied.data(), 1, &output) ==
              knhv::VpidStatus::Exhausted);

    std::array<knhv::VpidLease, 2> duplicate = {MakeLease(1), MakeLease(1)};
    Check(state, "VPID allocator rejects duplicate live identifiers",
          knhv::AllocateVpid(&request, duplicate.data(), 2, &output) ==
              knhv::VpidStatus::Conflict);
}

void CheckInPlaceAllocation(TestState& state) {
    using namespace knhv;
    const auto request = MakeRequest(43, 8, 2);
    const auto sameLease = [](const VpidLease& actual, const VpidLease& expected) {
        return std::memcmp(&actual, &expected, sizeof(actual)) == 0;
    };
    const auto rejectsOccupied = [&](VpidLeaseState leaseState) {
        std::array<VpidLease, 2> slots{MakeLease(2), MakeLease(1, leaseState)};
        const auto before = slots[1];
        return AllocateVpid(&request, slots.data(), 2, &slots[1]) == VpidStatus::StateConflict &&
               sameLease(slots[1], before);
    };
    Check(state, "in-place VPID allocation preserves an active lease",
          rejectsOccupied(VpidLeaseState::Active));
    Check(state, "in-place VPID allocation preserves a lease awaiting invalidation",
          rejectsOccupied(VpidLeaseState::Retiring));
    Check(state, "in-place VPID allocation preserves a quarantined identifier",
          rejectsOccupied(VpidLeaseState::Quarantined));

    auto occupied = MakeLease(1);
    const auto before = occupied;
    Check(state, "invalid allocation requests cannot clear an occupied output slot",
          AllocateVpid(nullptr, &occupied, 1, &occupied) == VpidStatus::InvalidParameter &&
              sameLease(occupied, before));
    occupied = before;
    Check(state, "an oversized lease inventory is rejected without clearing the output slot",
          AllocateVpid(&request, &occupied, kVpidMaxLeases + 1U, &occupied) ==
              VpidStatus::InvalidParameter && sameLease(occupied, before));

    auto malformed = MakeFreeLease();
    malformed.flags = 1U;
    const auto malformedBefore = malformed;
    Check(state, "in-place allocation preserves a malformed inventory slot for diagnosis",
          AllocateVpid(&request, &malformed, 1, &malformed) == VpidStatus::InvalidParameter &&
              sameLease(malformed, malformedBefore));

    std::array<VpidLease, 2> available{MakeLease(1), MakeFreeLease()};
    Check(state, "in-place VPID allocation can use a valid free slot",
          AllocateVpid(&request, available.data(), 2, &available[1]) == VpidStatus::Success &&
              available[1].vpid == 2 && available[1].owner_id == request.owner_id &&
              sameLease(available[0], before));
    available[1] = MakeFreeLease();
    const auto bounded = MakeRequest(43, 8, 1);
    Check(state, "exhaustion keeps the in-place free slot available",
          AllocateVpid(&bounded, available.data(), 2, &available[1]) == VpidStatus::Exhausted &&
              sameLease(available[0], before) && sameLease(available[1], MakeFreeLease()));

    struct ExtendedInventory {
        std::array<VpidLease, 2> slots;
        u64 extension;
    } extended{available, 0x1234U};
    auto& extendedSlot = extended.slots[1];
    extendedSlot.size += sizeof(extended.extension);
    const auto extendedBefore = extendedSlot;
    Check(state, "a bad request preserves a validated free slot with an extended header",
          AllocateVpid(nullptr, extended.slots.data(), 2, &extendedSlot) == VpidStatus::InvalidParameter &&
              sameLease(extendedSlot, extendedBefore) && extended.extension == 0x1234U);
    extendedSlot = extendedBefore;
    Check(state, "exhaustion preserves a validated free slot with an extended header",
          AllocateVpid(&bounded, extended.slots.data(), 2, &extendedSlot) == VpidStatus::Exhausted &&
              sameLease(extendedSlot, extendedBefore) && extended.extension == 0x1234U);
}

void CheckLeaseLifecycle(TestState& state) {
    const knhv::VpidRequest request = MakeRequest();
    knhv::VpidLease lease = {};
    Check(state, "VPID lease lifecycle can allocate a live lease",
          knhv::AllocateVpid(&request, nullptr, 0, &lease) ==
              knhv::VpidStatus::Success);
    Check(state, "VPID retirement rejects a stale generation",
          !knhv::BeginVpidRetire(&lease, request.generation + 1));
    Check(state, "VPID retirement enters the draining state",
          knhv::BeginVpidRetire(&lease, request.generation) &&
              lease.state ==
                  static_cast<std::uint32_t>(knhv::VpidLeaseState::Retiring));

    const knhv::ShootdownRequest request_flush = MakeShootdown(
        knhv::ShootdownType::SingleContext, lease.vpid, 0);
    knhv::ShootdownState flush = {};
    Check(state, "single-context INVVPID request validates",
          knhv::IsShootdownRequestValid(&request_flush) &&
              knhv::BeginShootdown(&request_flush, &flush));
    Check(state, "VPID cannot be reclaimed before shootdown completion",
          !knhv::ReclaimVpid(&lease, request.generation, &flush));
    Check(state, "shootdown waits for every target CPU",
          knhv::AcknowledgeShootdown(&flush, 0) &&
              knhv::AcknowledgeShootdown(&flush, 1) &&
              !knhv::CompleteShootdown(&flush, 50));
    Check(state, "shootdown completes at the deadline after final acknowledgement",
          knhv::AcknowledgeShootdown(&flush, 2) &&
              knhv::CompleteShootdown(&flush, 100) &&
              flush.state == static_cast<std::uint32_t>(
                                  knhv::ShootdownStateKind::Completed));
    Check(state, "completed context invalidation permits VPID reclaim",
          knhv::ReclaimVpid(&lease, request.generation, &flush) &&
              lease.state ==
                  static_cast<std::uint32_t>(knhv::VpidLeaseState::Free) &&
              knhv::IsVpidLeaseValid(&lease));
}

void CheckShootdownBounds(TestState& state) {
    const knhv::ShootdownRequest all_without_opt_in = MakeShootdown(
        knhv::ShootdownType::AllContext, 0, 0);
    Check(state, "all-context invalidation requires an explicit opt-in",
          !knhv::IsShootdownRequestValid(&all_without_opt_in));
    const knhv::ShootdownRequest all = MakeShootdown(
        knhv::ShootdownType::AllContext, 0, knhv::kShootdownAllowAllContext);
    Check(state, "all-context invalidation validates with the opt-in flag",
          knhv::IsShootdownRequestValid(&all));
    const knhv::ShootdownRequest retain = MakeShootdown(
        knhv::ShootdownType::SingleContextRetainGlobals, 2,
        knhv::kShootdownRetainGlobals);
    Check(state, "single-context retaining globals validates independently",
          knhv::IsShootdownRequestValid(&retain));
    knhv::ShootdownRequest bad = retain;
    bad.flags = 0;
    Check(state, "retaining-globals requests reject missing policy flags",
          !knhv::IsShootdownRequestValid(&bad));
    bad = retain;
    bad.source_cpu = knhv::kVpidMaxCpus;
    Check(state, "shootdown requests reject an out-of-range source CPU",
          !knhv::IsShootdownRequestValid(&bad));

    knhv::ShootdownState state_flush = {};
    Check(state, "shootdown state begins in a validated pending state",
          knhv::BeginShootdown(&retain, &state_flush) &&
              knhv::IsShootdownStateValid(&state_flush));
    Check(state, "shootdown rejects acknowledgements outside its target set",
          !knhv::AcknowledgeShootdown(&state_flush, 3));
    Check(state, "late shootdown is marked timed out",
          !knhv::CompleteShootdown(&state_flush, 101) &&
              state_flush.state == static_cast<std::uint32_t>(
                                        knhv::ShootdownStateKind::TimedOut));
    Check(state, "timed-out shootdown is quarantined before reuse",
          knhv::QuarantineShootdown(&state_flush) &&
              state_flush.state == static_cast<std::uint32_t>(
                                        knhv::ShootdownStateKind::Quarantined));
}

void CheckCompletedAcknowledgementsAfterDeadline(TestState& state) {
    using namespace knhv;
    auto lease = MakeLease(1, VpidLeaseState::Retiring);
    constexpr u32 cpu = 2;
    const auto request = MakeShootdown(ShootdownType::SingleContext, lease.vpid, 0, 1ULL << cpu);
    ShootdownState flush{};
    const bool acknowledged = BeginShootdown(&request, &flush) && AcknowledgeShootdown(&flush, cpu);
    Check(state, "late completion preserves all acknowledgements in a valid timeout",
          acknowledged && !CompleteShootdown(&flush, request.deadline_tsc + 1U) &&
              flush.state == static_cast<u32>(ShootdownStateKind::TimedOut) &&
              flush.acknowledged_cpu_mask == request.target_cpu_mask &&
              IsShootdownStateValid(&flush));
    Check(state, "a timed-out completion stays closed and does not release the VPID",
          !AcknowledgeShootdown(&flush, cpu) && !CompleteShootdown(&flush, request.deadline_tsc) &&
              !ReclaimVpid(&lease, lease.generation, &flush) &&
              lease.state == static_cast<u32>(VpidLeaseState::Retiring));
    Check(state, "a timeout with all acknowledgements can still enter quarantine",
          QuarantineShootdown(&flush) &&
              flush.state == static_cast<u32>(ShootdownStateKind::Quarantined) &&
              flush.acknowledged_cpu_mask == request.target_cpu_mask &&
              QuarantineVpid(&lease, lease.generation));
    const auto another = MakeRequest(43, 8, 1);
    VpidLease output{};
    Check(state, "the allocator preserves the quarantined identifier",
          AllocateVpid(&another, &lease, 1, &output) == VpidStatus::Exhausted);
}

void CheckVpidReclaimScope(TestState& state) {
    using namespace knhv;
    constexpr u32 cpu = 2;
    const auto verify = [&](ShootdownType type, u32 flags, bool should_reclaim) {
        auto lease = MakeLease(1, VpidLeaseState::Retiring);
        const auto request = MakeShootdown(type, type == ShootdownType::AllContext ? 0 : lease.vpid,
                                          flags, 1ULL << cpu);
        ShootdownState flush{};
        if (!BeginShootdown(&request, &flush) || !AcknowledgeShootdown(&flush, cpu) ||
            !CompleteShootdown(&flush, request.deadline_tsc)) return false;
        const bool reclaimed = ReclaimVpid(&lease, lease.generation, &flush);
        const auto expected = should_reclaim ? VpidLeaseState::Free : VpidLeaseState::Retiring;
        return reclaimed == should_reclaim && lease.state == static_cast<u32>(expected);
    };
    Check(state, "a completed operation that retains globals cannot release a VPID",
          verify(ShootdownType::SingleContextRetainGlobals, kShootdownRetainGlobals, false));
    Check(state, "an individual address invalidation cannot release a VPID",
          verify(ShootdownType::SingleAddress, 0, false));
    Check(state, "all-context invalidation can release the VPID with explicit opt-in",
          verify(ShootdownType::AllContext, kShootdownAllowAllContext, true));
}

void CheckReusedVpidRejectsOldCompletion(TestState& state) {
    using namespace knhv;
    const auto rejectsReplay = [](u64 new_owner) {
        auto lease = MakeLease(1);
        const auto first = MakeShootdown(ShootdownType::SingleContext, lease.vpid, 0, 1U);
        VpidRetirement retirement;
        VpidRetirementIdentity previous{};
        if (!retirement.Begin(lease, first, previous) ||
            !retirement.Acknowledge({previous, 0, true}) ||
            retirement.Reclaim(lease, previous, first.deadline_tsc) != VpidStatus::Success) {
            return false;
        }
        const auto allocation = MakeRequest(new_owner, first.generation, 1);
        auto request = first;
        ++request.request_id;
        VpidRetirementIdentity current{};
        return AllocateVpid(&allocation, &lease, 1, &lease) == VpidStatus::Success &&
               !retirement.Begin(lease, first, current) &&
               retirement.Begin(lease, request, current) &&
               current.vpid == previous.vpid && current.generation == previous.generation &&
               current.allocation_sequence == previous.allocation_sequence &&
               current.owner_id == new_owner && current.request_id == request.request_id &&
               !retirement.Acknowledge({previous, 0, true}) &&
               retirement.Reclaim(lease, previous, request.deadline_tsc) == VpidStatus::StateConflict &&
               retirement.Reclaim(lease, current, request.deadline_tsc) == VpidStatus::ShootdownIncomplete &&
               retirement.Acknowledge({current, 0, true}) &&
               retirement.Reclaim(lease, current, request.deadline_tsc) == VpidStatus::Success &&
               lease.state == static_cast<u32>(VpidLeaseState::Free);
    };
    Check(state, "another owner of a reused VPID rejects a previous retirement completion",
          rejectsReplay(43));
    Check(state, "reusing an identical lease still requires a new retirement operation",
          rejectsReplay(42));
}

void CheckBoundVpidRetirementReceipts(TestState& state) {
    using namespace knhv;
    auto lease = MakeLease(1);
    const auto request = MakeShootdown(ShootdownType::SingleContext, lease.vpid, 0, 0x5);
    const auto retaining = MakeShootdown(ShootdownType::SingleContextRetainGlobals, lease.vpid,
                                        kShootdownRetainGlobals);
    VpidRetirement retirement;
    VpidRetirementIdentity identity{};
    Check(state, "retirement refuses a partial invalidation before making the lease retiring",
          !retirement.Begin(lease, retaining, identity) && identity.request_id == 0 &&
              lease.state == static_cast<u32>(VpidLeaseState::Active));
    auto foreign_number = request;
    ++foreign_number.vpid;
    Check(state, "retirement requires a full invalidation of the selected VPID",
          !retirement.Begin(lease, foreign_number, identity) &&
              retirement.Begin(lease, request, identity));
    auto wrong = identity;
    ++wrong.owner_id;
    Check(state, "VPID retirement accepts successful acknowledgements for its current targets only",
          !retirement.Acknowledge({wrong, 0, true}) &&
              !retirement.Acknowledge({identity, 0, false}) &&
              !retirement.Acknowledge({identity, 1, true}) &&
              !retirement.Acknowledge({identity, kVpidMaxCpus, true}) &&
              retirement.Acknowledge({identity, 0, true}) &&
              !retirement.Acknowledge({identity, 0, true}) &&
              retirement.Reclaim(lease, identity, 50) == VpidStatus::ShootdownIncomplete);
    auto copy = lease;
    Check(state, "retirement accepts all targets but can release only the original lease slot",
          retirement.Acknowledge({identity, 2, true}) &&
              retirement.Reclaim(copy, identity, 50) == VpidStatus::StateConflict &&
              !retirement.Quarantine(copy, identity) &&
              retirement.Reclaim(lease, identity, 50) == VpidStatus::Success);
}

void CheckBoundVpidRetirementTimeout(TestState& state) {
    using namespace knhv;
    auto lease = MakeLease(1);
    auto available = MakeLease(2);
    const auto request = MakeShootdown(ShootdownType::SingleContext, lease.vpid, 0, 1);
    auto next = MakeShootdown(ShootdownType::SingleContext, available.vpid, 0, 1);
    VpidRetirement retirement;
    VpidRetirementIdentity identity{};
    VpidRetirementIdentity next_identity{};
    Check(state, "late completion for a bound retirement reports timeout and keeps the lease occupied",
          retirement.Begin(lease, request, identity) &&
              retirement.Acknowledge({identity, 0, true}) &&
              retirement.Reclaim(lease, identity, request.deadline_tsc + 1U) == VpidStatus::Timeout &&
              retirement.Reclaim(lease, identity, request.deadline_tsc) == VpidStatus::Timeout &&
              lease.state == static_cast<u32>(VpidLeaseState::Retiring));
    ++next.request_id;
    Check(state, "timed-out retirement blocks the next operation until the lease is quarantined",
          !retirement.Begin(available, next, next_identity) && next_identity.request_id == 0 &&
              retirement.Quarantine(lease, identity) &&
              lease.state == static_cast<u32>(VpidLeaseState::Quarantined));
    --next.request_id;
    const bool rejectedReuse = !retirement.Begin(available, next, next_identity);
    ++next.request_id;
    Check(state, "a quarantined operation cannot lend its ID or acknowledgements to a new lease",
          rejectedReuse && retirement.Begin(available, next, next_identity) &&
              !retirement.Acknowledge({identity, 0, true}) &&
              retirement.Reclaim(available, next_identity, next.deadline_tsc) ==
                  VpidStatus::ShootdownIncomplete &&
              retirement.Quarantine(available, next_identity));
}

void CheckVpidRetirementSequenceLimit(TestState& state) {
    using namespace knhv;
    auto lease = MakeLease(1);
    auto other = MakeLease(2);
    constexpr u32 lastCpu = kVpidMaxCpus - 1U;
    auto request = MakeShootdown(ShootdownType::AllContext, 0, 0, 1ULL << lastCpu);
    request.request_id = ~u64{0};
    VpidRetirement retirement;
    VpidRetirementIdentity identity{};
    Check(state, "bound all-context retirement requires explicit opt-in",
          !retirement.Begin(lease, request, identity));
    request.flags = kShootdownAllowAllContext;
    Check(state, "final retirement ID can complete on the highest target CPU",
          retirement.Begin(lease, request, identity) &&
              retirement.Acknowledge({identity, lastCpu, true}) &&
              retirement.Reclaim(lease, identity, request.deadline_tsc) == VpidStatus::Success);
    const bool rejectedLast = !retirement.Begin(other, request, identity);
    request.request_id = 1U;
    Check(state, "final retirement ID cannot be reused or wrapped",
          rejectedLast && !retirement.Begin(other, request, identity));
}

void CheckRetirementRequiresUsedCpuCoverage(TestState& state) {
    using namespace knhv;
    auto lease = MakeLease(1);
    const auto partial = MakeShootdown(ShootdownType::SingleContext, lease.vpid, 0, 0x4);
    auto complete = partial;
    complete.target_cpu_mask |= 1U;
    VpidResidency residency;
    VpidCpuReference first;
    VpidCpuReference migrated;
    VpidCpuReference late;
    VpidRetirement retirement;
    VpidRetirementIdentity identity{};
    u64 targets = ~u64{0};
    Check(state, "VPID retirement requires a drain even while CPUs are idle",
          residency.Bind(lease) && !retirement.Begin(lease, residency, complete, identity));
    Check(state, "migration preserves history and drain blocks entry before active use has ended",
          residency.Acquire(lease, 0, first) && residency.Release(first) &&
              residency.Acquire(lease, 2, migrated) && residency.BeginDrain(lease) &&
              !residency.Acquire(lease, 0, late) &&
              !residency.GetRetirementTargets(lease, targets) && targets == ~u64{0} &&
              !retirement.Begin(lease, residency, complete, identity) &&
              residency.Release(migrated));
    Check(state, "retirement after migration rejects a request missing the prior CPU",
          !retirement.Begin(lease, residency, partial, identity) && identity.request_id == 0 &&
              lease.state == static_cast<u32>(VpidLeaseState::Active));
    Check(state, "a migrated lease requires acknowledgement from its previous and last CPU",
          residency.GetRetirementTargets(lease, targets) && targets == complete.target_cpu_mask &&
              retirement.Begin(lease, residency, complete, identity) &&
              retirement.Acknowledge({identity, 2, true}) &&
              retirement.Reclaim(lease, identity, complete.deadline_tsc) == VpidStatus::ShootdownIncomplete &&
              retirement.Acknowledge({identity, 0, true}) &&
              retirement.Reclaim(lease, identity, complete.deadline_tsc) == VpidStatus::Success);
    const auto same = MakeRequest(42, complete.generation, 1);
    ++complete.request_id;
    Check(state, "a retired residency cannot authorize another allocation in the same slot",
          AllocateVpid(&same, &lease, 1, &lease) == VpidStatus::Success &&
              !residency.Bind(lease) && !residency.Acquire(lease, 0, late) &&
              !retirement.Begin(lease, residency, complete, identity) &&
              lease.state == static_cast<u32>(VpidLeaseState::Active));
}

void CheckVpidCpuReferences(TestState& state) {
    using namespace knhv;
    auto lease = MakeLease(1);
    auto copy = lease;
    VpidResidency residency;
    VpidResidency unrelated;
    VpidCpuReference previous;
    VpidCpuReference current;
    VpidCpuReference extra;
    Check(state, "VPID CPU use belongs to the bound lease slot and a representable CPU",
          residency.Bind(lease) && unrelated.Bind(copy) &&
              !residency.Acquire(copy, 0, previous) &&
              !residency.Acquire(lease, kVpidMaxCpus, previous) &&
              residency.Acquire(lease, 0, previous) &&
              !unrelated.Release(previous) &&
              !residency.Acquire(lease, 0, current) && residency.Release(previous));
    Check(state, "a delayed prior release cannot clear the next use on the same CPU",
          !residency.Acquire(lease, 0, previous) && residency.Acquire(lease, 0, current) &&
              !residency.Release(previous) && !residency.Acquire(lease, 0, extra) &&
              residency.Release(current));
}

void CheckQuarantineAndInvalidInputs(TestState& state) {
    knhv::VpidLease lease = MakeLease(3);
    Check(state, "VPID quarantine preserves a live identifier for diagnosis",
          knhv::QuarantineVpid(&lease, 7) &&
              lease.state == static_cast<std::uint32_t>(
                                  knhv::VpidLeaseState::Quarantined));
    Check(state, "quarantined VPID cannot be retired again",
          !knhv::BeginVpidRetire(&lease, 7));
    knhv::VpidRequest invalid = MakeRequest();
    invalid.max_vpid = 0;
    Check(state, "VPID requests reject a zero identifier limit",
          !knhv::IsVpidRequestValid(&invalid));
    invalid = MakeRequest();
    invalid.reserved = 1;
    Check(state, "VPID requests reject nonzero reserved fields",
          !knhv::IsVpidRequestValid(&invalid));
    knhv::VpidLease malformed = MakeLease(0);
    Check(state, "VPID leases reject a zero live identifier",
          !knhv::IsVpidLeaseValid(&malformed));
}

}  // namespace

void RunVpidModelContract(TestState& state) {
    CheckAllocation(state);
    CheckInPlaceAllocation(state);
    CheckLeaseLifecycle(state);
    CheckShootdownBounds(state);
    CheckCompletedAcknowledgementsAfterDeadline(state);
    CheckVpidReclaimScope(state);
    CheckReusedVpidRejectsOldCompletion(state);
    CheckBoundVpidRetirementReceipts(state);
    CheckBoundVpidRetirementTimeout(state);
    CheckVpidRetirementSequenceLimit(state);
    CheckRetirementRequiresUsedCpuCoverage(state);
    CheckVpidCpuReferences(state);
    CheckQuarantineAndInvalidInputs(state);
}

}  // namespace knhv_tests
