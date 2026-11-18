#include "test_support.h"

#include "knhv_vmx_probe_ept.h"

namespace knhv_tests {
namespace {

using knhv::VmxProbePageRole;

constexpr knhv::VmxProbeEptIdentity kIdentity{{31, 5, 0}, 17, 2};
constexpr knhv::u64 kControlRoot = 0x18000;
constexpr knhv::u32 kPhysicalBits = 48;

knhv::VmxProbePageInventory MakeInventory() {
    knhv::VmxProbePageInventory inventory = {};
    inventory.identity = kIdentity;
    inventory.count = 9;
    inventory.pages[0] = {0x1000, 0x11000, VmxProbePageRole::Code};
    inventory.pages[1] = {0x2000, 0x12000, VmxProbePageRole::Stack};
    inventory.pages[2] = {0x3000, 0x13000, VmxProbePageRole::Result};
    for (knhv::u32 index = 3; index < 7; ++index) {
        const auto offset = static_cast<knhv::u64>(index) * knhv::kEptPageSize;
        inventory.pages[index] = {0x1000 + offset, 0x11000 + offset,
                                  VmxProbePageRole::GuestTable};
    }
    inventory.pages[7] = {0, kControlRoot, VmxProbePageRole::Control};
    inventory.pages[8] = {0, 0x19000, VmxProbePageRole::Control};
    return inventory;
}

knhv::EptpConfig MakeEptp() {
    return {sizeof(knhv::EptpConfig), knhv::kEptContractVersion, kControlRoot,
            knhv::kEptMemoryTypeWb, knhv::kEptMinWalkLength, 0, 0, kIdentity.generation};
}

bool Build(const knhv::VmxProbePageInventory& inventory, knhv::VmxProbeEptPlan& plan) {
    return knhv::BuildVmxProbeEptPlan(inventory, kIdentity, MakeEptp(), kPhysicalBits, plan);
}

knhv::EptCompositionStatus Resolve(const knhv::VmxProbeEptPlan& plan,
                                    knhv::u64 gpa, knhv::EptAccess access) {
    const knhv::EptMapping l1{sizeof(knhv::EptMapping), knhv::kEptContractVersion,
        gpa, gpa, 1, 0, knhv::kEptPermissionKnownMask, knhv::kEptMemoryTypeWb,
        knhv::kEptMappingFlagPresent, kIdentity.generation};
    const knhv::EptCompositionQuery query{sizeof(knhv::EptCompositionQuery),
        knhv::kEptCompositionContractVersion, kIdentity.generation, gpa,
        static_cast<knhv::u32>(access), knhv::kEptCompositionRequireMemoryTypeMatch, {}};
    return static_cast<knhv::EptCompositionStatus>(
        knhv::ResolveEptComposition(&l1, 1, plan.mappings, plan.count, &query).status);
}

void CheckPermissions(TestState& state) {
    using knhv::EptAccess;
    using knhv::EptCompositionStatus;
    knhv::VmxProbeEptPlan plan = {};
    const bool prepared = Build(MakeInventory(), plan);
    Check(state, "probe EPT plan carries the complete session and the owned root",
          prepared && plan.count == knhv::kVmxProbeGuestPageCount &&
              plan.identity.session.client_id == kIdentity.session.client_id &&
              plan.identity.session.generation == kIdentity.session.generation &&
              plan.identity.generation == kIdentity.generation &&
              plan.identity.logical_index == kIdentity.logical_index &&
              plan.eptp.root_physical == kControlRoot);
    Check(state, "probe code is readable and executable but not writable",
          Resolve(plan, 0x1000, EptAccess::Execute) == EptCompositionStatus::Hit &&
              Resolve(plan, 0x1000, EptAccess::Read) == EptCompositionStatus::Hit &&
              Resolve(plan, 0x1000, EptAccess::Write) == EptCompositionStatus::PermissionDenied);
    for (knhv::u32 index = 2; index <= 7; ++index) {
        const auto gpa = static_cast<knhv::u64>(index) * knhv::kEptPageSize;
        Check(state, "probe writable guest pages cannot execute",
              Resolve(plan, gpa, EptAccess::Write) == EptCompositionStatus::Hit &&
                  Resolve(plan, gpa, EptAccess::Read) == EptCompositionStatus::Hit &&
                  Resolve(plan, gpa, EptAccess::Execute) == EptCompositionStatus::PermissionDenied);
    }
    Check(state, "probe controls and unmapped holes are outside the guest EPT view",
          Resolve(plan, 0, EptAccess::Read) == EptCompositionStatus::NotPresent &&
              Resolve(plan, 0x8000, EptAccess::Read) == EptCompositionStatus::NotPresent);
}

void CheckOwnersAndControls(TestState& state) {
    const auto inventory = MakeInventory();
    auto eptp = MakeEptp();
    knhv::VmxProbeEptPlan plan = {};
    const auto rejects = [&](const knhv::VmxProbeEptIdentity& expected) {
        plan = {};
        plan.count = 1;
        plan.mappings[0].host_physical = 0x11000;
        return !knhv::BuildVmxProbeEptPlan(inventory, expected, eptp, kPhysicalBits, plan) &&
               plan.count == 0 && plan.eptp.root_physical == 0 &&
               plan.identity.generation == 0 && plan.mappings[0].host_physical == 0;
    };
    auto other = kIdentity;
    ++other.session.client_id;
    Check(state, "probe EPT plan rejects a different session", rejects(other));
    other = kIdentity;
    ++other.session.generation;
    Check(state, "probe EPT plan rejects a recycled session epoch", rejects(other));
    other = kIdentity;
    ++other.generation;
    Check(state, "probe EPT plan rejects a stale mapping generation", rejects(other));
    other = kIdentity;
    ++other.logical_index;
    Check(state, "probe EPT plan rejects a different processor", rejects(other));
    eptp.root_physical = inventory.pages[0].backing_physical;
    Check(state, "EPT root cannot designate an executable payload page", rejects(kIdentity));
    eptp = MakeEptp();
    eptp.flags = knhv::kEptpFlagAccessDirty;
    Check(state, "initial probe EPT plan requires EPT A/D disabled", rejects(kIdentity));
    eptp = MakeEptp();
    ++eptp.generation;
    Check(state, "probe EPT root must belong to the current mapping generation", rejects(kIdentity));
    eptp = MakeEptp();
    eptp.root_physical = 0x1A000;
    Check(state, "an unregistered control root cannot be used", rejects(kIdentity));
}

void CheckInvalidInventory(TestState& state) {
    knhv::VmxProbeEptPlan plan = {};
    auto inventory = MakeInventory();
    inventory.pages[1].guest_physical = inventory.pages[0].guest_physical;
    Check(state, "duplicate probe guest pages are rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    inventory.pages[1].backing_physical = inventory.pages[0].backing_physical;
    Check(state, "writable aliases of the probe code page are rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    inventory.pages[2].backing_physical = inventory.pages[8].backing_physical;
    Check(state, "aliases of the private probe control pages are rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    inventory.pages[4].role = VmxProbePageRole::Stack;
    Check(state, "missing guest tables and duplicate stack roles are rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    ++inventory.pages[4].backing_physical;
    Check(state, "misaligned probe backing is rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    inventory.pages[4].backing_physical = 1ULL << kPhysicalBits;
    Check(state, "probe backing outside the physical width is rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    inventory.pages[4].guest_physical = 1ULL << 48U;
    Check(state, "four-level probe EPT limits the guest address even with a wider host",
          !knhv::BuildVmxProbeEptPlan(inventory, kIdentity, MakeEptp(), 52U, plan));
    inventory = MakeInventory();
    inventory.pages[4].backing_physical = 1ULL << 48U;
    Check(state, "an in-range host page can use more than 48 address bits",
          knhv::BuildVmxProbeEptPlan(inventory, kIdentity, MakeEptp(), 52U, plan));
}

}  // namespace

void RunVmxProbeEptContract(TestState& state) {
    CheckPermissions(state);
    CheckOwnersAndControls(state);
    CheckInvalidInventory(state);
}

}  // namespace knhv_tests
