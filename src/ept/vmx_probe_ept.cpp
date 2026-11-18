#include "knhv_vmx_probe_ept.h"

#include "knhv_vmx_capability.h"

namespace knhv {
namespace {

constexpr u32 kRoleCount = static_cast<u32>(VmxProbePageRole::Control) + 1U;
constexpr u32 kFourLevelGuestAddressBits = 48U;

bool MatchesIdentity(const VmxProbeEptIdentity& actual,
                     const VmxProbeEptIdentity& expected) {
    return expected.session.client_id != 0 && expected.session.generation != 0 &&
           expected.session.reserved == 0 && actual.session.reserved == 0 &&
           actual.session.client_id == expected.session.client_id &&
           actual.session.generation == expected.session.generation &&
           expected.generation != 0 && actual.generation == expected.generation &&
           expected.logical_index < kVmxCapabilityMaxProcessors &&
           actual.logical_index == expected.logical_index;
}

EptMapping MakeMapping(const VmxProbeOwnedPage& page, u64 generation) {
    u32 permissions = kEptPermissionRead;
    if (page.role == VmxProbePageRole::Code) {
        permissions |= kEptPermissionExecute;
    } else if (page.role != VmxProbePageRole::Control) {
        permissions |= kEptPermissionWrite;
    }
    return {sizeof(EptMapping), kEptContractVersion,
            page.guest_physical, page.backing_physical, 1, 0, permissions,
            kEptMemoryTypeWb, kEptMappingFlagPresent, generation};
}

bool AliasesPreviousPage(const VmxProbePageInventory& inventory, u32 index) {
    const auto& page = inventory.pages[index];
    for (u32 previous = 0; previous < index; ++previous) {
        const auto& seen = inventory.pages[previous];
        if (page.backing_physical == seen.backing_physical ||
            (page.role != VmxProbePageRole::Control &&
             seen.role != VmxProbePageRole::Control &&
             page.guest_physical == seen.guest_physical)) {
            return true;
        }
    }
    return false;
}

}  // namespace

bool BuildVmxProbeEptPlan(const VmxProbePageInventory& inventory,
                          const VmxProbeEptIdentity& expected,
                          const EptpConfig& eptp, u32 physical_bits,
                          VmxProbeEptPlan& plan) {
    plan = {};
    if (!MatchesIdentity(inventory.identity, expected) ||
        inventory.count <= kVmxProbeGuestPageCount ||
        inventory.count > kVmxProbePageLimit ||
        !IsEptpConfigValid(&eptp, physical_bits) ||
        eptp.generation != expected.generation ||
        eptp.memory_type != kEptMemoryTypeWb ||
        eptp.walk_length != kEptMinWalkLength || eptp.flags != 0) {
        return false;
    }

    VmxProbeEptPlan staged = {};
    u32 roles[kRoleCount] = {};
    bool owns_root = false;
    for (u32 index = 0; index < inventory.count; ++index) {
        const auto& page = inventory.pages[index];
        const u32 role = static_cast<u32>(page.role);
        if (role >= kRoleCount || page.backing_physical == 0 ||
            AliasesPreviousPage(inventory, index)) return false;
        const auto mapping = MakeMapping(page, expected.generation);
        if ((page.guest_physical >> kFourLevelGuestAddressBits) != 0 ||
            !IsEptMappingValid(&mapping, physical_bits)) return false;
        ++roles[role];
        if (page.role == VmxProbePageRole::Control) {
            // control frames can establish root ownership without becoming guest mappings
            if (page.guest_physical != 0) return false;
            owns_root |= page.backing_physical == eptp.root_physical;
            continue;
        }
        if (staged.count >= kVmxProbeGuestPageCount) return false;
        staged.mappings[staged.count++] = mapping;
    }
    if (!owns_root || roles[static_cast<u32>(VmxProbePageRole::Code)] != 1U ||
        roles[static_cast<u32>(VmxProbePageRole::Stack)] != 1U ||
        roles[static_cast<u32>(VmxProbePageRole::Result)] != 1U ||
        roles[static_cast<u32>(VmxProbePageRole::GuestTable)] != kVmxProbeGuestTablePages) {
        return false;
    }
    staged.identity = expected;
    staged.eptp = eptp;
    plan = staged;
    return true;
}

}  // namespace knhv
