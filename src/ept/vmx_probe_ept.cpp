#include "knhv_vmx_probe_ept.h"

#include "knhv_ept12_walk.h"

#include <string.h>

namespace knhv {
namespace {

constexpr u32 kRoleCount = static_cast<u32>(VmxProbePageRole::Control) + 1U;
constexpr u32 kFourLevelGuestAddressBits = 48U;
constexpr u32 kTableIndexBits = 9U;
constexpr u32 kTableWindowShift = kEptPageShift + kTableIndexBits;
constexpr u32 kLeafMemoryTypeShift = 3U;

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

bool OwnsControlFrame(const VmxProbePageInventory& inventory, u64 physical) {
    for (u32 index = 0; index < inventory.count; ++index) {
        const auto& page = inventory.pages[index];
        if (page.role == VmxProbePageRole::Control &&
            page.backing_physical == physical) return true;
    }
    return false;
}

bool ReusesTableFrame(const VmxProbeEptTableFrames& frames, u32 level) {
    for (u32 previous = 0; previous < level; ++previous) {
        if (frames.physical[previous] == frames.physical[level]) return true;
    }
    return false;
}

bool HasOwnedTableFrames(const VmxProbePageInventory& inventory,
                          const VmxProbeEptTableFrames& frames, u64 root) {
    if (frames.physical[0] != root) return false;
    for (u32 level = 0; level < kVmxProbeEptTableCount; ++level) {
        if (!OwnsControlFrame(inventory, frames.physical[level]) ||
            ReusesTableFrame(frames, level)) return false;
    }
    return true;
}

u32 TableIndex(u64 gpa, u32 shift) {
    return static_cast<u32>((gpa >> shift) & (kVmxProbeEptEntriesPerTable - 1U));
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

bool BuildVmxProbeEptImage(const VmxProbePageInventory& inventory,
                           const VmxProbeEptIdentity& expected,
                           const EptpConfig& eptp, u32 physical_bits,
                           const VmxProbeEptTableFrames& frames,
                           VmxProbeEptImage& image) {
    const auto requested = expected;
    const auto destinations = frames;
    memset(&image, 0, sizeof(image));

    VmxProbeEptPlan plan = {};
    u64 encoded_eptp = 0;
    if (!BuildVmxProbeEptPlan(inventory, requested, eptp, physical_bits, plan) ||
        !HasOwnedTableFrames(inventory, destinations, plan.eptp.root_physical) ||
        !BuildEptPointer(&plan.eptp, &encoded_eptp)) return false;

    // one leaf table covers only one aligned window of 4 KiB mappings
    const u64 first_gpa = plan.mappings[0].guest_physical;
    const u64 window = first_gpa >> kTableWindowShift;
    for (u32 index = 0; index < plan.count; ++index) {
        if ((plan.mappings[index].guest_physical >> kTableWindowShift) != window) return false;
    }

    constexpr u32 leaf_table = kVmxProbeEptTableCount - 1U;
    for (u32 level = 0; level < leaf_table; ++level) {
        const u32 shift = kEptPageShift + kTableIndexBits * (leaf_table - level);
        image.entries[level][TableIndex(first_gpa, shift)] =
            destinations.physical[level + 1U] | kEptPermissionKnownMask;
    }
    for (u32 index = 0; index < plan.count; ++index) {
        const auto& mapping = plan.mappings[index];
        image.entries[leaf_table][TableIndex(mapping.guest_physical, kEptPageShift)] =
            mapping.host_physical | mapping.permissions |
            (static_cast<u64>(mapping.memory_type) << kLeafMemoryTypeShift);
    }
    image.identity = plan.identity;
    image.frames = destinations;
    image.ept_pointer = encoded_eptp;
    return true;
}

bool VerifyVmxProbeEptTableCopy(const VmxProbeEptImage& image,
                                const VmxProbeEptTableFrames& registered_frames,
                                u32 physical_bits,
                                const Ept12Memory& readback) {
    const auto frames = registered_frames;
    EptpConfig eptp = {};
    if (readback.read == nullptr || physical_bits < 32U ||
        physical_bits > kEptMaxPhysicalAddressBits ||
        !DecodeEptPointer(image.ept_pointer, &eptp) || eptp.root_physical != frames.physical[0] ||
        eptp.walk_length != kVmxProbeEptTableCount ||
        eptp.memory_type != kEptMemoryTypeWb || eptp.flags != 0) {
        return false;
    }

    const u64 last_frame = (1ULL << physical_bits) - kEptPageSize;
    // a failed registration must leave the readback untouched
    for (u32 level = 0; level < kVmxProbeEptTableCount; ++level) {
        const auto frame = frames.physical[level];
        if (frame != image.frames.physical[level] || frame == 0 || frame > last_frame ||
            (frame & (kEptPageSize - 1U)) != 0 || ReusesTableFrame(frames, level)) {
            return false;
        }
    }
    for (u32 level = 0; level < kVmxProbeEptTableCount; ++level) {
        for (u32 index = 0; index < kVmxProbeEptEntriesPerTable; ++index) {
            u64 entry = 0;
            const u64 physical = frames.physical[level] + index * sizeof(entry);
            if (!readback.read(readback.context, physical, &entry, sizeof(entry)) ||
                entry != image.entries[level][index]) return false;
        }
    }
    return true;
}

}  // namespace knhv
