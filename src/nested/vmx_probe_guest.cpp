#include "knhv_vmx_probe_guest.h"

#include "knhv_ept12_walk.h"

#include <string.h>

namespace knhv {
namespace {

constexpr u32 kLeafTable = kVmxProbeGuestTablePages - 1U;
constexpr u64 kPresent = 1U;
constexpr u64 kWritable = 1U << 1;
constexpr u64 kAccessed = 1U << 5;
constexpr u64 kDirty = 1U << 6;
constexpr u64 kExecuteDisable = 1ULL << 63;
constexpr u64 kCr0PeWpPg = (1ULL << 31) | (1ULL << 16) | 1U;
constexpr u64 kCr4Pae = 1U << 5;
constexpr u64 kEferLmeLmaNxe = (1U << 11) | (1U << 10) | (1U << 8);

u64 ProbeGuestHardwareBits(u32 level, u64 entry) {
    if ((entry & kPresent) == 0) return 0;
    // a writable leaf may be dirtied, and any present entry may be accessed
    return level == kLeafTable && (entry & kWritable) != 0
        ? kAccessed | kDirty : kAccessed;
}

struct ProbeEptReadback {
    const VmxProbeEptPlan& plan;
    const Ept12Memory& memory;
    const Ept12Memory& control_memory;
    u64 eptp;
    u32 physical_bits;
};

struct ProbeControlReadback {
    const VmxProbePageInventory& inventory;
    const Ept12Memory& memory;
};

bool ReadRegisteredControlEntry(void* context, u64 physical, void* destination, u32 length) {
    const auto& readback = *static_cast<const ProbeControlReadback*>(context);
    const u64 frame = physical - physical % kEptPageSize;
    // the backing reader may cover other pages that this probe cannot walk
    return length == sizeof(u64) && physical % sizeof(u64) == 0 &&
           IsVmxProbeControlFrameRegistered(readback.inventory, frame) &&
           readback.memory.read(readback.memory.context, physical, destination, length);
}

const u64* ProbeGuestTableEntry(const VmxProbeGuestPageTables& tables, u64 gpa) {
    if (gpa % sizeof(u64) != 0 || gpa < kVmxProbeGuestTableBase) return nullptr;
    const auto offset = gpa - kVmxProbeGuestTableBase;
    if (offset >= sizeof(tables)) return nullptr;
    const auto level = offset / kEptPageSize;
    const auto index = (offset % kEptPageSize) / sizeof(u64);
    return &tables.entries[level][index];
}

bool ReadProbeGuestTableEntry(void* context, u64 gpa, void* destination, u32 length) {
    if (context == nullptr || destination == nullptr || length != sizeof(u64)) return false;
    const auto& tables = **static_cast<const VmxProbeGuestPageTables* const*>(context);
    const auto* entry = ProbeGuestTableEntry(tables, gpa);
    if (entry == nullptr) return false;
    memcpy(destination, entry, length);
    return true;
}

u64 ResolveProbeEptMapping(const ProbeEptReadback& view, u64 gpa, u32 access,
                           u32 expected_permissions) {
    const u64 offset = gpa % kEptPageSize;
    for (u32 index = 0; index < view.plan.count; ++index) {
        const auto& expected = view.plan.mappings[index];
        if (expected.guest_physical != gpa - offset) continue;
        // this is the fixed software walk profile, independent of hardware admission
        const Ept12WalkRequest request{view.eptp, gpa, kVmxEptVpidCapBasicEpt,
                                      view.physical_bits, access, 0};
        const auto result = WalkEpt12(&request, &view.control_memory);
        const bool matches = expected.permissions == expected_permissions &&
               result.kind == Ept12WalkKind::Mapping &&
               result.page_size == kEptPageSize && result.dependency_count == kVmxProbeEptTableCount &&
               result.l1_gpa == expected.host_physical + offset &&
               result.effective_permissions == expected_permissions &&
               result.memory_type == kEptMemoryTypeWb && !result.ignore_pat;
        return matches ? result.l1_gpa : 0;
    }
    return 0;
}

bool ReadEptBackedProbeGuestTableEntry(void* context, u64 gpa, void* destination, u32 length) {
    if (context == nullptr || destination == nullptr || length != sizeof(u64) ||
        gpa % sizeof(u64) != 0 || gpa < kVmxProbeGuestTableBase ||
        gpa - kVmxProbeGuestTableBase >= sizeof(VmxProbeGuestPageTables)) return false;
    const auto& view = *static_cast<const ProbeEptReadback*>(context);
    const u64 physical = ResolveProbeEptMapping(view, gpa, kEptPermissionRead,
        kEptPermissionRead | kEptPermissionWrite);
    return physical != 0 && view.memory.read(view.memory.context, physical, destination, length);
}

bool VerifyResidentGuestTables(const ProbeEptReadback& view, const VmxProbeGuestPageTables& tables) {
    for (u32 level = 0; level < kVmxProbeGuestTablePages; ++level) {
        const u64 gpa = VmxProbeGuestPageGpa(kVmxProbePayloadPageCount + level);
        const u64 frame = ResolveProbeEptMapping(view, gpa, kEptPermissionRead,
            kEptPermissionRead | kEptPermissionWrite);
        if (frame == 0) return false;
        for (u32 index = 0; index < kVmxProbeEptEntriesPerTable; ++index) {
            u64 entry = 0;
            const u64 physical = frame + index * sizeof(entry);
            const u64 expected = tables.entries[level][index];
            const u64 added_hardware_bits = ProbeGuestHardwareBits(level, expected) & ~expected;
            if (!view.memory.read(view.memory.context, physical, &entry, sizeof(entry)) ||
                (entry & ~added_hardware_bits) != expected) return false;
        }
    }
    return true;
}

u64 PreparedProbeGuestEntry(u32 level, u32 index) {
    if (level < kLeafTable) {
        const u64 child = kVmxProbeGuestTableBase + (level + 1U) * kEptPageSize;
        return index == 0 ? child | kPresent | kWritable : 0;
    }
    if (index == 0 || index > kVmxProbePayloadPageCount) return 0;
    const u64 gpa = VmxProbeGuestPageGpa(index - 1U);
    const u64 permissions = gpa == kVmxProbeCodeGpa ? 0 : kWritable | kExecuteDisable;
    return gpa | kPresent | permissions;
}

bool MatchesProbeGuestLayout(const VmxProbeGuestPageTables& tables) {
    for (u32 level = 0; level < kVmxProbeGuestTablePages; ++level) {
        for (u32 index = 0; index < kVmxProbeEptEntriesPerTable; ++index) {
            const u64 expected = PreparedProbeGuestEntry(level, index);
            if ((tables.entries[level][index] & ~ProbeGuestHardwareBits(level, expected)) !=
                expected) return false;
        }
    }
    return true;
}

bool CheckProbePage(const GuestAddressSpace& space, const GuestPhysicalMemory& memory,
                    u64 page, GuestAccess allowed, GuestAccess denied,
                    const ProbeEptReadback* ept) {
    GuestLinearTranslation translation = {};
    constexpr auto segment = GuestOperandSegment::Data;
    const u64 last_byte = page + kEptPageSize - 1U;
    const auto success = WalkGuestLinear(space, memory, last_byte, allowed, segment,
                                         &translation);
    if (success.outcome != GuestMemoryOutcome::Success ||
        translation.guest_physical != last_byte || translation.page_size != kEptPageSize) {
        return false;
    }
    if (ept != nullptr) {
        const u32 access = allowed == GuestAccess::Execute ? kEptPermissionExecute
                                                           : kEptPermissionWrite;
        if (ResolveProbeEptMapping(*ept, translation.guest_physical, access,
                                   kEptPermissionRead | access) == 0) return false;
    }
    const auto fault = WalkGuestLinear(space, memory, page, denied, segment, &translation);
    return fault.outcome == GuestMemoryOutcome::ArchitecturalFault &&
           fault.fault.vector == 14U && (fault.fault.error_code & 1U) != 0;
}

bool VerifyProbeGuestWalks(const GuestAddressSpace& space, const GuestPhysicalMemory& memory,
                           const ProbeEptReadback* ept) {
    return CheckProbePage(space, memory, kVmxProbeCodeGpa, GuestAccess::Execute,
                          GuestAccess::Write, ept) &&
           CheckProbePage(space, memory, kVmxProbeStackGpa, GuestAccess::Write,
                          GuestAccess::Execute, ept) &&
           CheckProbePage(space, memory, kVmxProbeResultGpa, GuestAccess::Write,
                          GuestAccess::Execute, ept);
}

bool HasExpectedProbeInventory(const VmxProbePageInventory& inventory) {
    // the EPT plan has already validated alignment, counts and uniqueness
    for (u32 index = 0; index < inventory.count; ++index) {
        const auto& page = inventory.pages[index];
        if (page.role == VmxProbePageRole::Control) continue;
        const u64 number = page.guest_physical / kEptPageSize;
        if (number == 0 || number > kVmxProbeGuestPageCount ||
            page.role != kVmxProbeGuestPageRoles[number - 1U]) return false;
    }
    return true;
}

}  // namespace

GuestAddressSpace PrepareVmxProbeGuestTables(VmxProbeGuestPageTables& tables) {
    memset(&tables, 0, sizeof(tables));
    for (u32 level = 0; level < kLeafTable; ++level) {
        tables.entries[level][0] = PreparedProbeGuestEntry(level, 0);
    }
    for (u32 index = 1; index <= kVmxProbePayloadPageCount; ++index) {
        tables.entries[kLeafTable][index] = PreparedProbeGuestEntry(kLeafTable, index);
    }

    GuestAddressSpace space = {};
    space.cr0 = kCr0PeWpPg;
    space.cr3 = kVmxProbeGuestTableBase;
    space.cr4 = kCr4Pae;
    space.efer = kEferLmeLmaNxe;
    space.max_physical_address_bits = 48U;
    space.policy = GuestAccessPolicy::InspectOnly;
    return space;
}

bool VerifyVmxProbeGuestTranslations(const GuestAddressSpace& space,
                                     const VmxProbeGuestPageTables& tables) {
    if (space.cr3 != kVmxProbeGuestTableBase || space.cpl != 0 ||
        !MatchesProbeGuestLayout(tables)) return false;
    const auto* table_view = &tables;
    const GuestPhysicalMemory memory{&table_view, ReadProbeGuestTableEntry, nullptr};
    return VerifyProbeGuestWalks(space, memory, nullptr);
}

bool VerifyVmxProbeCombinedTranslations(const GuestAddressSpace& space,
                                        const VmxProbeGuestPageTables& tables,
                                        const VmxProbePageInventory& inventory,
                                        const EptpConfig& eptp, u32 physical_bits,
                                        const Ept12Memory& readback) {
    VmxProbeEptPlan plan = {};
    u64 encoded_eptp = 0;
    if (space.cr3 != kVmxProbeGuestTableBase || space.cpl != 0 ||
        space.max_physical_address_bits != physical_bits || readback.read == nullptr ||
        !MatchesProbeGuestLayout(tables) ||
        !BuildVmxProbeEptPlan(inventory, inventory.identity, eptp, physical_bits, plan) ||
        !HasExpectedProbeInventory(inventory) ||
        !BuildEptPointer(&plan.eptp, &encoded_eptp)) return false;
    ProbeControlReadback control{inventory, readback};
    const Ept12Memory control_memory{&control, ReadRegisteredControlEntry};
    ProbeEptReadback view{plan, readback, control_memory, encoded_eptp, physical_bits};
    const GuestPhysicalMemory memory{&view, ReadEptBackedProbeGuestTableEntry, nullptr};
    return VerifyResidentGuestTables(view, tables) && VerifyProbeGuestWalks(space, memory, &view);
}

}  // namespace knhv
