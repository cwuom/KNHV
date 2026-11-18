#include "knhv_vmx_probe_guest.h"

#include <string.h>

namespace knhv {
namespace {

constexpr u32 kLeafTable = kVmxProbeGuestTablePages - 1U;
constexpr u64 kPresent = 1U;
constexpr u64 kWritable = 1U << 1;
constexpr u64 kUser = 1U << 2;
constexpr u64 kExecuteDisable = 1ULL << 63;
constexpr u64 kCr0PeWpPg = (1ULL << 31) | (1ULL << 16) | 1U;
constexpr u64 kCr4Pae = 1U << 5;
constexpr u64 kEferLmeLmaNxe = (1U << 11) | (1U << 10) | (1U << 8);

bool ReadProbeGuestTableEntry(void* context, u64 gpa, void* destination, u32 length) {
    if (context == nullptr || destination == nullptr || length != sizeof(u64) ||
        gpa % sizeof(u64) != 0 || gpa < kVmxProbeGuestTableBase) return false;
    const auto offset = gpa - kVmxProbeGuestTableBase;
    const auto& tables = **static_cast<const VmxProbeGuestPageTables* const*>(context);
    if (offset >= sizeof(tables)) return false;
    const auto level = offset / kEptPageSize;
    const auto index = (offset % kEptPageSize) / sizeof(u64);
    memcpy(destination, &tables.entries[level][index], length);
    return true;
}

bool HasOnlyProbeEntries(const VmxProbeGuestPageTables& tables) {
    if (tables.entries[kLeafTable][0] != 0) return false;
    for (u32 index = 1; index <= kVmxProbePayloadPageCount; ++index) {
        if ((tables.entries[kLeafTable][index] & kUser) != 0) return false;
    }
    for (u32 level = 0; level < kVmxProbeGuestTablePages; ++level) {
        const u32 first_unused = level == kLeafTable ? kVmxProbePayloadPageCount + 1U : 1U;
        for (u32 index = first_unused; index < kVmxProbeEptEntriesPerTable; ++index) {
            if (tables.entries[level][index] != 0) return false;
        }
    }
    return true;
}

bool CheckProbePage(const GuestAddressSpace& space, const GuestPhysicalMemory& memory,
                    u64 page, GuestAccess allowed, GuestAccess denied) {
    GuestLinearTranslation translation = {};
    constexpr auto segment = GuestOperandSegment::Data;
    const u64 last_byte = page + kEptPageSize - 1U;
    const auto success = WalkGuestLinear(space, memory, last_byte, allowed, segment,
                                         &translation);
    if (success.outcome != GuestMemoryOutcome::Success ||
        translation.guest_physical != last_byte || translation.page_size != kEptPageSize) {
        return false;
    }
    const auto fault = WalkGuestLinear(space, memory, page, denied, segment, &translation);
    return fault.outcome == GuestMemoryOutcome::ArchitecturalFault &&
           fault.fault.vector == 14U && (fault.fault.error_code & 1U) != 0;
}

}  // namespace

GuestAddressSpace PrepareVmxProbeGuestTables(VmxProbeGuestPageTables& tables) {
    memset(&tables, 0, sizeof(tables));
    for (u32 level = 0; level < kLeafTable; ++level) {
        const u64 child = kVmxProbeGuestTableBase + (level + 1U) * kEptPageSize;
        tables.entries[level][0] = child | kPresent | kWritable;
    }
    tables.entries[kLeafTable][kVmxProbeCodeGpa / kEptPageSize] =
        kVmxProbeCodeGpa | kPresent;
    tables.entries[kLeafTable][kVmxProbeStackGpa / kEptPageSize] =
        kVmxProbeStackGpa | kPresent | kWritable | kExecuteDisable;
    tables.entries[kLeafTable][kVmxProbeResultGpa / kEptPageSize] =
        kVmxProbeResultGpa | kPresent | kWritable | kExecuteDisable;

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
        !HasOnlyProbeEntries(tables)) return false;
    const auto* table_view = &tables;
    const GuestPhysicalMemory memory{&table_view, ReadProbeGuestTableEntry, nullptr};
    return CheckProbePage(space, memory, kVmxProbeCodeGpa, GuestAccess::Execute,
                          GuestAccess::Write) &&
           CheckProbePage(space, memory, kVmxProbeStackGpa, GuestAccess::Write,
                          GuestAccess::Execute) &&
           CheckProbePage(space, memory, kVmxProbeResultGpa, GuestAccess::Write,
                          GuestAccess::Execute);
}

}  // namespace knhv
