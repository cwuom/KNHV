#include "knhv_ept12_walk.h"

namespace knhv {
namespace {

constexpr u64 kAddressMask = 0x000FFFFFFFFFF000ULL;
constexpr u64 kLargePage = 1ULL << 7;
constexpr u64 kAccessed = 1ULL << 8;
constexpr u64 kDirty = 1ULL << 9;
constexpr u64 kEptpAd = 1ULL << 6;
constexpr u64 kEptpSupervisorShadowStack = 1ULL << 7;
constexpr u64 kCapSupervisorShadowStack = 1ULL << 23;
constexpr u32 kPermissions = kEptPermissionKnownMask;

Ept12WalkKind Validate(const Ept12WalkRequest& request,
                       const Ept12Memory& memory) {
    if (memory.read == nullptr || request.max_physical_address_bits < 32U ||
        request.max_physical_address_bits > 52U ||
        request.requested_access == 0 ||
        (request.requested_access & ~kPermissions) != 0) {
        return Ept12WalkKind::InvalidInput;
    }
    if (request.enabled_features != 0) return Ept12WalkKind::Unsupported;
    const u64 physical_mask =
        (1ULL << request.max_physical_address_bits) - 1ULL;
    if (request.l2_gpa > physical_mask) return Ept12WalkKind::InvalidInput;
    const u64 allowed = (physical_mask & kAddressMask) | 0xFFULL;
    if ((request.eptp & ~allowed) != 0) return Ept12WalkKind::InvalidEptp;
    const u32 type = static_cast<u32>(request.eptp & 7ULL);
    const u64 type_cap = type == 0U ? kVmxEptVpidCapEptUncacheable :
                        type == 6U ? kVmxEptVpidCapEptWriteBack : 0;
    const u32 levels = static_cast<u32>((request.eptp >> 3) & 7ULL) + 1U;
    const u64 level_cap = levels == 4U ? kVmxEptVpidCapEptFourLevel :
                         levels == 5U ? kVmxEptVpidCapEptFiveLevel : 0;
    if (type_cap == 0 || level_cap == 0 ||
        (request.ept_vpid_cap & type_cap) == 0 ||
        (request.ept_vpid_cap & level_cap) == 0 ||
        ((request.eptp & kEptpAd) != 0 &&
         (request.ept_vpid_cap & kVmxEptVpidCapEptAccessDirty) == 0)) {
        return Ept12WalkKind::InvalidEptp;
    }
    if ((request.eptp & kEptpSupervisorShadowStack) != 0) {
        return (request.ept_vpid_cap & kCapSupervisorShadowStack) != 0
                   ? Ept12WalkKind::Unsupported : Ept12WalkKind::InvalidEptp;
    }
    return Ept12WalkKind::Mapping;
}

bool Misconfigured(const Ept12WalkRequest& request, u64 entry,
                    u32 level, bool leaf) {
    // masks follow Intel 326019-093US tables 31-1 through 31-7
    const u32 permissions = static_cast<u32>(entry & kPermissions);
    if ((permissions & kEptPermissionRead) == 0 &&
        ((permissions & kEptPermissionWrite) != 0 ||
         ((permissions & kEptPermissionExecute) != 0 &&
          (request.ept_vpid_cap & kVmxEptVpidCapEptExecuteOnly) == 0))) {
        return true;
    }
    const u64 physical_mask =
        (1ULL << request.max_physical_address_bits) - 1ULL;
    if ((entry & kAddressMask & ~physical_mask) != 0) return true;
    if (!leaf) return (entry & 0xF8ULL) != 0;
    const u32 type = static_cast<u32>((entry >> 3) & 7ULL);
    if (type == 2U || type == 3U || type == 7U) return true;
    if (level == 1U) return false;
    const u64 page_cap = level == 3U ? kVmxEptVpidCapEptOneGigabyte :
                                      kVmxEptVpidCapEptTwoMegabyte;
    const u32 shift = 12U + 9U * (level - 1U);
    return (request.ept_vpid_cap & page_cap) == 0 ||
           (entry & kAddressMask & ((1ULL << shift) - 1ULL)) != 0;
}

void AddDependency(Ept12WalkResult* result, u64 page) {
    for (u32 index = 0; index < result->dependency_count; ++index) {
        if (result->dependency_pages[index] == page) return;
    }
    result->dependency_pages[result->dependency_count++] = page;
}

void DescribeAdUpdates(Ept12WalkResult* result) {
    if (!result->ad_enabled) return;
    for (u32 index = 0; index < result->path_count; ++index) {
        auto& entry = result->path[index];
        u64 bits = kAccessed;
        if (entry.leaf && (result->requested_access & kEptPermissionWrite) != 0) {
            bits |= kDirty;
        }
        entry.ad_set_mask = bits & ~entry.value;
        result->ad_updates_required = result->ad_updates_required ||
                                      entry.ad_set_mask != 0;
    }
}

void DescribeMapping(Ept12WalkResult* result, u64 entry, u32 level) {
    const u32 shift = 12U + 9U * (level - 1U);
    const u64 size = 1ULL << shift;
    result->l1_gpa = (entry & kAddressMask & ~(size - 1ULL)) |
                     (result->l2_gpa & (size - 1ULL));
    result->page_size = size;
    result->memory_type = static_cast<u32>((entry >> 3) & 7ULL);
    result->ignore_pat = (entry & (1ULL << 6)) != 0;
    result->fault_level = 0;
    result->fault_entry_gpa = 0;
    DescribeAdUpdates(result);
}

}  // namespace

Ept12WalkResult WalkEpt12(const Ept12WalkRequest* request,
                         const Ept12Memory* memory) {
    Ept12WalkResult result{};
    result.kind = Ept12WalkKind::InvalidInput;
    if (request == nullptr || memory == nullptr) return result;
    result.l2_gpa = request->l2_gpa;
    result.requested_access = request->requested_access;
    result.kind = Validate(*request, *memory);
    if (result.kind != Ept12WalkKind::Mapping) return result;
    result.ad_enabled = (request->eptp & kEptpAd) != 0;
    const u32 levels = static_cast<u32>((request->eptp >> 3) & 7ULL) + 1U;
    if (levels == 4U && (request->l2_gpa >> 48) != 0) {
        result.kind = Ept12WalkKind::Violation;
        return result;
    }
    result.effective_permissions = kPermissions;
    const u64 physical_mask =
        (1ULL << request->max_physical_address_bits) - 1ULL;
    u64 table = request->eptp & kAddressMask;
    for (u32 level = levels; level != 0; --level) {
        const u32 shift = 12U + 9U * (level - 1U);
        const u64 entry_gpa = table + ((request->l2_gpa >> shift) & 0x1FFULL) * 8;
        result.fault_level = level;
        result.fault_entry_gpa = entry_gpa;
        AddDependency(&result, table);
        u64 entry = 0;
        if (entry_gpa > physical_mask - 7ULL ||
            !memory->read(memory->context, entry_gpa, &entry, sizeof(entry))) {
            result.kind = Ept12WalkKind::BackingFailure;
            return result;
        }
        const bool leaf = level == 1U ||
                          (level <= 3U && (entry & kLargePage) != 0);
        result.path[result.path_count++] = {entry_gpa, entry, 0, level, leaf};
        const u32 permissions = static_cast<u32>(entry & kPermissions);
        if (permissions == 0) {
            result.kind = Ept12WalkKind::Violation;
            result.effective_permissions = 0;
            return result;
        }
        if (Misconfigured(*request, entry, level, leaf)) {
            result.kind = Ept12WalkKind::Misconfiguration;
            return result;
        }
        result.effective_permissions &= permissions;
        if (!leaf) {
            table = entry & kAddressMask;
            continue;
        }
        if ((result.effective_permissions & request->requested_access) !=
            request->requested_access) {
            result.kind = Ept12WalkKind::Violation;
            return result;
        }
        DescribeMapping(&result, entry, level);
        return result;
    }
    result.kind = Ept12WalkKind::InvalidInput;
    return result;
}

}  // namespace knhv
