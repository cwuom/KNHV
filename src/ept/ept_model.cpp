#include "knhv_ept.h"

namespace knhv {
namespace {

constexpr u64 kEptpMemoryTypeMask = 0x7ULL;
constexpr u64 kEptpWalkLengthMask = 0x38ULL;
constexpr u64 kEptpAccessDirtyBit = 1ULL << 6;
constexpr u64 kEptPhysicalAddressMask = 0x000FFFFFFFFFF000ULL;
constexpr u64 kEptpKnownMask = kEptPhysicalAddressMask | 0x7FULL;

bool IsVersionedSizeValid(u32 version, u32 size, u32 required) {
    return version == kEptContractVersion && size >= required &&
           size <= kEptMaxStructSize;
}

bool IsPhysicalAddress(u64 address, u32 bits) {
    return bits >= kEptPageShift && bits <= kEptMaxPhysicalAddressBits &&
           (address >> bits) == 0;
}

bool AddOverflow(u64 left, u64 right, u64* result) {
    if (result == nullptr || left > ~0ULL - right) return true;
    *result = left + right;
    return false;
}

bool IsEptPermissionMaskValid(u32 permissions) {
    return permissions != 0 &&
           (permissions & ~kEptPermissionKnownMask) == 0 &&
           ((permissions & kEptPermissionWrite) == 0 ||
            (permissions & kEptPermissionRead) != 0);
}

bool MappingSpan(const EptMapping* mapping, u64* page_size,
                 u64* span_bytes) {
    if (mapping == nullptr || page_size == nullptr || span_bytes == nullptr ||
        mapping->page_count == 0 ||
        mapping->page_count > kEptMaxMappingPages || mapping->page_order > 2U) {
        return false;
    }
    *page_size = 1ULL << (kEptPageShift + (mapping->page_order * 9U));
    if (mapping->page_count > ~0ULL / *page_size) return false;
    *span_bytes = mapping->page_count * *page_size;
    return *span_bytes != 0;
}

bool MappingRange(const EptMapping* mapping, u64* first, u64* last) {
    if (mapping == nullptr || first == nullptr || last == nullptr) {
        return false;
    }
    u64 page_size = 0;
    u64 span_bytes = 0;
    if (!MappingSpan(mapping, &page_size, &span_bytes) ||
        AddOverflow(mapping->guest_physical, span_bytes - 1ULL, last)) {
        return false;
    }
    *first = mapping->guest_physical;
    return true;
}

bool RangesOverlap(u64 left_first, u64 left_last, u64 right_first,
                   u64 right_last) {
    return left_first <= right_last && right_first <= left_last;
}

bool IsMappingTableShapeValid(const EptMapping* mappings, u32 count) {
    if (count > kEptCompositionMaxMappings ||
        (count != 0 && mappings == nullptr)) {
        return false;
    }
    for (u32 index = 0; index < count; ++index) {
        if (!IsEptMappingValid(&mappings[index], kEptMaxPhysicalAddressBits)) {
            return false;
        }
        u64 first = 0;
        u64 last = 0;
        if (!MappingRange(&mappings[index], &first, &last)) return false;
    }
    return true;
}

void SiftMappingIndexDown(const EptMapping* mappings, u16* indices,
                          u32 index, u32 count) {
    const u16 entry = indices[index];
    while (index < count / 2U) {
        u32 child = index * 2U + 1U;
        const u32 right = child + 1U;
        if (right < count && mappings[indices[child]].guest_physical <
                                 mappings[indices[right]].guest_physical) {
            child = right;
        }
        if (mappings[entry].guest_physical >= mappings[indices[child]].guest_physical) break;
        indices[index] = indices[child];
        index = child;
    }
    indices[index] = entry;
}

// keep the index storage off the single-pass path's stack frame
__declspec(noinline) bool HasUnorderedMappingOverlap(const EptMapping* mappings, u32 count) {
    static_assert(kEptCompositionMaxMappings <= 0x10000U);
    if (count > kEptCompositionMaxMappings) return true;
    u16 indices[kEptCompositionMaxMappings];
    for (u32 index = 0; index < count; ++index) {
        indices[index] = static_cast<u16>(index);
    }
    for (u32 index = count / 2U; index != 0; --index) {
        SiftMappingIndexDown(mappings, indices, index - 1U, count);
    }

    u64 next_first = ~0ULL;
    for (u32 remaining = count; remaining != 0; --remaining) {
        u64 first = 0;
        u64 last = 0;
        // the heap visits ranges in descending start order, including duplicate starts
        if (!MappingRange(&mappings[indices[0]], &first, &last) || last >= next_first) {
            return true;
        }
        next_first = first;
        if (remaining > 1U) {
            indices[0] = indices[remaining - 1U];
            SiftMappingIndexDown(mappings, indices, 0, remaining - 1U);
        }
    }
    return false;
}

bool HasMappingOverlap(const EptMapping* mappings, u32 count) {
    u64 seen_first = ~0ULL;
    u64 seen_last = 0;
    for (u32 index = 0; index < count; ++index) {
        u64 first = 0;
        u64 last = 0;
        if (!MappingRange(&mappings[index], &first, &last)) return true;
        // disjoint ranges outside the enclosing range can be checked in one pass
        if (index != 0 && RangesOverlap(first, last, seen_first, seen_last)) {
            return HasUnorderedMappingOverlap(mappings, count);
        }
        if (first < seen_first) seen_first = first;
        if (last > seen_last) seen_last = last;
    }
    return false;
}

bool HasGenerationMismatch(const EptMapping* mappings, u32 count,
                           u64 generation) {
    for (u32 index = 0; index < count; ++index) {
        if (mappings[index].generation != generation) return true;
    }
    return false;
}

struct PhysicalRange {
    u64 first;
    u64 last;
};

struct CompositionTables {
    const EptMapping* l1;
    u32 l1_count;
    const EptMapping* root;
    u32 root_count;
};

struct CompositionTableValidation {
    EptCompositionStatus status;
    u64 generation;
};

CompositionTableValidation ValidateCompositionTables(const CompositionTables& tables) {
    if (!IsMappingTableShapeValid(tables.l1, tables.l1_count) ||
        !IsMappingTableShapeValid(tables.root, tables.root_count)) {
        return {EptCompositionStatus::Invalid, 0};
    }
    if (HasMappingOverlap(tables.l1, tables.l1_count) ||
        HasMappingOverlap(tables.root, tables.root_count)) {
        return {EptCompositionStatus::Ambiguous, 0};
    }

    u64 generation = 0;
    if (tables.l1_count != 0) generation = tables.l1[0].generation;
    else if (tables.root_count != 0) generation = tables.root[0].generation;
    if (HasGenerationMismatch(tables.l1, tables.l1_count, generation) ||
        HasGenerationMismatch(tables.root, tables.root_count, generation)) {
        return {EptCompositionStatus::Stale, 0};
    }
    return {EptCompositionStatus::Hit, generation};
}

bool BuildRequestedRange(const EptCompositionQuery& query, u64 byte_count,
                         PhysicalRange& requested) {
    if (!IsEptCompositionQueryValid(&query) || byte_count == 0 ||
        AddOverflow(query.l2_guest_physical, byte_count - 1ULL, &requested.last) ||
        !IsPhysicalAddress(requested.last, kEptMaxPhysicalAddressBits)) {
        return false;
    }
    requested.first = query.l2_guest_physical;
    return true;
}

bool IsDisjointInput(const void* input, u64 bytes, u64 output_first, u64 output_last) {
    if (input == nullptr || bytes == 0) return true;
    const auto first = reinterpret_cast<u64>(input);
    u64 last = 0;
    return !AddOverflow(first, bytes - 1ULL, &last) &&
           !RangesOverlap(first, last, output_first, output_last);
}

const EptMapping* FindCoveringMapping(const EptMapping* mappings, u32 count,
                                     const PhysicalRange& range) {
    for (u32 index = 0; index < count; ++index) {
        u64 first = 0;
        u64 last = 0;
        if (MappingRange(&mappings[index], &first, &last) &&
            first <= range.first && range.last <= last) {
            return &mappings[index];
        }
    }
    return nullptr;
}

bool TranslateCoveredRange(const EptMapping& mapping, const PhysicalRange& source,
                           PhysicalRange& target) {
    return !AddOverflow(mapping.host_physical, source.first - mapping.guest_physical,
                        &target.first) &&
           !AddOverflow(mapping.host_physical, source.last - mapping.guest_physical,
                        &target.last) &&
           IsPhysicalAddress(target.last, kEptMaxPhysicalAddressBits);
}

EptCompositionStatus CheckTargetAliases(const EptMapping* mappings, u32 count,
                                        const PhysicalRange& target,
                                        const u32* expected_memory_type) {
    bool memory_type_conflict = false;
    for (u32 index = 0; index < count; ++index) {
        const auto& mapping = mappings[index];
        const bool host_owned = (mapping.flags & kEptMappingFlagHostOwned) != 0;
        const bool conflicting_type = expected_memory_type != nullptr &&
                                      mapping.memory_type != *expected_memory_type;
        if ((!host_owned && !conflicting_type) ||
            target.last < mapping.host_physical) {
            continue;
        }
        u64 page_size = 0;
        u64 span = 0;
        u64 last = 0;
        if (!MappingSpan(&mapping, &page_size, &span) ||
            AddOverflow(mapping.host_physical, span - 1ULL, &last) ||
            RangesOverlap(target.first, target.last, mapping.host_physical, last)) {
            if (host_owned) return EptCompositionStatus::HostOwned;
            memory_type_conflict = true;
        }
    }
    return memory_type_conflict ? EptCompositionStatus::MemoryTypeConflict
                                : EptCompositionStatus::Hit;
}

EptCompositionResult MakeCompositionResult(EptCompositionStatus status,
                                            u64 generation) {
    EptCompositionResult result = {};
    result.size = sizeof(result);
    result.version = kEptCompositionContractVersion;
    result.status = static_cast<u32>(status);
    result.generation = generation;
    return result;
}

bool IsHookKindValid(u32 value) {
    return value >= static_cast<u32>(EptHookKind::Execute) &&
           value <= static_cast<u32>(EptHookKind::Monitor);
}

bool IsHookTransactionStateValid(u32 value) {
    return value >= static_cast<u32>(EptHookTransactionState::Prepared) &&
           value <= static_cast<u32>(EptHookTransactionState::Quarantined);
}

bool IsHookRangeValid(u64 guest_physical, u64 page_count) {
    if (page_count == 0 || page_count > kEptMaxMappingPages ||
        (guest_physical & (kEptPageSize - 1ULL)) != 0 ||
        page_count > ~0ULL / kEptPageSize) {
        return false;
    }
    const u64 span = page_count * kEptPageSize;
    u64 last = 0;
    return !AddOverflow(guest_physical, span - 1ULL, &last) &&
           IsPhysicalAddress(guest_physical, kEptMaxPhysicalAddressBits) &&
           IsPhysicalAddress(last, kEptMaxPhysicalAddressBits);
}

bool IsCanonicalInstructionAddress(u64 address) {
    const u64 upper = address >> 48U;
    return upper == 0ULL || upper == 0xFFFFULL;
}

bool AddMulOverflow(u64 left, u64 right, u64* result) {
    if (result == nullptr || (right != 0 && left > ~0ULL / right)) {
        return true;
    }
    *result = left * right;
    return false;
}

EptLookupResult MakeLookup(EptLookupStatus status, u32 permissions, u64 hpa,
                           u64 generation) {
    EptLookupResult result = {};
    result.size = sizeof(result);
    result.version = kEptContractVersion;
    result.status = static_cast<u32>(status);
    result.permissions = permissions;
    result.host_physical = hpa;
    result.generation = generation;
    return result;
}

}  // namespace

bool IsEptpConfigValid(const EptpConfig* config, u32 max_physical_bits) {
    if (config == nullptr ||
        !IsVersionedSizeValid(config->version, config->size,
                              sizeof(EptpConfig)) ||
        config->reserved != 0 ||
        (config->flags & ~kEptpKnownFlagMask) != 0 ||
        (config->memory_type != kEptMemoryTypeUc &&
         config->memory_type != kEptMemoryTypeWb) ||
        config->walk_length < kEptMinWalkLength ||
        config->walk_length > kEptMaxWalkLength || config->generation == 0 ||
        !IsPhysicalAddress(config->root_physical, max_physical_bits) ||
        (config->root_physical & (kEptPageSize - 1ULL)) != 0) {
        return false;
    }
    return true;
}

bool BuildEptPointer(const EptpConfig* config, u64* raw_eptp) {
    if (raw_eptp == nullptr || config == nullptr ||
        !IsEptpConfigValid(config, kEptMaxPhysicalAddressBits)) {
        return false;
    }
    u64 value = config->root_physical & kEptPhysicalAddressMask;
    value |= static_cast<u64>(config->memory_type) & kEptpMemoryTypeMask;
    value |= static_cast<u64>(config->walk_length - 1U) << 3U;
    if ((config->flags & kEptpFlagAccessDirty) != 0) {
        value |= kEptpAccessDirtyBit;
    }
    *raw_eptp = value;
    return true;
}

bool DecodeEptPointer(u64 raw_eptp, EptpConfig* config) {
    const u64 memory_type = raw_eptp & kEptpMemoryTypeMask;
    if (config == nullptr || (raw_eptp & ~kEptpKnownMask) != 0 ||
        (memory_type != kEptMemoryTypeUc && memory_type != kEptMemoryTypeWb)) {
        return false;
    }
    const u32 walk_length =
        static_cast<u32>((raw_eptp & kEptpWalkLengthMask) >> 3U) + 1U;
    if (walk_length < kEptMinWalkLength || walk_length > kEptMaxWalkLength) {
        return false;
    }
    *config = {};
    config->size = sizeof(*config);
    config->version = kEptContractVersion;
    config->root_physical = raw_eptp & kEptPhysicalAddressMask;
    config->memory_type = static_cast<u32>(memory_type);
    config->walk_length = walk_length;
    config->flags = (raw_eptp & kEptpAccessDirtyBit) != 0
                        ? kEptpFlagAccessDirty
                        : 0U;
    return true;
}

bool IsEptMappingValid(const EptMapping* mapping, u32 max_physical_bits) {
    if (mapping == nullptr ||
        !IsVersionedSizeValid(mapping->version, mapping->size,
                              sizeof(EptMapping)) ||
        (mapping->flags & ~kEptMappingKnownFlagMask) != 0 ||
        (mapping->flags & kEptMappingFlagPresent) == 0 ||
        !IsEptPermissionMaskValid(mapping->permissions) ||
        (mapping->memory_type != kEptMemoryTypeUc &&
         mapping->memory_type != kEptMemoryTypeWb) ||
        mapping->generation == 0) {
        return false;
    }
    u64 page_size = 0;
    u64 span_bytes = 0;
    if (!MappingSpan(mapping, &page_size, &span_bytes) ||
        (mapping->guest_physical & (page_size - 1ULL)) != 0 ||
        (mapping->host_physical & (page_size - 1ULL)) != 0 ||
        (mapping->page_order == 0 &&
         (mapping->flags & kEptMappingFlagLargePage) != 0) ||
        (mapping->page_order != 0 &&
         (mapping->flags & kEptMappingFlagLargePage) == 0) ||
        !IsPhysicalAddress(mapping->guest_physical, max_physical_bits) ||
        !IsPhysicalAddress(mapping->host_physical, max_physical_bits)) {
        return false;
    }
    u64 last_guest = 0;
    u64 last_host = 0;
    if (AddOverflow(mapping->guest_physical, span_bytes - 1ULL,
                    &last_guest) ||
        AddOverflow(mapping->host_physical, span_bytes - 1ULL, &last_host) ||
        !IsPhysicalAddress(last_guest, max_physical_bits) ||
        !IsPhysicalAddress(last_host, max_physical_bits)) {
        return false;
    }
    return true;
}

bool EptMappingContains(const EptMapping* mapping, u64 guest_physical) {
    if (!IsEptMappingValid(mapping, kEptMaxPhysicalAddressBits)) return false;
    u64 page_size = 0;
    u64 span_bytes = 0;
    if (!MappingSpan(mapping, &page_size, &span_bytes)) return false;
    if (guest_physical < mapping->guest_physical) return false;
    const u64 offset = guest_physical - mapping->guest_physical;
    return offset < span_bytes;
}

bool IsEptAccessAllowed(u32 permissions, EptAccess access) {
    u32 required = 0;
    switch (access) {
        case EptAccess::Read:
            required = kEptPermissionRead;
            break;
        case EptAccess::Write:
            required = kEptPermissionWrite;
            break;
        case EptAccess::Execute:
            required = kEptPermissionExecute;
            break;
        default:
            return false;
    }
    return (permissions & required) != 0;
}

EptLookupResult ResolveNestedEpt(const EptMapping* l1_mapping,
                                 const EptMapping* root_mapping,
                                 u64 l2_guest_physical, EptAccess access) {
    if (!IsEptMappingValid(l1_mapping, kEptMaxPhysicalAddressBits) ||
        !IsEptMappingValid(root_mapping, kEptMaxPhysicalAddressBits)) {
        return MakeLookup(EptLookupStatus::Invalid, 0, 0, 0);
    }
    if (l1_mapping->generation != root_mapping->generation) {
        return MakeLookup(EptLookupStatus::Stale, 0, 0,
                          root_mapping->generation);
    }
    if (!EptMappingContains(l1_mapping, l2_guest_physical)) {
        return MakeLookup(EptLookupStatus::NotPresent, 0, 0,
                          root_mapping->generation);
    }
    if ((l1_mapping->flags & kEptMappingFlagHostOwned) != 0) {
        return MakeLookup(EptLookupStatus::HostOwned, 0, 0,
                          root_mapping->generation);
    }
    if (!IsEptAccessAllowed(l1_mapping->permissions, access)) {
        return MakeLookup(EptLookupStatus::PermissionDenied, 0, 0,
                          root_mapping->generation);
    }
    const u64 l1_offset = l2_guest_physical - l1_mapping->guest_physical;
    u64 l1_guest_physical = 0;
    if (AddOverflow(l1_mapping->host_physical, l1_offset,
                    &l1_guest_physical)) {
        return MakeLookup(EptLookupStatus::Invalid, 0, 0,
                          root_mapping->generation);
    }
    if (!EptMappingContains(root_mapping, l1_guest_physical)) {
        return MakeLookup(EptLookupStatus::NotPresent, 0, 0,
                          root_mapping->generation);
    }
    if ((root_mapping->flags & kEptMappingFlagHostOwned) != 0) {
        return MakeLookup(EptLookupStatus::HostOwned, 0, 0,
                          root_mapping->generation);
    }
    if (!IsEptAccessAllowed(root_mapping->permissions, access)) {
        return MakeLookup(EptLookupStatus::PermissionDenied, 0, 0,
                          root_mapping->generation);
    }
    const u64 root_offset = l1_guest_physical - root_mapping->guest_physical;
    u64 host_physical = 0;
    if (AddOverflow(root_mapping->host_physical, root_offset,
                    &host_physical)) {
        return MakeLookup(EptLookupStatus::Invalid, 0, 0,
                          root_mapping->generation);
    }
    return MakeLookup(EptLookupStatus::Hit,
                      l1_mapping->permissions & root_mapping->permissions,
                      host_physical, root_mapping->generation);
}

bool IsEptCompositionQueryValid(const EptCompositionQuery* query) {
    return query != nullptr &&
           query->version == kEptCompositionContractVersion &&
           query->size >= sizeof(EptCompositionQuery) &&
           query->size <= kEptMaxStructSize && query->generation != 0 &&
           IsPhysicalAddress(query->l2_guest_physical,
                             kEptMaxPhysicalAddressBits) &&
           query->access >= static_cast<u32>(EptAccess::Read) &&
           query->access <= static_cast<u32>(EptAccess::Execute) &&
           (query->flags & ~kEptCompositionKnownQueryFlagMask) == 0 &&
           query->reserved[0] == 0 && query->reserved[1] == 0;
}

bool IsEptCompositionResultValid(const EptCompositionResult* result) {
    if (result == nullptr ||
        result->version != kEptCompositionContractVersion ||
        result->size < sizeof(EptCompositionResult) ||
        result->size > kEptMaxStructSize ||
        result->status > static_cast<u32>(EptCompositionStatus::Ambiguous) ||
        (result->flags & ~kEptCompositionResultKnownFlagMask) != 0 ||
        result->reserved[0] != 0 || result->reserved[1] != 0) {
        return false;
    }
    const auto status = static_cast<EptCompositionStatus>(result->status);
    if (status == EptCompositionStatus::Invalid) {
        return result->permissions == 0 && result->memory_type == 0 &&
               result->host_physical == 0 && result->flags == 0;
    }
    if (result->generation == 0) return false;
    if (status != EptCompositionStatus::Hit) {
        return result->permissions == 0 && result->memory_type == 0 &&
               result->host_physical == 0 && result->flags == 0;
    }
    return IsEptPermissionMaskValid(result->permissions) &&
           (result->memory_type == kEptMemoryTypeUc ||
            result->memory_type == kEptMemoryTypeWb) &&
           IsPhysicalAddress(result->host_physical,
                             kEptMaxPhysicalAddressBits);
}

EptCompositionResult ResolveEptComposition(
    const EptMapping* l1_mappings, u32 l1_count,
    const EptMapping* root_mappings, u32 root_count,
    const EptCompositionQuery* query) {
    return ResolveEptCompositionRange(l1_mappings, l1_count, root_mappings,
                                      root_count, query, 1U);
}

namespace {

EptCompositionResult ResolveValidatedRange(const CompositionTables& tables,
                                           const CompositionTableValidation& validation,
                                           const EptCompositionQuery& query,
                                           const PhysicalRange& requested) {
    if (validation.status != EptCompositionStatus::Hit) {
        const u64 generation = validation.status == EptCompositionStatus::Invalid
                                   ? 0 : query.generation;
        return MakeCompositionResult(validation.status, generation);
    }
    // generation zero represents two empty tables, which accept any valid query generation
    if (validation.generation != 0 && validation.generation != query.generation) {
        return MakeCompositionResult(EptCompositionStatus::Stale, query.generation);
    }
    auto result = MakeCompositionResult(EptCompositionStatus::NotPresent, query.generation);

    const EptMapping* l1_mapping =
        FindCoveringMapping(tables.l1, tables.l1_count, requested);
    if (l1_mapping == nullptr) return result;
    if ((l1_mapping->flags & kEptMappingFlagHostOwned) != 0) {
        result.status = static_cast<u32>(EptCompositionStatus::HostOwned);
        return result;
    }
    const EptAccess access = static_cast<EptAccess>(query.access);
    if (!IsEptAccessAllowed(l1_mapping->permissions, access)) {
        result.status =
            static_cast<u32>(EptCompositionStatus::PermissionDenied);
        return result;
    }
    PhysicalRange l1_range{};
    if (!TranslateCoveredRange(*l1_mapping, requested, l1_range)) {
        return MakeCompositionResult(EptCompositionStatus::Invalid, 0);
    }
    if (CheckTargetAliases(tables.l1, tables.l1_count, l1_range, nullptr) ==
        EptCompositionStatus::HostOwned) {
        result.status = static_cast<u32>(EptCompositionStatus::HostOwned);
        return result;
    }

    const EptMapping* root_mapping =
        FindCoveringMapping(tables.root, tables.root_count, l1_range);
    if (root_mapping == nullptr) return result;
    if ((root_mapping->flags & kEptMappingFlagHostOwned) != 0) {
        result.status = static_cast<u32>(EptCompositionStatus::HostOwned);
        return result;
    }
    if (!IsEptAccessAllowed(root_mapping->permissions, access)) {
        result.status =
            static_cast<u32>(EptCompositionStatus::PermissionDenied);
        return result;
    }
    if ((query.flags & kEptCompositionRequireMemoryTypeMatch) != 0 &&
        l1_mapping->memory_type != root_mapping->memory_type) {
        result.status = static_cast<u32>(
            EptCompositionStatus::MemoryTypeConflict);
        return result;
    }

    PhysicalRange host_range{};
    if (!TranslateCoveredRange(*root_mapping, l1_range, host_range)) {
        return MakeCompositionResult(EptCompositionStatus::Invalid, 0);
    }
    const auto alias_status = CheckTargetAliases(tables.root, tables.root_count,
                                                host_range, &root_mapping->memory_type);
    if (alias_status != EptCompositionStatus::Hit) {
        result.status = static_cast<u32>(alias_status);
        return result;
    }
    result.status = static_cast<u32>(EptCompositionStatus::Hit);
    result.permissions = l1_mapping->permissions & root_mapping->permissions;
    result.memory_type = root_mapping->memory_type;
    result.host_physical = host_range.first;
    if (l1_mapping->page_order != 0) {
        result.flags |= kEptCompositionResultL1LargePage;
    }
    if (root_mapping->page_order != 0) {
        result.flags |= kEptCompositionResultRootLargePage;
    }
    if ((l1_mapping->flags & kEptMappingFlagAccessDirty) != 0 &&
        (root_mapping->flags & kEptMappingFlagAccessDirty) != 0) {
        result.flags |= kEptCompositionResultAccessDirty;
    }
    return result;
}

}  // namespace

EptCompositionResult ResolveEptCompositionRange(
    const EptMapping* l1_mappings, u32 l1_count,
    const EptMapping* root_mappings, u32 root_count,
    const EptCompositionQuery* query, u64 byte_count) {
    PhysicalRange requested{};
    if (query == nullptr || !BuildRequestedRange(*query, byte_count, requested)) {
        return MakeCompositionResult(EptCompositionStatus::Invalid, 0);
    }
    const CompositionTables tables{l1_mappings, l1_count, root_mappings, root_count};
    return ResolveValidatedRange(tables, ValidateCompositionTables(tables), *query, requested);
}

bool ResolveEptCompositionBatch(
    const EptMapping* l1_mappings, u32 l1_count,
    const EptMapping* root_mappings, u32 root_count,
    const EptCompositionRangeQuery* queries, u32 query_count,
    EptCompositionResult* results, u32 result_capacity) {
    if (queries == nullptr || results == nullptr || query_count == 0 ||
        query_count > kEptCompositionMaxBatchQueries || result_capacity < query_count) {
        return false;
    }
    const auto first = reinterpret_cast<u64>(results);
    u64 last = 0;
    if (AddOverflow(first, query_count * sizeof(*results) - 1ULL, &last) ||
        !IsDisjointInput(queries, query_count * sizeof(*queries), first, last) ||
        !IsDisjointInput(l1_mappings, l1_count * sizeof(*l1_mappings), first, last) ||
        !IsDisjointInput(root_mappings, root_count * sizeof(*root_mappings), first, last)) {
        return false;
    }

    const CompositionTables tables{l1_mappings, l1_count, root_mappings, root_count};
    const auto validation = ValidateCompositionTables(tables);
    for (u32 index = 0; index < query_count; ++index) {
        const auto& entry = queries[index];
        PhysicalRange requested{};
        results[index] = BuildRequestedRange(entry.query, entry.byte_count, requested)
            ? ResolveValidatedRange(tables, validation, entry.query, requested)
            : MakeCompositionResult(EptCompositionStatus::Invalid, 0);
    }
    return true;
}

bool IsEptHookLeaseValid(const EptHookLease* lease) {
    if (lease == nullptr ||
        !IsVersionedSizeValid(lease->version, lease->size,
                              sizeof(EptHookLease)) ||
        lease->owner_id == 0 || lease->generation == 0 ||
        lease->expires_tsc == 0 ||
        lease->view != static_cast<u32>(EptViewKind::GuestDebug) ||
        !IsHookKindValid(lease->hook_kind) ||
        lease->state != static_cast<u32>(EptHookState::Active) ||
        lease->max_pages == 0 || lease->max_pages > kEptMaxMappingPages ||
        lease->max_exits_per_second == 0 || lease->reserved != 0) {
        return false;
    }
    return true;
}

bool IsEptHookRequestValid(const EptHookRequest* request) {
    if (request == nullptr ||
        !IsVersionedSizeValid(request->version, request->size,
                              sizeof(EptHookRequest)) ||
        request->owner_id == 0 || request->expected_generation == 0 ||
        !IsHookRangeValid(request->guest_physical, request->page_count) ||
        request->view != static_cast<u32>(EptViewKind::GuestDebug) ||
        !IsHookKindValid(request->hook_kind) ||
        (request->permissions & ~kEptPermissionKnownMask) != 0 ||
        request->permissions == 0 || request->reserved != 0 ||
        (request->module_hash[0] == 0 && request->module_hash[1] == 0)) {
        return false;
    }
    return true;
}

bool CanPublishEptHook(const EptHookLease* lease,
                       const EptHookRequest* request,
                       u64 current_generation, u64 now_tsc) {
    return IsEptHookLeaseValid(lease) && IsEptHookRequestValid(request) &&
           current_generation != 0 && lease->owner_id == request->owner_id &&
           lease->generation == current_generation &&
           request->expected_generation == current_generation &&
           lease->hook_kind == request->hook_kind &&
           now_tsc < lease->expires_tsc &&
           request->page_count <= lease->max_pages;
}

bool IsEptHookMetadataValid(const EptHookMetadata* metadata) {
    if (metadata == nullptr ||
        !IsVersionedSizeValid(metadata->version, metadata->size,
                              sizeof(EptHookMetadata)) ||
        metadata->original_page_physical == metadata->shadow_page_physical ||
        metadata->original_page_physical == 0 ||
        metadata->shadow_page_physical == 0 ||
        (metadata->original_page_physical & (kEptPageSize - 1ULL)) != 0 ||
        (metadata->shadow_page_physical & (kEptPageSize - 1ULL)) != 0 ||
        !IsPhysicalAddress(metadata->original_page_physical,
                           kEptMaxPhysicalAddressBits) ||
        !IsPhysicalAddress(metadata->shadow_page_physical,
                           kEptMaxPhysicalAddressBits) ||
        (metadata->module_hash[0] == 0 && metadata->module_hash[1] == 0) ||
        metadata->target_rip == 0 ||
        !IsCanonicalInstructionAddress(metadata->target_rip) ||
        metadata->instruction_length == 0 ||
        metadata->instruction_length > 15U ||
        (metadata->cet_policy & ~kEptHookKnownCetPolicyMask) != 0 ||
        (metadata->cfg_policy & ~kEptHookKnownCfgPolicyMask) != 0 ||
        metadata->reserved != 0 || metadata->rollback_generation == 0) {
        return false;
    }
    return true;
}

bool IsEptHookTransactionValid(const EptHookTransaction* transaction) {
    if (transaction == nullptr ||
        !IsVersionedSizeValid(transaction->version, transaction->size,
                              sizeof(EptHookTransaction)) ||
        transaction->transaction_id == 0 || transaction->owner_id == 0 ||
        transaction->parent_generation == 0 ||
        transaction->parent_generation == ~0ULL ||
        transaction->pending_generation != transaction->parent_generation + 1ULL ||
        transaction->rollback_generation != transaction->parent_generation ||
        transaction->deadline_tsc == 0 ||
        !IsHookRangeValid(transaction->guest_physical,
                          transaction->page_count) ||
        transaction->view != static_cast<u32>(EptViewKind::GuestDebug) ||
        !IsHookKindValid(transaction->hook_kind) ||
        !IsHookTransactionStateValid(transaction->state) ||
        transaction->required_cpu_acks == 0 ||
        transaction->required_cpu_acks > kEptHookMaxCpuAcks ||
        transaction->observed_cpu_acks > transaction->required_cpu_acks ||
        transaction->max_exits_per_second == 0 || transaction->reserved != 0) {
        return false;
    }
    return true;
}

bool IsEptHookMetadataCompatible(const EptHookRequest* request,
                                 const EptHookTransaction* transaction,
                                 const EptHookMetadata* metadata) {
    return IsEptHookRequestValid(request) &&
           IsEptHookTransactionValid(transaction) &&
           IsEptHookMetadataValid(metadata) &&
           (transaction->state ==
                static_cast<u32>(EptHookTransactionState::Prepared) ||
            transaction->state ==
                static_cast<u32>(EptHookTransactionState::Published)) &&
           request->owner_id == transaction->owner_id &&
           request->expected_generation == transaction->parent_generation &&
           request->guest_physical == transaction->guest_physical &&
           request->page_count == transaction->page_count &&
           request->view == transaction->view &&
           request->hook_kind == transaction->hook_kind &&
           request->module_hash[0] == metadata->module_hash[0] &&
           request->module_hash[1] == metadata->module_hash[1] &&
           metadata->rollback_generation == transaction->rollback_generation;
}

bool BeginEptHookUpdate(const EptHookLease* lease,
                        const EptHookRequest* request,
                        u64 current_generation, u64 now_tsc,
                        u32 required_cpu_acks, u64 transaction_id,
                        EptHookTransaction* transaction) {
    if (transaction == nullptr) return false;
    *transaction = {};
    if (!CanPublishEptHook(lease, request, current_generation, now_tsc) ||
        required_cpu_acks == 0 || required_cpu_acks > kEptHookMaxCpuAcks ||
        transaction_id == 0 || current_generation == ~0ULL) {
        return false;
    }
    transaction->size = sizeof(*transaction);
    transaction->version = kEptContractVersion;
    transaction->transaction_id = transaction_id;
    transaction->owner_id = request->owner_id;
    transaction->parent_generation = current_generation;
    transaction->pending_generation = current_generation + 1ULL;
    transaction->guest_physical = request->guest_physical;
    transaction->page_count = request->page_count;
    transaction->deadline_tsc = lease->expires_tsc;
    transaction->rollback_generation = current_generation;
    transaction->view = request->view;
    transaction->hook_kind = request->hook_kind;
    transaction->state =
        static_cast<u32>(EptHookTransactionState::Prepared);
    transaction->required_cpu_acks = required_cpu_acks;
    transaction->max_exits_per_second = lease->max_exits_per_second;
    return IsEptHookTransactionValid(transaction);
}

bool IsEptHookTransactionLive(const EptHookTransaction* transaction,
                              u64 now_tsc) {
    return IsEptHookTransactionValid(transaction) &&
           (transaction->state ==
                static_cast<u32>(EptHookTransactionState::Prepared) ||
            transaction->state ==
                static_cast<u32>(EptHookTransactionState::Published)) &&
           now_tsc < transaction->deadline_tsc;
}

bool AcknowledgeEptHookCpu(EptHookTransaction* transaction,
                           u64 generation, u32 cpu_count, u64 now_tsc) {
    if (!IsEptHookTransactionLive(transaction, now_tsc) ||
        transaction->state !=
            static_cast<u32>(EptHookTransactionState::Prepared) ||
        generation != transaction->parent_generation || cpu_count == 0 ||
        cpu_count > transaction->required_cpu_acks -
                        transaction->observed_cpu_acks) {
        return false;
    }
    transaction->observed_cpu_acks += cpu_count;
    return true;
}

bool PublishEptHookUpdate(EptHookTransaction* transaction,
                          u64 current_generation, u64 now_tsc) {
    if (!IsEptHookTransactionLive(transaction, now_tsc) ||
        transaction->state !=
            static_cast<u32>(EptHookTransactionState::Prepared) ||
        current_generation != transaction->parent_generation ||
        transaction->observed_cpu_acks != transaction->required_cpu_acks) {
        return false;
    }
    transaction->state =
        static_cast<u32>(EptHookTransactionState::Published);
    return true;
}

bool RetireEptHookUpdate(EptHookTransaction* transaction,
                         u64 current_generation) {
    if (!IsEptHookTransactionValid(transaction) ||
        transaction->state !=
            static_cast<u32>(EptHookTransactionState::Published) ||
        current_generation != transaction->pending_generation) {
        return false;
    }
    transaction->state = static_cast<u32>(EptHookTransactionState::Retired);
    return true;
}

bool RollbackEptHookUpdate(EptHookTransaction* transaction,
                           u64 current_generation) {
    if (!IsEptHookTransactionValid(transaction) ||
        (transaction->state !=
             static_cast<u32>(EptHookTransactionState::Prepared) &&
         transaction->state !=
             static_cast<u32>(EptHookTransactionState::Published)) ||
        (transaction->state ==
             static_cast<u32>(EptHookTransactionState::Prepared)
             ? current_generation != transaction->parent_generation
             : current_generation != transaction->pending_generation)) {
        return false;
    }
    transaction->state =
        static_cast<u32>(EptHookTransactionState::RolledBack);
    return true;
}

bool QuarantineEptHookUpdate(EptHookTransaction* transaction,
                             u64 current_generation) {
    if (!IsEptHookTransactionValid(transaction) ||
        transaction->state ==
            static_cast<u32>(EptHookTransactionState::Retired) ||
        transaction->state ==
            static_cast<u32>(EptHookTransactionState::RolledBack) ||
        transaction->state ==
            static_cast<u32>(EptHookTransactionState::Quarantined) ||
        (transaction->state ==
             static_cast<u32>(EptHookTransactionState::Prepared)
             ? current_generation != transaction->parent_generation
             : current_generation != transaction->pending_generation)) {
        return false;
    }
    transaction->state =
        static_cast<u32>(EptHookTransactionState::Quarantined);
    return true;
}

bool ExpireEptHookUpdate(EptHookTransaction* transaction,
                         u64 current_generation, u64 now_tsc) {
    if (!IsEptHookTransactionValid(transaction) ||
        now_tsc < transaction->deadline_tsc) {
        return false;
    }
    if (transaction->state ==
            static_cast<u32>(EptHookTransactionState::Prepared) &&
        current_generation == transaction->parent_generation) {
        transaction->state =
            static_cast<u32>(EptHookTransactionState::RolledBack);
        return true;
    }
    if (transaction->state ==
            static_cast<u32>(EptHookTransactionState::Published) &&
        current_generation == transaction->pending_generation) {
        transaction->state =
            static_cast<u32>(EptHookTransactionState::Quarantined);
        return true;
    }
    return false;
}

bool IsEptHookRateWithin(const EptHookLease* lease, u64 exit_count,
                         u64 window_tsc, u64 tsc_hz) {
    if (!IsEptHookLeaseValid(lease) || tsc_hz == 0 || window_tsc == 0) {
        return false;
    }
    if (window_tsc >= tsc_hz) {
        const u64 seconds = window_tsc / tsc_hz;
        u64 allowed = 0;
        if (AddMulOverflow(lease->max_exits_per_second, seconds,
                           &allowed)) {
            return false;
        }
        return exit_count <= allowed;
    }
    if (exit_count > ~0ULL / tsc_hz ||
        lease->max_exits_per_second > ~0ULL / window_tsc) {
        return false;
    }
    return exit_count * tsc_hz <=
           static_cast<u64>(lease->max_exits_per_second) * window_tsc;
}

bool NextEptGeneration(u64 current_generation, u64* next_generation) {
    if (next_generation == nullptr || current_generation == ~0ULL) {
        return false;
    }
    *next_generation = current_generation == 0 ? 1ULL : current_generation + 1ULL;
    return true;
}

bool BeginEptGeneration(const EptGeneration* current,
                        EptGeneration* pending) {
    if (current == nullptr || pending == nullptr || current == pending ||
        !IsVersionedSizeValid(current->version, current->size,
                              sizeof(EptGeneration)) ||
        current->state != static_cast<u32>(EptGenerationState::Active) ||
        current->generation == 0 || current->reserved != 0) {
        return false;
    }
    u64 next = 0;
    if (!NextEptGeneration(current->generation, &next)) return false;
    *pending = {};
    pending->size = sizeof(*pending);
    pending->version = kEptContractVersion;
    pending->generation = next;
    pending->parent_generation = current->generation;
    pending->state = static_cast<u32>(EptGenerationState::Pending);
    return true;
}

bool AcknowledgeEptGeneration(EptGeneration* pending, u32 cpu_count) {
    if (pending == nullptr ||
        !IsVersionedSizeValid(pending->version, pending->size,
                              sizeof(EptGeneration)) ||
        pending->state != static_cast<u32>(EptGenerationState::Pending) ||
        cpu_count == 0 || pending->required_cpu_acks == 0 ||
        pending->observed_cpu_acks > pending->required_cpu_acks ||
        cpu_count > pending->required_cpu_acks - pending->observed_cpu_acks) {
        return false;
    }
    pending->observed_cpu_acks += cpu_count;
    return true;
}

bool PublishEptGeneration(EptGeneration* pending) {
    if (pending == nullptr ||
        !IsVersionedSizeValid(pending->version, pending->size,
                              sizeof(EptGeneration)) ||
        pending->state != static_cast<u32>(EptGenerationState::Pending) ||
        pending->required_cpu_acks == 0 ||
        pending->observed_cpu_acks != pending->required_cpu_acks) {
        return false;
    }
    pending->state = static_cast<u32>(EptGenerationState::Active);
    return true;
}

}  // namespace knhv
