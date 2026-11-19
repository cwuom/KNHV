#include "test_support.h"

#include "knhv_ept.h"
#include "knhv_time.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <vector>

namespace knhv_tests {
namespace {

knhv::EptpConfig MakeEptp() {
    knhv::EptpConfig config = {};
    config.size = sizeof(config);
    config.version = knhv::kEptContractVersion;
    config.root_physical = 0x1000;
    config.memory_type = knhv::kEptMemoryTypeWb;
    config.walk_length = 4;
    config.flags = knhv::kEptpFlagAccessDirty;
    config.generation = 1;
    return config;
}

knhv::EptMapping MakeMapping(std::uint64_t guest, std::uint64_t host,
                             std::uint64_t pages, std::uint32_t order,
                             std::uint32_t permissions) {
    knhv::EptMapping mapping = {};
    mapping.size = sizeof(mapping);
    mapping.version = knhv::kEptContractVersion;
    mapping.guest_physical = guest;
    mapping.host_physical = host;
    mapping.page_count = pages;
    mapping.page_order = order;
    mapping.permissions = permissions;
    mapping.memory_type = knhv::kEptMemoryTypeWb;
    mapping.flags = knhv::kEptMappingFlagPresent;
    if (order != 0) mapping.flags |= knhv::kEptMappingFlagLargePage;
    mapping.generation = 1;
    return mapping;
}

knhv::TscTransform MakeTransform(std::uint64_t generation = 1) {
    knhv::TscTransform transform = {};
    transform.size = sizeof(transform);
    transform.version = knhv::kTimeContractVersion;
    transform.base_tsc = 0;
    transform.base_virtual_tsc = 0;
    transform.scale_q32_32 = knhv::kTimeScaleOneQ32_32;
    transform.generation = generation;
    transform.max_drift_ticks = 10;
    transform.flags = knhv::kTimeFlagMonotonicClamp;
    return transform;
}

void CheckEptPointerContract(TestState& state) {
    knhv::EptpConfig config = MakeEptp();
    Check(state, "EPTP accepts a four-level WB root",
          knhv::IsEptpConfigValid(&config, 48));
    std::uint64_t raw = 0;
    Check(state, "EPTP encoding preserves the access-dirty policy",
          knhv::BuildEptPointer(&config, &raw) && (raw & (1ULL << 6)) != 0);
    knhv::EptpConfig decoded = {};
    Check(state, "EPTP decoding preserves root and walk length",
          knhv::DecodeEptPointer(raw, &decoded) &&
              decoded.root_physical == config.root_physical &&
              decoded.walk_length == config.walk_length &&
              decoded.memory_type == config.memory_type);
    decoded.generation = 1;
    Check(state, "decoded EPTP can be promoted only with a generation",
          knhv::IsEptpConfigValid(&decoded, 48));
    Check(state, "EPTP rejects reserved high bits",
          !knhv::DecodeEptPointer(raw | (1ULL << 63), &decoded));
    config.walk_length = 3;
    Check(state, "EPTP rejects a short page walk",
          !knhv::IsEptpConfigValid(&config, 48));
}

void CheckEptMappingContract(TestState& state) {
    const std::uint32_t rwx = knhv::kEptPermissionRead |
                               knhv::kEptPermissionWrite |
                               knhv::kEptPermissionExecute;
    const knhv::EptMapping l1 = MakeMapping(0x0000, 0x2000, 4, 0, rwx);
    const knhv::EptMapping root = MakeMapping(0x2000, 0x8000, 4, 0, rwx);
    const knhv::EptLookupResult hit =
        knhv::ResolveNestedEpt(&l1, &root, 0x1234, knhv::EptAccess::Read);
    Check(state, "4K EPT mappings validate aligned ranges",
          knhv::IsEptMappingValid(&l1, 48) &&
              knhv::IsEptMappingValid(&root, 48));
    Check(state, "nested EPT resolves GPA through both mappings",
          hit.status == static_cast<std::uint32_t>(knhv::EptLookupStatus::Hit) &&
              hit.host_physical == 0x9234);
    const knhv::EptLookupResult execute =
        knhv::ResolveNestedEpt(&l1, &root, 0x1000, knhv::EptAccess::Execute);
    Check(state, "nested EPT intersects permissions",
          execute.permissions == knhv::kEptPermissionKnownMask);
    knhv::EptMapping no_write = root;
    no_write.permissions = knhv::kEptPermissionRead;
    Check(state, "nested EPT denies a missing root permission",
          knhv::ResolveNestedEpt(&l1, &no_write, 0x1000,
                                 knhv::EptAccess::Write)
                  .status == static_cast<std::uint32_t>(
                  knhv::EptLookupStatus::PermissionDenied));
    knhv::EptMapping stale = root;
    stale.generation = 2;
    Check(state, "nested EPT rejects mismatched generations",
          knhv::ResolveNestedEpt(&l1, &stale, 0x1000, knhv::EptAccess::Read)
                  .status == static_cast<std::uint32_t>(
                  knhv::EptLookupStatus::Stale));
    knhv::EptMapping host_owned = root;
    host_owned.flags |= knhv::kEptMappingFlagHostOwned;
    Check(state, "nested EPT refuses host-owned pages",
          knhv::ResolveNestedEpt(&l1, &host_owned, 0x1000,
                                 knhv::EptAccess::Read)
                  .status == static_cast<std::uint32_t>(
                  knhv::EptLookupStatus::HostOwned));
    host_owned = l1;
    host_owned.flags |= knhv::kEptMappingFlagHostOwned;
    Check(state, "nested EPT refuses host-owned intermediate pages",
          knhv::ResolveNestedEpt(&host_owned, &root, 0x1000,
                                 knhv::EptAccess::Read)
                  .status == static_cast<std::uint32_t>(
                  knhv::EptLookupStatus::HostOwned));
    knhv::EptMapping large = MakeMapping(0x200000, 0x400000, 1, 1, rwx);
    Check(state, "large EPT mappings require large-page alignment",
          knhv::IsEptMappingValid(&large, 48));
    large.host_physical += 0x1000;
    Check(state, "large EPT mappings reject misaligned roots",
          !knhv::IsEptMappingValid(&large, 48));
}

void CheckEptCompositionContract(TestState& state) {
    const std::uint32_t rwx = knhv::kEptPermissionRead |
                               knhv::kEptPermissionWrite |
                               knhv::kEptPermissionExecute;
    knhv::EptMapping l1[2] = {MakeMapping(0x0000, 0x2000, 4, 0, rwx),
                              MakeMapping(0x10000, 0x12000, 2, 0, rwx)};
    knhv::EptMapping root[2] = {MakeMapping(0x2000, 0x8000, 4, 0, rwx),
                                MakeMapping(0x12000, 0x18000, 2, 0, rwx)};
    l1[0].flags |= knhv::kEptMappingFlagAccessDirty;
    root[0].flags |= knhv::kEptMappingFlagAccessDirty;
    knhv::EptCompositionQuery query = {};
    query.size = sizeof(query);
    query.version = knhv::kEptCompositionContractVersion;
    query.generation = 1;
    query.l2_guest_physical = 0x1234;
    query.access = static_cast<std::uint32_t>(knhv::EptAccess::Read);
    query.flags = knhv::kEptCompositionRequireMemoryTypeMatch;
    Check(state, "EPT composition query validates its generation and access",
          knhv::IsEptCompositionQueryValid(&query));
    const knhv::EptCompositionResult hit = knhv::ResolveEptComposition(
        l1, 2, root, 2, &query);
    Check(state, "EPT composition resolves multiple mapping tables",
          hit.status == static_cast<std::uint32_t>(
                            knhv::EptCompositionStatus::Hit) &&
              hit.host_physical == 0x9234 &&
              hit.permissions == knhv::kEptPermissionKnownMask &&
              (hit.flags & knhv::kEptCompositionResultAccessDirty) != 0 &&
              knhv::IsEptCompositionResultValid(&hit));

    l1[0].flags |= knhv::kEptMappingFlagHostOwned;
    Check(state, "EPT composition refuses a host-owned intermediate mapping",
          knhv::ResolveEptComposition(l1, 2, root, 2, &query).status ==
              static_cast<std::uint32_t>(
                  knhv::EptCompositionStatus::HostOwned));
    l1[0].flags &= ~knhv::kEptMappingFlagHostOwned;

    knhv::EptMapping overlapping = root[1];
    overlapping.guest_physical = 0x3000;
    root[1] = overlapping;
    const knhv::EptCompositionResult ambiguous =
        knhv::ResolveEptComposition(l1, 2, root, 2, &query);
    Check(state, "overlapping EPT entries are never selected implicitly",
          ambiguous.status == static_cast<std::uint32_t>(
                                  knhv::EptCompositionStatus::Ambiguous) &&
              knhv::IsEptCompositionResultValid(&ambiguous));

    root[1] = MakeMapping(0x12000, 0x18000, 2, 0, rwx);
    root[0].generation = 2;
    Check(state, "EPT composition rejects stale root generations",
          knhv::ResolveEptComposition(l1, 2, root, 2, &query).status ==
              static_cast<std::uint32_t>(knhv::EptCompositionStatus::Stale));
    root[0].generation = 1;

    l1[0].memory_type = knhv::kEptMemoryTypeUc;
    Check(state, "EPT composition reports a memory-type conflict",
          knhv::ResolveEptComposition(l1, 2, root, 2, &query).status ==
              static_cast<std::uint32_t>(
                  knhv::EptCompositionStatus::MemoryTypeConflict));
    query.flags = 0;
    const knhv::EptCompositionResult relaxed = knhv::ResolveEptComposition(
        l1, 2, root, 2, &query);
    Check(state, "EPT composition keeps the root memory type when allowed",
          relaxed.status == static_cast<std::uint32_t>(
                                knhv::EptCompositionStatus::Hit) &&
              relaxed.memory_type == root[0].memory_type);

    l1[0].permissions = knhv::kEptPermissionExecute;
    root[0].permissions = knhv::kEptPermissionExecute;
    query.access = static_cast<std::uint32_t>(knhv::EptAccess::Execute);
    Check(state, "EPT composition preserves execute-only permission",
          knhv::ResolveEptComposition(l1, 2, root, 2, &query).status ==
              static_cast<std::uint32_t>(knhv::EptCompositionStatus::Hit));
    query.access = static_cast<std::uint32_t>(knhv::EptAccess::Read);
    Check(state, "EPT composition denies a read from execute-only pages",
          knhv::ResolveEptComposition(l1, 2, root, 2, &query).status ==
              static_cast<std::uint32_t>(
                  knhv::EptCompositionStatus::PermissionDenied));

    query.access = static_cast<std::uint32_t>(knhv::EptAccess::Read);
    query.l2_guest_physical = 0x900000;
    Check(state, "EPT composition reports an unmapped GPA",
          knhv::ResolveEptComposition(l1, 2, root, 2, &query).status ==
              static_cast<std::uint32_t>(knhv::EptCompositionStatus::
                                              NotPresent));
    query.l2_guest_physical = 0x1234;
    query.access = 0;
    Check(state, "EPT composition rejects an unknown access class",
          !knhv::IsEptCompositionQueryValid(&query));
    query.access = static_cast<std::uint32_t>(knhv::EptAccess::Read);
    Check(state, "EPT composition rejects an oversized mapping table",
          knhv::ResolveEptComposition(
              l1, knhv::kEptCompositionMaxMappings + 1, root, 2, &query)
                  .status == static_cast<std::uint32_t>(
                  knhv::EptCompositionStatus::Invalid));
}

void CheckEptCompositionIsolation(TestState& state) {
    using knhv::EptAccess;
    using knhv::EptCompositionStatus;
    using knhv::EptLookupStatus;
    constexpr auto rwx = knhv::kEptPermissionKnownMask;
    const auto l1 = MakeMapping(0x0000, 0x2000, 4, 0, rwx);
    const auto root = MakeMapping(0x2000, 0x8000, 4, 0, rwx);
    knhv::EptCompositionQuery query = {};
    query.size = sizeof(query);
    query.version = knhv::kEptCompositionContractVersion;
    query.generation = 1U;
    query.l2_guest_physical = 0x1234;
    query.access = static_cast<knhv::u32>(EptAccess::Write);
    const auto is_denied = [](const knhv::EptCompositionResult& result,
                              EptCompositionStatus status) {
        return result.status == static_cast<knhv::u32>(status) &&
               result.host_physical == 0 && result.permissions == 0 &&
               knhv::IsEptCompositionResultValid(&result);
    };
    const auto no_query = knhv::ResolveEptComposition(&l1, 1, &root, 1, nullptr);
    Check(state, "EPT composition refuses a null query without a generation",
          is_denied(no_query, EptCompositionStatus::Invalid) &&
              no_query.generation == 0);
    const knhv::u32 invalid_permissions[] = {
        knhv::kEptPermissionWrite,
        knhv::kEptPermissionWrite | knhv::kEptPermissionExecute,
    };
    for (const auto permissions : invalid_permissions) {
        auto invalid_l1 = l1;
        auto invalid_root = root;
        invalid_l1.permissions = permissions;
        invalid_root.permissions = permissions;
        Check(state, "EPT rejects writable mappings with no read permission",
              !knhv::IsEptMappingValid(&invalid_l1, 48));
        const auto single = knhv::ResolveNestedEpt(&invalid_l1, &root,
            query.l2_guest_physical, EptAccess::Write);
        Check(state, "single-entry EPT lookup rejects an invalid permission mask",
              single.status == static_cast<knhv::u32>(EptLookupStatus::Invalid) &&
                  single.host_physical == 0 && single.permissions == 0);
        Check(state, "EPT composition refuses malformed write access at either layer",
              is_denied(knhv::ResolveEptComposition(&invalid_l1, 1, &root, 1, &query),
                        EptCompositionStatus::Invalid) &&
              is_denied(knhv::ResolveEptComposition(&l1, 1, &invalid_root, 1, &query),
                        EptCompositionStatus::Invalid));
        auto hit = knhv::ResolveEptComposition(&l1, 1, &root, 1, &query);
        hit.permissions = permissions;
        Check(state, "EPT hit validation refuses writable permissions without read",
              !knhv::IsEptCompositionResultValid(&hit));
    }

    query.access = static_cast<knhv::u32>(EptAccess::Read);
    knhv::EptMapping outer[2] = {root, MakeMapping(0x12000, 0x9000, 1, 0, rwx)};
    outer[1].flags |= knhv::kEptMappingFlagHostOwned;
    Check(state, "EPT outer backing is protected through GPA aliases",
          is_denied(knhv::ResolveEptComposition(&l1, 1, outer, 2, &query),
                    EptCompositionStatus::HostOwned));
    query.l2_guest_physical = 0x0FFF;
    const auto before = knhv::ResolveEptComposition(&l1, 1, outer, 2, &query);
    query.l2_guest_physical = 0x2000;
    const auto after = knhv::ResolveEptComposition(&l1, 1, outer, 2, &query);
    Check(state, "EPT alias protection is bounded to the protected backing range",
          before.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              before.host_physical == 0x8FFF &&
              after.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              after.host_physical == 0xA000);

    query.l2_guest_physical = 0x1234;
    knhv::EptMapping inner[2] = {l1, MakeMapping(0x10000, 0x3000, 1, 0, rwx)};
    inner[1].flags |= knhv::kEptMappingFlagHostOwned;
    Check(state, "EPT intermediate protected backing is denied through aliases",
          is_denied(knhv::ResolveEptComposition(inner, 2, &root, 1, &query),
                    EptCompositionStatus::HostOwned));
    outer[1].flags &= ~knhv::kEptMappingFlagHostOwned;
    inner[1].flags &= ~knhv::kEptMappingFlagHostOwned;
    const auto shared = knhv::ResolveEptComposition(inner, 2, outer, 2, &query);
    Check(state, "EPT preserves sharing when both aliases are guest-accessible",
          shared.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              shared.host_physical == 0x9234);

    const auto large_l1 = MakeMapping(0, 0x200000, 1, 1, rwx);
    knhv::EptMapping large_root[2] = {
        MakeMapping(0x200000, 0x400000, 1, 1, rwx),
        MakeMapping(0x800000, 0x401000, 1, 0, rwx),
    };
    large_root[1].flags |= knhv::kEptMappingFlagHostOwned;
    Check(state, "EPT large-page alias cannot expose a protected subpage",
          is_denied(knhv::ResolveEptComposition(&large_l1, 1, large_root, 2, &query),
                    EptCompositionStatus::HostOwned));
    query.l2_guest_physical = 0x2000;
    const auto large_hit =
        knhv::ResolveEptComposition(&large_l1, 1, large_root, 2, &query);
    const auto large_flags = knhv::kEptCompositionResultL1LargePage |
                             knhv::kEptCompositionResultRootLargePage;
    Check(state, "EPT large-page inputs still resolve an adjacent allowed address",
          large_hit.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              large_hit.host_physical == 0x402000 &&
              (large_hit.flags & large_flags) == large_flags);
}

void CheckEptAliasMemoryTypes(TestState& state) {
    using knhv::EptCompositionStatus;
    constexpr auto read = knhv::kEptPermissionRead;
    knhv::EptMapping l1[] = {
        MakeMapping(0, 0x2000, 3, 0, read), MakeMapping(0x4000, 0x10000, 1, 0, read),
    };
    knhv::EptMapping root[] = {
        MakeMapping(0x2000, 0x8000, 3, 0, read), MakeMapping(0x10000, 0x9000, 1, 0, read),
    };
    l1[1].memory_type = knhv::kEptMemoryTypeUc;
    root[1].memory_type = knhv::kEptMemoryTypeUc;
    knhv::EptCompositionQuery query{sizeof(query), knhv::kEptCompositionContractVersion,
        1U, 0, static_cast<knhv::u32>(knhv::EptAccess::Read),
        knhv::kEptCompositionRequireMemoryTypeMatch, {}};
    const auto resolve = [&](knhv::u64 address) {
        query.l2_guest_physical = address;
        return knhv::ResolveEptComposition(l1, 2, root, 2, &query);
    };
    const auto is_conflict = [](const knhv::EptCompositionResult& result) {
        return result.status == static_cast<knhv::u32>(EptCompositionStatus::MemoryTypeConflict) &&
               result.host_physical == 0 && result.permissions == 0 &&
               knhv::IsEptCompositionResultValid(&result);
    };
    Check(state, "EPT rejects conflicting cache types through either physical alias",
          is_conflict(resolve(0x1000)) && is_conflict(resolve(0x4000)));
    query.flags = 0;
    Check(state, "relaxed EPT lookup still rejects a physical alias cache conflict",
          is_conflict(resolve(0x1FFF)));

    const auto before = resolve(0x0FFF);
    const auto after = resolve(0x2000);
    Check(state, "a cache alias conflict leaves adjacent physical addresses available",
          before.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              before.host_physical == 0x8FFF &&
              after.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              after.host_physical == 0xA000);

    root[1].flags |= knhv::kEptMappingFlagHostOwned;
    Check(state, "EPT keeps host ownership denial for a conflicting cache alias",
          resolve(0x1000).status == static_cast<knhv::u32>(EptCompositionStatus::HostOwned));
    root[1].flags &= ~knhv::kEptMappingFlagHostOwned;
    root[1].memory_type = knhv::kEptMemoryTypeWb;
    Check(state, "EPT still resolves same-type physical aliases",
          resolve(0x1000).status == static_cast<knhv::u32>(EptCompositionStatus::Hit));
}

knhv::EptCompositionQuery MakeReadCompositionQuery(knhv::u64 address) {
    return {sizeof(knhv::EptCompositionQuery), knhv::kEptCompositionContractVersion,
        1U, address, static_cast<knhv::u32>(knhv::EptAccess::Read),
        knhv::kEptCompositionRequireMemoryTypeMatch, {}};
}

void CheckEptRangeCoverage(TestState& state) {
    using knhv::EptCompositionStatus;
    constexpr auto read = knhv::kEptPermissionRead;
    auto l1 = MakeMapping(0, 0x2000, 3, 0, read);
    knhv::EptMapping root[] = {
        MakeMapping(0x2000, 0x8000, 3, 0, read), MakeMapping(0x3000, 0x9000, 2, 0, read),
    };
    auto query = MakeReadCompositionQuery(0x0FFF);
    const auto range = [&](knhv::u64 bytes, knhv::u32 root_count = 1U) {
        return knhv::ResolveEptCompositionRange(&l1, 1U, root, root_count, &query, bytes);
    };
    const auto point = knhv::ResolveEptComposition(&l1, 1U, root, 1U, &query);
    const auto one = range(1U);
    const auto crossing = range(2U);
    Check(state, "EPT range resolves both bytes across pages in a single mapping",
          std::memcmp(&point, &one, sizeof(point)) == 0 &&
              crossing.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              crossing.host_physical == 0x8FFF && knhv::IsEptCompositionResultValid(&crossing));

    l1.page_count = 1U;
    const auto inner_boundary = range(2U);
    l1.page_count = 3U;
    root[0].page_count = 1U;
    const auto outer_boundary = range(2U, 2U);
    Check(state, "EPT range requires one covering mapping at each layer",
          inner_boundary.status == static_cast<knhv::u32>(EptCompositionStatus::NotPresent) &&
              outer_boundary.status == static_cast<knhv::u32>(EptCompositionStatus::NotPresent) &&
              knhv::IsEptCompositionResultValid(&inner_boundary) &&
              knhv::IsEptCompositionResultValid(&outer_boundary));

    constexpr knhv::u64 limit = 1ULL << knhv::kEptMaxPhysicalAddressBits;
    l1 = MakeMapping(limit - knhv::kEptPageSize, 0x2000, 1, 0, read);
    query.l2_guest_physical = limit - 1U;
    Check(state, "an EPT range may end at the last physical byte",
          range(1U).status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              range(1U).host_physical == 0x8FFF);
    Check(state, "EPT range rejects zero length and both address overflow cases",
          range(0U).status == static_cast<knhv::u32>(EptCompositionStatus::Invalid) &&
              range(2U).status == static_cast<knhv::u32>(EptCompositionStatus::Invalid) &&
              range(~0ULL).status == static_cast<knhv::u32>(EptCompositionStatus::Invalid));
}

void CheckEptRangeAliases(TestState& state) {
    using knhv::EptCompositionStatus;
    constexpr auto read = knhv::kEptPermissionRead;
    knhv::EptMapping l1[] = {
        MakeMapping(0, 0x200000, 1, 1, read), MakeMapping(0x800000, 0x201000, 1, 0, read),
    };
    knhv::EptMapping root[] = {
        MakeMapping(0x200000, 0x400000, 1, 1, read), MakeMapping(0x800000, 0x401000, 1, 0, read),
    };
    l1[1].flags |= knhv::kEptMappingFlagHostOwned;
    root[1].flags |= knhv::kEptMappingFlagHostOwned;
    const auto query = MakeReadCompositionQuery(0);
    const auto last = MakeReadCompositionQuery(0x1FFFFF);
    const auto first_point = knhv::ResolveEptComposition(l1, 2, root, 2, &query);
    const auto last_point = knhv::ResolveEptComposition(l1, 2, root, 2, &last);
    const auto denied = [](const knhv::EptCompositionResult& result,
                           EptCompositionStatus status) {
        return result.status == static_cast<knhv::u32>(status) &&
               knhv::IsEptCompositionResultValid(&result);
    };
    Check(state, "EPT scans the interior of both translated ranges for protected aliases",
          first_point.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              last_point.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              denied(knhv::ResolveEptCompositionRange(l1, 2, root, 1, &query, 0x200000),
                     EptCompositionStatus::HostOwned) &&
              denied(knhv::ResolveEptCompositionRange(l1, 1, root, 2, &query, 0x200000),
                     EptCompositionStatus::HostOwned));
    root[1].flags &= ~knhv::kEptMappingFlagHostOwned;
    root[1].memory_type = knhv::kEptMemoryTypeUc;
    Check(state, "EPT range rejects cache conflicts at the last byte and in the interior",
          denied(knhv::ResolveEptCompositionRange(l1, 1, root, 2, &query, 0x1001),
                 EptCompositionStatus::MemoryTypeConflict) &&
              denied(knhv::ResolveEptCompositionRange(l1, 1, root, 2, &query, 0x200000),
                     EptCompositionStatus::MemoryTypeConflict));
    const auto neighboring = knhv::ResolveEptCompositionRange(l1, 2, root, 2, &query, 0x1000);
    Check(state, "EPT range remains available immediately before a denied alias",
          neighboring.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              neighboring.host_physical == 0x400000);
}

void CheckEptOrderedMappingOverlap(TestState& state) {
    using knhv::EptCompositionStatus;
    constexpr knhv::u64 intermediate = 0x1000000;
    constexpr knhv::u64 backing = 0x2000000;
    constexpr auto entries = knhv::kEptCompositionMaxMappings;
    constexpr auto read = knhv::kEptPermissionRead;
    std::vector<knhv::EptMapping> l1;
    std::vector<knhv::EptMapping> root;
    for (knhv::u32 index = 0; index < entries; ++index) {
        const knhv::u64 offset = index * knhv::kEptPageSize;
        l1.push_back(MakeMapping(offset, intermediate + offset, 1, 0, read));
        root.push_back(MakeMapping(intermediate + offset, backing + offset, 1, 0, read));
    }
    constexpr knhv::u64 last = (entries - 1U) * knhv::kEptPageSize;
    const auto query = MakeReadCompositionQuery(last);
    const auto resolve = [&] {
        return knhv::ResolveEptCompositionRange(l1.data(), entries, root.data(),
                                                entries, &query, knhv::kEptPageSize);
    };
    const auto ascending = resolve();
    std::reverse(l1.begin(), l1.end());
    std::reverse(root.begin(), root.end());
    const auto descending = resolve();
    Check(state, "ordered EPT tables cover all entries in either direction",
          ascending.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              ascending.host_physical == backing + last &&
              std::memcmp(&ascending, &descending, sizeof(ascending)) == 0);

    std::rotate(l1.begin(), l1.begin() + entries / 2U, l1.end());
    std::rotate(root.begin(), root.begin() + entries / 2U, root.end());
    const auto before_l1 = l1;
    const auto before_root = root;
    const auto unordered = resolve();
    Check(state, "full unordered EPT tables resolve without changing input order",
          std::memcmp(&ascending, &unordered, sizeof(ascending)) == 0 &&
              std::memcmp(l1.data(), before_l1.data(), entries * sizeof(l1[0])) == 0 &&
              std::memcmp(root.data(), before_root.data(), entries * sizeof(root[0])) == 0);
    l1[entries / 2U - 2U].guest_physical = 0;
    Check(state, "EPT overlap at the lowest duplicate start is still detected",
          resolve().status == static_cast<knhv::u32>(EptCompositionStatus::Ambiguous));
}

void CheckEptUnorderedMappingOverlap(TestState& state) {
    using knhv::EptCompositionStatus;
    constexpr auto read = knhv::kEptPermissionRead;
    knhv::EptMapping l1[] = {
        MakeMapping(0, 0x2000, 2, 0, read), MakeMapping(0x4000, 0x6000, 1, 0, read),
        MakeMapping(0x2000, 0x4000, 1, 0, read), MakeMapping(0x3000, 0x5000, 1, 0, read),
    };
    const auto root = MakeMapping(0x2000, 0x8000, 5, 0, read);
    const auto query = MakeReadCompositionQuery(0x2000);
    const auto resolve = [&] {
        return knhv::ResolveEptCompositionRange(l1, 4U, &root, 1U, &query,
                                                knhv::kEptPageSize);
    };
    const auto valid = resolve();
    Check(state, "an unordered EPT mapping may fill a gap without overlap",
          valid.status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              valid.host_physical == 0xA000);
    l1[3].guest_physical = 0x1000;
    l1[3].generation = 2U;
    Check(state, "EPT overlap scan finds a nonadjacent overlap before reporting staleness",
          resolve().status == static_cast<knhv::u32>(EptCompositionStatus::Ambiguous));
}

void CheckEptBatchEquivalence(TestState& state) {
    using knhv::EptCompositionStatus;
    constexpr auto read = knhv::kEptPermissionRead;
    auto l1 = MakeMapping(0, 0x2000, 3, 0, read);
    knhv::EptMapping root[] = {
        MakeMapping(0x2000, 0x8000, 3, 0, read), MakeMapping(0x10000, 0x9000, 1, 0, read),
    };
    root[1].flags |= knhv::kEptMappingFlagHostOwned;
    knhv::EptCompositionRangeQuery queries[] = {
        {MakeReadCompositionQuery(0), 0x1000}, {MakeReadCompositionQuery(0), 0x2000},
        {MakeReadCompositionQuery(0), 0}, {MakeReadCompositionQuery(0), 1},
        {MakeReadCompositionQuery(0x4000), 1}, {MakeReadCompositionQuery(0x2000), 1},
    };
    queries[3].query.generation = 2;
    queries[5].query.access = static_cast<knhv::u32>(knhv::EptAccess::Write);
    constexpr knhv::u32 count = sizeof(queries) / sizeof(queries[0]);
    knhv::EptCompositionResult results[count]{};
    const auto match = [&] {
        if (!knhv::ResolveEptCompositionBatch(&l1, 1, root, 2, queries, count, results, count)) {
            return false;
        }
        for (knhv::u32 index = 0; index < count; ++index) {
            const auto expected = knhv::ResolveEptCompositionRange(
                &l1, 1, root, 2, &queries[index].query, queries[index].byte_count);
            if (std::memcmp(&expected, &results[index], sizeof(expected)) != 0) return false;
        }
        return true;
    };
    Check(state, "EPT batch keeps each query's range, access and generation separate",
          match() && results[0].status == static_cast<knhv::u32>(EptCompositionStatus::Hit) &&
              results[1].status == static_cast<knhv::u32>(EptCompositionStatus::HostOwned) &&
              results[3].status == static_cast<knhv::u32>(EptCompositionStatus::Stale) &&
              results[4].status == static_cast<knhv::u32>(EptCompositionStatus::NotPresent) &&
              results[5].status == static_cast<knhv::u32>(EptCompositionStatus::PermissionDenied));
    root[1].generation = 2;
    Check(state, "EPT batch rejects a mixed-generation table for all valid queries",
          match() && results[0].status == static_cast<knhv::u32>(EptCompositionStatus::Stale));
    root[1].guest_physical = 0x3000;
    Check(state, "EPT batch preserves query and table failure precedence",
          match() && results[0].status == static_cast<knhv::u32>(EptCompositionStatus::Ambiguous) &&
              results[2].status == static_cast<knhv::u32>(EptCompositionStatus::Invalid));
    root[1].permissions = 0;
    Check(state, "malformed EPT tables precede both overlap and staleness",
          match() && results[0].status == static_cast<knhv::u32>(EptCompositionStatus::Invalid));
}

void CheckEptBatchBuffers(TestState& state) {
    constexpr auto read = knhv::kEptPermissionRead;
    auto l1 = MakeMapping(0, 0x2000, 1, 0, read);
    const auto root = MakeMapping(0x2000, 0x8000, 1, 0, read);
    knhv::EptCompositionRangeQuery queries[] = {{MakeReadCompositionQuery(0), 1}};
    knhv::EptCompositionResult results[2]{};
    results[1].host_physical = 0x12345;
    const auto before = results[1];
    const auto before_query = queries[0];
    const auto before_mapping = l1;
    constexpr auto too_many = knhv::kEptCompositionMaxBatchQueries + 1U;
    Check(state, "invalid EPT batch buffers leave outputs and snapshots untouched",
          !knhv::ResolveEptCompositionBatch(&l1, 1, &root, 1, queries, 1, &results[1], 0) &&
              !knhv::ResolveEptCompositionBatch(&l1, 1, &root, 1, nullptr, 1, &results[1], 1) &&
              !knhv::ResolveEptCompositionBatch(&l1, 1, &root, 1, queries, 1, nullptr, 1) &&
              !knhv::ResolveEptCompositionBatch(&l1, 1, &root, 1, queries, 0, &results[1], 1) &&
              !knhv::ResolveEptCompositionBatch(&l1, 1, &root, 1, queries, too_many,
                                                &results[1], too_many) &&
              !knhv::ResolveEptCompositionBatch(&l1, 1, &root, 1, queries, 1,
                  reinterpret_cast<knhv::EptCompositionResult*>(queries), 1) &&
              !knhv::ResolveEptCompositionBatch(&l1, 1, &root, 1, queries, 1,
                  reinterpret_cast<knhv::EptCompositionResult*>(&l1), 1) &&
              std::memcmp(&results[1], &before, sizeof(before)) == 0 &&
              std::memcmp(&queries[0], &before_query, sizeof(before_query)) == 0 &&
              std::memcmp(&l1, &before_mapping, sizeof(before_mapping)) == 0);
    Check(state, "EPT batch writes only requested results for an empty snapshot",
          knhv::ResolveEptCompositionBatch(nullptr, 0, nullptr, 0, queries, 1, results, 2) &&
              results[0].status == static_cast<knhv::u32>(knhv::EptCompositionStatus::NotPresent) &&
              std::memcmp(&results[1], &before, sizeof(before)) == 0);
}

void CheckEptBatchGenerationBoundary(TestState& state) {
    auto root = MakeMapping(0x2000, 0x8000, 1, 0, knhv::kEptPermissionRead);
    root.generation = ~0ULL;
    knhv::EptCompositionRangeQuery queries[] = {
        {MakeReadCompositionQuery(0), 1}, {MakeReadCompositionQuery(0), 1},
    };
    queries[1].query.generation = root.generation;
    knhv::EptCompositionResult results[2]{};
    Check(state, "a nonempty EPT layer uses its full 64-bit generation",
          knhv::ResolveEptCompositionBatch(nullptr, 0, &root, 1, queries, 2, results, 2) &&
              results[0].status == static_cast<knhv::u32>(knhv::EptCompositionStatus::Stale) &&
              results[1].status == static_cast<knhv::u32>(knhv::EptCompositionStatus::NotPresent) &&
              results[1].generation == root.generation);
}

void CheckEptHookContract(TestState& state) {
    knhv::EptHookLease lease = {};
    lease.size = sizeof(lease);
    lease.version = knhv::kEptContractVersion;
    lease.owner_id = 7;
    lease.generation = 4;
    lease.expires_tsc = 1000;
    lease.view = static_cast<std::uint32_t>(knhv::EptViewKind::GuestDebug);
    lease.hook_kind = static_cast<std::uint32_t>(knhv::EptHookKind::Execute);
    lease.state = static_cast<std::uint32_t>(knhv::EptHookState::Active);
    lease.max_pages = 4;
    lease.max_exits_per_second = 100;
    knhv::EptHookRequest request = {};
    request.size = sizeof(request);
    request.version = knhv::kEptContractVersion;
    request.owner_id = lease.owner_id;
    request.expected_generation = lease.generation;
    request.guest_physical = 0x4000;
    request.page_count = 2;
    request.view = lease.view;
    request.hook_kind = lease.hook_kind;
    request.permissions = knhv::kEptPermissionExecute;
    request.module_hash[0] = 0x1234;
    Check(state, "EPT debug lease and signed-range request validate",
          knhv::IsEptHookLeaseValid(&lease) &&
              knhv::IsEptHookRequestValid(&request));
    Check(state, "EPT hook publication requires the live generation",
          knhv::CanPublishEptHook(&lease, &request, 4, 999));
    Check(state, "expired EPT hook leases are rejected",
          !knhv::CanPublishEptHook(&lease, &request, 4, 1000));
    request.page_count = 5;
    Check(state, "EPT hook range is bounded by the lease",
          !knhv::CanPublishEptHook(&lease, &request, 4, 999));
    request.page_count = 2;
    request.expected_generation = 3;
    Check(state, "stale EPT hook requests are rejected",
          !knhv::CanPublishEptHook(&lease, &request, 4, 999));
    request.expected_generation = 4;
    lease.view = static_cast<std::uint32_t>(knhv::EptViewKind::RootNative);
    Check(state, "root-native EPT views cannot receive hooks",
          !knhv::IsEptHookLeaseValid(&lease));
}

void CheckEptHookTransactionContract(TestState& state) {
    knhv::EptHookLease lease = {};
    lease.size = sizeof(lease);
    lease.version = knhv::kEptContractVersion;
    lease.owner_id = 7;
    lease.generation = 4;
    lease.expires_tsc = 1000;
    lease.view = static_cast<std::uint32_t>(knhv::EptViewKind::GuestDebug);
    lease.hook_kind = static_cast<std::uint32_t>(knhv::EptHookKind::Execute);
    lease.state = static_cast<std::uint32_t>(knhv::EptHookState::Active);
    lease.max_pages = 4;
    lease.max_exits_per_second = 100;

    knhv::EptHookRequest request = {};
    request.size = sizeof(request);
    request.version = knhv::kEptContractVersion;
    request.owner_id = lease.owner_id;
    request.expected_generation = lease.generation;
    request.guest_physical = 0x4000;
    request.page_count = 2;
    request.view = lease.view;
    request.hook_kind = lease.hook_kind;
    request.permissions = knhv::kEptPermissionExecute;
    request.module_hash[0] = 0x1234;

    knhv::EptHookTransaction transaction = {};
    Check(state, "EPT hook transaction creates a pending generation",
          knhv::BeginEptHookUpdate(&lease, &request, 4, 999, 2, 77,
                                   &transaction) &&
              transaction.pending_generation == 5 &&
              transaction.state == static_cast<std::uint32_t>(
                  knhv::EptHookTransactionState::Prepared));
    Check(state, "EPT hook transaction rejects a stale CPU acknowledgement",
          !knhv::AcknowledgeEptHookCpu(&transaction, 3, 1, 999));
    Check(state, "EPT hook transaction accepts bounded CPU acknowledgements",
          knhv::AcknowledgeEptHookCpu(&transaction, 4, 1, 999) &&
              !knhv::PublishEptHookUpdate(&transaction, 4, 999));
    Check(state, "EPT hook transaction publishes after all acknowledgements",
          knhv::AcknowledgeEptHookCpu(&transaction, 4, 1, 999) &&
              knhv::PublishEptHookUpdate(&transaction, 4, 999) &&
              transaction.state == static_cast<std::uint32_t>(
                  knhv::EptHookTransactionState::Published));
    knhv::EptHookMetadata metadata = {};
    metadata.size = sizeof(metadata);
    metadata.version = knhv::kEptContractVersion;
    metadata.original_page_physical = 0x100000;
    metadata.shadow_page_physical = 0x200000;
    metadata.module_hash[0] = request.module_hash[0];
    metadata.target_rip = 0x140000000ULL;
    metadata.instruction_length = 5;
    metadata.cet_policy = knhv::kEptHookCodeCet | knhv::kEptHookCodeIbt;
    metadata.cfg_policy = knhv::kEptHookCodeCfg;
    metadata.rollback_generation = 4;
    Check(state, "EPT hook metadata records code and rollback identity",
          knhv::IsEptHookMetadataValid(&metadata) &&
              knhv::IsEptHookMetadataCompatible(&request, &transaction,
                                                 &metadata));
    Check(state, "EPT hook transaction retires only on the new generation",
          !knhv::RetireEptHookUpdate(&transaction, 4) &&
              knhv::RetireEptHookUpdate(&transaction, 5) &&
              transaction.state == static_cast<std::uint32_t>(
                  knhv::EptHookTransactionState::Retired));
    metadata.cet_policy = 1U << 12;
    Check(state, "EPT hook metadata rejects unknown code policy bits",
          !knhv::IsEptHookMetadataValid(&metadata));

    knhv::EptHookTransaction rollback = {};
    Check(state, "EPT hook transaction can roll back a prepared update",
          knhv::BeginEptHookUpdate(&lease, &request, 4, 999, 1, 78,
                                   &rollback) &&
              knhv::RollbackEptHookUpdate(&rollback, 4) &&
              rollback.state == static_cast<std::uint32_t>(
                  knhv::EptHookTransactionState::RolledBack));
    knhv::EptHookTransaction quarantine = {};
    Check(state, "EPT hook transaction quarantines an unsafe update",
          knhv::BeginEptHookUpdate(&lease, &request, 4, 999, 1, 79,
                                   &quarantine) &&
              knhv::QuarantineEptHookUpdate(&quarantine, 4) &&
              quarantine.state == static_cast<std::uint32_t>(
                  knhv::EptHookTransactionState::Quarantined));
    knhv::EptHookTransaction expired = {};
    Check(state, "expired prepared hook updates roll back automatically",
          knhv::BeginEptHookUpdate(&lease, &request, 4, 999, 1, 80,
                                   &expired) &&
              !knhv::IsEptHookTransactionLive(&expired, 1000) &&
              knhv::ExpireEptHookUpdate(&expired, 4, 1000) &&
              expired.state == static_cast<std::uint32_t>(
                  knhv::EptHookTransactionState::RolledBack));
    knhv::EptHookTransaction expired_published = {};
    Check(state, "expired published hook updates enter quarantine",
          knhv::BeginEptHookUpdate(&lease, &request, 4, 999, 1, 81,
                                   &expired_published) &&
              knhv::AcknowledgeEptHookCpu(&expired_published, 4, 1, 999) &&
              knhv::PublishEptHookUpdate(&expired_published, 4, 999) &&
              knhv::ExpireEptHookUpdate(&expired_published, 5, 1000) &&
              expired_published.state == static_cast<std::uint32_t>(
                  knhv::EptHookTransactionState::Quarantined));
    Check(state, "EPT hook rate budget uses a bounded TSC window",
          knhv::IsEptHookRateWithin(&lease, 50, 500, 1000) &&
              !knhv::IsEptHookRateWithin(&lease, 51, 500, 1000) &&
              knhv::IsEptHookRateWithin(&lease, 100, 1000, 1000));
    Check(state, "EPT hook rate budget rejects arithmetic overflow",
          !knhv::IsEptHookRateWithin(&lease, ~0ULL, 1, ~0ULL));

    request.guest_physical = 0x000FFFFFFFFFF000ULL;
    request.page_count = 2;
    Check(state, "EPT hook ranges reject a physical address overflow",
          !knhv::IsEptHookRequestValid(&request));
}

void CheckEptGenerationContract(TestState& state) {
    knhv::EptGeneration current = {};
    current.size = sizeof(current);
    current.version = knhv::kEptContractVersion;
    current.generation = 9;
    current.state = static_cast<std::uint32_t>(knhv::EptGenerationState::Active);
    auto aliased = current;
    Check(state, "EPT generation rejects an aliased destination without changing the parent",
          !knhv::BeginEptGeneration(&aliased, &aliased) &&
              std::memcmp(&aliased, &current, sizeof(current)) == 0);
    knhv::EptGeneration pending = {};
    Check(state, "EPT generation publish starts from an active parent",
          knhv::BeginEptGeneration(&current, &pending) &&
              pending.generation == 10 &&
              pending.state == static_cast<std::uint32_t>(
                  knhv::EptGenerationState::Pending));
    pending.required_cpu_acks = 2;
    Check(state, "EPT generation rejects acknowledgements beyond its CPU set",
          !knhv::AcknowledgeEptGeneration(&pending, 3));
    Check(state, "EPT generation waits for all CPU acknowledgements",
          knhv::AcknowledgeEptGeneration(&pending, 1) &&
              !knhv::PublishEptGeneration(&pending));
    Check(state, "EPT generation publishes after the final acknowledgement",
          knhv::AcknowledgeEptGeneration(&pending, 1) &&
              knhv::PublishEptGeneration(&pending) &&
              pending.state == static_cast<std::uint32_t>(
                  knhv::EptGenerationState::Active));
    std::uint64_t next = 0;
    Check(state, "EPT generation detects counter exhaustion",
          !knhv::NextEptGeneration(~0ULL, &next));
}

void CheckTimeContract(TestState& state) {
    const knhv::TscQpcSample first = {1000, 2000};
    const knhv::TscQpcSample second = {5000, 6000};
    knhv::TscTransform calibrated = {};
    Check(state, "TSC calibration derives a fixed-point unit scale",
          knhv::CalibrateTscTransform(&first, &second, 3, 4, &calibrated) &&
              calibrated.scale_q32_32 == knhv::kTimeScaleOneQ32_32);
    std::uint64_t virtual_tsc = 0;
    Check(state, "TSC transform preserves the calibrated offset",
          knhv::ApplyTscTransform(&calibrated, 3000, &virtual_tsc) ==
              knhv::TimeResultCode::Success && virtual_tsc == 4000);
    knhv::TimeObservation observation = {};
    Check(state, "TSC/QPC observation accepts bounded drift",
          knhv::ObserveTimeSample(&calibrated, 3000, 4002, &observation) ==
              knhv::TimeResultCode::Success && observation.drift_ticks == -2);
    Check(state, "TSC/QPC observation rejects excessive drift",
          knhv::ObserveTimeSample(&calibrated, 3000, 4010, &observation) ==
              knhv::TimeResultCode::DriftExceeded);
    calibrated.last_virtual_tsc = 5000;
    Check(state, "monotonic clamp prevents a backwards virtual TSC",
          knhv::ApplyTscTransform(&calibrated, 3000, &virtual_tsc) ==
              knhv::TimeResultCode::Success && virtual_tsc == 5000);
    calibrated.flags &= ~knhv::kTimeFlagMonotonicClamp;
    Check(state, "strict time mode reports a backwards virtual TSC",
          knhv::ApplyTscTransform(&calibrated, 3000, &virtual_tsc) ==
              knhv::TimeResultCode::NonMonotonic);
}

void CheckCalibrationEndpointDrift(TestState& state) {
    using knhv::TimeResultCode;
    const knhv::TscQpcSample first = {10, 20};
    const knhv::TscQpcSample second = {13, 22};
    knhv::TscTransform calibrated = {};
    knhv::TimeObservation observation = {};
    Check(state, "zero drift selects a rate that reproduces both calibration endpoints",
          knhv::CalibrateTscTransform(&first, &second, 3, 0, &calibrated) &&
              knhv::ObserveTimeSample(&calibrated, second.source_tsc,
                  second.reference_ticks, &observation) == TimeResultCode::Success &&
              observation.drift_ticks == 0 &&
              knhv::ObserveTimeSample(&calibrated, first.source_tsc,
                  first.reference_ticks, &observation) == TimeResultCode::Success &&
              observation.drift_ticks == 0);
    Check(state, "calibration retains the lower rate at the inclusive drift limit",
          knhv::CalibrateTscTransform(&first, &second, 3, 1, &calibrated) &&
              knhv::ObserveTimeSample(&calibrated, second.source_tsc,
                  second.reference_ticks, &observation) == TimeResultCode::Success &&
              observation.drift_ticks == -1);

    constexpr auto one = knhv::kTimeScaleOneQ32_32;
    const knhv::TscQpcSample wide = {first.source_tsc + 3 * one + 1,
                                     first.reference_ticks + 4};
    const auto previous = calibrated;
    Check(state, "unrepresentable endpoint tolerance preserves the previous calibration",
          !knhv::CalibrateTscTransform(&first, &wide, 4, 0, &calibrated) &&
              std::memcmp(&calibrated, &previous, sizeof(calibrated)) == 0);

    calibrated = previous;
    const knhv::TscQpcSample near_max = {10, ~0ULL - 4};
    const knhv::TscQpcSample at_max = {wide.source_tsc, ~0ULL};
    Check(state, "an overflowing upper rate cannot satisfy endpoint tolerance",
          !knhv::CalibrateTscTransform(&near_max, &at_max, 4, 0, &calibrated) &&
              std::memcmp(&calibrated, &previous, sizeof(calibrated)) == 0);
    calibrated = previous;
    const knhv::TscQpcSample too_slow = {first.source_tsc + 2 * one, 21};
    const knhv::TscQpcSample too_fast = {11, first.reference_ticks + one};
    Check(state, "calibration rejects rates outside the Q32.32 domain",
          !knhv::CalibrateTscTransform(&first, &too_slow, 4, 0, &calibrated) &&
              !knhv::CalibrateTscTransform(&first, &too_fast, 4, 0, &calibrated) &&
              std::memcmp(&calibrated, &previous, sizeof(calibrated)) == 0);
}

void CheckTimeCompositionContract(TestState& state) {
    knhv::TscTransform outer = MakeTransform(8);
    knhv::TscTransform inner = MakeTransform(8);
    inner.scale_q32_32 = 2ULL * knhv::kTimeScaleOneQ32_32;
    std::uint64_t value = 0;
    Check(state, "nested time transforms compose with one generation",
          knhv::ComposeTscTransforms(&outer, &inner, 100, &value) ==
              knhv::TimeResultCode::Success && value == 200);
    inner.generation = 9;
    Check(state, "nested time transforms reject stale generations",
          knhv::ComposeTscTransforms(&outer, &inner, 100, &value) ==
              knhv::TimeResultCode::GenerationMismatch);
    outer = MakeTransform(8);
    outer.last_virtual_tsc = 100;
    Check(state, "time rebase raises a transform without a jump backwards",
          knhv::RebaseTscTransform(&outer, 20, 200) &&
              knhv::ApplyTscTransform(&outer, 20, &value) ==
                  knhv::TimeResultCode::Success && value == 200);
    std::uint64_t next = 0;
    Check(state, "time generation detects counter exhaustion",
          !knhv::NextTimeGeneration(~0ULL, &next));
}

void CheckTimeRebaseFloor(TestState& state) {
    using knhv::TimeResultCode;
    auto clamped = MakeTransform();
    clamped.last_virtual_tsc = 100;
    knhv::u64 value = 0;
    Check(state, "rebase records the actual projection as the new monotonic floor",
          knhv::RebaseTscTransform(&clamped, 200, 120) &&
              knhv::ApplyTscTransform(&clamped, 180, &value) == TimeResultCode::Success &&
              value == 200 && clamped.last_virtual_tsc == 200);

    auto strict = MakeTransform();
    strict.flags = 0;
    value = 17;
    Check(state, "strict rebased time rejects samples below the new floor",
          knhv::RebaseTscTransform(&strict, 200, 0) &&
              knhv::ApplyTscTransform(&strict, 199, &value) == TimeResultCode::NonMonotonic &&
              value == 17);

    auto fractional = MakeTransform();
    fractional.scale_q32_32 = knhv::kTimeScaleOneQ32_32 / 2;
    Check(state, "time rebase preserves the fractional tick phase",
          knhv::RebaseTscTransform(&fractional, 1, 1) &&
              knhv::ApplyTscTransform(&fractional, 2, &value) == TimeResultCode::Success &&
              value == 2);

    auto negative = MakeTransform();
    negative.offset_ticks = (std::numeric_limits<knhv::i64>::min)();
    negative.base_virtual_tsc =
        static_cast<knhv::u64>((std::numeric_limits<knhv::i64>::max)()) + 1ULL;
    Check(state, "time rebase accepts a representable offset after a wide adjustment",
          knhv::RebaseTscTransform(&negative, 0, negative.base_virtual_tsc) &&
              knhv::ApplyTscTransform(&negative, 0, &value) == TimeResultCode::Success &&
              value == negative.base_virtual_tsc && negative.offset_ticks == 0);

    auto rejected = MakeTransform();
    const auto before = rejected;
    Check(state, "an unrepresentable rebased offset preserves the transform",
          !knhv::RebaseTscTransform(&rejected, 0, ~0ULL) &&
              std::memcmp(&rejected, &before, sizeof(rejected)) == 0);
}

void CheckNestedTimeStateContract(TestState& state) {
    knhv::NestedTimeState nested = {};
    knhv::InitializeNestedTimeState(8, &nested);
    knhv::TscTransform outer = MakeTransform(8);
    knhv::TscTransform inner = MakeTransform(8);
    inner.scale_q32_32 = 2ULL * knhv::kTimeScaleOneQ32_32;
    std::uint64_t value = 0;
    Check(state, "nested time state binds transforms to one generation",
          knhv::IsNestedTimeStateValid(&nested) &&
              knhv::ReadNestedTime(&nested, &outer, &inner, 100, &value) ==
                  knhv::NestedTimeResultCode::Success &&
              value == 200 && nested.last_virtual_tsc == 200);
    Check(state, "nested time state arms a generation-bound deadline",
          knhv::ArmNestedTimeDeadline(&nested, 8, 200, 250) ==
              knhv::NestedTimeResultCode::Success &&
              knhv::CheckNestedTimeDeadline(&nested, 8, 249) ==
              knhv::NestedTimeResultCode::Success);
    Check(state, "nested time state rejects a deadline at the current sample",
          knhv::ArmNestedTimeDeadline(&nested, 8, 250, 250) ==
              knhv::NestedTimeResultCode::DeadlineExpired);
    Check(state, "nested time deadline rejects a backwards check",
          knhv::CheckNestedTimeDeadline(&nested, 8, 199) ==
              knhv::NestedTimeResultCode::NonMonotonic);
    Check(state, "nested time state reports an expired virtual deadline",
          knhv::ReadNestedTime(&nested, &outer, &inner, 130, &value) ==
                  knhv::NestedTimeResultCode::DeadlineExpired &&
              value == 260 &&
              knhv::CheckNestedTimeDeadline(&nested, 8, value) ==
                  knhv::NestedTimeResultCode::DeadlineExpired);
    inner.generation = 9;
    Check(state, "nested time state rejects stale transform generations",
          knhv::ReadNestedTime(&nested, &outer, &inner, 140, &value) ==
              knhv::NestedTimeResultCode::Invalid);
    inner.generation = 8;

    Check(state, "nested time state can enforce strict monotonicity",
          knhv::DisarmNestedTimeDeadline(&nested, 8) &&
              (nested.last_virtual_tsc = 300, outer.flags = 0,
               inner.flags = 0,
               knhv::ReadNestedTime(&nested, &outer, &inner, 100, &value)) ==
              knhv::NestedTimeResultCode::NonMonotonic);
    outer.flags = knhv::kTimeFlagMonotonicClamp;
    inner.flags = knhv::kTimeFlagMonotonicClamp;
    Check(state, "nested time state clamps a permitted backward sample",
          knhv::ReadNestedTime(&nested, &outer, &inner, 100, &value) ==
                  knhv::NestedTimeResultCode::Success &&
              value == 300);
    Check(state, "nested time state distinguishes an unarmed deadline",
          knhv::CheckNestedTimeDeadline(&nested, 8, value) ==
              knhv::NestedTimeResultCode::DeadlineNotArmed);
    Check(state, "nested time state rejects a deadline behind its last sample",
          knhv::ArmNestedTimeDeadline(&nested, 8, 300, 299) ==
              knhv::NestedTimeResultCode::DeadlineExpired);
    Check(state, "nested time state advances and clears old deadline state",
          knhv::AdvanceNestedTimeGeneration(&nested, 8) &&
              nested.generation == 9 && nested.last_virtual_tsc == 0 &&
              nested.deadline_virtual_tsc == 0 && nested.flags == 0);
    Check(state, "nested time state rejects a stale deadline update",
          knhv::ArmNestedTimeDeadline(&nested, 8, 1, 10) ==
              knhv::NestedTimeResultCode::Invalid);
    Check(state, "nested time state rejects an already expired deadline",
          knhv::ArmNestedTimeDeadline(&nested, 9, 20, 19) ==
              knhv::NestedTimeResultCode::DeadlineExpired);
}

}  // namespace

void RunEptTimeModelContract(TestState& state) {
    CheckEptPointerContract(state);
    CheckEptMappingContract(state);
    CheckEptCompositionContract(state);
    CheckEptCompositionIsolation(state);
    CheckEptAliasMemoryTypes(state);
    CheckEptRangeCoverage(state);
    CheckEptRangeAliases(state);
    CheckEptOrderedMappingOverlap(state);
    CheckEptUnorderedMappingOverlap(state);
    CheckEptBatchEquivalence(state);
    CheckEptBatchBuffers(state);
    CheckEptBatchGenerationBoundary(state);
    CheckEptHookContract(state);
    CheckEptHookTransactionContract(state);
    CheckEptGenerationContract(state);
    CheckTimeContract(state);
    CheckCalibrationEndpointDrift(state);
    CheckTimeCompositionContract(state);
    CheckTimeRebaseFloor(state);
    CheckNestedTimeStateContract(state);
}

}  // namespace knhv_tests
