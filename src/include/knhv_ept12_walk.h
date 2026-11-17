#pragma once

#include "knhv_ept.h"
#include "knhv_vmx_capability.h"

namespace knhv {

constexpr u32 kEpt12MaxWalkEntries = 5U;

enum class Ept12WalkKind : u32 {
    Mapping,
    Violation,
    Misconfiguration,
    BackingFailure,
    InvalidEptp,
    Unsupported,
    InvalidInput,
};

// these are enabled features, not capability bits in IA32_VMX_EPT_VPID_CAP
// every nonzero feature profile is unsupported by this baseline inspector
enum Ept12EnabledFeature : u32 {
    Ept12ModeBasedExecute = 1U << 0,
    Ept12VirtualizationException = 1U << 1,
    Ept12PageModificationLog = 1U << 2,
    Ept12SubPageWrite = 1U << 3,
    Ept12PagingWrite = 1U << 4,
    Ept12GuestPagingVerification = 1U << 5,
    Ept12Hlat = 1U << 6,
    Ept12SupervisorShadowStack = 1U << 7,
    Ept12EncryptedOrSeam = 1U << 8,
};

struct Ept12WalkRequest {
    u64 eptp;
    u64 l2_gpa;
    u64 ept_vpid_cap;
    // this ordinary profile uses the same physical width for both GPA domains
    // encrypted address widths and SEAM require a separate unsupported profile
    u32 max_physical_address_bits;
    // nonzero kEptPermission* bitmask, not the older EptAccess ordinal enum
    u32 requested_access;
    u32 enabled_features;
};

using Ept12ReadL1GpaFn = bool (*)(void* context, u64 l1_gpa,
                                 void* destination, u32 length);

struct Ept12Memory {
    // the callback safely reads an owned L1 GPA range, not a host pointer
    // false means L0 backing failure, never an inferred L1 EPT violation
    void* context;
    Ept12ReadL1GpaFn read;
};

struct Ept12PathEntry {
    u64 entry_gpa;
    u64 value;
    // candidate bits for an allowed mapping, not an applied or atomic update
    u64 ad_set_mask;
    u32 level;
    bool leaf;
};

struct Ept12WalkResult {
    Ept12WalkKind kind;
    u32 requested_access;
    u32 effective_permissions;
    u32 fault_level;
    u32 path_count;
    u32 dependency_count;
    u32 memory_type;
    bool ignore_pat;
    bool ad_enabled;
    bool ad_updates_required;
    u64 l2_gpa;
    // mapping fields are populated only when kind is Mapping
    u64 l1_gpa;
    u64 page_size;
    u64 fault_entry_gpa;
    Ept12PathEntry path[kEpt12MaxWalkEntries];
    u64 dependency_pages[kEpt12MaxWalkEntries];
};

// the caller supplies a stable ordinary EPT12 snapshot outside SEAM
// this reads tables only, without A/D writes, EPT02 installation or invalidation
// leaf memory type and ignore-PAT are raw EPT attributes, not a PAT/CD result
Ept12WalkResult WalkEpt12(const Ept12WalkRequest* request,
                         const Ept12Memory* memory);

}  // namespace knhv
