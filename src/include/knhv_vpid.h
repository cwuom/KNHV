#pragma once

#include "knhv_abi.h"

namespace knhv {

constexpr u32 kVpidContractVersion = 1U;
constexpr u32 kVpidMaxStructSize = 4096U;
constexpr u32 kVpidMinimum = 1U;
constexpr u32 kVpidMaximum = 0xFFFFU;
constexpr u32 kVpidMaxLeases = 128U;
constexpr u32 kVpidMaxCpus = 64U;

// the lease itself carries no caller-controlled flags yet. Keeping an
// explicit mask makes future extensions fail closed for older consumers
constexpr u32 kVpidKnownLeaseFlagMask = 0U;

constexpr u32 kShootdownAllowAllContext = 1U << 0;
constexpr u32 kShootdownRetainGlobals = 1U << 1;
constexpr u32 kShootdownKnownFlagMask =
    kShootdownAllowAllContext | kShootdownRetainGlobals;

enum class VpidKind : u32 {
    Root = 1,
    L1 = 2,
    L2 = 3,
};

enum class VpidLeaseState : u32 {
    Free = 0,
    Active = 1,
    Retiring = 2,
    Quarantined = 3,
};

enum class VpidStatus : u32 {
    Success = 0,
    InvalidParameter = 1,
    Exhausted = 2,
    GenerationMismatch = 3,
    Conflict = 4,
    StateConflict = 5,
    ShootdownIncomplete = 6,
    Timeout = 7,
    Quarantined = 8,
};

enum class ShootdownType : u32 {
    // values match the Intel INVVPID descriptor type encoding
    SingleAddress = 0,
    SingleContext = 1,
    AllContext = 2,
    SingleContextRetainGlobals = 3,
};

enum class ShootdownStateKind : u32 {
    Idle = 0,
    Pending = 1,
    Completed = 2,
    TimedOut = 3,
    Quarantined = 4,
};

#pragma pack(push, 8)

struct VpidRequest {
    u32 size;
    u32 version;
    u64 owner_id;
    u64 generation;
    u32 kind;
    u32 max_vpid;
    u32 reserved;
    u32 reserved2;
};

struct VpidLease {
    u32 size;
    u32 version;
    u32 vpid;
    u32 kind;
    u32 state;
    u32 flags;
    u64 owner_id;
    u64 generation;
    u64 allocation_sequence;
};

struct ShootdownRequest {
    u32 size;
    u32 version;
    u32 type;
    u32 flags;
    u64 request_id;
    u64 generation;
    u32 source_cpu;
    u32 vpid;
    u64 target_cpu_mask;
    u64 address;
    u64 deadline_tsc;
};

struct ShootdownState {
    u32 size;
    u32 version;
    u32 type;
    u32 state;
    u64 request_id;
    u64 generation;
    u64 target_cpu_mask;
    u64 acknowledged_cpu_mask;
    u64 deadline_tsc;
    u32 vpid;
    u32 reserved;
};

#pragma pack(pop)

bool IsVpidRequestValid(const VpidRequest* request);
bool IsVpidLeaseValid(const VpidLease* lease);
// callers serialize the inventory and may use a valid free slot as the output
VpidStatus AllocateVpid(const VpidRequest* request,
                        const VpidLease* existing, u32 existing_count,
                        VpidLease* lease);
bool BeginVpidRetire(VpidLease* lease, u64 generation);
// callers of this primitive must already have bound the shootdown to this retirement
bool ReclaimVpid(VpidLease* lease, u64 generation,
                 const ShootdownState* shootdown);
bool QuarantineVpid(VpidLease* lease, u64 generation);

bool IsShootdownRequestValid(const ShootdownRequest* request);
bool IsShootdownStateValid(const ShootdownState* state);
bool BeginShootdown(const ShootdownRequest* request, ShootdownState* state);
bool AcknowledgeShootdown(ShootdownState* state, u32 cpu_index);
bool CompleteShootdown(ShootdownState* state, u64 now_tsc);
bool QuarantineShootdown(ShootdownState* state);

class VpidResidency;

// use one reference per entry and keep it alive through the matching release
class VpidCpuReference {
public:
    VpidCpuReference() = default;
    VpidCpuReference(const VpidCpuReference&) = delete;
    VpidCpuReference& operator=(const VpidCpuReference&) = delete;

private:
    friend class VpidResidency;
    VpidResidency* owner_ = nullptr;
    u64 cpu_bit_ = 0;
};

// the lease owner serializes one residency object per allocation with retirement
// record every entry before the CPU can use the VPID, including entry attempts
// use stable logical processor identities for the lifetime of the lease
class VpidResidency {
public:
    VpidResidency() = default;
    VpidResidency(const VpidResidency&) = delete;
    VpidResidency& operator=(const VpidResidency&) = delete;

    bool Bind(const VpidLease& lease);
    bool Acquire(const VpidLease& lease, u32 logical_cpu_index, VpidCpuReference& reference);
    bool Release(VpidCpuReference& reference);
    bool BeginDrain(const VpidLease& lease);
    // a zero history still requires a nonempty request in the shootdown contract
    bool GetRetirementTargets(const VpidLease& lease, u64& target_mask) const;

private:
    friend class VpidRetirement;
    friend class NestedExecutionTracker;
    bool MatchesActiveLease(const VpidLease& lease) const;
    bool CanRelease(const VpidCpuReference& reference) const;

    const VpidLease* lease_ = nullptr;
    VpidLease binding_ = {};
    u64 used_cpu_mask_ = 0;
    u64 active_cpu_mask_ = 0;
    bool draining_ = false;
    bool retirement_started_ = false;
};

struct VpidRetirementIdentity {
    u64 request_id;
    u64 owner_id;
    u64 generation;
    u64 allocation_sequence;
    u32 vpid;
};

struct VpidRetirementReceipt {
    VpidRetirementIdentity identity;
    u32 logical_cpu_index;
    bool succeeded;
};

// keep one serialized object for the lifetime of the VPID namespace
// the caller keeps the lease slot and target CPU set stable while retirement is pending
// use successful target receipts and a monotonic clock shared with the deadline
class VpidRetirement {
public:
    VpidRetirement() = default;
    VpidRetirement(const VpidRetirement&) = delete;
    VpidRetirement& operator=(const VpidRetirement&) = delete;

    // use this overload after independent admission closure and drain
    // the caller freezes a target set covering all historical CPU users
    bool Begin(VpidLease& lease, const ShootdownRequest& request,
               VpidRetirementIdentity& identity);
    // use the recorded CPU history to validate retirement after draining entries
    bool Begin(VpidLease& lease, VpidResidency& residency, const ShootdownRequest& request,
               VpidRetirementIdentity& identity);
    bool Acknowledge(const VpidRetirementReceipt& receipt);
    VpidStatus Reclaim(VpidLease& lease, const VpidRetirementIdentity& identity, u64 now_tsc);
    bool Quarantine(VpidLease& lease, const VpidRetirementIdentity& identity);

private:
    bool MatchesIdentity(const VpidRetirementIdentity& identity) const;
    bool MatchesLease(const VpidLease& lease) const;

    const VpidLease* lease_ = nullptr;
    VpidRetirementIdentity identity_ = {};
    ShootdownState shootdown_ = {};
};

}  // namespace knhv

#ifdef __cplusplus
static_assert(sizeof(knhv::VpidRequest) == 40,
              "VPID request ABI changed");
static_assert(sizeof(knhv::VpidLease) == 48,
              "VPID lease ABI changed");
static_assert(sizeof(knhv::ShootdownRequest) == 64,
              "shootdown request ABI changed");
static_assert(sizeof(knhv::ShootdownState) == 64,
              "shootdown state ABI changed");
#endif
