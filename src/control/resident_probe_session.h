#pragma once

#include "knhv_abi.h"

namespace knhv {

enum class KnHvClientSessionState : u8 { Empty, Preparing, Published, Cancelled };
enum class ResidentProbeCompletion : u8 { Discard, Publish, Cancel };

constexpr ResidentProbeCompletion DecideResidentProbeCompletion(
    KnHvClientSessionState state, bool owner_open, bool same_binding) {
    if (!same_binding) return ResidentProbeCompletion::Discard;
    if (state == KnHvClientSessionState::Cancelled) return ResidentProbeCompletion::Cancel;
    return owner_open && state == KnHvClientSessionState::Preparing
        ? ResidentProbeCompletion::Publish : ResidentProbeCompletion::Discard;
}

// share the device identity sequence so new lease IDs cannot alias existing session IDs
constexpr bool IssueSyntheticLeaseIdentity(u64& last_identity, HvOwnerLeaseV2& lease) {
    if (last_identity == ~0ULL || lease.mode != static_cast<u32>(HvLeaseModeV2::SyntheticLab)) {
        return false;
    }
    lease.owner_id = ++last_identity;
    return true;
}

constexpr bool MatchesIssuedLease(const HvOwnerLeaseV2& active, const HvOwnerLeaseV2& supplied) {
    return active.owner_id == supplied.owner_id && active.generation == supplied.generation &&
           active.mode == supplied.mode && active.flags == supplied.flags;
}

enum class ResidentProbeReleasePath : u32 { Explicit = 1, Cleanup, Unload, Discarded };
constexpr u32 kResidentProbeReleaseCapacity = 32;

struct ResidentProbeRelease {
    HvSessionKey key;
    ResidentProbeReleasePath path;
    bool released;
};

struct ResidentProbeReleaseLog {
    u32 count;
    bool overflow;
    ResidentProbeRelease records[kResidentProbeReleaseCapacity];

    void Record(const ResidentProbeRelease& release) {
        if (count == kResidentProbeReleaseCapacity) {
            overflow = true;
            return;
        }
        records[count++] = release;
    }
};

// the caller serializes the slot and supplies a synchronous software pool release
template <typename Allocation>
void ReleaseResidentProbeAllocation(Allocation*& backing, void (*release)(Allocation*),
                                     const HvSessionKey& key, ResidentProbeReleasePath path,
                                     ResidentProbeReleaseLog& log) {
    if (backing == nullptr) return;
    release(backing);
    backing = nullptr;
    log.Record({key, path, true});
}

}  // namespace knhv
