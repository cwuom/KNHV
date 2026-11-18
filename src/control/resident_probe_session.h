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

}  // namespace knhv
