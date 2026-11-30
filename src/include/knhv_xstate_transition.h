#pragma once

#include "knhv_xstate_layout.h"

namespace knhv {

enum class XsetbvAction : u32 {
    Apply, InjectUndefinedInstruction, InjectGeneralProtection, PreservationUnavailable, InvalidState
};

enum class PkeWriteAction : u32 { Apply, InjectGeneralProtection, PreservationUnavailable };

inline PkeWriteAction EvaluateGuestPkeWrite(bool physical_pku, u64 preservation_user,
                                           u64 requested_cr4) {
    if ((requested_cr4 & (1ULL << 22)) == 0) return PkeWriteAction::Apply;
    if (!physical_pku) return PkeWriteAction::InjectGeneralProtection;
    if ((preservation_user & (1ULL << 9)) == 0) return PkeWriteAction::PreservationUnavailable;
    return PkeWriteAction::Apply;
}

struct XsetbvRequest {
    u64 guest_cr4 = 0;
    u32 cpl = 0;
    u32 index = 0;
    u64 requested = 0;
    u64 preservation_user = 0;
    u64 preservation_supervisor = 0;
    u32 area_capacity = 0;
    bool xsaves = false;
};

namespace xstate_transition_detail {
constexpr u64 kCr4Osxsave = 1ULL << 18;
constexpr u32 kXsavesSupported = 1U << 3;
constexpr u32 kXfdEligible = 1U << 2;

inline bool ValidCache(const XstateCapabilities& caps) {
    if (!caps.ready || !xstate_layout_detail::ValidMasks(caps)) return false;
    const u64 supported = caps.user_supported | caps.supervisor_supported;
    for (u32 index = 2; index < 63; ++index) {
        const u64 bit = 1ULL << index;
        if ((supported & bit) != 0 && !xstate_layout_detail::ValidComponent(
                caps.components[index], (caps.supervisor_supported & bit) != 0)) return false;
    }
    return true;
}

inline bool ValidDependencies(u64 selected) {
    if ((selected & 1U) == 0 || ((selected & 4U) != 0 && (selected & 2U) == 0)) return false;
    constexpr u64 mpx = 3ULL << 3;
    constexpr u64 avx512 = 7ULL << 5;
    constexpr u64 amx = 3ULL << 17;
    if ((selected & mpx) != 0 && (selected & mpx) != mpx) return false;
    if ((selected & avx512) != 0 &&
        ((selected & avx512) != avx512 || (selected & 6U) != 6U)) return false;
    return (selected & amx) == 0 || (selected & amx) == amx;
}
}  // namespace xstate_transition_detail

inline XsetbvAction EvaluateGuestXsetbv(const XstateCapabilities& caps, const XsetbvRequest& request) {
    using namespace xstate_transition_detail;
    if ((request.guest_cr4 & kCr4Osxsave) == 0) return XsetbvAction::InjectUndefinedInstruction;
    if (request.cpl != 0 || request.index != 0) return XsetbvAction::InjectGeneralProtection;
    if (!ValidCache(caps)) return XsetbvAction::InvalidState;
    if ((request.requested & ~caps.user_supported) != 0 || !ValidDependencies(request.requested))
        return XsetbvAction::InjectGeneralProtection;
    // root compiler code may use SSE regardless of the guest save selector
    if ((request.xsaves && (caps.instruction_features & kXsavesSupported) == 0) ||
        (!request.xsaves && request.preservation_supervisor != 0) ||
        !ValidDependencies(request.preservation_user) ||
        (request.preservation_user & 3U) != 3U) return XsetbvAction::InvalidState;
    XstateLayout layout{};
    const auto status = ComputeXstateLayout(caps, request.preservation_user,
                                           request.preservation_supervisor, layout);
    if (status == XstateStatus::CapacityExceeded) return XsetbvAction::PreservationUnavailable;
    if (status != XstateStatus::Success) return XsetbvAction::InvalidState;
    const u32 required = request.xsaves ? layout.compacted_bytes : layout.standard_bytes;
    if ((request.requested & ~request.preservation_user) != 0 || required > request.area_capacity)
        return XsetbvAction::PreservationUnavailable;
    // widening to the fixed image can activate XFD save exceptions absent under the guest selector
    if (request.requested != request.preservation_user) {
        for (u32 index = 2; index < 63; ++index) {
            if ((request.preservation_user & (1ULL << index)) != 0 &&
                (caps.components[index].flags & kXfdEligible) != 0)
                return XsetbvAction::PreservationUnavailable;
        }
    }
    return XsetbvAction::Apply;
}

}  // namespace knhv
