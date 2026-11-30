#pragma once

#include "knhv_xstate_transition.h"

namespace knhv {

enum class XstatePreservationFormat : u32 { Fxsave, Xsave, Xsaves };
enum class XstatePreservationStatus : u32 {
    Success, InvalidInput, InvalidCapabilities, InvalidHostSelection, UnsupportedSupervisor,
    NativeSizeMismatch, CapacityExceeded, XfdProtocolRequired, IncompatibleLayout
};
struct XstatePreservationRequest {
    XstatePreservationFormat format = XstatePreservationFormat::Fxsave;
    u64 host_user = 0, host_supervisor = 0;
    u32 native_standard_bytes = 0, native_compacted_bytes = 0, capacity = 0;
    bool host_pke = false, pku_supported = false;
};
struct XstatePreservationPlan {
    XstatePreservationFormat format = XstatePreservationFormat::Fxsave;
    u64 host_user = 0, host_supervisor = 0, user = 0, supervisor = 0;
    XstateLayout native_layout{}, private_layout{};
    u32 image_bytes = 0;
    bool ready = false;
};

inline const char* XstatePreservationStatusName(XstatePreservationStatus status) {
    switch (status) {
        case XstatePreservationStatus::Success: return "success";
        case XstatePreservationStatus::InvalidInput: return "invalid-input";
        case XstatePreservationStatus::InvalidCapabilities: return "invalid-capabilities";
        case XstatePreservationStatus::InvalidHostSelection: return "invalid-host-selection";
        case XstatePreservationStatus::UnsupportedSupervisor: return "unsupported-supervisor";
        case XstatePreservationStatus::NativeSizeMismatch: return "native-size-mismatch";
        case XstatePreservationStatus::CapacityExceeded: return "capacity-exceeded";
        case XstatePreservationStatus::XfdProtocolRequired: return "xfd-protocol-required";
        case XstatePreservationStatus::IncompatibleLayout: return "incompatible-layout";
        default: return "unknown-status";
    }
}

inline XstatePreservationStatus BuildXstatePreservationPlan(const XstateCapabilities& caps,
    const XstatePreservationRequest& request, XstatePreservationPlan& result) {
    result = {};
    using Status = XstatePreservationStatus;
    using Format = XstatePreservationFormat;
    if (static_cast<u32>(request.format) > static_cast<u32>(Format::Xsaves)) return Status::InvalidInput;
    XstatePreservationPlan candidate{};
    candidate.format = request.format;
    if (request.format == Format::Fxsave) {
        if (request.capacity < 512) return Status::CapacityExceeded;
        candidate.image_bytes = 512;
        candidate.ready = true;
        result = candidate;
        return Status::Success;
    }
    if (!xstate_transition_detail::ValidCache(caps) ||
        (caps.user_supported & 3U) != 3U ||
        !xstate_transition_detail::ValidDependencies(caps.user_supported) ||
        (request.format == Format::Xsaves && (caps.instruction_features & 8U) == 0))
        return Status::InvalidCapabilities;
    if ((request.host_user & ~caps.user_supported) != 0 ||
        !xstate_transition_detail::ValidDependencies(request.host_user) ||
        (request.host_supervisor & ~caps.supervisor_supported) != 0 ||
        (request.host_pke && (!request.pku_supported || (caps.user_supported & (1ULL << 9)) == 0)))
        return Status::InvalidHostSelection;
    if (request.host_supervisor != 0 &&
        (request.format != Format::Xsaves || (caps.instruction_features & 8U) == 0))
        return Status::UnsupportedSupervisor;
    if (ComputeXstateLayout(caps, request.host_user, request.host_supervisor, candidate.native_layout) !=
        XstateStatus::Success) return Status::InvalidCapabilities;
    // native D1 describes the physical instruction family under H, independently of the private format
    const u32 native_compacted = (caps.instruction_features & (2U | 8U)) != 0
        ? candidate.native_layout.compacted_bytes : 0;
    if (request.native_standard_bytes != candidate.native_layout.standard_bytes ||
        request.native_compacted_bytes != native_compacted) return Status::NativeSizeMismatch;
    candidate.host_user = request.host_user;
    candidate.host_supervisor = request.host_supervisor;
    candidate.user = caps.user_supported;
    // CET MSRs need private preservation even when native and guest selectors omit them
    candidate.supervisor = request.format == Format::Xsaves
        ? request.host_supervisor | (caps.supervisor_supported & (3ULL << 11)) : 0;
    const auto status = ComputeXstateLayout(caps, candidate.user, candidate.supervisor, candidate.private_layout);
    if (status == XstateStatus::CapacityExceeded) return Status::CapacityExceeded;
    if (status != XstateStatus::Success) return Status::InvalidCapabilities;
    candidate.image_bytes = request.format == Format::Xsaves
        ? candidate.private_layout.compacted_bytes : candidate.private_layout.standard_bytes;
    if (candidate.image_bytes > request.capacity) return Status::CapacityExceeded;
    for (u32 index = 2; index < 63; ++index) {
        if ((candidate.user & (1ULL << index)) != 0 && (caps.components[index].flags & 4U) != 0)
            return Status::XfdProtocolRequired;
    }
    candidate.ready = true;
    result = candidate;
    return Status::Success;
}

namespace xstate_preservation_detail {
inline bool EqualPlan(const XstatePreservationPlan& a, const XstatePreservationPlan& b) {
    return a.ready == b.ready && a.format == b.format && a.host_user == b.host_user &&
        a.host_supervisor == b.host_supervisor && a.user == b.user && a.supervisor == b.supervisor &&
        a.image_bytes == b.image_bytes && a.native_layout.standard_bytes == b.native_layout.standard_bytes &&
        a.native_layout.compacted_bytes == b.native_layout.compacted_bytes &&
        a.private_layout.standard_bytes == b.private_layout.standard_bytes &&
        a.private_layout.compacted_bytes == b.private_layout.compacted_bytes;
}
}  // namespace xstate_preservation_detail

inline XstatePreservationStatus ValidateXstatePreservationCpu(const XstateCapabilities& sealed_caps,
    const XstatePreservationPlan& sealed, const XstateCapabilities& local_caps,
    const XstatePreservationRequest& request) {
    using Status = XstatePreservationStatus;
    if (!sealed.ready) return Status::InvalidInput;
    const u32 native_compacted = (sealed_caps.instruction_features & (2U | 8U)) != 0
        ? sealed.native_layout.compacted_bytes : 0;
    const XstatePreservationRequest original{sealed.format, sealed.host_user, sealed.host_supervisor,
        sealed.native_layout.standard_bytes, native_compacted, ~u32{0}, false, false};
    XstatePreservationPlan verified{}, local{};
    if (BuildXstatePreservationPlan(sealed_caps, original, verified) != Status::Success ||
        !xstate_preservation_detail::EqualPlan(sealed, verified)) return Status::InvalidInput;
    const auto status = BuildXstatePreservationPlan(local_caps, request, local);
    if (status != Status::Success) return status;
    if (!xstate_preservation_detail::EqualPlan(sealed, local)) return Status::IncompatibleLayout;
    if (sealed.format != XstatePreservationFormat::Fxsave &&
        !AreXstateLayoutsCompatible(sealed_caps, local_caps, sealed.user, sealed.supervisor))
        return Status::IncompatibleLayout;
    return Status::Success;
}

}  // namespace knhv
