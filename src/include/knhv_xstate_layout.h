#pragma once

#include "knhv_cpu_policy.h"

namespace knhv {

using XstateReadCpuidFn = bool (*)(void*, u32, u32, CpuidResult&);
enum class XstateStatus : u32 {
    Success, InvalidInput, Unavailable, InvalidCpuid, UnsupportedSelection, CapacityExceeded
};
struct XstateComponent {
    u32 size = 0, standard_offset = 0, flags = 0;
};
struct XstateCapabilities {
    u64 user_supported = 0, supervisor_supported = 0;
    u32 instruction_features = 0;
    XstateComponent components[63]{};
    bool ready = false;
};
struct XstateLayout {
    u32 standard_bytes = 0, compacted_bytes = 0;
};

// layout metadata does not establish that selecting a component has safe runtime effects
namespace xstate_layout_detail {
constexpr u32 kLegacyBytes = 576;
constexpr u64 kMaximumBytes = 0xFFFFFFFFULL;

inline bool ValidMasks(const XstateCapabilities& caps) {
    return (caps.user_supported & 1U) != 0 && (caps.supervisor_supported & 3U) == 0 &&
        (caps.user_supported & caps.supervisor_supported) == 0 &&
        ((caps.user_supported | caps.supervisor_supported) & (1ULL << 63)) == 0;
}

inline bool ValidComponent(const XstateComponent& component, bool supervisor) {
    if (component.size == 0 || ((component.flags & 1U) != 0) != supervisor) return false;
    return supervisor || (component.standard_offset >= kLegacyBytes &&
        static_cast<u64>(component.standard_offset) + component.size <= kMaximumBytes);
}
}  // namespace xstate_layout_detail

inline XstateStatus CaptureXstateCapabilities(XstateReadCpuidFn read, void* context,
                                            XstateCapabilities& result) {
    result = {};
    if (read == nullptr) return XstateStatus::InvalidInput;
    CpuidResult value{};
    if (!read(context, 0, 0, value) || value.eax < 0xD) return XstateStatus::Unavailable;
    XstateCapabilities candidate{};
    if (!read(context, 0xD, 0, value)) return XstateStatus::Unavailable;
    candidate.user_supported = value.eax | (static_cast<u64>(value.edx) << 32);
    if (!read(context, 0xD, 1, value)) return XstateStatus::Unavailable;
    candidate.instruction_features = value.eax;
    candidate.supervisor_supported = value.ecx | (static_cast<u64>(value.edx) << 32);
    if (!xstate_layout_detail::ValidMasks(candidate)) return XstateStatus::InvalidCpuid;
    const u64 supported = candidate.user_supported | candidate.supervisor_supported;
    for (u32 index = 2; index < 63; ++index) {
        const u64 bit = 1ULL << index;
        if ((supported & bit) == 0) continue;
        if (!read(context, 0xD, index, value)) return XstateStatus::Unavailable;
        const XstateComponent component{value.eax, value.ebx, value.ecx};
        if (!xstate_layout_detail::ValidComponent(component, (candidate.supervisor_supported & bit) != 0))
            return XstateStatus::InvalidCpuid;
        candidate.components[index] = component;
    }
    candidate.ready = true;
    result = candidate;
    return XstateStatus::Success;
}

inline XstateStatus ComputeXstateLayout(const XstateCapabilities& caps, u64 xcr0, u64 xss,
                                      XstateLayout& result) {
    result = {};
    if (!caps.ready) return XstateStatus::Unavailable;
    if (!xstate_layout_detail::ValidMasks(caps)) return XstateStatus::InvalidCpuid;
    if ((xcr0 & 1U) == 0 || (xcr0 & ~caps.user_supported) != 0 ||
        (xss & ~caps.supervisor_supported) != 0) return XstateStatus::UnsupportedSelection;
    u64 standard = xstate_layout_detail::kLegacyBytes;
    u64 compacted = xstate_layout_detail::kLegacyBytes;
    const u64 selected = xcr0 | xss;
    for (u32 index = 2; index < 63; ++index) {
        const u64 bit = 1ULL << index;
        if ((selected & bit) == 0) continue;
        const auto& component = caps.components[index];
        const bool supervisor = (xss & bit) != 0;
        if (!xstate_layout_detail::ValidComponent(component, supervisor)) return XstateStatus::InvalidCpuid;
        if (!supervisor) {
            const u64 end = static_cast<u64>(component.standard_offset) + component.size;
            if (end > standard) standard = end;
        }
        if ((component.flags & 2U) != 0) compacted = (compacted + 63ULL) & ~63ULL;
        compacted += component.size;
        if (compacted > xstate_layout_detail::kMaximumBytes) return XstateStatus::CapacityExceeded;
    }
    result = {static_cast<u32>(standard), static_cast<u32>(compacted)};
    return XstateStatus::Success;
}

inline bool AreXstateLayoutsCompatible(const XstateCapabilities& left, const XstateCapabilities& right,
                                      u64 xcr0, u64 xss) {
    XstateLayout first{}, second{};
    if (ComputeXstateLayout(left, xcr0, xss, first) != XstateStatus::Success ||
        ComputeXstateLayout(right, xcr0, xss, second) != XstateStatus::Success) return false;
    const u64 selected = xcr0 | xss;
    for (u32 index = 2; index < 63; ++index) {
        const u64 bit = 1ULL << index;
        if ((selected & bit) == 0) continue;
        const auto& a = left.components[index];
        const auto& b = right.components[index];
        if (a.size != b.size || (a.flags & 3U) != (b.flags & 3U) ||
            ((xcr0 & bit) != 0 && a.standard_offset != b.standard_offset)) return false;
    }
    return true;
}

}  // namespace knhv
