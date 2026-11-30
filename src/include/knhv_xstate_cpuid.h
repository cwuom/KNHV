#pragma once

#include "knhv_xstate_layout.h"

namespace knhv {

inline void ProjectGuestXstateEnablement(u32 leaf, u32 subleaf, u64 guest_cr4,
                                         CpuidResult& response) {
    if (leaf == 1) {
        constexpr u32 xsave = 1U << 26, osxsave = 1U << 27;
        response.ecx &= ~osxsave;
        if ((response.ecx & xsave) != 0 && (guest_cr4 & (1ULL << 18)) != 0)
            response.ecx |= osxsave;
    } else if (leaf == 7 && subleaf == 0) {
        constexpr u32 pku = 1U << 3, ospke = 1U << 4;
        response.ecx &= ~ospke;
        if ((response.ecx & pku) != 0 && (guest_cr4 & (1ULL << 22)) != 0)
            response.ecx |= ospke;
    }
}

inline XstateStatus ProjectGuestXstateCpuid(const XstateCapabilities& caps, u32 leaf,
                                           u32 subleaf, u64 xcr0, u64 xss,
                                           CpuidResult& response) {
    if (leaf != 0xD || subleaf > 1) return XstateStatus::Success;
    if (!caps.ready) return XstateStatus::Unavailable;
    u32 bytes = 0;
    if (subleaf == 0 || (caps.instruction_features & 0xAU) != 0) {
        // XSAVEC ignores XSS; XSAVES includes it even when both are available
        const u64 selected_xss = subleaf == 1 && (caps.instruction_features & 8U) != 0 ? xss : 0;
        XstateLayout layout{};
        const auto status = ComputeXstateLayout(caps, xcr0, selected_xss, layout);
        if (status != XstateStatus::Success) return status;
        bytes = subleaf == 0 ? layout.standard_bytes : layout.compacted_bytes;
    }
    response.ebx = bytes;
    return XstateStatus::Success;
}

}  // namespace knhv
