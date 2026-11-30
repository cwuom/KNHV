#pragma once

#include "knhv_native_l2_transition.h"
#include "knhv_cet_user_state.h"

namespace knhv {

struct NativeL2RootProfile {
    bool observed_vmexit;
    u64 rflags;
    u64 dr7;
    u64 debugctl;
    u64 supervisor_cet;
    u64 user_cet;
    // CS, SS, DS, ES, FS, GS, LDTR, TR, in the assembly save order
    u64 selectors[8];
    u64 host_selectors[8];
    CetUserContract user_cet_contract{};
    u64 pl3_ssp = 0;
};

inline bool IsNativeL2RootProfileSafe(const NativeL2RootProfile& profile) {
    constexpr u64 forbidden_flags = (1U << 8) | (1U << 9) | (1U << 10) |
                                     (1U << 14) | (1U << 17);
    if (!profile.observed_vmexit || (profile.rflags & forbidden_flags) != 0 ||
        profile.dr7 != 0x400 || profile.debugctl != 0 ||
        (profile.supervisor_cet & 7U) != 0 ||
        !IsCetUserStateSafe({profile.user_cet, profile.pl3_ssp}, profile.user_cet_contract) ||
        profile.selectors[0] == 0 || profile.selectors[7] == 0 ||
        profile.selectors[6] != 0) return false;
    for (u32 index = 0; index < 8; ++index) {
        if (profile.selectors[index] > 0xFFFFU || (profile.selectors[index] & 7U) != 0 ||
            profile.selectors[index] != profile.host_selectors[index]) return false;
    }
    return true;
}

}  // namespace knhv
