#include "test_support.h"
#include "knhv_native_l2_root.h"

namespace knhv_tests {

void RunNativeL2RootContract(TestState& state) {
    const knhv::NativeL2RootProfile safe{true, 2, 0x400, 0, 0, 0,
        {0x10, 0x18, 0x18, 0x18, 0, 0, 0, 0x40},
        {0x10, 0x18, 0x18, 0x18, 0, 0, 0, 0x40}};
    Check(state, "a matching fixed VM-exit root profile permits the isolated probe",
          knhv::IsNativeL2RootProfileSafe(safe));
    auto native = safe;
    native.observed_vmexit = false;
    Check(state, "native descriptor values alone cannot prove hidden-cache restoration",
          !knhv::IsNativeL2RootProfileSafe(native));
    bool rejected = true;
    constexpr knhv::u64 flags[] = {1ULL << 8, 1ULL << 9, 1ULL << 10, 1ULL << 14, 1ULL << 17};
    for (const auto bit : flags) {
        auto profile = safe;
        profile.rflags |= bit;
        rejected &= !knhv::IsNativeL2RootProfileSafe(profile);
    }
    for (unsigned mode = 0; mode < 6; ++mode) {
        auto profile = safe;
        if (mode == 0) profile.dr7 |= 0x2000;
        if (mode == 1) profile.dr7 |= 1;
        if (mode == 2) profile.debugctl = 1;
        if (mode == 3) profile.supervisor_cet = 1;
        if (mode == 4) profile.user_cet = 4;
        if (mode == 5) profile.selectors[6] = 0x48;
        rejected &= !knhv::IsNativeL2RootProfileSafe(profile);
    }
    Check(state, "debug, interrupt, CET and LDTR hazards reject the fixed payload", rejected);
    bool matching = true;
    for (unsigned index = 0; index < 8; ++index) {
        auto profile = safe;
        profile.selectors[index] ^= 8;
        matching &= !knhv::IsNativeL2RootProfileSafe(profile);
    }
    Check(state, "every root selector must match the VMCS host image", matching);
}

}  // namespace knhv_tests
