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
    for (const knhv::u64 control : {1ULL, 3ULL, 4ULL, 7ULL, 0x38ULL, 0x400ULL, 0xFFFF800000002004ULL}) {
        auto profile = safe;
        profile.user_cet = control;
        profile.pl3_ssp = 0xFFFF800000001004ULL;
        profile.user_cet_contract = {48, true, true, true};
        Check(state, "CPL0 probe permits active USER CET when its complete private state is preserved",
            knhv::IsNativeL2RootProfileSafe(profile));
        profile.supervisor_cet = 1;
        Check(state, "USER CET support does not bypass the supervisor CALL contract",
            !knhv::IsNativeL2RootProfileSafe(profile));
    }
    auto user = safe;
    user.user_cet_contract = {48, true, true, true};
    user.user_cet = 1ULL << 6;
    Check(state, "invalid user control bits cannot enter the fixed hardware payload",
        !knhv::IsNativeL2RootProfileSafe(user));
    user.user_cet = 0; user.pl3_ssp = 1;
    Check(state, "invalid PL3 alignment cannot enter the fixed hardware payload",
        !knhv::IsNativeL2RootProfileSafe(user));
    user.pl3_ssp = 4; user.user_cet_contract.preserved = false;
    Check(state, "nonzero USER state requires private preservation even when user control is inactive",
        !knhv::IsNativeL2RootProfileSafe(user));
    user.user_cet_contract = {57, true, true, true};
    user.pl3_ssp = 0x1000000000004ULL;
    Check(state, "USER SSP validation uses CPU57 width independently of root paging",
        knhv::IsNativeL2RootProfileSafe(user));
    user.user_cet_contract.linear_bits = 48;
    Check(state, "CPU48 rejects a USER pointer that only CPU57 can represent",
        !knhv::IsNativeL2RootProfileSafe(user));
}

}  // namespace knhv_tests
