#include "test_support.h"
#include "knhv_xstate_cpuid.h"

namespace knhv_tests {
namespace {
using namespace knhv;

XstateCapabilities Capabilities(u32 features = 0xF) {
    XstateCapabilities caps{};
    caps.user_supported = 0x207;
    caps.supervisor_supported = 0x900;
    caps.instruction_features = features;
    caps.components[2] = {256, 576, 0};
    caps.components[8] = {128, 0, 1};
    caps.components[9] = {8, 2688, 0};
    caps.components[11] = {16, 0, 1};
    caps.ready = true;
    return caps;
}

bool Same(const CpuidResult& left, const CpuidResult& right) {
    return left.eax == right.eax && left.ebx == right.ebx &&
        left.ecx == right.ecx && left.edx == right.edx;
}

void CheckProjection(TestState& state) {
    struct Case { u32 subleaf, features; u64 xcr0, xss; u32 bytes; };
    constexpr Case cases[] = {
        {0, 0xF, 7, 0, 832}, {0, 0xF, 7, 0x900, 832},
        {0, 0xF, 7, ~u64{0}, 832}, {0, 0xF, 1, 0, 576},
        {0, 0xF, 0x207, 0x900, 2696},
        {1, 0xF, 7, 0, 832}, {1, 0xF, 7, 0x800, 848},
        {1, 0xF, 7, 0x900, 976}, {1, 0xF, 1, 0x900, 720},
        {1, 0xF, 0x207, 0x900, 984},
        {1, 2, 7, 0x900, 832}, {1, 2, 7, ~u64{0}, 832},
        {1, 1, 7, 0x900, 0}, {1, 0, 7, 0x900, 0},
    };
    for (const auto& test : cases) {
        const auto caps = Capabilities(test.features);
        CpuidResult response{0xAABBCCDD, 976, 0x99887766, 0xFEDCBA98};
        const auto status = ProjectGuestXstateCpuid(caps, 0xD, test.subleaf,
            test.xcr0, test.xss, response);
        Check(state, "guest CPUID XSTATE size follows its selector and instruction format",
            status == XstateStatus::Success && response.ebx == test.bytes &&
                response.eax == 0xAABBCCDD && response.ecx == 0x99887766 &&
                response.edx == 0xFEDCBA98,
            std::to_string(test.subleaf) + "/" + std::to_string(test.features) +
                "/" + std::to_string(test.xcr0) + "/" + std::to_string(test.xss));
    }
    const CpuidResult sentinel{1, 2, 3, 4};
    const XstateCapabilities unavailable{};
    for (const u32 leaf : {0U, 1U, 7U, 0x40000000U}) {
        auto response = sentinel;
        Check(state, "XSTATE size projection leaves unrelated CPUID leaves unchanged",
            ProjectGuestXstateCpuid(unavailable, leaf, 0, 0, 0, response) == XstateStatus::Success &&
                Same(response, sentinel));
    }
    for (const u32 subleaf : {2U, 8U, 63U, ~u32{0}}) {
        auto response = sentinel;
        Check(state, "XSTATE component CPUID descriptors pass through unchanged",
            ProjectGuestXstateCpuid(unavailable, 0xD, subleaf, 0, 0, response) == XstateStatus::Success &&
                Same(response, sentinel));
    }
}

void CheckFailures(TestState& state) {
    const CpuidResult sentinel{1, 2, 3, 4};
    for (u32 failure = 0; failure < 5; ++failure) {
        auto caps = Capabilities();
        u64 xcr0 = 7, xss = 0x900;
        XstateStatus expected = XstateStatus::UnsupportedSelection;
        switch (failure) {
            case 0: caps.ready = false; expected = XstateStatus::Unavailable; break;
            case 1: xcr0 = 0; break;
            case 2: xcr0 |= 1ULL << 40; break;
            case 3: xss |= 1ULL << 62; break;
            case 4: caps.components[8].size = 0; expected = XstateStatus::InvalidCpuid; break;
        }
        auto response = sentinel;
        Check(state, "invalid guest XSTATE projection never publishes a partial CPUID response",
            ProjectGuestXstateCpuid(caps, 0xD, 1, xcr0, xss, response) == expected &&
                Same(response, sentinel), std::to_string(failure));
    }
    auto first = Capabilities();
    auto second = first;
    second.components[9].standard_offset = 4096;
    CpuidResult left{}, right{};
    Check(state, "guest XSTATE standard size uses the executing CPU cached descriptor offsets",
        ProjectGuestXstateCpuid(first, 0xD, 0, 0x207, 0, left) == XstateStatus::Success &&
            ProjectGuestXstateCpuid(second, 0xD, 0, 0x207, 0, right) == XstateStatus::Success &&
            left.ebx == 2696 && right.ebx == 4104);
}

void CheckEnablement(TestState& state) {
    constexpr u32 xsave = 1U << 26, osxsave = 1U << 27;
    constexpr u32 pku = 1U << 3, ospke = 1U << 4;
    constexpr u64 cr4_osxsave = 1ULL << 18, cr4_pke = 1ULL << 22;
    for (const bool supported : {false, true}) {
        for (const bool enabled : {false, true}) {
            for (const bool host_enabled : {false, true}) {
                for (const u32 subleaf : {0U, 42U}) {
                    CpuidResult response{0x12345678, 0x87654321,
                        (supported ? xsave : 0) | (host_enabled ? osxsave : 0) | 0x113355U,
                        0xFEDCBA98};
                    auto expected = response;
                    expected.ecx &= ~osxsave;
                    if (supported && enabled) expected.ecx |= osxsave;
                    ProjectGuestXstateEnablement(1, subleaf, enabled ? cr4_osxsave : 0, response);
                    Check(state, "CPUID OSXSAVE follows guest CR4 for every ignored leaf1 subleaf",
                        Same(response, expected));
                }
                CpuidResult response{0x12345678, 0x87654321,
                    (supported ? pku : 0) | (host_enabled ? ospke : 0) | 0xAABBCC00U,
                    0xFEDCBA98};
                auto expected = response;
                expected.ecx &= ~ospke;
                if (supported && enabled) expected.ecx |= ospke;
                ProjectGuestXstateEnablement(7, 0, enabled ? cr4_pke : 0, response);
                Check(state, "CPUID OSPKE follows guest PKE independently of the root selector",
                    Same(response, expected));
            }
        }
    }
    for (const u32 leaf : {0U, 0xDU, 0x40000000U}) {
        CpuidResult response{1, 2, 3, 4};
        const auto before = response;
        ProjectGuestXstateEnablement(leaf, 0, ~u64{0}, response);
        Check(state, "dynamic XSTATE enablement projection preserves unrelated leaves",
            Same(response, before));
    }
    CpuidResult response{1, 2, 0x1F, 4};
    const auto before = response;
    ProjectGuestXstateEnablement(7, 1, 0, response);
    Check(state, "dynamic enablement does not modify another structured CPUID subleaf",
        Same(response, before));
}
}  // namespace

void RunNativeXstateCpuidContract(TestState& state) {
    CheckProjection(state);
    CheckFailures(state);
    CheckEnablement(state);
}
}  // namespace knhv_tests
