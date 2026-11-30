#include "test_support.h"
#include "knhv_xstate_transition.h"

#include <array>

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kOsxsave = 1ULL << 18;
constexpr u64 kPke = 1ULL << 22;
constexpr u64 kPhysicalUser = 0xE02FF;

struct Fixture {
    std::array<CpuidResult, 63> components{};
    Fixture() {
        components[2] = {256, 576, 0, 0};
        components[3] = {64, 960, 0, 0};
        components[4] = {64, 1024, 0, 0};
        components[5] = {64, 1088, 0, 0};
        components[6] = {512, 1152, 0, 0};
        components[7] = {1024, 1664, 0, 0};
        components[8] = {128, 0, 1, 0};
        components[9] = {8, 2688, 0, 0};
        components[11] = {16, 0, 1, 0};
        components[17] = {64, 2752, 2, 0};
        components[18] = {8192, 2816, 2, 0};
        components[19] = {128, 11008, 2, 0};
    }
    static bool Read(void* context, u32 leaf, u32 subleaf, CpuidResult& value) {
        value = {};
        if (leaf == 0 && subleaf == 0) { value.eax = 0xD; return true; }
        if (leaf != 0xD || subleaf >= 63) return false;
        if (subleaf == 0) value = {static_cast<u32>(kPhysicalUser), 832, 11136, 0};
        else if (subleaf == 1) value = {0xF, 976, 0x900, 0};
        else value = static_cast<Fixture*>(context)->components[subleaf];
        return true;
    }
};

XstateCapabilities Capabilities() {
    Fixture fixture;
    XstateCapabilities caps{};
    CaptureXstateCapabilities(Fixture::Read, &fixture, caps);
    return caps;
}

XsetbvRequest Request() {
    return {kOsxsave, 0, 0, 7, 7, 0x900, 4096, true};
}

bool SameCaps(const XstateCapabilities& a, const XstateCapabilities& b) {
    if (a.ready != b.ready || a.user_supported != b.user_supported ||
        a.supervisor_supported != b.supervisor_supported || a.instruction_features != b.instruction_features) return false;
    for (u32 index = 0; index < 63; ++index) {
        if (a.components[index].size != b.components[index].size ||
            a.components[index].standard_offset != b.components[index].standard_offset ||
            a.components[index].flags != b.components[index].flags) return false;
    }
    return true;
}

bool SameRequest(const XsetbvRequest& a, const XsetbvRequest& b) {
    return a.guest_cr4 == b.guest_cr4 && a.cpl == b.cpl && a.index == b.index &&
        a.requested == b.requested && a.preservation_user == b.preservation_user &&
        a.preservation_supervisor == b.preservation_supervisor &&
        a.area_capacity == b.area_capacity && a.xsaves == b.xsaves;
}

void Expect(TestState& state, const char* name, const XstateCapabilities& caps,
            const XsetbvRequest& request, XsetbvAction expected) {
    const auto before_caps = caps;
    const auto before_request = request;
    Check(state, name, EvaluateGuestXsetbv(caps, request) == expected);
    Check(state, "an XSETBV decision leaves capability data and request state unchanged",
          SameCaps(caps, before_caps) && SameRequest(request, before_request), name);
}

void CheckPriority(TestState& state) {
    XstateCapabilities missing{};
    auto request = Request();
    request.guest_cr4 = 0; request.cpl = 3; request.index = 1; request.requested = 0;
    Expect(state, "OSXSAVE disabled takes UD priority over CPL index missing cache and invalid selectors",
           missing, request, XsetbvAction::InjectUndefinedInstruction);
    request.guest_cr4 = kOsxsave;
    Expect(state, "a nonzero CPL takes GP priority over missing cache and invalid selectors",
           missing, request, XsetbvAction::InjectGeneralProtection);
    request.cpl = 0;
    Expect(state, "an unsupported XCR index takes GP priority over missing cache",
           missing, request, XsetbvAction::InjectGeneralProtection);
    request.index = 0;
    Expect(state, "a missing cache is an internal state failure after architectural access checks",
           missing, request, XsetbvAction::InvalidState);
    auto caps = Capabilities();
    request.preservation_user = 0;
    Expect(state, "an architecturally invalid selector remains GP even if the preservation contract is malformed",
           caps, request, XsetbvAction::InjectGeneralProtection);
    request = Request(); request.cpl = 4;
    Expect(state, "every nonzero CPL is rejected before applying an XCR0 write",
           caps, request, XsetbvAction::InjectGeneralProtection);
}

void CheckLegalSelectors(TestState& state) {
    const auto caps = Capabilities();
    for (const u64 fixed : {7ULL, 0x207ULL}) {
        for (const u64 selected : {1ULL, 3ULL, 7ULL, 0x207ULL}) {
            auto request = Request();
            request.preservation_user = fixed; request.requested = selected;
            Expect(state, "physical legal selectors are accepted exactly when the fixed user image covers them",
                   caps, request, (selected & ~fixed) == 0 ? XsetbvAction::Apply :
                       XsetbvAction::PreservationUnavailable);
        }
    }
    for (const bool pke : {false, true}) {
        for (const bool pkru : {false, true}) {
            auto request = Request();
            request.guest_cr4 |= pke ? kPke : 0;
            request.preservation_user = 0x207;
            request.requested = pkru ? 0x207 : 7;
            Expect(state, "PKRU save selection and CR4 PKE are independent in both directions",
                   caps, request, XsetbvAction::Apply);
        }
    }
    auto request = Request();
    request.requested = request.preservation_user = 1;
    Expect(state, "a fixed root image must cover SSE even when guest XCR0 is x87-only",
           caps, request, XsetbvAction::InvalidState);
    request.requested = 0x207;
    auto unsupported = caps; unsupported.user_supported &= ~(1ULL << 9);
    Expect(state, "a physical unsupported user bit is GP rather than a preservation failure",
           unsupported, request, XsetbvAction::InjectGeneralProtection);
    request = Request(); request.requested = 1ULL << 63;
    Expect(state, "reserved high XCR0 bits cannot be admitted by a large preservation frame",
           caps, request, XsetbvAction::InjectGeneralProtection);
}

void CheckDependencies(TestState& state) {
    const auto caps = Capabilities();
    constexpr std::array<bool, 4> pair_allowed{true, false, false, true};
    constexpr std::array<bool, 8> zmm_allowed{true, false, false, false, false, false, false, true};
    for (u32 packed = 0; packed < 2048; ++packed) {
        const bool x87 = (packed & 1U) != 0;
        const bool sse = (packed & 2U) != 0;
        const bool avx = (packed & 4U) != 0;
        const u32 mpx = (packed >> 3) & 3U;
        const u32 zmm = (packed >> 5) & 7U;
        const bool pkru = (packed & 0x100U) != 0;
        const u32 amx = (packed >> 9) & 3U;
        const bool valid = x87 && (!avx || sse) && pair_allowed[mpx] && zmm_allowed[zmm] &&
            (zmm == 0 || (sse && avx)) && pair_allowed[amx];
        auto request = Request();
        request.preservation_user = kPhysicalUser;
        request.area_capacity = 65536;
        request.requested = (packed & 0xFFU) | (pkru ? 1ULL << 9 : 0) |
            (static_cast<u64>(amx) << 17);
        const auto expected = valid ? XsetbvAction::Apply : XsetbvAction::InjectGeneralProtection;
        Check(state, "XCR0 dependency truth tables cover every x87 SSE AVX MPX AVX512 PKRU and AMX combination",
              EvaluateGuestXsetbv(caps, request) == expected, std::to_string(request.requested));
    }
}

void CheckArchitecturalVectors(TestState& state) {
    const auto caps = Capabilities();
    struct Case { u64 selected; XsetbvAction expected; };
    constexpr Case cases[] = {
        {1, XsetbvAction::Apply}, {0x19, XsetbvAction::Apply},
        {0x60001, XsetbvAction::Apply}, {0x201, XsetbvAction::Apply},
        {0x80001, XsetbvAction::Apply}, {0xE7, XsetbvAction::Apply},
        {5, XsetbvAction::InjectGeneralProtection}, {9, XsetbvAction::InjectGeneralProtection},
        {0x20001, XsetbvAction::InjectGeneralProtection}, {0x40001, XsetbvAction::InjectGeneralProtection},
        {0xE1, XsetbvAction::InjectGeneralProtection},
    };
    for (const auto& test : cases) {
        auto request = Request();
        request.preservation_user = kPhysicalUser; request.area_capacity = 65536;
        request.requested = test.selected;
        Expect(state, "known Intel dependency vectors include MPX AMX PKRU and APX without unrelated SSE requirements",
               caps, request, test.expected);
    }
    auto request = Request();
    request.guest_cr4 |= kPke; request.requested = 1;
    Expect(state, "enabled CR4 PKE does not require the PKRU save selector",
           caps, request, XsetbvAction::Apply);
    request = Request(); request.requested = 0x80001;
    Expect(state, "physically supported APX outside the fixed image is a preservation limitation rather than GP",
           caps, request, XsetbvAction::PreservationUnavailable);
}

void CheckFixedLayout(TestState& state) {
    const auto caps = Capabilities();
    auto request = Request();
    request.requested = 1; request.area_capacity = 975;
    Expect(state, "shrinking guest XCR0 cannot reduce the required fixed XSAVES image capacity",
           caps, request, XsetbvAction::PreservationUnavailable);
    request.area_capacity = 976;
    Expect(state, "the exact fixed compacted image size is sufficient for a selector shrink",
           caps, request, XsetbvAction::Apply);
    request.preservation_user = 0x207; request.preservation_supervisor = 0; request.xsaves = false;
    request.area_capacity = 840;
    Expect(state, "ordinary XSAVE needs the fixed standard extent rather than its compacted size",
           caps, request, XsetbvAction::PreservationUnavailable);
    request.area_capacity = 2696;
    Expect(state, "the exact fixed standard extent permits an ordinary XSAVE selector shrink",
           caps, request, XsetbvAction::Apply);
    request.xsaves = true; request.area_capacity = 840;
    Expect(state, "XSAVES uses compacted user layout even when its supervisor mask is empty",
           caps, request, XsetbvAction::Apply);
    request = Request(); request.area_capacity = 0;
    Expect(state, "an empty preservation frame is unavailable rather than an architectural GP",
           caps, request, XsetbvAction::PreservationUnavailable);
    auto huge = caps;
    huge.components[2] = {~u32{0} - 576, 576, 0};
    request = Request(); request.requested = 1; request.area_capacity = ~u32{0};
    Expect(state, "a fixed compacted extent beyond u32 capacity cannot be hidden by a small guest selection",
           huge, request, XsetbvAction::PreservationUnavailable);
    request.preservation_supervisor = 0; request.xsaves = false;
    Expect(state, "an exactly representable fixed standard extent has no artificial 4096-byte limit",
           huge, request, XsetbvAction::Apply);
}

void CheckInvalidState(TestState& state) {
    const auto caps = Capabilities();
    for (u32 fault = 0; fault < 12; ++fault) {
        auto malformed = caps;
        auto request = Request();
        switch (fault) {
            case 0: malformed.ready = false; break;
            case 1: malformed.user_supported |= 1ULL << 63; break;
            case 2: malformed.supervisor_supported |= 4; break;
            case 3: malformed.components[18].size = 0; break;
            case 4: malformed.components[11].flags = 0; break;
            case 5: malformed.components[2].standard_offset = 575; break;
            case 6: request.preservation_user = 0; break;
            case 7: request.preservation_user = 5; break;
            case 8: request.preservation_user |= 1ULL << 40; break;
            case 9: request.preservation_supervisor |= 1ULL << 40; break;
            case 10: request.xsaves = false; break;
            case 11: malformed.instruction_features &= ~8U; break;
        }
        Expect(state, "cache metadata and fixed preservation contract errors are internal failures",
               malformed, request, XsetbvAction::InvalidState);
    }
    auto ordinary = caps;
    ordinary.instruction_features = 0;
    auto request = Request(); request.xsaves = false; request.preservation_supervisor = 0;
    Expect(state, "a standard XSAVE contract does not require XSAVES instruction support",
           ordinary, request, XsetbvAction::Apply);
}

void CheckXfd(TestState& state) {
    auto caps = Capabilities();
    caps.instruction_features |= 1U << 4;
    caps.components[2].flags |= 4;
    auto request = Request();
    Expect(state, "an unchanged fixed XCR0 remains admissible when a fixed component supports XFD",
           caps, request, XsetbvAction::Apply);
    request.requested = 1;
    Expect(state, "a changed selector cannot bypass XFD behavior in any fixed user component",
           caps, request, XsetbvAction::PreservationUnavailable);
    caps = Capabilities(); caps.instruction_features |= 1U << 4; caps.components[18].flags |= 4;
    Expect(state, "XFD eligibility outside the fixed user image does not reject an otherwise preserved shrink",
           caps, request, XsetbvAction::Apply);
    request.preservation_user = kPhysicalUser; request.area_capacity = 65536;
    Expect(state, "an unselected guest AMX component still blocks a shrink when it is fixed and XFD eligible",
           caps, request, XsetbvAction::PreservationUnavailable);
}

void CheckPkePreservation(TestState& state) {
    constexpr u64 pke = 1ULL << 22;
    for (const bool supported : {false, true}) {
        for (const u64 preserved : {7ULL, 0x207ULL}) {
            for (const bool enabled : {false, true}) {
                const auto expected = !enabled ? PkeWriteAction::Apply : !supported ?
                    PkeWriteAction::InjectGeneralProtection : preserved == 7 ?
                    PkeWriteAction::PreservationUnavailable : PkeWriteAction::Apply;
                Check(state, "PKE writes distinguish physical support from private PKRU preservation",
                    EvaluateGuestPkeWrite(supported, preserved, enabled ? pke : 0) == expected);
            }
        }
    }
}
}  // namespace

void RunNativeXstateTransitionContract(TestState& state) {
    CheckPriority(state);
    CheckLegalSelectors(state);
    CheckDependencies(state);
    CheckArchitecturalVectors(state);
    CheckFixedLayout(state);
    CheckInvalidState(state);
    CheckXfd(state);
    CheckPkePreservation(state);
}
}  // namespace knhv_tests
